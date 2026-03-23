//! Production-grade static file serving.
//!
//! Features:
//! - Pre-canonicalized root (no per-request canonicalize syscall)
//! - ETag (weak, based on size + mtime) and Last-Modified headers
//! - 304 Not Modified for If-None-Match / If-Modified-Since
//! - Range requests (single range, 206 Partial Content)
//! - Pre-compressed file variants (.br, .gz) via Accept-Encoding
//! - Per-extension Cache-Control (immutable assets vs mutable HTML)
//! - Streaming response via chunked reads (no full-file-in-memory)
//! - Percent-decoded paths
//! - Path traversal protection via canonicalize + starts_with

use bytes::Bytes;
use pingora_http::ResponseHeader;
use pingora_proxy::Session;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use crate::config::StaticFilesConfig;
use ahash::AHashSet;

/// 256 KB read chunks for streaming.
const CHUNK_SIZE: usize = 256 * 1024;

pub enum ServeResult {
    /// File was served (response written).
    Served,
    /// File not found — caller should fall through.
    NotFound,
}

/// Pre-initialized static file server with canonical root.
pub struct StaticFileServer {
    /// Canonicalized root path (resolved once at init, Arc for cheap clone into spawn_blocking).
    canon_root: Arc<PathBuf>,
    /// Cache-Control for immutable assets.
    immutable_cache: String,
    /// Cache-Control for mutable content.
    mutable_cache: String,
    /// Cache-Control for everything else.
    default_cache: String,
    /// Extensions considered immutable.
    immutable_exts: AHashSet<String>,
    /// Extensions considered mutable.
    mutable_exts: AHashSet<String>,
    /// Whether to try .br/.gz pre-compressed variants.
    precompressed: bool,
}

/// Resolved file metadata from the blocking FS probe.
struct ResolvedFile {
    path: PathBuf,
    size: u64,
    etag: String,
    last_modified: String,
    last_modified_ts: u64,
    ext: String,
    /// If serving a pre-compressed variant, the encoding name ("br" or "gzip").
    encoding: Option<&'static str>,
}

impl StaticFileServer {
    /// Create a new server, canonicalizing root once.
    pub fn new(config: &StaticFilesConfig) -> Result<Self, String> {
        let canon_root = config
            .root
            .canonicalize()
            .map_err(|e| format!("cannot canonicalize root '{}': {e}", config.root.display()))?;
        Ok(StaticFileServer {
            canon_root: Arc::new(canon_root),
            immutable_cache: config.immutable_cache.clone(),
            mutable_cache: config.mutable_cache.clone(),
            default_cache: config.default_cache.clone(),
            immutable_exts: config.immutable_extensions.iter().cloned().collect(),
            mutable_exts: config.mutable_extensions.iter().cloned().collect(),
            precompressed: config.precompressed,
        })
    }

    /// Resolve which Cache-Control to use for a given extension.
    fn cache_control_for(&self, ext: &str) -> &str {
        if self.immutable_exts.contains(ext) {
            &self.immutable_cache
        } else if self.mutable_exts.contains(ext) {
            &self.mutable_cache
        } else {
            &self.default_cache
        }
    }

    /// Serve a static file. Returns `Served` or `NotFound`.
    pub async fn serve(
        &self,
        session: &mut Session,
        req_path: &str,
        accept_encoding: &str,
        if_none_match: Option<&str>,
        if_modified_since: Option<&str>,
        range_header: Option<&str>,
    ) -> Result<ServeResult, Box<pingora_error::Error>> {
        // Decode percent-encoded path and strip query string
        let clean = req_path.split('?').next().unwrap_or("/");
        let decoded = crate::helpers::percent_decode(clean);

        // Reject obviously bad paths early
        if decoded.contains("..") || decoded.contains('\\') {
            return Ok(ServeResult::NotFound);
        }

        let relative = decoded.trim_start_matches('/');
        let candidate = self
            .canon_root
            .join(if relative.is_empty() { "." } else { relative });

        // Probe filesystem in a blocking context (Arc clone = cheap pointer bump)
        let canon_root = Arc::clone(&self.canon_root);
        let try_precompressed = self.precompressed;
        let wants_br = accept_encoding
            .split(',')
            .any(|s| s.trim().split(';').next().is_some_and(|t| t.trim() == "br"));
        let wants_gz = accept_encoding.split(',').any(|s| {
            s.trim()
                .split(';')
                .next()
                .is_some_and(|t| t.trim() == "gzip")
        });

        let resolved = tokio::task::spawn_blocking(move || -> Option<ResolvedFile> {
            probe_file(
                &canon_root,
                &candidate,
                try_precompressed,
                wants_br,
                wants_gz,
            )
        })
        .await
        .unwrap_or(None);

        let resolved = match resolved {
            Some(r) => r,
            None => return Ok(ServeResult::NotFound),
        };

        // --- Conditional request handling ---

        // ETag match (strong priority)
        if let Some(inm) = if_none_match {
            if etag_matches(inm, &resolved.etag) {
                return self.send_not_modified(session, &resolved).await;
            }
        }
        // If-Modified-Since
        else if let Some(ims) = if_modified_since {
            if let Some(ims_ts) = parse_http_date_unix(ims) {
                if resolved.last_modified_ts <= ims_ts {
                    return self.send_not_modified(session, &resolved).await;
                }
            }
        }

        // --- Range request handling ---
        // Skip range requests for pre-compressed files: a partial slice of a
        // compressed stream is undecodable by the client.
        if resolved.encoding.is_none() {
            if let Some(range_str) = range_header {
                if let Some((start, end)) = parse_byte_range(range_str, resolved.size) {
                    return self.send_partial(session, &resolved, start, end).await;
                }
                // Invalid range → send full file (per RFC 7233 §3.1)
            }
        }

        // --- Full response ---
        self.send_full(session, &resolved).await
    }

    async fn send_not_modified(
        &self,
        session: &mut Session,
        file: &ResolvedFile,
    ) -> Result<ServeResult, Box<pingora_error::Error>> {
        let mut resp = ResponseHeader::build(304, None)?;
        resp.insert_header("ETag", &file.etag)?;
        resp.insert_header("Last-Modified", &file.last_modified)?;
        resp.insert_header("Cache-Control", self.cache_control_for(&file.ext))?;
        resp.insert_header("X-Content-Type-Options", "nosniff")?;
        session.write_response_header(Box::new(resp), true).await?;
        Ok(ServeResult::Served)
    }

    async fn send_full(
        &self,
        session: &mut Session,
        file: &ResolvedFile,
    ) -> Result<ServeResult, Box<pingora_error::Error>> {
        let content_type = mime_from_extension(&file.ext);
        let cache_control = self.cache_control_for(&file.ext);

        let mut resp = ResponseHeader::build(200, None)?;
        resp.insert_header("Content-Type", content_type)?;
        resp.insert_header("Content-Length", file.size.to_string())?;
        resp.insert_header("Cache-Control", cache_control)?;
        resp.insert_header("ETag", &file.etag)?;
        resp.insert_header("Last-Modified", &file.last_modified)?;
        resp.insert_header("Accept-Ranges", "bytes")?;
        resp.insert_header("X-Content-Type-Options", "nosniff")?;
        if let Some(enc) = file.encoding {
            resp.insert_header("Content-Encoding", enc)?;
            resp.insert_header("Vary", "Accept-Encoding")?;
        }
        session.write_response_header(Box::new(resp), false).await?;

        stream_file(session, &file.path, 0, file.size).await?;
        Ok(ServeResult::Served)
    }

    async fn send_partial(
        &self,
        session: &mut Session,
        file: &ResolvedFile,
        start: u64,
        end: u64,
    ) -> Result<ServeResult, Box<pingora_error::Error>> {
        let content_type = mime_from_extension(&file.ext);
        let length = end - start + 1;

        let mut resp = ResponseHeader::build(206, None)?;
        resp.insert_header("Content-Type", content_type)?;
        resp.insert_header("Content-Length", length.to_string())?;
        resp.insert_header(
            "Content-Range",
            format!("bytes {start}-{end}/{}", file.size),
        )?;
        resp.insert_header("Accept-Ranges", "bytes")?;
        resp.insert_header("ETag", &file.etag)?;
        resp.insert_header("Last-Modified", &file.last_modified)?;
        resp.insert_header("Cache-Control", self.cache_control_for(&file.ext))?;
        resp.insert_header("X-Content-Type-Options", "nosniff")?;
        if let Some(enc) = file.encoding {
            resp.insert_header("Content-Encoding", enc)?;
            resp.insert_header("Vary", "Accept-Encoding")?;
        }
        session.write_response_header(Box::new(resp), false).await?;

        stream_file(session, &file.path, start, length).await?;
        Ok(ServeResult::Served)
    }
}

// ─── Filesystem probe (blocking) ────────────────────────────

fn probe_file(
    canon_root: &Path,
    candidate: &Path,
    try_precompressed: bool,
    wants_br: bool,
    wants_gz: bool,
) -> Option<ResolvedFile> {
    let resolved = candidate.canonicalize().ok()?;

    // Path traversal check
    if !resolved.starts_with(canon_root) {
        return None;
    }

    // Directory → try index.html
    let resolved = if resolved.is_dir() {
        let index = resolved.join("index.html");
        if index.is_file() {
            index
        } else {
            return None;
        }
    } else {
        resolved
    };

    if !resolved.is_file() {
        return None;
    }

    let original_ext = resolved
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_owned();

    // Try pre-compressed variants
    if try_precompressed {
        if wants_br {
            let mut br_path = resolved.as_os_str().to_owned();
            br_path.push(".br");
            let br_path = PathBuf::from(br_path);
            if br_path.is_file() {
                if let Some(f) = build_resolved(&br_path, &original_ext, Some("br")) {
                    return Some(f);
                }
            }
        }
        if wants_gz {
            let mut gz_path = resolved.as_os_str().to_owned();
            gz_path.push(".gz");
            let gz_path = PathBuf::from(gz_path);
            if gz_path.is_file() {
                if let Some(f) = build_resolved(&gz_path, &original_ext, Some("gzip")) {
                    return Some(f);
                }
            }
        }
    }

    build_resolved(&resolved, &original_ext, None)
}

fn build_resolved(path: &Path, ext: &str, encoding: Option<&'static str>) -> Option<ResolvedFile> {
    let meta = std::fs::metadata(path).ok()?;
    let size = meta.len();
    let modified = meta.modified().ok()?;
    let mtime_secs = modified
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let etag = format!("W/\"{:x}-{:x}\"", size, mtime_secs);
    let last_modified = format_http_date(mtime_secs);

    Some(ResolvedFile {
        path: path.to_path_buf(),
        size,
        etag,
        last_modified,
        last_modified_ts: mtime_secs,
        ext: ext.to_owned(),
        encoding,
    })
}

// ─── Streaming file reads ───────────────────────────────────

async fn stream_file(
    session: &mut Session,
    path: &Path,
    offset: u64,
    length: u64,
) -> Result<(), Box<pingora_error::Error>> {
    use tokio::io::AsyncReadExt;

    let mut file = tokio::fs::File::open(path).await.map_err(|e| {
        pingora_error::Error::because(pingora_error::ErrorType::ReadError, "static file read", e)
    })?;

    if offset > 0 {
        tokio::io::AsyncSeekExt::seek(&mut file, std::io::SeekFrom::Start(offset))
            .await
            .map_err(|e| {
                pingora_error::Error::because(
                    pingora_error::ErrorType::ReadError,
                    "static file seek",
                    e,
                )
            })?;
    }

    let mut remaining = length;
    let mut buf = vec![0u8; CHUNK_SIZE];
    while remaining > 0 {
        let to_read = (remaining as usize).min(CHUNK_SIZE);
        let n = file.read(&mut buf[..to_read]).await.map_err(|e| {
            pingora_error::Error::because(
                pingora_error::ErrorType::ReadError,
                "static file read",
                e,
            )
        })?;
        if n == 0 {
            break; // EOF
        }
        remaining -= n as u64;
        let is_last = remaining == 0;
        session
            .write_response_body(Some(Bytes::copy_from_slice(&buf[..n])), is_last)
            .await?;
    }
    // If we exited early (file truncated), close the stream
    if remaining > 0 {
        session
            .write_response_body(Some(Bytes::new()), true)
            .await?;
    }
    Ok(())
}

// ─── HTTP date formatting / parsing ─────────────────────────

/// Format a unix timestamp as an HTTP-date (RFC 7231 §7.1.1.1).
/// e.g. "Sun, 06 Nov 1994 08:49:37 GMT"
fn format_http_date(secs: u64) -> String {
    // Manual formatting to avoid pulling in chrono for this one use.
    // Algorithm: convert unix timestamp to broken-down UTC time.
    let days_since_epoch = (secs / 86400) as i64;
    let time_of_day = secs % 86400;
    let hour = time_of_day / 3600;
    let minute = (time_of_day % 3600) / 60;
    let second = time_of_day % 60;

    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm)
    let z = days_since_epoch + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };

    // 1970-01-01 was Thursday, so days_since_epoch % 7 gives 0=Thu.
    let weekday = (days_since_epoch % 7) as usize;
    let wday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][weekday];
    let mon = [
        "", "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][m as usize];

    format!("{wday}, {d:02} {mon} {y:04} {hour:02}:{minute:02}:{second:02} GMT")
}

/// Parse an HTTP-date to unix timestamp (seconds). Handles RFC 7231 preferred format.
fn parse_http_date_unix(s: &str) -> Option<u64> {
    // "Sun, 06 Nov 1994 08:49:37 GMT"
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 6 || parts[5] != "GMT" {
        return None;
    }
    let day: u64 = parts[1].trim_end_matches(',').parse().ok()?;
    let month = match parts[2] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[3].parse().ok()?;
    let time_parts: Vec<&str> = parts[4].split(':').collect();
    if time_parts.len() != 3 {
        return None;
    }
    let h: u64 = time_parts[0].parse().ok()?;
    let m: u64 = time_parts[1].parse().ok()?;
    let sec: u64 = time_parts[2].parse().ok()?;

    // Convert to unix timestamp (inverse of format_http_date)
    let (y, month) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = (y - era * 400) as u64;
    let doy = (153 * (month as u64) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = (era * 146097 + doe as i64 - 719468) as u64;
    Some(days * 86400 + h * 3600 + m * 60 + sec)
}

// ─── Range parsing ──────────────────────────────────────────

/// Parse a single byte range from `Range: bytes=start-end`.
/// Returns (start, end) inclusive, or None if invalid.
fn parse_byte_range(header: &str, file_size: u64) -> Option<(u64, u64)> {
    if file_size == 0 {
        return None;
    }
    let spec = header.strip_prefix("bytes=")?;
    // Only support single range
    if spec.contains(',') {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;

    if start_s.is_empty() {
        // Suffix range: "-500" means last 500 bytes
        let suffix: u64 = end_s.parse().ok()?;
        if suffix == 0 || suffix > file_size {
            return None;
        }
        let start = file_size - suffix;
        Some((start, file_size - 1))
    } else {
        let start: u64 = start_s.parse().ok()?;
        let end = if end_s.is_empty() {
            file_size - 1
        } else {
            end_s.parse::<u64>().ok()?.min(file_size - 1)
        };
        if start > end || start >= file_size {
            return None;
        }
        Some((start, end))
    }
}

// ─── ETag matching ──────────────────────────────────────────

/// Check if an If-None-Match header matches our ETag.
/// Handles comma-separated lists and `*`.
fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    let trimmed = if_none_match.trim();
    if trimmed == "*" {
        return true;
    }
    for part in trimmed.split(',') {
        if part.trim() == etag {
            return true;
        }
    }
    false
}

// ─── MIME types ─────────────────────────────────────────────

fn mime_from_extension(ext: &str) -> &'static str {
    match ext {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "xml" => "application/xml",
        "txt" | "md" => "text/plain; charset=utf-8",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" | "otf" => "font/sfnt",
        "eot" => "application/vnd.ms-fontobject",
        "pdf" => "application/pdf",
        "wasm" => "application/wasm",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "ogg" => "audio/ogg",
        "zip" => "application/zip",
        "tar" => "application/x-tar",
        "gz" | "tgz" => "application/gzip",
        "map" => "application/json",
        _ => "application/octet-stream",
    }
}

// ─── Tests ──────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    // ── MIME types ──────────────────────────────────────────

    #[test]
    fn mime_types() {
        assert_eq!(mime_from_extension("html"), "text/html; charset=utf-8");
        assert_eq!(mime_from_extension("css"), "text/css; charset=utf-8");
        assert_eq!(mime_from_extension("js"), "text/javascript; charset=utf-8");
        assert_eq!(mime_from_extension("png"), "image/png");
        assert_eq!(mime_from_extension("wasm"), "application/wasm");
        assert_eq!(mime_from_extension("mp4"), "video/mp4");
        assert_eq!(mime_from_extension("webp"), "image/webp");
        assert_eq!(mime_from_extension("xyz"), "application/octet-stream");
    }

    #[test]
    fn parse_range_full() {
        assert_eq!(parse_byte_range("bytes=0-499", 1000), Some((0, 499)));
    }

    #[test]
    fn parse_range_open_end() {
        assert_eq!(parse_byte_range("bytes=500-", 1000), Some((500, 999)));
    }

    #[test]
    fn parse_range_suffix() {
        assert_eq!(parse_byte_range("bytes=-100", 1000), Some((900, 999)));
    }

    #[test]
    fn parse_range_clamp_end() {
        assert_eq!(parse_byte_range("bytes=0-9999", 1000), Some((0, 999)));
    }

    #[test]
    fn parse_range_invalid_start_past_end() {
        assert_eq!(parse_byte_range("bytes=1000-", 1000), None);
    }

    #[test]
    fn parse_range_multi_rejected() {
        assert_eq!(parse_byte_range("bytes=0-100,200-300", 1000), None);
    }

    #[test]
    fn parse_range_suffix_zero() {
        assert_eq!(parse_byte_range("bytes=-0", 1000), None);
    }

    #[test]
    fn parse_range_suffix_too_large() {
        // "-2000" on a 1000 byte file
        assert_eq!(parse_byte_range("bytes=-2000", 1000), None);
    }

    #[test]
    fn parse_range_zero_size_file() {
        // All range requests on a zero-byte file should return None
        // (previously caused u64 underflow on file_size - 1)
        assert_eq!(parse_byte_range("bytes=0-", 0), None);
        assert_eq!(parse_byte_range("bytes=0-0", 0), None);
        assert_eq!(parse_byte_range("bytes=-1", 0), None);
        assert_eq!(parse_byte_range("bytes=0-999", 0), None);
    }

    // ── ETag matching ──────────────────────────────────────

    #[test]
    fn etag_exact_match() {
        assert!(etag_matches("W/\"abc\"", "W/\"abc\""));
    }

    #[test]
    fn etag_star() {
        assert!(etag_matches("*", "W/\"anything\""));
    }

    #[test]
    fn etag_list_match() {
        assert!(etag_matches("W/\"a\", W/\"b\", W/\"c\"", "W/\"b\""));
    }

    #[test]
    fn etag_no_match() {
        assert!(!etag_matches("W/\"a\"", "W/\"b\""));
    }

    // ── HTTP date formatting ───────────────────────────────

    #[test]
    fn format_http_date_epoch() {
        let d = format_http_date(0);
        assert!(d.contains("1970"));
        assert!(d.ends_with("GMT"));
    }

    #[test]
    fn format_http_date_known() {
        // 2024-01-15 12:00:00 UTC = Monday = 1705320000
        let d = format_http_date(1705320000);
        assert!(d.starts_with("Mon"), "expected Monday, got: {d}");
        assert!(d.contains("15 Jan 2024"), "got: {d}");
        assert!(d.contains("12:00:00"), "got: {d}");
        assert!(d.ends_with("GMT"));
    }

    #[test]
    fn format_http_date_epoch_is_thursday() {
        // 1970-01-01 00:00:00 UTC = Thursday
        let d = format_http_date(0);
        assert!(d.starts_with("Thu"), "expected Thursday, got: {d}");
    }

    #[test]
    fn http_date_roundtrip() {
        // Test that format → parse roundtrips
        let timestamps = [0, 86400, 1705320000, 1_000_000_000, 946684800];
        for &ts in &timestamps {
            let formatted = format_http_date(ts);
            let parsed = parse_http_date_unix(&formatted);
            assert_eq!(
                parsed,
                Some(ts),
                "roundtrip failed for ts={ts}, formatted='{formatted}'"
            );
        }
    }

    // ── Cache control selection ─────────────────────────────

    #[test]
    fn cache_control_immutable() {
        let config = StaticFilesConfig {
            root: PathBuf::from("/tmp"),
            immutable_cache: "public, max-age=31536000, immutable".into(),
            mutable_cache: "no-cache".into(),
            default_cache: "public, max-age=3600".into(),
            immutable_extensions: vec!["js".into(), "css".into()],
            mutable_extensions: vec!["html".into()],
            precompressed: true,
        };
        let server = StaticFileServer {
            canon_root: Arc::new(PathBuf::from("/tmp")),
            immutable_cache: config.immutable_cache.clone(),
            mutable_cache: config.mutable_cache.clone(),
            default_cache: config.default_cache.clone(),
            immutable_exts: config.immutable_extensions.iter().cloned().collect(),
            mutable_exts: config.mutable_extensions.iter().cloned().collect(),
            precompressed: true,
        };
        assert_eq!(
            server.cache_control_for("js"),
            "public, max-age=31536000, immutable"
        );
        assert_eq!(server.cache_control_for("html"), "no-cache");
        assert_eq!(server.cache_control_for("pdf"), "public, max-age=3600");
    }

    // ── Filesystem probe ───────────────────────────────────

    #[test]
    fn probe_file_basic() {
        let dir = tempdir();
        let file_path = dir.join("hello.txt");
        std::fs::write(&file_path, "hello world").unwrap();

        let canon = dir.canonicalize().unwrap();
        let candidate = canon.join("hello.txt");
        let result = probe_file(&canon, &candidate, false, false, false);
        assert!(result.is_some());
        let r = result.unwrap();
        assert_eq!(r.size, 11);
        assert_eq!(r.ext, "txt");
        assert!(r.encoding.is_none());
        assert!(r.etag.starts_with("W/\""));
        assert!(r.last_modified.contains("GMT"));
    }

    #[test]
    fn probe_file_index_html() {
        let dir = tempdir();
        std::fs::write(dir.join("index.html"), "<h1>hi</h1>").unwrap();

        let canon = dir.canonicalize().unwrap();
        let result = probe_file(&canon, &canon, false, false, false);
        assert!(result.is_some());
        assert_eq!(result.unwrap().ext, "html");
    }

    #[test]
    fn probe_file_traversal_blocked() {
        let dir = tempdir();
        let sub = dir.join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(dir.join("secret.txt"), "secret").unwrap();

        let canon_sub = sub.canonicalize().unwrap();
        // Try to escape via ..
        let candidate = canon_sub.join("..").join("secret.txt");
        let result = probe_file(&canon_sub, &candidate, false, false, false);
        assert!(result.is_none());
    }

    #[test]
    fn probe_file_precompressed_br() {
        let dir = tempdir();
        std::fs::write(dir.join("app.js"), "console.log('hello')").unwrap();
        std::fs::write(dir.join("app.js.br"), "compressed-br-data").unwrap();

        let canon = dir.canonicalize().unwrap();
        let candidate = canon.join("app.js");

        // With br support
        let result = probe_file(&canon, &candidate, true, true, false);
        assert!(result.is_some());
        let r = result.unwrap();
        assert_eq!(r.encoding, Some("br"));
        assert_eq!(r.ext, "js"); // original extension
        assert!(r.path.to_str().unwrap().ends_with(".br"));
    }

    #[test]
    fn probe_file_precompressed_gz() {
        let dir = tempdir();
        std::fs::write(dir.join("style.css"), "body{}").unwrap();
        std::fs::write(dir.join("style.css.gz"), "gzip-data").unwrap();

        let canon = dir.canonicalize().unwrap();
        let candidate = canon.join("style.css");

        let result = probe_file(&canon, &candidate, true, false, true);
        assert!(result.is_some());
        let r = result.unwrap();
        assert_eq!(r.encoding, Some("gzip"));
        assert_eq!(r.ext, "css");
    }

    #[test]
    fn probe_file_no_precompressed_when_disabled() {
        let dir = tempdir();
        std::fs::write(dir.join("app.js"), "console.log('hello')").unwrap();
        std::fs::write(dir.join("app.js.br"), "compressed").unwrap();

        let canon = dir.canonicalize().unwrap();
        let candidate = canon.join("app.js");

        let result = probe_file(&canon, &candidate, false, true, true);
        assert!(result.is_some());
        assert!(result.unwrap().encoding.is_none());
    }

    #[test]
    fn probe_file_br_preferred_over_gz() {
        let dir = tempdir();
        std::fs::write(dir.join("bundle.js"), "code").unwrap();
        std::fs::write(dir.join("bundle.js.br"), "br").unwrap();
        std::fs::write(dir.join("bundle.js.gz"), "gz").unwrap();

        let canon = dir.canonicalize().unwrap();
        let candidate = canon.join("bundle.js");

        let result = probe_file(&canon, &candidate, true, true, true);
        assert_eq!(result.unwrap().encoding, Some("br"));
    }

    #[test]
    fn probe_file_not_found() {
        let dir = tempdir();
        let canon = dir.canonicalize().unwrap();
        let candidate = canon.join("nope.txt");
        assert!(probe_file(&canon, &candidate, false, false, false).is_none());
    }

    // ── Helper ──────────────────────────────────────────────

    fn tempdir() -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("bedstage_test_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
