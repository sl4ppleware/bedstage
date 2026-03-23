//! Access logger with file and stdout support.
//!
//! Formats: "combined" (Apache-style) and "json" (one JSON object per line).
//! Supports SIGUSR1 to reopen the log file (for logrotate).

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::warn;

/// Flush the underlying writer every N writes to reduce syscall overhead.
const FLUSH_INTERVAL: u32 = 64;

// ─── Format ─────────────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
pub enum LogFormat {
    Combined,
    Json,
}

impl LogFormat {
    pub fn from_str(s: &str) -> Self {
        match s {
            "json" => LogFormat::Json,
            _ => LogFormat::Combined,
        }
    }
}

// ─── Log entry ────────────────────────────────────────────────

pub struct LogEntry<'a> {
    pub client_ip: &'a str,
    pub host: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub status: u16,
    pub body_bytes: u64,
    pub elapsed_ms: u64,
    pub user_agent: &'a str,
    pub referer: &'a str,
    pub cache_status: &'a str,
}

// ─── Format helpers ───────────────────────────────────────────

/// Write `s` to `out`, replacing control characters with `_`.
/// Zero-allocation for clean strings (writes directly).
fn write_sanitized(out: &mut Vec<u8>, s: &str) {
    for &b in s.as_bytes() {
        if b < 0x20 || b == 0x7f {
            out.push(b'_');
        } else {
            out.push(b);
        }
    }
}

/// Wrapper for tests that returns an owned String.
#[cfg(test)]
fn sanitize_field(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    write_sanitized(&mut out, s);
    String::from_utf8(out).unwrap()
}

pub fn format_combined(entry: &LogEntry<'_>) -> Vec<u8> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Estimate: ~300 bytes per log line
    let mut buf = Vec::with_capacity(384);
    buf.extend_from_slice(entry.client_ip.as_bytes());
    buf.extend_from_slice(b" - - [");
    write_local_timestamp(&mut buf, now_secs);
    buf.extend_from_slice(b"] \"");
    write_sanitized(&mut buf, entry.method);
    buf.push(b' ');
    write_sanitized(&mut buf, entry.path);
    buf.extend_from_slice(b" HTTP/1.1\" ");
    itoa_u64(&mut buf, entry.status as u64);
    buf.push(b' ');
    itoa_u64(&mut buf, entry.body_bytes);
    buf.extend_from_slice(b" \"");
    write_sanitized(&mut buf, entry.referer);
    buf.extend_from_slice(b"\" \"");
    write_sanitized(&mut buf, entry.user_agent);
    buf.extend_from_slice(b"\" host=");
    write_sanitized(&mut buf, entry.host);
    buf.extend_from_slice(b" cache=");
    write_sanitized(&mut buf, entry.cache_status);
    buf.push(b'\n');
    buf
}

pub fn format_json(entry: &LogEntry<'_>) -> Vec<u8> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut buf = Vec::with_capacity(384);
    buf.extend_from_slice(b"{\"ts\":\"");
    write_utc_iso8601(&mut buf, now_secs);
    buf.extend_from_slice(b"\",\"ip\":\"");
    write_json_escaped(&mut buf, entry.client_ip);
    buf.extend_from_slice(b"\",\"host\":\"");
    write_json_escaped(&mut buf, entry.host);
    buf.extend_from_slice(b"\",\"method\":\"");
    write_json_escaped(&mut buf, entry.method);
    buf.extend_from_slice(b"\",\"path\":\"");
    write_json_escaped(&mut buf, entry.path);
    buf.extend_from_slice(b"\",\"status\":");
    itoa_u64(&mut buf, entry.status as u64);
    buf.extend_from_slice(b",\"bytes\":");
    itoa_u64(&mut buf, entry.body_bytes);
    buf.extend_from_slice(b",\"ms\":");
    itoa_u64(&mut buf, entry.elapsed_ms);
    buf.extend_from_slice(b",\"ua\":\"");
    write_json_escaped(&mut buf, entry.user_agent);
    buf.extend_from_slice(b"\",\"ref\":\"");
    write_json_escaped(&mut buf, entry.referer);
    buf.extend_from_slice(b"\",\"cache\":\"");
    write_json_escaped(&mut buf, entry.cache_status);
    buf.extend_from_slice(b"\"}\n");
    buf
}

/// Write JSON-escaped string directly to buffer.
fn write_json_escaped(out: &mut Vec<u8>, s: &str) {
    for &b in s.as_bytes() {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            b if b < 0x20 || b == 0x7f => {
                // \u00XX for control chars (including DEL)
                out.extend_from_slice(b"\\u00");
                out.push(HEX_DIGITS[(b >> 4) as usize]);
                out.push(HEX_DIGITS[(b & 0x0f) as usize]);
            }
            _ => out.push(b),
        }
    }
}

/// Kept for tests.
#[cfg(test)]
fn json_escape(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    write_json_escaped(&mut out, s);
    String::from_utf8(out).unwrap()
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

// ─── Timestamp formatting (no chrono dependency) ─────────────

/// Write an integer to a byte buffer without allocation.
fn itoa_u64(out: &mut Vec<u8>, mut n: u64) {
    if n == 0 {
        out.push(b'0');
        return;
    }
    let start = out.len();
    while n > 0 {
        out.push(b'0' + (n % 10) as u8);
        n /= 10;
    }
    out[start..].reverse();
}

/// Write 2-digit zero-padded number.
fn write_pad2(out: &mut Vec<u8>, n: u64) {
    out.push(b'0' + (n / 10) as u8);
    out.push(b'0' + (n % 10) as u8);
}

/// Write 4-digit zero-padded year.
fn write_pad4(out: &mut Vec<u8>, n: i64) {
    let n = n as u64;
    out.push(b'0' + (n / 1000 % 10) as u8);
    out.push(b'0' + (n / 100 % 10) as u8);
    out.push(b'0' + (n / 10 % 10) as u8);
    out.push(b'0' + (n % 10) as u8);
}

const MONTHS: [&[u8]; 13] = [
    b"", b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
    b"Dec",
];

struct BrokenTime {
    year: i64,
    month: u64,
    day: u64,
    hour: u64,
    minute: u64,
    second: u64,
}

fn unix_to_utc(secs: u64) -> BrokenTime {
    let days = (secs / 86400) as i64;
    let tod = secs % 86400;
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    BrokenTime {
        year: y,
        month: m,
        day: d,
        hour: tod / 3600,
        minute: (tod % 3600) / 60,
        second: tod % 60,
    }
}

/// Write local timestamp in Apache combined format: "15/Jan/2025:13:45:00 +0000"
/// Note: uses UTC (offset +0000) since getting real local timezone without libc
/// TZ calls is complex and the offset rarely matters for log analysis.
fn write_local_timestamp(out: &mut Vec<u8>, secs: u64) {
    let t = unix_to_utc(secs);
    write_pad2(out, t.day);
    out.push(b'/');
    out.extend_from_slice(MONTHS[t.month as usize]);
    out.push(b'/');
    write_pad4(out, t.year);
    out.push(b':');
    write_pad2(out, t.hour);
    out.push(b':');
    write_pad2(out, t.minute);
    out.push(b':');
    write_pad2(out, t.second);
    out.extend_from_slice(b" +0000");
}

/// Write UTC ISO-8601 timestamp: "2025-01-15T13:45:00.000Z"
fn write_utc_iso8601(out: &mut Vec<u8>, secs: u64) {
    let t = unix_to_utc(secs);
    write_pad4(out, t.year);
    out.push(b'-');
    write_pad2(out, t.month);
    out.push(b'-');
    write_pad2(out, t.day);
    out.push(b'T');
    write_pad2(out, t.hour);
    out.push(b':');
    write_pad2(out, t.minute);
    out.push(b':');
    write_pad2(out, t.second);
    out.extend_from_slice(b".000Z");
}

// ─── Logger ────────────────────────────────────────────────

pub struct AccessLogger {
    writer: Mutex<BufWriter<File>>,
    path: Option<PathBuf>,
    format: LogFormat,
    /// Counts writes since last flush; used to amortize flush syscalls.
    write_count: AtomicU32,
}

impl AccessLogger {
    /// Create a new access logger writing to a file.
    pub fn new(path: &Path, format: LogFormat) -> std::io::Result<Self> {
        let file = open_log_file(path)?;
        Ok(AccessLogger {
            writer: Mutex::new(BufWriter::new(file)),
            path: Some(path.to_path_buf()),
            format,
            write_count: AtomicU32::new(0),
        })
    }

    /// Create a logger that writes to stdout.
    #[allow(dead_code)]
    pub fn stdout(format: LogFormat) -> Self {
        // Use /dev/stdout as a file
        let file = OpenOptions::new()
            .write(true)
            .open("/dev/stdout")
            .expect("/dev/stdout");
        AccessLogger {
            writer: Mutex::new(BufWriter::new(file)),
            path: None,
            format,
            write_count: AtomicU32::new(0),
        }
    }

    pub fn log(&self, entry: &LogEntry<'_>) {
        let line = match self.format {
            LogFormat::Combined => format_combined(entry),
            LogFormat::Json => format_json(entry),
        };
        let mut w = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = w.write_all(&line) {
            warn!(error = %e, "access log write failed");
        }
        // Flush periodically instead of every write to reduce syscall overhead.
        // Relaxed ordering is fine — occasional off-by-one is harmless.
        let prev = self.write_count.fetch_add(1, Ordering::Relaxed);
        if (prev + 1) % FLUSH_INTERVAL == 0 {
            let _ = w.flush();
        }
    }

    /// Flush buffered data to the underlying file.
    pub fn flush(&self) {
        let mut w = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let _ = w.flush();
    }

    /// Reopen the log file (for logrotate SIGUSR1).
    /// Flushes any buffered data before switching to the new file.
    pub fn reopen(&self) {
        if let Some(ref path) = self.path {
            match open_log_file(path) {
                Ok(file) => {
                    let mut w = self.writer.lock().unwrap_or_else(|e| e.into_inner());
                    // Flush remaining buffered data to the old file before switching.
                    let _ = w.flush();
                    *w = BufWriter::new(file);
                    self.write_count.store(0, Ordering::Relaxed);
                    tracing::info!(path = %path.display(), "access log reopened");
                }
                Err(e) => {
                    warn!(path = %path.display(), error = %e, "access log reopen failed");
                }
            }
        }
    }
}

fn open_log_file(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

// ─── Tests ─────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Convert Vec<u8> to String for test assertions.
    fn to_str(v: Vec<u8>) -> String {
        String::from_utf8(v).unwrap()
    }

    #[test]
    fn combined_format_contains_fields() {
        let line = to_str(format_combined(&LogEntry {
            client_ip: "1.2.3.4",
            host: "example.com",
            method: "GET",
            path: "/foo?bar=1",
            status: 200,
            body_bytes: 1234,
            elapsed_ms: 42,
            user_agent: "Mozilla/5.0",
            referer: "https://ref.com",
            cache_status: "-",
        }));
        assert!(line.contains("1.2.3.4"));
        assert!(line.contains("GET /foo?bar=1 HTTP/1.1"));
        assert!(line.contains("200"));
        assert!(line.contains("1234"));
        assert!(line.contains("Mozilla/5.0"));
        assert!(line.contains("https://ref.com"));
        assert!(line.contains("host=example.com"));
        assert!(line.contains("cache=-"));
        assert!(line.ends_with('\n'));
    }

    #[test]
    fn json_format_valid() {
        let line = to_str(format_json(&LogEntry {
            client_ip: "1.2.3.4",
            host: "example.com",
            method: "POST",
            path: "/api",
            status: 201,
            body_bytes: 56,
            elapsed_ms: 10,
            user_agent: "curl/7.0",
            referer: "-",
            cache_status: "-",
        }));
        assert!(line.contains(r#""ip":"1.2.3.4""#));
        assert!(line.contains(r#""method":"POST""#));
        assert!(line.contains(r#""status":201"#));
        assert!(line.contains(r#""ms":10"#));
        assert!(line.ends_with('\n'));
    }

    #[test]
    fn json_escape_special_chars() {
        assert_eq!(json_escape("hello\"world"), "hello\\\"world");
        assert_eq!(json_escape("line\nbreak"), "line\\nbreak");
        assert_eq!(json_escape("tab\there"), "tab\\there");
    }

    #[test]
    fn json_escape_del_char() {
        // DEL (0x7F) is a control character and must be escaped
        assert_eq!(json_escape("del\x7fchar"), "del\\u007fchar");
    }

    #[test]
    fn sanitize_field_clean() {
        assert_eq!(sanitize_field("normal text"), "normal text");
    }

    #[test]
    fn sanitize_field_strips_newlines() {
        assert_eq!(sanitize_field("line\nbreak"), "line_break");
        assert_eq!(sanitize_field("cr\rhere"), "cr_here");
        assert_eq!(sanitize_field("crlf\r\nhere"), "crlf__here");
    }

    #[test]
    fn sanitize_field_strips_control_chars() {
        assert_eq!(sanitize_field("null\x00byte"), "null_byte");
        assert_eq!(sanitize_field("del\x7fchar"), "del_char");
        assert_eq!(sanitize_field("tab\there"), "tab_here");
    }

    #[test]
    fn combined_format_no_log_injection() {
        let line = to_str(format_combined(&LogEntry {
            client_ip: "1.2.3.4",
            host: "example.com",
            method: "GET",
            path: "/path",
            status: 200,
            body_bytes: 0,
            elapsed_ms: 0,
            user_agent: "agent\nfake log line",
            referer: "-",
            cache_status: "-",
        }));
        // The newline in user-agent must be sanitized
        assert_eq!(line.matches('\n').count(), 1); // only the trailing \n
        assert!(!line.contains("fake log line\n"));
    }
}
