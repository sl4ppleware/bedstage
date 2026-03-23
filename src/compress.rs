//! On-the-fly gzip and brotli compression for upstream responses.
//!
//! Streaming: chunks are compressed as they arrive from upstream.
//! The compressor lives in the per-request context (`ReqCtx`).

use bytes::Bytes;
use std::io::Write;
use std::sync::{Arc, Mutex};

use crate::config::CompressConfig;

// ─── Encoding ───────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Brotli,
    Gzip,
    Identity,
}

impl Encoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Encoding::Brotli => "br",
            Encoding::Gzip => "gzip",
            Encoding::Identity => "identity",
        }
    }
}

/// Parse `Accept-Encoding` and select the best supported encoding.
/// Prefers brotli over gzip at equal quality.
pub fn negotiate(accept: &str) -> Encoding {
    if accept.is_empty() {
        return Encoding::Identity;
    }
    let mut br_q: f32 = -1.0;
    let mut gz_q: f32 = -1.0;

    for part in accept.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }

        let (name, q) = match part.find(';') {
            Some(i) => {
                let name = part[..i].trim();
                let q = part[i + 1..]
                    .trim()
                    .strip_prefix("q=")
                    .and_then(|v| v.parse::<f32>().ok())
                    .unwrap_or(1.0);
                (name, q)
            }
            None => (part, 1.0_f32),
        };

        match name {
            "br" => br_q = q,
            "gzip" => gz_q = q,
            _ => {}
        }
    }

    if br_q > 0.0 && br_q >= gz_q {
        Encoding::Brotli
    } else if gz_q > 0.0 {
        Encoding::Gzip
    } else {
        Encoding::Identity
    }
}

/// Check whether the upstream response should be compressed.
pub fn should_compress(
    content_type: Option<&str>,
    content_length: Option<usize>,
    has_content_encoding: bool,
    config: &CompressConfig,
) -> bool {
    if has_content_encoding {
        return false;
    }
    if let Some(len) = content_length {
        if len < config.min_size {
            return false;
        }
    }
    let ct = match content_type {
        Some(ct) => ct,
        None => return false,
    };
    let base = ct.split(';').next().unwrap_or(ct).trim();
    config.types.iter().any(|t| t == base)
}

// ─── SharedBuf ──────────────────────────────────────────────
//
// brotli::CompressorWriter finalizes the stream on Drop, writing
// the end-of-stream marker to its inner writer. To capture that
// output we use a shared buffer: the Arc<Mutex<Vec<u8>>> survives
// the drop so we can read the final bytes after the encoder is gone.

pub(crate) struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuf {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// ─── Compressor ─────────────────────────────────────────────

pub enum Compressor {
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
    Brotli {
        enc: Option<Box<brotli::CompressorWriter<SharedBuf>>>,
        buf: Arc<Mutex<Vec<u8>>>,
    },
}

impl Compressor {
    /// Create a new streaming compressor. Returns `None` for Identity.
    pub fn new(encoding: Encoding, level: u32) -> Option<Self> {
        match encoding {
            Encoding::Gzip => {
                let c = flate2::Compression::new(level.min(9));
                Some(Compressor::Gzip(flate2::write::GzEncoder::new(
                    Vec::new(),
                    c,
                )))
            }
            Encoding::Brotli => {
                let buf = Arc::new(Mutex::new(Vec::new()));
                let writer = SharedBuf(Arc::clone(&buf));
                let enc = brotli::CompressorWriter::new(writer, 4096, level.min(11), 22);
                Some(Compressor::Brotli {
                    enc: Some(Box::new(enc)),
                    buf,
                })
            }
            Encoding::Identity => None,
        }
    }

    /// Feed a data chunk. Returns compressed output available so far.
    pub fn compress(&mut self, data: &[u8]) -> Bytes {
        match self {
            Compressor::Gzip(enc) => {
                let _ = enc.write_all(data);
                let _ = enc.flush();
                Bytes::from(std::mem::take(enc.get_mut()))
            }
            Compressor::Brotli { enc, buf } => {
                if let Some(e) = enc.as_mut() {
                    let _ = e.write_all(data);
                    let _ = e.flush();
                }
                Bytes::from(std::mem::take(&mut *buf.lock().unwrap()))
            }
        }
    }

    /// Finalize the stream. Returns remaining compressed data (trailer/checksum).
    pub fn finish(self) -> Bytes {
        match self {
            Compressor::Gzip(enc) => Bytes::from(enc.finish().unwrap_or_default()),
            Compressor::Brotli { enc, buf } => {
                // Drop encoder → CompressorWriter::drop() calls FINISH → writes to buf
                drop(enc);
                Bytes::from(std::mem::take(&mut *buf.lock().unwrap()))
            }
        }
    }

    /// Compress data in one shot (for small bodies like cached responses).
    pub fn compress_all(encoding: Encoding, level: u32, data: &[u8]) -> Option<Bytes> {
        let mut c = Self::new(encoding, level)?;
        let mut out = c.compress(data).to_vec();
        out.extend_from_slice(&c.finish());
        Some(Bytes::from(out))
    }
}

// ─── Tests ──────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::default_compress_types;

    fn decompress_gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Read;
        let mut dec = flate2::read::GzDecoder::new(data);
        let mut out = Vec::new();
        dec.read_to_end(&mut out).unwrap();
        out
    }

    fn decompress_brotli(data: &[u8]) -> Vec<u8> {
        use std::io::Read;
        let mut dec = brotli::Decompressor::new(data, 4096);
        let mut out = Vec::new();
        dec.read_to_end(&mut out).unwrap();
        out
    }

    // ── negotiate ────────────────────────────────────────────

    #[test]
    fn negotiate_prefers_br() {
        assert_eq!(negotiate("gzip, br"), Encoding::Brotli);
    }

    #[test]
    fn negotiate_gzip_only() {
        assert_eq!(negotiate("gzip"), Encoding::Gzip);
    }

    #[test]
    fn negotiate_br_only() {
        assert_eq!(negotiate("br"), Encoding::Brotli);
    }

    #[test]
    fn negotiate_identity_on_empty() {
        assert_eq!(negotiate(""), Encoding::Identity);
    }

    #[test]
    fn negotiate_identity_on_unknown() {
        assert_eq!(negotiate("deflate, zstd"), Encoding::Identity);
    }

    #[test]
    fn negotiate_respects_qvalues() {
        assert_eq!(negotiate("br;q=0.5, gzip;q=1.0"), Encoding::Gzip);
    }

    #[test]
    fn negotiate_zero_quality_excluded() {
        assert_eq!(negotiate("br;q=0, gzip"), Encoding::Gzip);
        assert_eq!(negotiate("br;q=0, gzip;q=0"), Encoding::Identity);
    }

    #[test]
    fn negotiate_equal_quality_prefers_br() {
        assert_eq!(negotiate("br;q=0.8, gzip;q=0.8"), Encoding::Brotli);
    }

    // ── should_compress ──────────────────────────────────────

    fn test_config() -> CompressConfig {
        CompressConfig {
            min_size: 256,
            level: 4,
            types: default_compress_types(),
        }
    }

    #[test]
    fn compress_html() {
        assert!(should_compress(
            Some("text/html"),
            Some(1000),
            false,
            &test_config()
        ));
    }

    #[test]
    fn compress_json_with_charset() {
        assert!(should_compress(
            Some("application/json; charset=utf-8"),
            Some(1000),
            false,
            &test_config()
        ));
    }

    #[test]
    fn skip_already_encoded() {
        assert!(!should_compress(
            Some("text/html"),
            Some(1000),
            true,
            &test_config()
        ));
    }

    #[test]
    fn skip_small_body() {
        assert!(!should_compress(
            Some("text/html"),
            Some(100),
            false,
            &test_config()
        ));
    }

    #[test]
    fn skip_image() {
        assert!(!should_compress(
            Some("image/png"),
            Some(1000),
            false,
            &test_config()
        ));
    }

    #[test]
    fn skip_no_content_type() {
        assert!(!should_compress(None, Some(1000), false, &test_config()));
    }

    #[test]
    fn compress_unknown_length() {
        // When Content-Length is unknown (chunked), still compress
        assert!(should_compress(
            Some("text/html"),
            None,
            false,
            &test_config()
        ));
    }

    // ── compressor roundtrip ─────────────────────────────────

    #[test]
    fn gzip_roundtrip() {
        let input = b"Hello, world! This is a test of gzip compression. Repeated text for ratio. Repeated text for ratio.";
        let mut comp = Compressor::new(Encoding::Gzip, 6).unwrap();
        let mut compressed = comp.compress(input).to_vec();
        compressed.extend_from_slice(&comp.finish());
        assert!(!compressed.is_empty());
        assert_eq!(decompress_gzip(&compressed), input);
    }

    #[test]
    fn brotli_roundtrip() {
        let input = b"Hello, world! This is a test of brotli compression. Repeated text for ratio. Repeated text for ratio.";
        let mut comp = Compressor::new(Encoding::Brotli, 4).unwrap();
        let mut compressed = comp.compress(input).to_vec();
        compressed.extend_from_slice(&comp.finish());
        assert!(!compressed.is_empty());
        assert_eq!(decompress_brotli(&compressed), input);
    }

    #[test]
    fn gzip_streaming_multiple_chunks() {
        let chunks: Vec<&[u8]> = vec![b"chunk one ", b"chunk two ", b"chunk three"];
        let mut comp = Compressor::new(Encoding::Gzip, 4).unwrap();
        let mut compressed = Vec::new();
        for chunk in &chunks {
            compressed.extend_from_slice(&comp.compress(chunk));
        }
        compressed.extend_from_slice(&comp.finish());
        let expected: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
        assert_eq!(decompress_gzip(&compressed), expected);
    }

    #[test]
    fn brotli_streaming_multiple_chunks() {
        let chunks: Vec<&[u8]> = vec![b"chunk one ", b"chunk two ", b"chunk three"];
        let mut comp = Compressor::new(Encoding::Brotli, 4).unwrap();
        let mut compressed = Vec::new();
        for chunk in &chunks {
            compressed.extend_from_slice(&comp.compress(chunk));
        }
        compressed.extend_from_slice(&comp.finish());
        let expected: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
        assert_eq!(decompress_brotli(&compressed), expected);
    }

    #[test]
    fn compress_all_gzip() {
        let input = b"one-shot compression test data here";
        let compressed = Compressor::compress_all(Encoding::Gzip, 4, input).unwrap();
        assert_eq!(decompress_gzip(&compressed), input);
    }

    #[test]
    fn compress_all_brotli() {
        let input = b"one-shot compression test data here";
        let compressed = Compressor::compress_all(Encoding::Brotli, 4, input).unwrap();
        assert_eq!(decompress_brotli(&compressed), input);
    }

    #[test]
    fn compress_all_identity_returns_none() {
        assert!(Compressor::compress_all(Encoding::Identity, 4, b"data").is_none());
    }

    #[test]
    fn identity_returns_none() {
        assert!(Compressor::new(Encoding::Identity, 4).is_none());
    }

    #[test]
    fn gzip_empty_input() {
        let mut comp = Compressor::new(Encoding::Gzip, 4).unwrap();
        let compressed_chunk = comp.compress(b"");
        let final_bytes = comp.finish();
        let mut all = compressed_chunk.to_vec();
        all.extend_from_slice(&final_bytes);
        assert_eq!(decompress_gzip(&all), b"");
    }

    #[test]
    fn brotli_empty_input() {
        let mut comp = Compressor::new(Encoding::Brotli, 4).unwrap();
        let compressed_chunk = comp.compress(b"");
        let final_bytes = comp.finish();
        let mut all = compressed_chunk.to_vec();
        all.extend_from_slice(&final_bytes);
        assert_eq!(decompress_brotli(&all), b"");
    }

    #[test]
    fn gzip_large_data() {
        let input: Vec<u8> = (0..100_000).map(|i| (i % 256) as u8).collect();
        let compressed = Compressor::compress_all(Encoding::Gzip, 6, &input).unwrap();
        assert!(compressed.len() < input.len());
        assert_eq!(decompress_gzip(&compressed), input);
    }

    #[test]
    fn brotli_large_data() {
        let input: Vec<u8> = (0..100_000).map(|i| (i % 256) as u8).collect();
        let compressed = Compressor::compress_all(Encoding::Brotli, 4, &input).unwrap();
        assert!(compressed.len() < input.len());
        assert_eq!(decompress_brotli(&compressed), input);
    }
}
