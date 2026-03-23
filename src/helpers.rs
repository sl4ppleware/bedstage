use crate::config::MAX_HOST_LEN;
use pingora_http::RequestHeader;
use pingora_proxy::Session;
use std::net::IpAddr;

/// Strip port from a host string, handling IPv4, bracketed IPv6, and bare IPv6.
///
/// - `"example.com:443"` → `"example.com"`
/// - `"[::1]:443"` → `"[::1]"`
/// - `"::1"` → `"::1"` (bare IPv6, no port to strip)
pub fn strip_port(host: &str) -> &str {
    // Bracketed IPv6: [::1]:port → [::1]
    if host.starts_with('[') {
        return match host.find(']') {
            Some(end) => &host[..end + 1],
            None => host,
        };
    }
    // Count colons: >1 means bare IPv6 (e.g. "::1", "2001:db8::1") — never strip.
    let colon_count = host.bytes().filter(|&b| b == b':').count();
    if colon_count != 1 {
        return host;
    }
    // Exactly one colon: "host:port" form. Strip if port part is all digits.
    match host.rfind(':') {
        Some(pos)
            if !host[pos + 1..].is_empty()
                && host[pos + 1..].bytes().all(|b| b.is_ascii_digit()) =>
        {
            &host[..pos]
        }
        _ => host,
    }
}

/// Validate a host string for length and control characters.
pub fn sanitize_host(raw: &str) -> Option<&str> {
    if raw.len() > MAX_HOST_LEN || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    if raw.starts_with('[') && !raw.contains(']') {
        return None;
    }
    Some(raw)
}

/// Extract and normalize the host from a request header.
/// Returns an already-lowercased, sanitized host string with port stripped.
/// This is the single point of host extraction — call once per request, store in ctx.
pub fn extract_host(req: &RequestHeader) -> String {
    // Try Host header first, then URI authority, then URI host.
    let raw = if let Some(v) = req.headers.get("host") {
        match v.to_str() {
            Ok(s) => s.to_owned(),
            Err(_) => return String::new(),
        }
    } else if let Some(a) = req.uri.authority() {
        a.to_string()
    } else if let Some(h) = req.uri.host() {
        h.to_owned()
    } else {
        return String::new();
    };

    match sanitize_host(&raw) {
        Some(s) if !s.is_empty() => ascii_lowercase(strip_port(s)),
        _ => String::new(),
    }
}

/// Fast ASCII lowercase. Avoids allocation if already lowercase.
fn ascii_lowercase(s: &str) -> String {
    if s.bytes().all(|b| !b.is_ascii_uppercase()) {
        s.to_owned()
    } else {
        s.to_ascii_lowercase()
    }
}

/// Extract client IP as a string.
pub fn client_ip(session: &Session) -> Option<String> {
    client_addr(session).map(|ip| ip.to_string())
}

/// Extract client IP address (supports both IPv4 and IPv6).
pub fn client_addr(session: &Session) -> Option<IpAddr> {
    let addr = session.client_addr()?;
    // Pingora's SocketAddr::Inet covers both V4 and V6;
    // as_inet() returns the std::net::SocketAddr which has .ip() -> IpAddr.
    // The else branch handles Unix socket clients (no IP available).
    addr.as_inet().map(|inet| inet.ip())
}

/// Check if a path is safe for use in a redirect Location header.
/// Rejects control characters both raw and percent-encoded (CRLF injection).
pub fn is_safe_redirect_path(path: &str) -> bool {
    // Reject protocol-relative URLs (//evil.com) and non-path values
    if path.starts_with("//") {
        return false;
    }
    // Reject raw control characters
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    // Reject percent-encoded control characters (%00-%1F, %7F)
    // This prevents CRLF header injection via %0d%0a
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                let decoded = (hi << 4) | lo;
                if decoded < 0x20 || decoded == 0x7f {
                    return false;
                }
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}

pub(crate) fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX_CHARS[(b >> 4) as usize] as char);
        s.push(HEX_CHARS[(b & 0x0f) as usize] as char);
    }
    s
}

/// Percent-decode a URL path. Shared by static_file and auth.
pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    if !bytes.contains(&b'%') {
        return s.to_owned();
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_owned())
}

/// Percent-decode with `+` as space (for form URL encoding).
pub fn percent_decode_form(s: &str) -> String {
    let bytes = s.as_bytes();
    if !bytes.contains(&b'%') && !bytes.contains(&b'+') {
        return s.to_owned();
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_owned())
}

pub(crate) fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut result = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks(2) {
        let hi = hex_val(chunk[0])?;
        let lo = hex_val(chunk[1])?;
        result.push((hi << 4) | lo);
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── strip_port ───────────────────────────────────────────────

    #[test]
    fn strip_port_ipv4_with_port() {
        assert_eq!(strip_port("1.2.3.4:8080"), "1.2.3.4");
    }

    #[test]
    fn strip_port_domain_with_port() {
        assert_eq!(strip_port("example.com:443"), "example.com");
    }

    #[test]
    fn strip_port_domain_no_port() {
        assert_eq!(strip_port("example.com"), "example.com");
    }

    #[test]
    fn strip_port_bracketed_ipv6() {
        assert_eq!(strip_port("[::1]:443"), "[::1]");
    }

    #[test]
    fn strip_port_bracketed_ipv6_no_port() {
        assert_eq!(strip_port("[::1]"), "[::1]");
    }

    #[test]
    fn strip_port_bare_ipv6() {
        // Bare IPv6 without brackets — no port to strip (R5 fix)
        assert_eq!(strip_port("::1"), "::1");
    }

    #[test]
    fn strip_port_bare_ipv6_full() {
        assert_eq!(strip_port("2001:db8::1"), "2001:db8::1");
    }

    #[test]
    fn strip_port_empty() {
        assert_eq!(strip_port(""), "");
    }

    // ── sanitize_host ───────────────────────────────────────────

    #[test]
    fn sanitize_valid() {
        assert_eq!(sanitize_host("example.com"), Some("example.com"));
        assert_eq!(
            sanitize_host(&"a".repeat(253)),
            Some("a".repeat(253)).as_deref()
        );
    }

    #[test]
    fn sanitize_rejects_control_chars() {
        assert!(sanitize_host("evil\nhost").is_none());
        assert!(sanitize_host("evil\x00host").is_none());
        assert!(sanitize_host("evil\x7fhost").is_none());
    }

    #[test]
    fn sanitize_rejects_too_long() {
        assert!(sanitize_host(&"a".repeat(254)).is_none());
    }

    #[test]
    fn sanitize_rejects_malformed_ipv6() {
        assert!(sanitize_host("[::1").is_none());
        assert!(sanitize_host("[abc").is_none());
    }

    #[test]
    fn sanitize_accepts_valid_ipv6() {
        assert_eq!(sanitize_host("[::1]"), Some("[::1]"));
        assert_eq!(sanitize_host("[::1]:443"), Some("[::1]:443"));
    }

    // ── is_safe_redirect_path (R1 fix) ───────────────────────

    #[test]
    fn safe_path_normal() {
        assert!(is_safe_redirect_path("/foo/bar?q=1"));
        assert!(is_safe_redirect_path("images/photo.jpg"));
        assert!(is_safe_redirect_path(""));
    }

    #[test]
    fn safe_path_rejects_raw_crlf() {
        assert!(!is_safe_redirect_path("/foo\r\nInjected: header"));
        assert!(!is_safe_redirect_path("/foo\nbar"));
        assert!(!is_safe_redirect_path("/foo\rbar"));
    }

    #[test]
    fn safe_path_rejects_encoded_crlf() {
        assert!(!is_safe_redirect_path("/foo%0d%0aInjected:%20header"));
        assert!(!is_safe_redirect_path("/foo%0Abar"));
        assert!(!is_safe_redirect_path("/foo%0Dbar"));
    }

    #[test]
    fn safe_path_rejects_encoded_null() {
        assert!(!is_safe_redirect_path("/foo%00bar"));
    }

    #[test]
    fn safe_path_allows_normal_percent() {
        assert!(is_safe_redirect_path("/foo%20bar")); // space
        assert!(is_safe_redirect_path("/foo%2F")); // /
        assert!(is_safe_redirect_path("/foo%7E")); // ~
    }

    #[test]
    fn safe_path_rejects_encoded_del() {
        assert!(!is_safe_redirect_path("/foo%7Fbar"));
    }

    #[test]
    fn safe_path_rejects_protocol_relative() {
        assert!(!is_safe_redirect_path("//evil.com/phishing"));
        assert!(!is_safe_redirect_path("//evil.com"));
    }

    // ── ascii_lowercase ────────────────────────────────────────

    #[test]
    fn lowercase_already() {
        assert_eq!(ascii_lowercase("example.com"), "example.com");
    }

    #[test]
    fn lowercase_mixed() {
        assert_eq!(ascii_lowercase("Example.COM"), "example.com");
    }

    // ── hex helpers ────────────────────────────────────────────

    #[test]
    fn hex_roundtrip() {
        let data = b"hello world";
        let encoded = super::hex_encode(data);
        let decoded = super::hex_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn hex_encode_known() {
        assert_eq!(super::hex_encode(&[0xff, 0x00, 0xab]), "ff00ab");
    }

    #[test]
    fn hex_decode_invalid() {
        assert!(super::hex_decode("zz").is_none());
        assert!(super::hex_decode("abc").is_none()); // odd length
    }

    // ── percent_decode ─────────────────────────────────────────

    #[test]
    fn percent_decode_spaces() {
        assert_eq!(super::percent_decode("/my%20file.txt"), "/my file.txt");
    }

    #[test]
    fn percent_decode_passthrough() {
        assert_eq!(super::percent_decode("/normal"), "/normal");
    }

    #[test]
    fn percent_decode_utf8() {
        assert_eq!(super::percent_decode("/caf%C3%A9"), "/café");
    }

    #[test]
    fn percent_decode_invalid() {
        assert_eq!(super::percent_decode("/foo%ZZ"), "/foo%ZZ");
    }

    #[test]
    fn percent_decode_form_plus() {
        assert_eq!(super::percent_decode_form("hello+world"), "hello world");
        assert_eq!(super::percent_decode_form("a%40b"), "a@b");
    }
}
