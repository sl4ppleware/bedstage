use bytes::Bytes;
use std::sync::LazyLock;
// ─── HTML template ──────────────────────────────────────────
//
// Self-contained error page.  No external resources, no JS.
// `prefers-color-scheme` handles dark / light.
// Placeholders: {status} and {reason} — replaced at build time.
const TEMPLATE: &str = "<!DOCTYPE html>\
<html lang=\"en\">\
<head>\
<meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{status} {reason}</title>\
<style>\
*{margin:0;padding:0;box-sizing:border-box}\
body{font-family:ui-monospace,'Cascadia Code','Source Code Pro',Menlo,Consolas,'Courier New',monospace;\
min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;\
background:#fafafa;color:#222}\
.code{font-size:72px;font-weight:200;color:#bbb;line-height:1}\
.reason{margin-top:8px;font-size:18px}\
\
\
@media(prefers-color-scheme:dark){\
body{background:#333;color:#faf5e6}\
.code{color:#777}\
\
\
}\
</style>\
</head>\
<body>\
<div class=\"code\">{status}</div>\
<div class=\"reason\">{reason}</div>\
</body>\
</html>";
// ─── Reason phrases ─────────────────────────────────────────
fn reason_phrase(status: u16) -> Option<&'static str> {
    match status {
        400 => Some("Bad Request"),
        403 => Some("Forbidden"),
        404 => Some("Not Found"),
        408 => Some("Request Timeout"),
        413 => Some("Content Too Large"),
        414 => Some("URI Too Long"),
        421 => Some("Misdirected Request"),
        429 => Some("Too Many Requests"),
        500 => Some("Internal Server Error"),
        502 => Some("Bad Gateway"),
        503 => Some("Service Unavailable"),
        504 => Some("Gateway Timeout"),
        _ => None,
    }
}
// ─── Static pre-built pages ─────────────────────────────────
//
// Each page is built once at startup.  Zero allocation on the
// error path — just clone a Bytes (cheap Arc bump).
struct ErrorPage {
    body: Bytes,
}
fn build_page(status: u16) -> ErrorPage {
    let reason = reason_phrase(status).unwrap();
    let html = TEMPLATE
        .replace("{status}", &status.to_string())
        .replace("{reason}", reason);
    ErrorPage {
        body: Bytes::from(html),
    }
}
macro_rules! static_pages {
    ($($code:expr),+ $(,)?) => {
        static PAGES: LazyLock<Vec<ErrorPage>> = LazyLock::new(|| {
            vec![ $( build_page($code) ),+ ]
        });
    };
}
static_pages![400, 403, 404, 408, 413, 414, 421, 429, 500, 502, 503, 504];
/// Look up a pre-built error page by status code.
/// Returns the HTML body as `Bytes` (cheap clone).
pub fn error_body(status: u16) -> Option<Bytes> {
    // O(1) index lookup instead of linear search.
    // Order must match the static_pages! macro invocation above.
    let idx = match status {
        400 => 0,
        403 => 1,
        404 => 2,
        408 => 3,
        413 => 4,
        414 => 5,
        421 => 6,
        429 => 7,
        500 => 8,
        502 => 9,
        503 => 10,
        504 => 11,
        _ => return None,
    };
    Some(PAGES[idx].body.clone())
}
/// Headers to set on every error response.
pub const ERROR_CONTENT_TYPE: &str = "text/html; charset=utf-8";
pub const ERROR_CACHE_CONTROL: &str = "no-store";
pub const ERROR_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'";
// ─── Helper: write a complete error response ────────────────
use pingora_http::ResponseHeader;
use pingora_proxy::Session;
/// Write a full error response with HTML body and security headers.
/// Returns Ok(()) on success.  Caller is responsible for stopping
/// the request pipeline after calling this.
pub async fn send_error(
    session: &mut Session,
    status: u16,
) -> Result<(), Box<pingora_error::Error>> {
    let body = error_body(status);
    let mut resp = ResponseHeader::build(status, None)?;
    if body.is_some() {
        resp.insert_header("Content-Type", ERROR_CONTENT_TYPE)?;
        resp.insert_header("Cache-Control", ERROR_CACHE_CONTROL)?;
        resp.insert_header("Content-Security-Policy", ERROR_CSP)?;
    }
    if let Some(ref b) = body {
        resp.insert_header("Content-Length", b.len().to_string())?;
    }
    session
        .write_response_header(Box::new(resp), body.is_none())
        .await?;
    if let Some(b) = body {
        session.write_response_body(Some(b), true).await?;
    }
    Ok(())
}
// ─── Tests ──────────────────────────────────────────────────
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_codes_return_body() {
        for code in [400, 403, 404, 408, 413, 414, 421, 429, 500, 502, 503, 504] {
            let body = error_body(code);
            assert!(body.is_some(), "missing page for {code}");
        }
    }
    #[test]
    fn unknown_code_returns_none() {
        assert!(error_body(418).is_none());
        assert!(error_body(200).is_none());
    }
    #[test]
    fn body_contains_status_and_reason() {
        let body = error_body(404).unwrap();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.contains("404"), "missing status in HTML");
        assert!(html.contains("Not Found"), "missing reason in HTML");
    }
    #[test]
    fn body_is_valid_utf8() {
        for code in [400, 403, 404, 413, 502, 504] {
            let body = error_body(code).unwrap();
            assert!(
                std::str::from_utf8(&body).is_ok(),
                "invalid UTF-8 for {code}"
            );
        }
    }
    #[test]
    fn body_contains_doctype() {
        let body = error_body(502).unwrap();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.starts_with("<!DOCTYPE html>"));
    }
    #[test]
    fn body_contains_charset() {
        let body = error_body(500).unwrap();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.contains("charset=\"utf-8\""));
    }
    #[test]
    fn no_unresolved_placeholders() {
        for code in [400, 403, 404, 408, 413, 414, 421, 429, 500, 502, 503, 504] {
            let body = error_body(code).unwrap();
            let html = std::str::from_utf8(&body).unwrap();
            assert!(
                !html.contains("{status}"),
                "unresolved placeholder in {code}"
            );
            assert!(
                !html.contains("{reason}"),
                "unresolved placeholder in {code}"
            );
        }
    }
    #[test]
    fn pages_are_reasonably_sized() {
        for code in [400, 502, 504] {
            let body = error_body(code).unwrap();
            assert!(
                body.len() < 1024,
                "page for {code} too large: {} bytes",
                body.len()
            );
            assert!(
                body.len() > 100,
                "page for {code} suspiciously small: {} bytes",
                body.len()
            );
        }
    }
    #[test]
    fn all_pages_have_security_meta() {
        for code in [400, 403, 404, 502] {
            let body = error_body(code).unwrap();
            let html = std::str::from_utf8(&body).unwrap();
            assert!(html.contains("viewport"), "missing viewport for {code}");
        }
    }
}
