use crate::error_page::send_error;
use crate::helpers::{extract_host, is_safe_redirect_path};
use crate::router::Router;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use pingora_core::upstreams::peer::HttpPeer;
use pingora_http::ResponseHeader;
use pingora_proxy::{ProxyHttp, Session};
use std::sync::Arc;
use std::time::Instant;
use tracing::info;

pub struct RedirectCtx {
    start: Instant,
    /// Pre-extracted host, stored once in early_request_filter, reused in logging.
    host: String,
}

pub struct HttpRedirect {
    pub router: Arc<ArcSwap<Router>>,
}

#[async_trait]
impl ProxyHttp for HttpRedirect {
    type CTX = RedirectCtx;

    fn new_ctx(&self) -> Self::CTX {
        RedirectCtx {
            start: Instant::now(),
            host: String::new(),
        }
    }

    async fn early_request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<(), Box<pingora_error::Error>> {
        // extract_host returns pre-lowered, port-stripped host.
        // Store once — reused in logging (C6 fix: no redundant extraction).
        let host = extract_host(session.req_header());
        ctx.host = host;

        let router = self.router.load();
        if ctx.host.is_empty() || !router.has_explicit_route(&ctx.host) {
            send_error(session, 421).await?;
            return Err(pingora_error::Error::new(
                pingora_error::ErrorType::HTTPStatus(421),
            ));
        }

        let raw_path = session
            .req_header()
            .uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");

        // Strip leading slashes to prevent //evil.com open redirect
        let path = raw_path.trim_start_matches('/');

        // R1 fix: reject raw control chars AND percent-encoded control chars
        // (prevents CRLF header injection via %0d%0a in Location header)
        if !is_safe_redirect_path(path) {
            send_error(session, 400).await?;
            return Err(pingora_error::Error::new(
                pingora_error::ErrorType::HTTPStatus(400),
            ));
        }

        let mut resp = ResponseHeader::build(308, None)?;
        let loc = format!("https://{}/{path}", ctx.host);
        resp.insert_header("Location", &loc)?;
        resp.insert_header("Content-Length", "0")?;
        session.write_response_header(Box::new(resp), true).await?;

        Err(pingora_error::Error::new(
            pingora_error::ErrorType::HTTPStatus(308),
        ))
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>, Box<pingora_error::Error>> {
        Err(pingora_error::Error::new(
            pingora_error::ErrorType::HTTPStatus(308),
        ))
    }

    async fn logging(
        &self,
        session: &mut Session,
        _error: Option<&pingora_error::Error>,
        ctx: &mut Self::CTX,
    ) {
        let ms = ctx.start.elapsed().as_millis();
        let path = session
            .req_header()
            .uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        let status = session
            .response_written()
            .map(|r| r.status.as_u16())
            .unwrap_or(0);
        // C6 fix: use ctx.host instead of re-extracting
        info!(host = %ctx.host, %path, %status, elapsed_ms = ms, "redirect");
    }
}
