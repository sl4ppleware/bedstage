use crate::access_log::{AccessLogger, LogEntry};
use crate::auth::{check_auth, AuthAction, AuthState};
use crate::cache;
use crate::compress;
use crate::error_page::{
    error_body, send_error, ERROR_CACHE_CONTROL, ERROR_CONTENT_TYPE, ERROR_CSP,
};
use crate::health::HealthState;
use crate::helpers::{client_addr, client_ip, extract_host};
use crate::rate_limit::RateLimiter;
use crate::router::{Route, Router};
use crate::static_file::ServeResult;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use pingora_core::upstreams::peer::HttpPeer;
use pingora_error::{ErrorSource, ErrorType::*};
use pingora_http::{RequestHeader, ResponseHeader};
use pingora_proxy::{FailToProxy, ProxyHttp, Session};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tracing::{info, warn};

pub struct ReqCtx {
    route: Option<Arc<Route>>,
    host: String,
    start: Instant,
    body_seen: usize,
    /// Accumulated response body bytes for access log.
    resp_body_bytes: usize,
    /// When set, upstream body is replaced with this error page.
    replace_body: Option<Bytes>,
    /// Body already replaced — drop remaining upstream chunks.
    body_replaced: bool,
    /// Request was routed to canary upstream.
    is_canary: bool,
    /// Addresses already tried (for retry exclusion).
    tried: Vec<SocketAddr>,
    /// Actual upstream address used (for accurate logging).
    upstream_addr: Option<SocketAddr>,
    /// Negotiated compression encoding.
    compress_encoding: compress::Encoding,
    /// Active compressor (set in response_filter, used in body_filter).
    compressor: Option<compress::Compressor>,
    /// Cache key (set in request_filter if cache applies).
    cache_key: Option<cache::CacheKey>,
    /// Accumulating body for cache storage (raw uncompressed).
    cache_body: Option<Vec<u8>>,
    /// Saved response status + headers + TTL for cache entry.
    cache_meta: Option<CacheMeta>,
    /// Whether this response was served from cache.
    served_from_cache: bool,
}

pub struct ReloadableConfig {
    pub replace_xff: bool,
    pub max_body_bytes: usize,
}

struct CacheMeta {
    status: u16,
    headers: Vec<(String, Vec<u8>)>,
    ttl: std::time::Duration,
}

pub struct Proxy {
    pub router: Arc<ArcSwap<Router>>,
    pub is_tls: bool,
    pub reloadable: Arc<ArcSwap<ReloadableConfig>>,
    /// Auth state, hot-reloaded when users file changes. None if no site uses auth.
    pub auth_state: Option<Arc<ArcSwap<AuthState>>>,
    /// Per-IP + per-username login rate limiter. None if no site uses auth.
    pub rate_limiter: Option<Arc<RateLimiter>>,
    /// Access logger (shared, thread-safe).
    pub access_logger: Option<Arc<AccessLogger>>,
    /// Shared upstream health state, hot-reloaded on SIGHUP.
    pub health_state: Arc<ArcSwap<HealthState>>,
    /// Global response cache. None if no site enables caching.
    pub cache: Option<Arc<cache::Cache>>,
}

/// Serve a cached response directly, optionally compressing it.
async fn serve_from_cache(
    session: &mut Session,
    entry: &cache::CachedResponse,
    compress_cfg: Option<&crate::config::CompressConfig>,
    accept_encoding: &str,
) -> Result<(), Box<pingora_error::Error>> {
    let mut resp = ResponseHeader::build(entry.status, None)?;
    // Copy original headers, skipping Content-Length and Content-Encoding
    // (we'll set our own if compressing)
    for (name, value) in entry.headers.iter() {
        let lc = name.to_ascii_lowercase();
        if lc == "content-length" || lc == "content-encoding" {
            continue;
        }
        resp.append_header(name.to_owned(), value.to_owned())?;
    }

    let mut body = entry.body.clone();

    // Compress cached response if configured
    if let Some(cfg) = compress_cfg {
        let encoding = compress::negotiate(accept_encoding);
        if encoding != compress::Encoding::Identity {
            let ct = entry
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .and_then(|(_, v)| std::str::from_utf8(v).ok());
            if compress::should_compress(ct, Some(body.len()), false, cfg) {
                if let Some(compressed) =
                    compress::Compressor::compress_all(encoding, cfg.level, &body)
                {
                    body = compressed;
                    resp.insert_header("Content-Encoding", encoding.as_str())?;
                }
            }
        }
        // Always set Vary when compression is configured — even if this
        // particular response wasn't compressed (Identity client), so
        // intermediary caches know the response varies by encoding.
        resp.insert_header("Vary", "Accept-Encoding")?;
    }

    resp.insert_header("Content-Length", body.len().to_string())?;
    resp.insert_header("X-Cache", "HIT")?;
    session
        .write_response_header(Box::new(resp), body.is_empty())
        .await?;
    if !body.is_empty() {
        session.write_response_body(Some(body), true).await?;
    }
    Ok(())
}

#[async_trait]
impl ProxyHttp for Proxy {
    type CTX = ReqCtx;

    fn new_ctx(&self) -> Self::CTX {
        ReqCtx {
            route: None,
            host: String::new(),
            start: Instant::now(),
            body_seen: 0,
            resp_body_bytes: 0,
            replace_body: None,
            body_replaced: false,
            is_canary: false,
            tried: Vec::new(),
            upstream_addr: None,
            compress_encoding: compress::Encoding::Identity,
            compressor: None,
            cache_key: None,
            cache_body: None,
            cache_meta: None,
            served_from_cache: false,
        }
    }

    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>, Box<pingora_error::Error>> {
        // Route is always set by request_filter; 502 is a defensive fallback.
        let route = match ctx.route {
            Some(ref r) => Arc::clone(r),
            None => {
                return Err(pingora_error::Error::new(
                    pingora_error::ErrorType::HTTPStatus(502),
                ))
            }
        };

        let health_guard = self.health_state.load();
        let health = Some(health_guard.as_ref());

        // Check for path-based location override
        let req_path = session.req_header().uri.path();
        let (addr, connect_timeout, read_timeout, write_timeout) =
            if let Some(loc) = route.resolve_location(req_path) {
                if !ctx.tried.contains(&loc.addr) {
                    (
                        loc.addr,
                        loc.connect_timeout,
                        loc.read_timeout,
                        loc.write_timeout,
                    )
                } else {
                    // Location upstream already failed — fall through to main upstreams for retry.
                    let (a, canary) = route.pick_upstream(health, &ctx.tried);
                    ctx.is_canary = canary;
                    (
                        a,
                        route.connect_timeout,
                        route.read_timeout,
                        route.write_timeout,
                    )
                }
            } else {
                let (a, canary) = route.pick_upstream(health, &ctx.tried);
                ctx.is_canary = canary;
                (
                    a,
                    route.connect_timeout,
                    route.read_timeout,
                    route.write_timeout,
                )
            };

        // Record this addr so retries will exclude it.
        ctx.tried.push(addr);
        ctx.upstream_addr = Some(addr);

        let sni = route.sni.as_deref().unwrap_or("");
        let mut peer = HttpPeer::new(addr, route.tls, sni.to_owned());
        peer.options.connection_timeout = Some(connect_timeout);
        peer.options.read_timeout = Some(read_timeout);
        peer.options.write_timeout = Some(write_timeout);
        Ok(Box::new(peer))
    }

    fn fail_to_connect(
        &self,
        _session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut e: Box<pingora_error::Error>,
    ) -> Box<pingora_error::Error> {
        // Allow retry if there are untried main upstreams remaining.
        // This correctly handles both main and location upstreams:
        // if a location upstream fails, retry falls through to main backends.
        let route = ctx.route.as_ref();
        let has_untried = route.is_some_and(|r| r.addrs.iter().any(|a| !ctx.tried.contains(a)));
        if has_untried {
            e.set_retry(true);
        }
        e
    }

    async fn request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<bool, Box<pingora_error::Error>> {
        let router = self.router.load();
        let host = extract_host(session.req_header());
        let route = router
            .resolve(&host)
            .ok_or_else(|| pingora_error::Error::new(pingora_error::ErrorType::HTTPStatus(502)))?;
        ctx.host = host;
        ctx.route = Some(Arc::clone(route));

        // Auth check
        if let Some(ref auth_config) = route.auth {
            if let Some(ref auth_swap) = self.auth_state {
                let auth_state = auth_swap.load();
                let ip = client_addr(session);
                match check_auth(
                    session,
                    &auth_state,
                    auth_config,
                    ip,
                    self.rate_limiter.as_deref(),
                )
                .await?
                {
                    AuthAction::Allow => {}
                    AuthAction::Handled => return Ok(true),
                }
            }
        }

        // Save Accept-Encoding for compression and cache serving
        let accept_encoding = session
            .req_header()
            .headers
            .get("accept-encoding")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        ctx.compress_encoding = compress::negotiate(&accept_encoding);

        // Static file serving: try file first, fall through to upstream if not found
        if let Some(ref server) = route.static_server {
            let req_path = session.req_header().uri.path().to_owned();
            let if_none_match = session
                .req_header()
                .headers
                .get("if-none-match")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_owned());
            let if_modified_since = session
                .req_header()
                .headers
                .get("if-modified-since")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_owned());
            let range_header = session
                .req_header()
                .headers
                .get("range")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_owned());
            match server
                .serve(
                    session,
                    &req_path,
                    &accept_encoding,
                    if_none_match.as_deref(),
                    if_modified_since.as_deref(),
                    range_header.as_deref(),
                )
                .await?
            {
                ServeResult::Served => return Ok(true),
                ServeResult::NotFound => {
                    if route.addrs.is_empty() {
                        send_error(session, 404).await?;
                        return Ok(true);
                    }
                }
            }
        }

        // Cache lookup (GET only, before going to upstream)
        if let Some(ref resp_cache) = self.cache {
            if route.cache_config.is_some() {
                let method = session.req_header().method.as_str();
                if method == "GET" {
                    let path_query = session
                        .req_header()
                        .uri
                        .path_and_query()
                        .map(|p| p.as_str())
                        .unwrap_or("/");
                    let key = cache::CacheKey::new(&ctx.host, path_query);
                    match resp_cache.get(&key) {
                        cache::CacheResult::Hit(entry) => {
                            serve_from_cache(
                                session,
                                &entry,
                                route.compress.as_ref(),
                                &accept_encoding,
                            )
                            .await?;
                            ctx.served_from_cache = true;
                            return Ok(true);
                        }
                        cache::CacheResult::Miss => {
                            ctx.cache_key = Some(key);
                        }
                    }
                }
            }
        }

        // Body size check
        let rl_cfg = self.reloadable.load();
        if rl_cfg.max_body_bytes > 0 {
            if let Some(cl) = session.req_header().headers.get("content-length") {
                match cl.to_str().ok().and_then(|s| s.parse::<usize>().ok()) {
                    Some(len) if len > rl_cfg.max_body_bytes => {
                        send_error(session, 413).await?;
                        return Ok(true);
                    }
                    Some(_) => {}
                    None => {
                        send_error(session, 400).await?;
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    async fn request_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<bytes::Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<(), Box<pingora_error::Error>> {
        let rl_cfg = self.reloadable.load();
        if rl_cfg.max_body_bytes > 0 {
            if let Some(b) = body {
                ctx.body_seen += b.len();
                if ctx.body_seen > rl_cfg.max_body_bytes {
                    *body = None;
                    return Err(pingora_error::Error::new(
                        pingora_error::ErrorType::HTTPStatus(413),
                    ));
                }
            }
        }
        Ok(())
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        req: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<(), Box<pingora_error::Error>> {
        // WebSocket pass-through: preserve Upgrade and Connection headers
        let is_upgrade = session
            .req_header()
            .headers
            .get("upgrade")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
        if is_upgrade {
            if let Some(upgrade) = session.req_header().headers.get("upgrade").cloned() {
                req.insert_header("Upgrade", upgrade.to_str().unwrap_or("websocket"))?;
            }
            req.insert_header("Connection", "Upgrade")?;
        }

        if let Some(ip) = client_ip(session) {
            let replace_xff = self.reloadable.load().replace_xff;
            let xff = if replace_xff {
                None
            } else {
                req.headers
                    .get("x-forwarded-for")
                    .and_then(|v| v.to_str().ok())
                    .filter(|s| !s.is_empty())
                    .map(|prev| format!("{prev}, {ip}"))
            };
            req.insert_header("X-Real-IP", &ip)?;
            match xff {
                Some(ref val) => req.insert_header("X-Forwarded-For", val)?,
                None => req.insert_header("X-Forwarded-For", &ip)?,
            };
        }
        req.insert_header(
            "X-Forwarded-Proto",
            if self.is_tls { "https" } else { "http" },
        )?;
        if !ctx.host.is_empty() {
            req.insert_header("X-Forwarded-Host", &ctx.host)?;
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        resp: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<(), Box<pingora_error::Error>> {
        resp.remove_header("Server");

        // Canary response header
        if ctx.is_canary {
            if let Some(ref route) = ctx.route {
                if let Some(ref hdr) = route.canary_header {
                    if let Some((n, v)) = hdr.split_once(':') {
                        let _ = resp.insert_header(n.trim().to_string(), v.trim());
                    }
                }
            }
        }

        // Replace upstream error responses that don't have their own HTML body
        let status = resp.status.as_u16();
        if status >= 400 {
            let has_html = resp
                .headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.contains("text/html"));
            if !has_html {
                if let Some(body) = error_body(status) {
                    resp.insert_header("Content-Type", ERROR_CONTENT_TYPE)?;
                    resp.insert_header("Content-Length", body.len().to_string())?;
                    resp.insert_header("Cache-Control", ERROR_CACHE_CONTROL)?;
                    resp.insert_header("Content-Security-Policy", ERROR_CSP)?;
                    ctx.replace_body = Some(body);
                }
            }
        }

        let hdrs = match ctx.route {
            Some(ref r) => &r.headers,
            None => return Ok(()),
        };
        if hdrs.nosniff {
            resp.insert_header("X-Content-Type-Options", "nosniff")?;
        }
        if !hdrs.frame_options.is_empty() {
            resp.insert_header("X-Frame-Options", &hdrs.frame_options)?;
        }
        if !hdrs.referrer_policy.is_empty() {
            resp.insert_header("Referrer-Policy", &hdrs.referrer_policy)?;
        }
        if hdrs.hsts && self.is_tls {
            resp.insert_header(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )?;
        }

        // ── Cache: decide if cacheable and save headers ──────────
        if ctx.replace_body.is_none() {
            if let Some(cache_cfg) = ctx.route.as_ref().and_then(|r| r.cache_config.as_ref()) {
                if ctx.cache_key.is_some() {
                    let cc_header = resp
                        .headers
                        .get("cache-control")
                        .and_then(|v| v.to_str().ok());
                    let has_set_cookie = resp.headers.get("set-cookie").is_some();
                    let has_auth = ctx.route.as_ref().and_then(|r| r.auth.as_ref()).is_some();
                    let path = ctx
                        .cache_key
                        .as_ref()
                        .map(|k| k.path_query())
                        .unwrap_or("/");

                    if let Some(ttl) = cache::check_cacheable(
                        "GET",
                        status,
                        cc_header,
                        has_set_cookie,
                        path,
                        cache_cfg,
                        has_auth,
                    ) {
                        // Save headers for later storage
                        let headers: Vec<(String, Vec<u8>)> = resp
                            .headers
                            .iter()
                            .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
                            .collect();
                        ctx.cache_meta = Some(CacheMeta {
                            status,
                            headers,
                            ttl,
                        });
                        ctx.cache_body = Some(Vec::new());
                    }
                }
            }
        }

        // ── Compression (skip for error page replacements — they're tiny) ──
        if ctx.replace_body.is_none() {
            if let Some(compress_cfg) = ctx.route.as_ref().and_then(|r| r.compress.as_ref()) {
                if ctx.compress_encoding != compress::Encoding::Identity {
                    let ct = resp
                        .headers
                        .get("content-type")
                        .and_then(|v| v.to_str().ok());
                    let cl = resp
                        .headers
                        .get("content-length")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse::<usize>().ok());
                    let has_ce = resp.headers.get("content-encoding").is_some();

                    if compress::should_compress(ct, cl, has_ce, compress_cfg) {
                        ctx.compressor =
                            compress::Compressor::new(ctx.compress_encoding, compress_cfg.level);
                        if ctx.compressor.is_some() {
                            resp.remove_header("Content-Length");
                            resp.insert_header("Content-Encoding", ctx.compress_encoding.as_str())?;
                            // Append Vary: Accept-Encoding
                            if let Some(existing) = resp
                                .headers
                                .get("vary")
                                .and_then(|v| v.to_str().ok())
                                .map(|s| s.to_owned())
                            {
                                if !existing.to_ascii_lowercase().contains("accept-encoding") {
                                    resp.insert_header(
                                        "Vary",
                                        format!("{existing}, Accept-Encoding"),
                                    )?;
                                }
                            } else {
                                resp.insert_header("Vary", "Accept-Encoding")?;
                            }
                        }
                    }
                }
            }
        } // ctx.replace_body.is_none()

        Ok(())
    }

    fn upstream_response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<std::time::Duration>, Box<pingora_error::Error>> {
        // 1. Error page replacement
        if let Some(replacement) = ctx.replace_body.take() {
            *body = Some(replacement);
            ctx.body_replaced = true;
        } else if ctx.body_replaced {
            *body = None;
        }

        // 2. Cache body accumulation (raw, pre-compression)
        const MAX_CACHEABLE_BODY: usize = 16 * 1024 * 1024; // 16 MB max single entry
        if let Some(ref mut cache_buf) = ctx.cache_body {
            if let Some(ref b) = body {
                cache_buf.extend_from_slice(b);
                if cache_buf.len() > MAX_CACHEABLE_BODY {
                    // Abort caching — body too large
                    ctx.cache_body = None;
                    ctx.cache_meta = None;
                }
            }
            if end_of_stream {
                if let (Some(buf), Some(meta)) = (ctx.cache_body.take(), ctx.cache_meta.take()) {
                    if let Some(ref resp_cache) = self.cache {
                        if let Some(key) = ctx.cache_key.take() {
                            resp_cache.put(
                                key,
                                meta.status,
                                meta.headers,
                                Bytes::from(buf),
                                meta.ttl,
                            );
                        }
                    }
                }
            }
        }

        // 3. Compression (after cache accumulation)
        if ctx.compressor.is_some() {
            let input = body.as_ref().map(|b| b.as_ref()).unwrap_or(&[]);
            if end_of_stream {
                let mut comp = ctx.compressor.take().unwrap();
                let mut out = Vec::new();
                if !input.is_empty() {
                    out.extend_from_slice(&comp.compress(input));
                }
                out.extend_from_slice(&comp.finish());
                *body = if out.is_empty() {
                    None
                } else {
                    Some(Bytes::from(out))
                };
            } else if !input.is_empty() {
                let comp = ctx.compressor.as_mut().unwrap();
                let compressed = comp.compress(input);
                *body = if compressed.is_empty() {
                    None
                } else {
                    Some(compressed)
                };
            }
        }

        // 4. Track final body bytes (after all transformations)
        if let Some(ref b) = body {
            ctx.resp_body_bytes += b.len();
        }

        Ok(None)
    }

    async fn logging(
        &self,
        session: &mut Session,
        error: Option<&pingora_error::Error>,
        ctx: &mut Self::CTX,
    ) {
        let ms = ctx.start.elapsed().as_millis();
        let method = session.req_header().method.as_str();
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
        let upstream = ctx
            .upstream_addr
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        let cache_status = if ctx.served_from_cache {
            "HIT"
        } else if ctx.cache_key.is_some() {
            "MISS"
        } else {
            "-"
        };

        // Access log
        if let Some(ref logger) = self.access_logger {
            let client = client_ip(session).unwrap_or_default();
            let user_agent = session
                .req_header()
                .headers
                .get("user-agent")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("-");
            let referer = session
                .req_header()
                .headers
                .get("referer")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("-");
            logger.log(&LogEntry {
                client_ip: &client,
                host: &ctx.host,
                method,
                path,
                status,
                body_bytes: ctx.resp_body_bytes as u64,
                elapsed_ms: ms as u64,
                user_agent,
                referer,
                cache_status,
            });
        }

        match error {
            Some(e) => warn!(
                host = %ctx.host, %method, %path, %status,
                upstream = %upstream, elapsed_ms = ms,
                body_bytes = ctx.resp_body_bytes,
                cache = cache_status,
                error = %e, "request failed"
            ),
            None => info!(
                host = %ctx.host, %method, %path, %status,
                upstream = %upstream, elapsed_ms = ms,
                body_bytes = ctx.resp_body_bytes,
                cache = cache_status, "request"
            ),
        }
    }

    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &pingora_error::Error,
        _ctx: &mut Self::CTX,
    ) -> FailToProxy
    where
        Self::CTX: Send + Sync,
    {
        let code = match e.etype() {
            HTTPStatus(code) => *code,
            _ => match e.esource() {
                ErrorSource::Upstream => 502,
                ErrorSource::Downstream => match e.etype() {
                    WriteError | ReadError | ConnectionClosed => 0,
                    _ => 400,
                },
                ErrorSource::Internal | ErrorSource::Unset => 500,
            },
        };
        if code > 0 {
            if let Err(e) = send_error(session, code).await {
                warn!(error = %e, "failed to send error page to downstream");
            }
        }
        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::HealthState;
    use crate::router::Router;
    use std::collections::HashMap;

    #[test]
    fn body_seen_accumulates() {
        let proxy = Proxy {
            router: Arc::new(ArcSwap::from_pointee(Router::from_config(&HashMap::new()))),
            is_tls: false,
            reloadable: Arc::new(ArcSwap::from_pointee(ReloadableConfig {
                replace_xff: true,
                max_body_bytes: 100,
            })),
            auth_state: None,
            rate_limiter: None,
            access_logger: None,
            health_state: Arc::new(ArcSwap::from_pointee(HealthState::new(vec![]))),
            cache: None,
        };
        let mut ctx = proxy.new_ctx();
        assert_eq!(ctx.body_seen, 0);
        ctx.body_seen += 50;
        assert_eq!(ctx.body_seen, 50);
        ctx.body_seen += 60;
        assert!(ctx.body_seen > proxy.reloadable.load().max_body_bytes);
    }

    #[test]
    fn resp_body_bytes_tracking() {
        let proxy = Proxy {
            router: Arc::new(ArcSwap::from_pointee(Router::from_config(&HashMap::new()))),
            is_tls: false,
            reloadable: Arc::new(ArcSwap::from_pointee(ReloadableConfig {
                replace_xff: true,
                max_body_bytes: 0,
            })),
            auth_state: None,
            rate_limiter: None,
            access_logger: None,
            health_state: Arc::new(ArcSwap::from_pointee(HealthState::new(vec![]))),
            cache: None,
        };
        let mut ctx = proxy.new_ctx();
        assert_eq!(ctx.resp_body_bytes, 0);
        ctx.resp_body_bytes += 1024;
        ctx.resp_body_bytes += 512;
        assert_eq!(ctx.resp_body_bytes, 1536);
    }
}
