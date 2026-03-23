use crate::config::{
    AuthConfig, CacheConfig, CompressConfig, HeadersConfig, SiteConfig, FALLBACK_KEYS,
};
use crate::health::HealthState;
use crate::static_file::StaticFileServer;
use ahash::AHashMap;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;

// ─── Balance ────────────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
pub enum Balance {
    RoundRobin,
    Random,
}

impl Balance {
    pub fn parse(s: &str) -> Self {
        match s {
            "random" => Balance::Random,
            _ => Balance::RoundRobin,
        }
    }
}

// ─── Location ───────────────────────────────────────────────

pub struct ResolvedLocation {
    pub path: String,
    pub addr: SocketAddr,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
}

// ─── Route ──────────────────────────────────────────────────

pub struct Route {
    /// Primary upstream address (first in list, for backward compat logging).
    pub addr: SocketAddr,
    /// All upstream addresses for load balancing.
    pub addrs: Vec<SocketAddr>,
    pub balance: Balance,
    /// Atomic counter for round-robin.
    counter: AtomicUsize,
    pub tls: bool,
    /// SNI for upstream TLS. None = no SNI override.
    pub sni: Option<String>,
    pub headers: HeadersConfig,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    /// Auth configuration for this route. None = no auth required.
    pub auth: Option<AuthConfig>,
    /// Path-based locations, sorted longest-prefix-first.
    pub locations: Vec<ResolvedLocation>,
    /// Static file server (pre-initialized with canonical root).
    pub static_server: Option<StaticFileServer>,
    /// Canary upstream address.
    pub canary_addr: Option<SocketAddr>,
    /// Canary traffic weight (1-99, percentage).
    pub canary_weight: u8,
    /// Canary response header (e.g. "X-Canary: true").
    pub canary_header: Option<String>,
    /// Compression configuration for this route.
    pub compress: Option<CompressConfig>,
    /// Cache configuration for this route.
    pub cache_config: Option<CacheConfig>,
}

impl Route {
    /// Pick an upstream address using the configured balance strategy.
    /// Returns `(addr, is_canary)`.
    ///
    /// When `health` is provided, unhealthy backends are skipped (but if ALL
    /// backends are unhealthy we still pick one — never refuse service).
    ///
    /// When `exclude` is non-empty, those addresses are deprioritised (used by
    /// retry logic to avoid the addr that just failed).
    pub fn pick_upstream(
        &self,
        health: Option<&HealthState>,
        exclude: &[SocketAddr],
    ) -> (SocketAddr, bool) {
        let n = self.counter.fetch_add(1, Ordering::Relaxed);

        // Canary: deterministic percentage based on counter mod 100.
        if let Some(canary) = self.canary_addr {
            if (n % 100) < self.canary_weight as usize {
                // Skip canary only if it's both unhealthy AND excluded;
                // otherwise honour the canary decision.
                let dominated = !is_eligible(canary, health, exclude);
                if !dominated {
                    return (canary, true);
                }
            }
        }

        if self.addrs.len() <= 1 {
            return (self.addr, false);
        }

        let len = self.addrs.len();
        let start = match self.balance {
            Balance::RoundRobin => n % len,
            Balance::Random => {
                // Splitmix64-style bit mixing for pseudo-random distribution
                // without syscall. Sequential counter values are scattered
                // uniformly across the backend list.
                let mut x = n as u64;
                x ^= x >> 30;
                x = x.wrapping_mul(0xbf58476d1ce4e5b9);
                x ^= x >> 27;
                x = x.wrapping_mul(0x94d049bb133111eb);
                x ^= x >> 31;
                (x as usize) % len
            }
        };

        // Try to find an eligible (healthy + not excluded) backend starting
        // from the balanced index, wrapping around.
        for offset in 0..len {
            let idx = (start + offset) % len;
            let addr = self.addrs[idx];
            if is_eligible(addr, health, exclude) {
                return (addr, false);
            }
        }
        // All are ineligible — fall back to the balanced pick anyway.
        (self.addrs[start % len], false)
    }

    /// Resolve a location by path prefix match (longest prefix wins).
    /// Returns the location's upstream addr and timeouts, or None for default.
    pub fn resolve_location(&self, path: &str) -> Option<&ResolvedLocation> {
        // Locations are sorted longest-first, so first match is best match.
        self.locations
            .iter()
            .find(|loc| path.starts_with(&loc.path))
    }
}

/// An address is eligible if it is healthy (or health is not tracked)
/// AND not in the exclusion list.
#[inline]
fn is_eligible(addr: SocketAddr, health: Option<&HealthState>, exclude: &[SocketAddr]) -> bool {
    let healthy = health.is_none_or(|h| h.is_healthy(&addr));
    let excluded = exclude.contains(&addr);
    healthy && !excluded
}

// ─── Router ─────────────────────────────────────────────────

pub struct Router {
    /// Exact domain → route (keys are pre-lowercased).
    routes: AHashMap<String, Arc<Route>>,
    /// Parent domain → wildcard route. Pre-computed from `*.parent` entries
    /// so we never `format!()` at lookup time.
    wildcard_routes: AHashMap<String, Arc<Route>>,
    /// Fallback when no exact/wildcard match.
    fallback: Option<Arc<Route>>,
}

impl Router {
    pub fn from_config(sites: &HashMap<String, SiteConfig>) -> Self {
        let mut routes: AHashMap<String, Arc<Route>> = AHashMap::new();
        let mut wildcard_routes: AHashMap<String, Arc<Route>> = AHashMap::new();
        let mut fallback: Option<Arc<Route>> = None;

        for (name, site) in sites {
            let addrs: Vec<SocketAddr> = site
                .upstream
                .iter()
                .filter_map(|s| s.parse().ok())
                .collect();
            let addr = addrs
                .first()
                .copied()
                .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));

            // Only carry auth config if enabled
            let auth = site.auth.as_ref().filter(|a| a.enabled).cloned();

            // Build sorted locations (longest prefix first)
            let mut locations: Vec<ResolvedLocation> = site
                .location
                .iter()
                .filter_map(|loc| {
                    loc.upstream
                        .parse::<SocketAddr>()
                        .ok()
                        .map(|a| ResolvedLocation {
                            path: loc.path.clone(),
                            addr: a,
                            connect_timeout: Duration::from_millis(loc.connect_timeout_ms),
                            read_timeout: Duration::from_millis(loc.read_timeout_ms),
                            write_timeout: Duration::from_millis(loc.write_timeout_ms),
                        })
                })
                .collect();
            locations.sort_by(|a, b| b.path.len().cmp(&a.path.len()));

            let route = Arc::new(Route {
                addr,
                addrs: addrs.clone(),
                balance: Balance::parse(&site.balance),
                counter: AtomicUsize::new(0),
                tls: site.upstream_tls,
                sni: site.upstream_sni.clone(),
                headers: site.headers.clone(),
                connect_timeout: Duration::from_millis(site.connect_timeout_ms),
                read_timeout: Duration::from_millis(site.read_timeout_ms),
                write_timeout: Duration::from_millis(site.write_timeout_ms),
                auth,
                locations,
                static_server: site.static_files.as_ref().and_then(|sf| {
                    StaticFileServer::new(sf).ok().or_else(|| {
                        warn!(site = %name, root = %sf.root.display(), "failed to init static file server");
                        None
                    })
                }),
                canary_addr: site.canary.as_ref()
                    .and_then(|c| c.upstream.parse().ok()),
                canary_weight: site.canary.as_ref()
                    .map(|c| c.weight)
                    .unwrap_or(0),
                canary_header: site.canary.as_ref()
                    .and_then(|c| c.header.clone()),
                compress: site.compress.clone(),
                cache_config: site.cache.clone(),
            });

            if FALLBACK_KEYS.contains(&name.as_str()) {
                if fallback.is_some() {
                    warn!(key = %name, "duplicate fallback — overwriting");
                }
                fallback = Some(Arc::clone(&route));
            } else {
                let key = name.to_lowercase();
                insert_route(&mut routes, &mut wildcard_routes, &key, &route, name);
            }

            for alias in &site.aliases {
                let key = alias.to_lowercase();
                insert_route(&mut routes, &mut wildcard_routes, &key, &route, name);
            }
        }

        Router {
            routes,
            wildcard_routes,
            fallback,
        }
    }

    /// Resolve a host to a route. Host should already be lowercased with port stripped
    /// (as returned by `extract_host`).
    pub fn resolve(&self, host: &str) -> Option<&Arc<Route>> {
        if host.is_empty() {
            return self.fallback.as_ref();
        }
        // Exact match
        if let Some(r) = self.routes.get(host) {
            return Some(r);
        }
        // Wildcard: "sub.example.com" → lookup parent "example.com"
        if let Some(dot) = host.find('.') {
            let parent = &host[dot + 1..];
            if let Some(r) = self.wildcard_routes.get(parent) {
                return Some(r);
            }
        }
        self.fallback.as_ref()
    }

    /// Returns true only for exact or wildcard matches — never fallback.
    /// Used by HTTP→HTTPS redirect to prevent open redirects to unknown domains.
    pub fn has_explicit_route(&self, host: &str) -> bool {
        if host.is_empty() {
            return false;
        }
        if self.routes.contains_key(host) {
            return true;
        }
        if let Some(dot) = host.find('.') {
            let parent = &host[dot + 1..];
            if self.wildcard_routes.contains_key(parent) {
                return true;
            }
        }
        false
    }
}

fn insert_route(
    routes: &mut AHashMap<String, Arc<Route>>,
    wildcard_routes: &mut AHashMap<String, Arc<Route>>,
    key: &str,
    route: &Arc<Route>,
    site_name: &str,
) {
    if let Some(parent) = key.strip_prefix("*.") {
        if wildcard_routes.contains_key(parent) {
            warn!(wildcard = %key, site = %site_name, "duplicate wildcard — overwriting");
        }
        wildcard_routes.insert(parent.to_string(), Arc::clone(route));
        // Also insert the literal "*.parent" key for direct lookups
        routes.insert(key.to_string(), Arc::clone(route));
    } else {
        if routes.contains_key(key) {
            warn!(domain = %key, site = %site_name, "duplicate route — overwriting");
        }
        routes.insert(key.to_string(), Arc::clone(route));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        default_connect_timeout_ms, default_read_timeout_ms, default_write_timeout_ms,
    };

    fn make_site(upstream: &str, tls: bool, aliases: Vec<&str>) -> SiteConfig {
        SiteConfig {
            upstream: vec![upstream.into()],
            balance: "round-robin".into(),
            upstream_tls: tls,
            upstream_sni: None,
            aliases: aliases.into_iter().map(String::from).collect(),
            headers: HeadersConfig::default(),
            connect_timeout_ms: default_connect_timeout_ms(),
            read_timeout_ms: default_read_timeout_ms(),
            write_timeout_ms: default_write_timeout_ms(),
            auth: None,
            location: vec![],
            static_files: None,
            canary: None,
            compress: None,
            cache: None,
        }
    }

    fn build_router(sites: Vec<(&str, SiteConfig)>) -> Router {
        Router::from_config(&sites.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    // ── resolve ─────────────────────────────────────────────────

    #[test]
    fn resolve_exact() {
        let r = build_router(vec![(
            "example.com",
            make_site("1.2.3.4:80", false, vec![]),
        )]);
        assert_eq!(r.resolve("example.com").unwrap().addr.port(), 80);
    }

    #[test]
    fn resolve_case_insensitive() {
        // Router stores keys lowercased; callers pass pre-lowered host from extract_host
        let r = build_router(vec![(
            "Example.COM",
            make_site("1.2.3.4:80", false, vec![]),
        )]);
        assert!(r.resolve("example.com").is_some());
    }

    #[test]
    fn resolve_alias() {
        let r = build_router(vec![(
            "example.com",
            make_site("1.2.3.4:80", false, vec!["www.example.com"]),
        )]);
        assert!(r.resolve("www.example.com").is_some());
        assert!(r.resolve("example.com").is_some());
    }

    #[test]
    fn resolve_wildcard() {
        let r = build_router(vec![(
            "*.example.com",
            make_site("1.2.3.4:80", false, vec![]),
        )]);
        assert!(r.resolve("sub.example.com").is_some());
    }

    #[test]
    fn wildcard_skips_root() {
        let r = build_router(vec![(
            "*.example.com",
            make_site("1.2.3.4:80", false, vec![]),
        )]);
        // "example.com" has no dot-prefix, so no parent lookup — falls to fallback
        assert!(r.resolve("example.com").is_none());
    }

    #[test]
    fn wildcard_single_level() {
        let r = build_router(vec![(
            "*.example.com",
            make_site("1.2.3.4:80", false, vec![]),
        )]);
        // "deep.sub.example.com" → parent "sub.example.com" (not in wildcard_routes)
        assert!(r.resolve("deep.sub.example.com").is_none());
    }

    #[test]
    fn resolve_fallback() {
        let r = build_router(vec![("default", make_site("1.2.3.4:9000", false, vec![]))]);
        assert_eq!(r.resolve("anything").unwrap().addr.port(), 9000);
    }

    #[test]
    fn resolve_empty_host_fallback() {
        let r = build_router(vec![("default", make_site("1.2.3.4:80", false, vec![]))]);
        assert!(r.resolve("").is_some());
    }

    #[test]
    fn resolve_no_fallback_none() {
        let r = build_router(vec![("known.com", make_site("1.2.3.4:80", false, vec![]))]);
        assert!(r.resolve("unknown.com").is_none());
    }

    #[test]
    fn priority_exact_over_wildcard() {
        let r = build_router(vec![
            ("foo.example.com", make_site("1.2.3.4:1111", false, vec![])),
            ("*.example.com", make_site("1.2.3.4:2222", false, vec![])),
        ]);
        assert_eq!(r.resolve("foo.example.com").unwrap().addr.port(), 1111);
        assert_eq!(r.resolve("bar.example.com").unwrap().addr.port(), 2222);
    }

    #[test]
    fn priority_wildcard_over_fallback() {
        let r = build_router(vec![
            ("*.example.com", make_site("1.2.3.4:2222", false, vec![])),
            ("default", make_site("1.2.3.4:3333", false, vec![])),
        ]);
        assert_eq!(r.resolve("sub.example.com").unwrap().addr.port(), 2222);
        assert_eq!(r.resolve("other.test").unwrap().addr.port(), 3333);
    }

    // ── has_explicit_route ─────────────────────────────────────

    #[test]
    fn explicit_route_exact() {
        let r = build_router(vec![(
            "example.com",
            make_site("1.2.3.4:80", false, vec![]),
        )]);
        assert!(r.has_explicit_route("example.com"));
        assert!(!r.has_explicit_route("evil.com"));
    }

    #[test]
    fn explicit_route_wildcard() {
        let r = build_router(vec![(
            "*.example.com",
            make_site("1.2.3.4:80", false, vec![]),
        )]);
        assert!(r.has_explicit_route("sub.example.com"));
        assert!(!r.has_explicit_route("evil.com"));
    }

    #[test]
    fn explicit_route_rejects_fallback_only() {
        let r = build_router(vec![("default", make_site("1.2.3.4:80", false, vec![]))]);
        assert!(!r.has_explicit_route("anything.com"));
    }

    #[test]
    fn explicit_route_empty_always_false() {
        let r = build_router(vec![(
            "example.com",
            make_site("1.2.3.4:80", false, vec![]),
        )]);
        assert!(!r.has_explicit_route(""));
    }

    #[test]
    fn explicit_route_alias() {
        let r = build_router(vec![(
            "example.com",
            make_site("1.2.3.4:80", false, vec!["www.example.com"]),
        )]);
        assert!(r.has_explicit_route("www.example.com"));
    }

    // ── wildcard precomputation ───────────────────────────────

    #[test]
    fn wildcard_routes_populated() {
        let r = build_router(vec![(
            "*.example.com",
            make_site("1.2.3.4:80", false, vec![]),
        )]);
        assert!(r.wildcard_routes.contains_key("example.com"));
    }

    #[test]
    fn wildcard_routes_from_alias() {
        let r = build_router(vec![(
            "main.com",
            make_site("1.2.3.4:80", false, vec!["*.alias.com"]),
        )]);
        assert!(r.wildcard_routes.contains_key("alias.com"));
        assert!(r.resolve("sub.alias.com").is_some());
    }

    // ── timeouts ────────────────────────────────────────────────

    #[test]
    fn route_default_timeouts() {
        let r = build_router(vec![("x.com", make_site("1.2.3.4:80", false, vec![]))]);
        let route = r.resolve("x.com").unwrap();
        assert_eq!(route.connect_timeout, Duration::from_millis(5_000));
        assert_eq!(route.read_timeout, Duration::from_millis(60_000));
        assert_eq!(route.write_timeout, Duration::from_millis(60_000));
    }

    #[test]
    fn route_custom_timeouts() {
        let mut site = make_site("1.2.3.4:80", false, vec![]);
        site.connect_timeout_ms = 1000;
        site.read_timeout_ms = 2000;
        site.write_timeout_ms = 3000;
        let r = build_router(vec![("x.com", site)]);
        let route = r.resolve("x.com").unwrap();
        assert_eq!(route.connect_timeout, Duration::from_millis(1000));
        assert_eq!(route.read_timeout, Duration::from_millis(2000));
        assert_eq!(route.write_timeout, Duration::from_millis(3000));
    }

    // ── SNI ─────────────────────────────────────────────────────

    #[test]
    fn route_sni_from_config() {
        let mut site = make_site("1.2.3.4:443", true, vec![]);
        site.upstream_sni = Some("backend.internal".to_string());
        let r = build_router(vec![("x.com", site)]);
        let route = r.resolve("x.com").unwrap();
        assert_eq!(route.sni.as_deref(), Some("backend.internal"));
    }

    #[test]
    fn route_sni_defaults_none() {
        let r = build_router(vec![("x.com", make_site("1.2.3.4:80", false, vec![]))]);
        let route = r.resolve("x.com").unwrap();
        assert!(route.sni.is_none());
    }

    // ── canary routing ──────────────────────────────────────────

    #[test]
    fn canary_no_config() {
        let r = build_router(vec![("x.com", make_site("1.2.3.4:80", false, vec![]))]);
        let route = r.resolve("x.com").unwrap();
        assert!(route.canary_addr.is_none());
        // All requests go to primary
        for _ in 0..100 {
            let (addr, is_canary) = route.pick_upstream(None, &[]);
            assert_eq!(addr.port(), 80);
            assert!(!is_canary);
        }
    }

    #[test]
    fn canary_routes_percentage() {
        use crate::config::CanaryConfig;
        let mut site = make_site("1.2.3.4:80", false, vec![]);
        site.canary = Some(CanaryConfig {
            upstream: "1.2.3.4:9999".into(),
            weight: 30,
            header: Some("X-Canary: true".into()),
        });
        let r = build_router(vec![("x.com", site)]);
        let route = r.resolve("x.com").unwrap();

        let mut canary_count = 0;
        let total = 1000;
        for _ in 0..total {
            let (addr, is_canary) = route.pick_upstream(None, &[]);
            if is_canary {
                assert_eq!(addr.port(), 9999);
                canary_count += 1;
            } else {
                assert_eq!(addr.port(), 80);
            }
        }
        // 30% weight → should be exactly 300/1000 (deterministic: counter mod 100)
        assert_eq!(canary_count, 300, "expected 300 canary, got {canary_count}");
    }

    #[test]
    fn canary_weight_1_percent() {
        use crate::config::CanaryConfig;
        let mut site = make_site("1.2.3.4:80", false, vec![]);
        site.canary = Some(CanaryConfig {
            upstream: "1.2.3.4:9999".into(),
            weight: 1,
            header: None,
        });
        let r = build_router(vec![("x.com", site)]);
        let route = r.resolve("x.com").unwrap();

        let mut canary_count = 0;
        for _ in 0..1000 {
            let (_, is_canary) = route.pick_upstream(None, &[]);
            if is_canary {
                canary_count += 1;
            }
        }
        // 1% → exactly 10/1000
        assert_eq!(canary_count, 10);
    }

    #[test]
    fn canary_header_parsed() {
        use crate::config::CanaryConfig;
        let mut site = make_site("1.2.3.4:80", false, vec![]);
        site.canary = Some(CanaryConfig {
            upstream: "1.2.3.4:9999".into(),
            weight: 50,
            header: Some("X-Canary: true".into()),
        });
        let r = build_router(vec![("x.com", site)]);
        let route = r.resolve("x.com").unwrap();
        assert_eq!(route.canary_header.as_deref(), Some("X-Canary: true"));
    }

    // ── health-aware pick_upstream ──────────────────────────────

    fn make_multi_site(upstreams: Vec<&str>) -> SiteConfig {
        SiteConfig {
            upstream: upstreams.into_iter().map(String::from).collect(),
            balance: "round-robin".into(),
            upstream_tls: false,
            upstream_sni: None,
            aliases: vec![],
            headers: HeadersConfig::default(),
            connect_timeout_ms: default_connect_timeout_ms(),
            read_timeout_ms: default_read_timeout_ms(),
            write_timeout_ms: default_write_timeout_ms(),
            auth: None,
            location: vec![],
            static_files: None,
            canary: None,
            compress: None,
            cache: None,
        }
    }

    #[test]
    fn pick_upstream_skips_unhealthy() {
        let site = make_multi_site(vec!["1.2.3.4:8001", "1.2.3.4:8002", "1.2.3.4:8003"]);
        let r = build_router(vec![("x.com", site)]);
        let route = r.resolve("x.com").unwrap();

        let a1: SocketAddr = "1.2.3.4:8001".parse().unwrap();
        let a2: SocketAddr = "1.2.3.4:8002".parse().unwrap();
        let a3: SocketAddr = "1.2.3.4:8003".parse().unwrap();

        let health = HealthState::new(vec![a1, a2, a3]);
        health.set_healthy(&a1, false);

        // With a1 unhealthy, 100 picks should never return a1
        for _ in 0..100 {
            let (addr, _) = route.pick_upstream(Some(&health), &[]);
            assert_ne!(addr, a1, "unhealthy backend should be skipped");
        }
    }

    #[test]
    fn pick_upstream_all_unhealthy_still_returns() {
        let site = make_multi_site(vec!["1.2.3.4:8001", "1.2.3.4:8002"]);
        let r = build_router(vec![("x.com", site)]);
        let route = r.resolve("x.com").unwrap();

        let a1: SocketAddr = "1.2.3.4:8001".parse().unwrap();
        let a2: SocketAddr = "1.2.3.4:8002".parse().unwrap();

        let health = HealthState::new(vec![a1, a2]);
        health.set_healthy(&a1, false);
        health.set_healthy(&a2, false);

        // Should still return something (never refuse service)
        let (addr, _) = route.pick_upstream(Some(&health), &[]);
        assert!(addr == a1 || addr == a2);
    }

    #[test]
    fn pick_upstream_exclude_tried_addrs() {
        let site = make_multi_site(vec!["1.2.3.4:8001", "1.2.3.4:8002", "1.2.3.4:8003"]);
        let r = build_router(vec![("x.com", site)]);
        let route = r.resolve("x.com").unwrap();

        let a1: SocketAddr = "1.2.3.4:8001".parse().unwrap();

        // Exclude a1 from selection
        for _ in 0..100 {
            let (addr, _) = route.pick_upstream(None, &[a1]);
            assert_ne!(addr, a1, "excluded addr should be skipped");
        }
    }

    #[test]
    fn pick_upstream_all_excluded_still_returns() {
        let site = make_multi_site(vec!["1.2.3.4:8001", "1.2.3.4:8002"]);
        let r = build_router(vec![("x.com", site)]);
        let route = r.resolve("x.com").unwrap();

        let a1: SocketAddr = "1.2.3.4:8001".parse().unwrap();
        let a2: SocketAddr = "1.2.3.4:8002".parse().unwrap();

        let (addr, _) = route.pick_upstream(None, &[a1, a2]);
        assert!(
            addr == a1 || addr == a2,
            "should fallback even if all excluded"
        );
    }

    #[test]
    fn pick_upstream_no_health_no_exclude() {
        let site = make_multi_site(vec!["1.2.3.4:8001", "1.2.3.4:8002"]);
        let r = build_router(vec![("x.com", site)]);
        let route = r.resolve("x.com").unwrap();

        let a1: SocketAddr = "1.2.3.4:8001".parse().unwrap();
        let a2: SocketAddr = "1.2.3.4:8002".parse().unwrap();

        let mut saw_a1 = false;
        let mut saw_a2 = false;
        for _ in 0..100 {
            let (addr, _) = route.pick_upstream(None, &[]);
            if addr == a1 {
                saw_a1 = true;
            }
            if addr == a2 {
                saw_a2 = true;
            }
        }
        assert!(saw_a1 && saw_a2, "round-robin should hit both backends");
    }

    // ── location routing ───────────────────────────────────────

    #[test]
    fn resolve_location_longest_prefix() {
        use crate::config::LocationConfig;
        let mut site = make_site("1.2.3.4:80", false, vec![]);
        site.location = vec![
            LocationConfig {
                path: "/api".into(),
                upstream: "1.2.3.4:9001".into(),
                connect_timeout_ms: default_connect_timeout_ms(),
                read_timeout_ms: default_read_timeout_ms(),
                write_timeout_ms: default_write_timeout_ms(),
            },
            LocationConfig {
                path: "/api/v2".into(),
                upstream: "1.2.3.4:9002".into(),
                connect_timeout_ms: default_connect_timeout_ms(),
                read_timeout_ms: default_read_timeout_ms(),
                write_timeout_ms: default_write_timeout_ms(),
            },
        ];
        let r = build_router(vec![("x.com", site)]);
        let route = r.resolve("x.com").unwrap();

        // /api/v2/foo should match the longer /api/v2 prefix
        let loc = route.resolve_location("/api/v2/foo").unwrap();
        assert_eq!(loc.addr.port(), 9002);

        // /api/other should match /api
        let loc = route.resolve_location("/api/other").unwrap();
        assert_eq!(loc.addr.port(), 9001);

        // /other should not match any location
        assert!(route.resolve_location("/other").is_none());
    }
}
