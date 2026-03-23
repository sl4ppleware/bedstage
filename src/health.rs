//! Background health checking for upstream backends.
//!
//! Periodically probes each unique upstream `SocketAddr` with a TCP connect.
//! Health state is stored in a shared `HealthState` that the proxy consults
//! when picking an upstream — unhealthy backends are skipped when healthy
//! alternatives exist.
//!
//! The health checker thread reads from an `Arc<ArcSwap<HealthState>>` each
//! cycle so that a SIGHUP config reload can swap in a new `HealthState`
//! (with new backends) without restarting the thread.

use ahash::AHashMap;
use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, info, warn};

use crate::config::SiteConfig;

/// Default interval between health-check sweeps.
const DEFAULT_INTERVAL: Duration = Duration::from_secs(10);

/// Timeout for each TCP connect probe.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Shared, lock-free health state readable from any thread.
///
/// Each unique upstream address maps to an `AtomicBool` (`true` = healthy).
/// The background thread flips these atomically; readers never block.
pub struct HealthState {
    addrs: AHashMap<SocketAddr, AtomicBool>,
}

impl HealthState {
    /// Build a `HealthState` from a set of addresses. All start healthy.
    pub fn new(addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
        let mut map = AHashMap::new();
        for addr in addrs {
            map.entry(addr).or_insert_with(|| AtomicBool::new(true));
        }
        HealthState { addrs: map }
    }

    /// Build a `HealthState` from the current site configuration.
    ///
    /// This is a convenience wrapper that collects all unique upstream
    /// addresses from every site and creates a new `HealthState` with them.
    pub fn from_config(sites: &HashMap<String, SiteConfig>) -> Self {
        let addrs = collect_all_addrs(sites);
        HealthState::new(addrs)
    }

    /// Returns `true` if the address is considered healthy (or unknown).
    #[inline]
    pub fn is_healthy(&self, addr: &SocketAddr) -> bool {
        match self.addrs.get(addr) {
            Some(flag) => flag.load(Ordering::Relaxed),
            None => true, // unknown addr → assume healthy
        }
    }

    /// Run one probe sweep: TCP-connect to every tracked address.
    pub fn probe_all(&self) {
        for (addr, flag) in &self.addrs {
            let healthy = TcpStream::connect_timeout(addr, PROBE_TIMEOUT).is_ok();
            let was_healthy = flag.swap(healthy, Ordering::Relaxed);
            if was_healthy && !healthy {
                warn!(upstream = %addr, "health check failed — marking unhealthy");
            } else if !was_healthy && healthy {
                info!(upstream = %addr, "health check recovered — marking healthy");
            }
        }
    }

    /// How many addresses are tracked.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.addrs.len()
    }

    /// Set health status directly (for testing).
    #[cfg(test)]
    pub fn set_healthy(&self, addr: &SocketAddr, healthy: bool) {
        if let Some(flag) = self.addrs.get(addr) {
            flag.store(healthy, Ordering::Relaxed);
        }
    }
}

/// Collect every unique upstream `SocketAddr` from the current router config.
///
/// This iterates all sites and gathers:
/// - All `addrs` in each route (main upstreams)
/// - Canary addresses
/// - Location-specific upstream addresses
pub fn collect_all_addrs(sites: &HashMap<String, SiteConfig>) -> Vec<SocketAddr> {
    let mut set = ahash::AHashSet::new();
    for site in sites.values() {
        for addr_str in &site.upstream {
            if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                set.insert(addr);
            }
        }
        if let Some(ref canary) = site.canary {
            if let Ok(addr) = canary.upstream.parse::<SocketAddr>() {
                set.insert(addr);
            }
        }
        for loc in &site.location {
            if let Ok(addr) = loc.upstream.parse::<SocketAddr>() {
                set.insert(addr);
            }
        }
    }
    set.into_iter().collect()
}

/// Spawn a background **OS thread** (not tokio) that periodically probes all
/// upstream addresses.
///
/// The caller creates the `ArcSwap<HealthState>` and passes it in. The thread
/// loads the current `HealthState` from it each cycle, so a SIGHUP handler can
/// swap in a fresh `HealthState` (containing new/removed backends) and the
/// checker will pick it up on the next sweep.
///
/// The thread runs indefinitely and cannot be stopped — it is meant to live
/// for the entire process lifetime.
pub fn spawn_health_checker(health_swap: Arc<ArcSwap<HealthState>>, interval: Option<Duration>) {
    let interval = interval.unwrap_or(DEFAULT_INTERVAL);

    std::thread::Builder::new()
        .name("health-checker".into())
        .spawn(move || {
            info!(interval_s = interval.as_secs(), "health checker started");
            loop {
                std::thread::sleep(interval);
                let state = health_swap.load();
                state.probe_all();
                debug!("health check sweep complete");
            }
        })
        .expect("failed to spawn health checker thread");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), port))
    }

    #[test]
    fn all_start_healthy() {
        let state = HealthState::new(vec![addr(8001), addr(8002), addr(8003)]);
        assert!(state.is_healthy(&addr(8001)));
        assert!(state.is_healthy(&addr(8002)));
        assert!(state.is_healthy(&addr(8003)));
    }

    #[test]
    fn unknown_addr_is_healthy() {
        let state = HealthState::new(vec![addr(8001)]);
        assert!(state.is_healthy(&addr(9999)));
    }

    #[test]
    fn set_unhealthy_and_recover() {
        let state = HealthState::new(vec![addr(8001)]);
        assert!(state.is_healthy(&addr(8001)));

        state.set_healthy(&addr(8001), false);
        assert!(!state.is_healthy(&addr(8001)));

        state.set_healthy(&addr(8001), true);
        assert!(state.is_healthy(&addr(8001)));
    }

    #[test]
    fn deduplicates_addrs() {
        let state = HealthState::new(vec![addr(8001), addr(8001), addr(8002)]);
        assert_eq!(state.len(), 2);
    }

    #[test]
    fn collect_addrs_from_config() {
        use crate::config::*;
        let mut sites = std::collections::HashMap::new();
        sites.insert(
            "a.com".into(),
            SiteConfig {
                upstream: vec!["127.0.0.1:8001".into(), "127.0.0.1:8002".into()],
                balance: "round-robin".into(),
                upstream_tls: false,
                upstream_sni: None,
                aliases: vec![],
                headers: HeadersConfig::default(),
                connect_timeout_ms: default_connect_timeout_ms(),
                read_timeout_ms: default_read_timeout_ms(),
                write_timeout_ms: default_write_timeout_ms(),
                auth: None,
                location: vec![LocationConfig {
                    path: "/api".into(),
                    upstream: "127.0.0.1:9001".into(),
                    connect_timeout_ms: default_connect_timeout_ms(),
                    read_timeout_ms: default_read_timeout_ms(),
                    write_timeout_ms: default_write_timeout_ms(),
                }],
                static_files: None,
                canary: Some(CanaryConfig {
                    upstream: "127.0.0.1:7777".into(),
                    weight: 10,
                    header: None,
                }),
                compress: None,
                cache: None,
            },
        );
        let addrs = collect_all_addrs(&sites);
        // 8001, 8002, 9001, 7777 = 4 unique
        assert_eq!(addrs.len(), 4);
    }

    #[test]
    fn empty_health_state() {
        let state = HealthState::new(Vec::<SocketAddr>::new());
        assert_eq!(state.len(), 0);
        // Unknown addr is always healthy
        assert!(state.is_healthy(&addr(9999)));
    }

    #[test]
    fn collect_addrs_empty_config() {
        let sites = std::collections::HashMap::new();
        let addrs = collect_all_addrs(&sites);
        assert!(addrs.is_empty());
    }

    #[test]
    fn concurrent_health_flips() {
        use std::sync::Arc;
        let state = Arc::new(HealthState::new(vec![addr(8001), addr(8002)]));

        // Flip health in multiple threads simultaneously
        let handles: Vec<_> = (0..10)
            .map(|i| {
                let state = Arc::clone(&state);
                std::thread::spawn(move || {
                    for _ in 0..1000 {
                        let target = if i % 2 == 0 { addr(8001) } else { addr(8002) };
                        state.set_healthy(&target, false);
                        let _ = state.is_healthy(&target);
                        state.set_healthy(&target, true);
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().unwrap();
        }

        // After all threads finish, both should be healthy (last write was true)
        assert!(state.is_healthy(&addr(8001)));
        assert!(state.is_healthy(&addr(8002)));
    }
}
