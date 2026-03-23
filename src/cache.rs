//! In-memory HTTP response cache with sharded LRU eviction.
//!
//! Caches GET responses keyed by host + path. TTL derived from
//! Cache-Control headers (s-maxage > max-age > default).
//! Eviction: expired entries first, then least-recently-accessed.
//!
//! Sharded design: dynamic shard count based on max_bytes to reduce
//! lock contention. Each shard has its own Mutex.

use ahash::AHashMap;
use bytes::Bytes;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config::CacheConfig;

// ─── Shard sizing ───────────────────────────────────────────

const MAX_SHARDS: usize = 16;
const MIN_SHARD_BYTES: usize = 64 * 1024;

fn shard_count(max_bytes: usize) -> usize {
    (max_bytes / MIN_SHARD_BYTES).clamp(1, MAX_SHARDS)
}

// ─── Cache key & result ─────────────────────────────────────

#[derive(Clone, Hash, Eq, PartialEq)]
pub struct CacheKey {
    host: String,
    path_query: String,
}

impl CacheKey {
    pub fn new(host: &str, path_query: &str) -> Self {
        CacheKey {
            host: host.to_owned(),
            path_query: path_query.to_owned(),
        }
    }

    pub fn path_query(&self) -> &str {
        &self.path_query
    }

    fn estimated_size(&self) -> usize {
        self.host.len() + self.path_query.len() + 64
    }
}

/// Data returned from a cache hit.
/// Headers are behind Arc for cheap cloning on every HIT.
pub struct CachedResponse {
    pub status: u16,
    pub headers: Arc<Vec<(String, Vec<u8>)>>,
    pub body: Bytes,
}

pub enum CacheResult {
    Hit(CachedResponse),
    Miss,
}

// ─── Cache-Control parsing ──────────────────────────────────

#[derive(Default)]
struct CacheControl {
    max_age: Option<u64>,
    s_maxage: Option<u64>,
    no_store: bool,
    private: bool,
    no_cache: bool,
    public: bool,
}

fn parse_cache_control(header: &str) -> CacheControl {
    let lower = header.to_ascii_lowercase();
    let mut cc = CacheControl::default();

    for directive in lower.split(',') {
        let d = directive.trim();
        if d == "no-store" {
            cc.no_store = true;
        } else if d == "private" {
            cc.private = true;
        } else if d == "no-cache" {
            cc.no_cache = true;
        } else if d == "public" {
            cc.public = true;
        } else if let Some(v) = d.strip_prefix("s-maxage=") {
            cc.s_maxage = v.trim().parse().ok();
        } else if let Some(v) = d.strip_prefix("max-age=") {
            cc.max_age = v.trim().parse().ok();
        }
    }
    cc
}

/// Determine if a response is cacheable and compute its TTL.
/// Returns `Some(ttl)` if cacheable, `None` if not.
pub fn check_cacheable(
    method: &str,
    status: u16,
    cache_control: Option<&str>,
    has_set_cookie: bool,
    path: &str,
    config: &CacheConfig,
    has_auth: bool,
) -> Option<Duration> {
    if method != "GET" {
        return None;
    }
    if !matches!(status, 200 | 301 | 404) {
        return None;
    }
    if has_set_cookie {
        return None;
    }

    if config.bypass.iter().any(|prefix| path.starts_with(prefix)) {
        return None;
    }

    let cc = cache_control.map(parse_cache_control).unwrap_or_default();

    if cc.no_store || cc.private || cc.no_cache {
        return None;
    }

    // Auth-protected sites: only cache explicitly public responses
    if has_auth && !cc.public {
        return None;
    }

    // TTL: s-maxage > max-age > default
    let ttl_secs = cc.s_maxage.or(cc.max_age).unwrap_or(config.default_ttl);

    if ttl_secs == 0 {
        return None;
    }

    Some(Duration::from_secs(ttl_secs))
}

// ─── Cache ──────────────────────────────────────────────────

/// Global monotonic counter for LRU ordering (cheaper than Instant::now()).
static ACCESS_COUNTER: AtomicU64 = AtomicU64::new(0);

fn next_access() -> u64 {
    ACCESS_COUNTER.fetch_add(1, Ordering::Relaxed)
}

struct CacheEntry {
    status: u16,
    headers: Arc<Vec<(String, Vec<u8>)>>,
    body: Bytes,
    created: Instant,
    ttl: Duration,
    last_accessed: u64,
    size: usize,
}

impl CacheEntry {
    fn is_fresh(&self) -> bool {
        self.created.elapsed() < self.ttl
    }
}

struct CacheShard {
    entries: AHashMap<CacheKey, CacheEntry>,
    total_bytes: usize,
    max_bytes: usize,
}

pub struct Cache {
    shards: Vec<Mutex<CacheShard>>,
    num_shards: usize,
    /// Total max_bytes across all shards (for 25% oversized-entry rule).
    total_max_bytes: usize,
}

impl Cache {
    pub fn new(max_bytes: usize) -> Self {
        let n = shard_count(max_bytes);
        let per_shard = max_bytes / n;
        // Give remainder bytes to the last shard.
        let remainder = max_bytes - per_shard * n;
        let shards: Vec<Mutex<CacheShard>> = (0..n)
            .map(|i| {
                let shard_max = if i == n - 1 {
                    per_shard + remainder
                } else {
                    per_shard
                };
                Mutex::new(CacheShard {
                    entries: AHashMap::new(),
                    total_bytes: 0,
                    max_bytes: shard_max,
                })
            })
            .collect();
        Cache {
            shards,
            num_shards: n,
            total_max_bytes: max_bytes,
        }
    }

    fn shard_for(&self, key: &CacheKey) -> usize {
        let mut hasher = ahash::AHasher::default();
        key.hash(&mut hasher);
        hasher.finish() as usize % self.num_shards
    }

    pub fn get(&self, key: &CacheKey) -> CacheResult {
        let idx = self.shard_for(key);
        let mut shard = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        match shard.entries.get_mut(key) {
            Some(entry) if entry.is_fresh() => {
                entry.last_accessed = next_access();
                CacheResult::Hit(CachedResponse {
                    status: entry.status,
                    headers: Arc::clone(&entry.headers),
                    body: entry.body.clone(),
                })
            }
            Some(_) => {
                let entry = shard.entries.remove(key).unwrap();
                shard.total_bytes -= entry.size;
                CacheResult::Miss
            }
            None => CacheResult::Miss,
        }
    }

    pub fn put(
        &self,
        key: CacheKey,
        status: u16,
        headers: Vec<(String, Vec<u8>)>,
        body: Bytes,
        ttl: Duration,
    ) {
        let headers_size: usize = headers.iter().map(|(k, v)| k.len() + v.len() + 16).sum();
        let entry_size = body.len() + headers_size + key.estimated_size() + 128;

        // Don't cache entries larger than 25% of total max
        if entry_size > self.total_max_bytes / 4 {
            return;
        }

        let idx = self.shard_for(&key);
        let mut shard = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());

        // Remove existing entry
        if let Some(old) = shard.entries.remove(&key) {
            shard.total_bytes -= old.size;
        }

        // Evict until under budget: find expired first, then LRU
        while shard.total_bytes + entry_size > shard.max_bytes && !shard.entries.is_empty() {
            // First pass: look for any expired entry
            let expired_key = shard
                .entries
                .iter()
                .find(|(_, e)| !e.is_fresh())
                .map(|(k, _)| k.clone());
            if let Some(k) = expired_key {
                if let Some(e) = shard.entries.remove(&k) {
                    shard.total_bytes -= e.size;
                }
                continue;
            }

            // No expired entries — find single LRU entry (O(n) min scan)
            let lru_key = shard
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_accessed)
                .map(|(k, _)| k.clone());
            if let Some(k) = lru_key {
                if let Some(e) = shard.entries.remove(&k) {
                    shard.total_bytes -= e.size;
                }
            } else {
                break;
            }
        }

        let now = Instant::now();
        shard.entries.insert(
            key,
            CacheEntry {
                status,
                headers: Arc::new(headers),
                body,
                created: now,
                ttl,
                last_accessed: next_access(),
                size: entry_size,
            },
        );
        shard.total_bytes += entry_size;
    }

    /// Clear all cached entries across all shards (used on SIGHUP).
    pub fn clear(&self) {
        for shard_mutex in &self.shards {
            let mut shard = shard_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shard.entries.clear();
            shard.total_bytes = 0;
        }
    }

    #[cfg(test)]
    fn total_bytes(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap().total_bytes)
            .sum()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap().entries.len())
            .sum()
    }
}

// ─── Tests ──────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> CacheConfig {
        CacheConfig {
            max_bytes: 1024 * 1024,
            default_ttl: 300,
            bypass: vec!["/api/".into(), "/admin/".into()],
        }
    }

    // ── parse_cache_control ──────────────────────────────────

    #[test]
    fn cc_max_age() {
        let cc = parse_cache_control("max-age=300");
        assert_eq!(cc.max_age, Some(300));
        assert!(!cc.no_store);
    }

    #[test]
    fn cc_s_maxage() {
        let cc = parse_cache_control("s-maxage=600, max-age=300");
        assert_eq!(cc.s_maxage, Some(600));
        assert_eq!(cc.max_age, Some(300));
    }

    #[test]
    fn cc_no_store() {
        let cc = parse_cache_control("no-store, max-age=300");
        assert!(cc.no_store);
    }

    #[test]
    fn cc_private() {
        let cc = parse_cache_control("private, max-age=60");
        assert!(cc.private);
    }

    #[test]
    fn cc_public() {
        let cc = parse_cache_control("public, max-age=3600");
        assert!(cc.public);
        assert_eq!(cc.max_age, Some(3600));
    }

    #[test]
    fn cc_no_cache() {
        let cc = parse_cache_control("no-cache");
        assert!(cc.no_cache);
    }

    // ── check_cacheable ──────────────────────────────────────

    #[test]
    fn cacheable_get_200() {
        let ttl = check_cacheable(
            "GET",
            200,
            Some("max-age=300"),
            false,
            "/page",
            &test_config(),
            false,
        );
        assert_eq!(ttl, Some(Duration::from_secs(300)));
    }

    #[test]
    fn cacheable_s_maxage_overrides() {
        let ttl = check_cacheable(
            "GET",
            200,
            Some("s-maxage=600, max-age=300"),
            false,
            "/page",
            &test_config(),
            false,
        );
        assert_eq!(ttl, Some(Duration::from_secs(600)));
    }

    #[test]
    fn cacheable_default_ttl() {
        let ttl = check_cacheable("GET", 200, None, false, "/page", &test_config(), false);
        assert_eq!(ttl, Some(Duration::from_secs(300)));
    }

    #[test]
    fn not_cacheable_post() {
        assert!(
            check_cacheable("POST", 200, None, false, "/page", &test_config(), false).is_none()
        );
    }

    #[test]
    fn not_cacheable_500() {
        assert!(check_cacheable("GET", 500, None, false, "/page", &test_config(), false).is_none());
    }

    #[test]
    fn not_cacheable_set_cookie() {
        assert!(check_cacheable("GET", 200, None, true, "/page", &test_config(), false).is_none());
    }

    #[test]
    fn not_cacheable_no_store() {
        assert!(check_cacheable(
            "GET",
            200,
            Some("no-store"),
            false,
            "/page",
            &test_config(),
            false
        )
        .is_none());
    }

    #[test]
    fn not_cacheable_private() {
        assert!(check_cacheable(
            "GET",
            200,
            Some("private"),
            false,
            "/page",
            &test_config(),
            false
        )
        .is_none());
    }

    #[test]
    fn not_cacheable_bypass_path() {
        assert!(
            check_cacheable("GET", 200, None, false, "/api/data", &test_config(), false).is_none()
        );
        assert!(check_cacheable(
            "GET",
            200,
            None,
            false,
            "/admin/panel",
            &test_config(),
            false
        )
        .is_none());
    }

    #[test]
    fn not_cacheable_auth_without_public() {
        assert!(check_cacheable(
            "GET",
            200,
            Some("max-age=300"),
            false,
            "/page",
            &test_config(),
            true
        )
        .is_none());
    }

    #[test]
    fn cacheable_auth_with_public() {
        let ttl = check_cacheable(
            "GET",
            200,
            Some("public, max-age=300"),
            false,
            "/page",
            &test_config(),
            true,
        );
        assert_eq!(ttl, Some(Duration::from_secs(300)));
    }

    #[test]
    fn cacheable_404() {
        assert!(check_cacheable("GET", 404, None, false, "/page", &test_config(), false).is_some());
    }

    #[test]
    fn not_cacheable_zero_maxage() {
        assert!(check_cacheable(
            "GET",
            200,
            Some("max-age=0"),
            false,
            "/page",
            &test_config(),
            false
        )
        .is_none());
    }

    // ── Cache operations ─────────────────────────────────────

    #[test]
    fn cache_put_and_get() {
        let cache = Cache::new(1024 * 1024);
        let key = CacheKey::new("example.com", "/page");
        cache.put(
            key.clone(),
            200,
            vec![("content-type".into(), b"text/html".to_vec())],
            Bytes::from("hello"),
            Duration::from_secs(300),
        );
        match cache.get(&key) {
            CacheResult::Hit(resp) => {
                assert_eq!(resp.status, 200);
                assert_eq!(resp.body, "hello");
            }
            CacheResult::Miss => panic!("expected hit"),
        }
    }

    #[test]
    fn cache_miss() {
        let cache = Cache::new(1024 * 1024);
        let key = CacheKey::new("example.com", "/missing");
        assert!(matches!(cache.get(&key), CacheResult::Miss));
    }

    #[test]
    fn cache_expired_entry() {
        let cache = Cache::new(1024 * 1024);
        let key = CacheKey::new("example.com", "/page");
        cache.put(
            key.clone(),
            200,
            vec![],
            Bytes::from("old"),
            Duration::from_millis(1),
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
        assert!(matches!(cache.get(&key), CacheResult::Miss));
    }

    #[test]
    fn cache_overwrite() {
        let cache = Cache::new(1024 * 1024);
        let key = CacheKey::new("example.com", "/page");
        cache.put(
            key.clone(),
            200,
            vec![],
            Bytes::from("v1"),
            Duration::from_secs(300),
        );
        cache.put(
            key.clone(),
            200,
            vec![],
            Bytes::from("v2"),
            Duration::from_secs(300),
        );
        match cache.get(&key) {
            CacheResult::Hit(resp) => assert_eq!(resp.body, "v2"),
            CacheResult::Miss => panic!("expected hit"),
        }
    }

    #[test]
    fn cache_eviction_by_size() {
        // Cache with 1KB max
        let cache = Cache::new(1024);
        let key1 = CacheKey::new("a.com", "/1");
        let key2 = CacheKey::new("b.com", "/2");
        // Each entry with overhead will be >256 bytes (well under 25% of 1024)
        // But adding multiple will exceed max
        cache.put(
            key1.clone(),
            200,
            vec![],
            Bytes::from_static(&[0u8; 100]),
            Duration::from_secs(300),
        );
        cache.put(
            key2.clone(),
            200,
            vec![],
            Bytes::from_static(&[0u8; 100]),
            Duration::from_secs(300),
        );
        // Both might fit or older might be evicted — just verify no panic
        // and total_bytes is within limit
        assert!(cache.total_bytes() <= 1024);
    }

    #[test]
    fn cache_rejects_oversized_entry() {
        let cache = Cache::new(1024);
        let key = CacheKey::new("a.com", "/big");
        // Entry > 25% of 1024 = 256 bytes
        cache.put(
            key.clone(),
            200,
            vec![],
            Bytes::from(vec![0u8; 500]),
            Duration::from_secs(300),
        );
        assert!(matches!(cache.get(&key), CacheResult::Miss));
    }

    #[test]
    fn cache_different_hosts_isolated() {
        let cache = Cache::new(1024 * 1024);
        let key1 = CacheKey::new("a.com", "/page");
        let key2 = CacheKey::new("b.com", "/page");
        cache.put(
            key1.clone(),
            200,
            vec![],
            Bytes::from("a"),
            Duration::from_secs(300),
        );
        cache.put(
            key2.clone(),
            200,
            vec![],
            Bytes::from("b"),
            Duration::from_secs(300),
        );
        match cache.get(&key1) {
            CacheResult::Hit(r) => assert_eq!(r.body, "a"),
            CacheResult::Miss => panic!("expected hit"),
        }
        match cache.get(&key2) {
            CacheResult::Hit(r) => assert_eq!(r.body, "b"),
            CacheResult::Miss => panic!("expected hit"),
        }
    }

    #[test]
    fn cache_len_tracks_entries() {
        let cache = Cache::new(1024 * 1024);
        assert_eq!(cache.len(), 0);
        cache.put(
            CacheKey::new("a.com", "/1"),
            200,
            vec![],
            Bytes::from("a"),
            Duration::from_secs(300),
        );
        assert_eq!(cache.len(), 1);
        cache.put(
            CacheKey::new("b.com", "/2"),
            200,
            vec![],
            Bytes::from("b"),
            Duration::from_secs(300),
        );
        assert_eq!(cache.len(), 2);
    }
}
