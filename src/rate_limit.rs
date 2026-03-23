//! Two-layer login rate limiter: per-IP and per-username.
//!
//! **Per-IP:** 5 free attempts, then locked 1 min. After that, 3 attempts
//! per window with the lockout tripling each time (1m → 3m → 9m → 27m …),
//! capped at 24 h. One window restored per 24 h of inactivity.
//! Fail-closed at capacity: unknown IPs are blocked with 60 s retry.
//!
//! **Per-Username:** Same escalation across all IPs combined. When a username
//! is locked, each *new* IP gets 3 grace attempts before inheriting the
//! username lockout. Grace counters reset when the lockout expires.
//! Fail-open at capacity: skip username check, rely on IP layer.

use ahash::AHashMap;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Maximum number of tracked IPs across all shards.
const MAX_TRACKED_IPS: usize = 100_000;
/// Maximum number of tracked usernames across all shards.
const MAX_TRACKED_USERNAMES: usize = 100_000;
/// Maximum per-IP grace entries inside a single username state.
const MAX_GRACE_IPS_PER_USERNAME: usize = 10_000;

/// First window: 5 free attempts before any lockout.
const INITIAL_BUDGET: u8 = 5;
/// Subsequent windows: 3 attempts per window.
const WINDOW_BUDGET: u8 = 3;
/// Base lockout after the first budget is exhausted.
const BASE_LOCKOUT: Duration = Duration::from_secs(60);
/// One window of attempts is restored every 24 h of inactivity.
const RESTORE_INTERVAL: Duration = Duration::from_secs(86400);
/// Number of shards for both IP and username tables.
const NUM_SHARDS: usize = 16;
/// Grace attempts a clean IP gets against a locked username.
const USERNAME_GRACE_PER_IP: u8 = 3;
/// Retry-after seconds returned when IP capacity is exhausted.
const CAPACITY_BLOCK_SECS: u64 = 60;

/// Per-shard capacity for IPs.
const IP_SHARD_CAPACITY: usize = MAX_TRACKED_IPS / NUM_SHARDS;
/// Per-shard capacity for usernames.
const USERNAME_SHARD_CAPACITY: usize = MAX_TRACKED_USERNAMES / NUM_SHARDS;

pub struct RateLimiter {
    ip_shards: [Mutex<AHashMap<IpAddr, IpState>>; NUM_SHARDS],
    username_shards: [Mutex<AHashMap<String, UsernameState>>; NUM_SHARDS],
}

struct IpState {
    /// Attempts remaining in the current window.
    remaining: u8,
    /// Current lockout duration (triples each window).
    lockout: Duration,
    /// When the current lockout expires (`None` = not locked).
    locked_until: Option<Instant>,
    /// Last time a failed attempt was recorded (for 24 h restore).
    last_failure: Instant,
    /// How many windows have been exhausted (drives tripling).
    windows_exhausted: u32,
}

struct UsernameState {
    /// Attempts remaining in the current window (across all IPs).
    remaining: u8,
    /// Current lockout duration.
    lockout: Duration,
    /// When the current lockout expires (`None` = not locked).
    locked_until: Option<Instant>,
    /// Last time a failed attempt was recorded.
    last_failure: Instant,
    /// How many windows have been exhausted.
    windows_exhausted: u32,
    /// Per-IP grace attempt counters. Reset when a lockout window expires.
    ip_attempts: AHashMap<IpAddr, u8>,
}

impl IpState {
    fn new(now: Instant) -> Self {
        IpState {
            remaining: INITIAL_BUDGET,
            lockout: BASE_LOCKOUT,
            locked_until: None,
            last_failure: now,
            windows_exhausted: 0,
        }
    }

    /// Restore attempts based on elapsed idle time (1 window per 24 h).
    fn maybe_restore(&mut self, now: Instant) {
        let elapsed = now.duration_since(self.last_failure);
        let restores = (elapsed.as_secs() / RESTORE_INTERVAL.as_secs()) as u32;
        if restores == 0 {
            return;
        }
        let undo = restores.min(self.windows_exhausted);
        self.windows_exhausted = self.windows_exhausted.saturating_sub(undo);
        self.lockout = if self.windows_exhausted == 0 {
            BASE_LOCKOUT
        } else {
            base_lockout_for_window(self.windows_exhausted)
        };
        self.remaining = WINDOW_BUDGET;
        if self.windows_exhausted == 0 {
            self.remaining = INITIAL_BUDGET;
        }
        self.locked_until = None;
    }
}

impl UsernameState {
    fn new(now: Instant) -> Self {
        UsernameState {
            remaining: INITIAL_BUDGET,
            lockout: BASE_LOCKOUT,
            locked_until: None,
            last_failure: now,
            windows_exhausted: 0,
            ip_attempts: AHashMap::new(),
        }
    }

    /// Restore attempts based on elapsed idle time (1 window per 24 h).
    fn maybe_restore(&mut self, now: Instant) {
        let elapsed = now.duration_since(self.last_failure);
        let restores = (elapsed.as_secs() / RESTORE_INTERVAL.as_secs()) as u32;
        if restores == 0 {
            return;
        }
        let undo = restores.min(self.windows_exhausted);
        self.windows_exhausted = self.windows_exhausted.saturating_sub(undo);
        self.lockout = if self.windows_exhausted == 0 {
            BASE_LOCKOUT
        } else {
            base_lockout_for_window(self.windows_exhausted)
        };
        self.remaining = WINDOW_BUDGET;
        if self.windows_exhausted == 0 {
            self.remaining = INITIAL_BUDGET;
        }
        self.locked_until = None;
        // Grace counters reset on restore (new window = fresh start).
        self.ip_attempts.clear();
    }
}

/// Lockout for the Nth exhausted window: 1min, 3min, 9min, 27min, … (×3 each time).
/// Capped at 24 h.
fn base_lockout_for_window(n: u32) -> Duration {
    let mut secs = BASE_LOCKOUT.as_secs();
    for _ in 1..n.min(20) {
        secs = secs.saturating_mul(3);
    }
    Duration::from_secs(secs.min(86400))
}

/// Result of a rate-limit check.
pub enum RateCheck {
    /// Allowed — proceed with login attempt.
    Allowed,
    /// Blocked — return 429 with retry-after seconds.
    Blocked { retry_after_secs: u64 },
}

impl RateLimiter {
    pub fn new() -> Self {
        RateLimiter {
            ip_shards: std::array::from_fn(|_| Mutex::new(AHashMap::new())),
            username_shards: std::array::from_fn(|_| Mutex::new(AHashMap::new())),
        }
    }

    /// Select the IP shard for a given IP via hashing.
    fn ip_shard_for(&self, ip: IpAddr) -> &Mutex<AHashMap<IpAddr, IpState>> {
        let mut hasher = ahash::AHasher::default();
        ip.hash(&mut hasher);
        let idx = (hasher.finish() as usize) % NUM_SHARDS;
        &self.ip_shards[idx]
    }

    /// Select the username shard via hashing.
    fn username_shard_for(&self, username: &str) -> &Mutex<AHashMap<String, UsernameState>> {
        let mut hasher = ahash::AHasher::default();
        username.hash(&mut hasher);
        let idx = (hasher.finish() as usize) % NUM_SHARDS;
        &self.username_shards[idx]
    }

    /// Check if an IP + username pair is allowed to attempt a login.
    /// Does NOT consume an attempt — call `record_failure` only on actual auth failure.
    #[cfg(test)]
    pub fn check(&self, ip: IpAddr, username: &str) -> RateCheck {
        let now = Instant::now();

        // --- Layer 1: Per-IP check ---
        let ip_block = {
            let mut map = self
                .ip_shard_for(ip)
                .lock()
                .unwrap_or_else(|e| e.into_inner());

            match map.get_mut(&ip) {
                Some(entry) => {
                    entry.maybe_restore(now);
                    check_state_locked(entry, now)
                }
                None => {
                    // IP not tracked yet. Check capacity — fail-closed if full.
                    if map.len() >= IP_SHARD_CAPACITY {
                        Some(CAPACITY_BLOCK_SECS)
                    } else {
                        None
                    }
                }
            }
        };

        // If per-IP is blocked, we can return early (unless username is worse).
        // But we still need to check username to return the worst.

        // --- Layer 2: Per-Username check ---
        let username_block = {
            let mut map = self
                .username_shard_for(username)
                .lock()
                .unwrap_or_else(|e| e.into_inner());

            match map.get_mut(username) {
                Some(entry) => {
                    entry.maybe_restore(now);
                    // Track whether lock was active before check.
                    let was_locked = entry.locked_until.is_some();
                    // Check if the username is in a lockout period.
                    let username_locked_secs = check_state_locked(entry, now);
                    // If lock just expired (was locked, now not), reset grace.
                    if was_locked && entry.locked_until.is_none() {
                        entry.ip_attempts.clear();
                    }
                    match username_locked_secs {
                        Some(secs) => {
                            // Username is locked. Check grace for this IP.
                            let grace_used = entry.ip_attempts.get(&ip).copied().unwrap_or(0);
                            if grace_used >= USERNAME_GRACE_PER_IP {
                                Some(secs)
                            } else {
                                None // Still has grace attempts
                            }
                        }
                        None => None, // Username not locked
                    }
                }
                None => {
                    // Username not tracked. Check capacity — fail-open (skip check).
                    // Even if at capacity, we allow (rely on IP layer).
                    None
                }
            }
        };

        // Return the most restrictive result.
        match (ip_block, username_block) {
            (Some(ip_secs), Some(un_secs)) => RateCheck::Blocked {
                retry_after_secs: ip_secs.max(un_secs),
            },
            (Some(secs), None) | (None, Some(secs)) => RateCheck::Blocked {
                retry_after_secs: secs,
            },
            (None, None) => RateCheck::Allowed,
        }
    }

    /// Atomically check rate limits AND record a failure under one lock scope
    /// per layer. Eliminates the TOCTOU gap between `check()` and `record_failure()`.
    ///
    /// On auth success the caller MUST call `record_success()` to undo the
    /// pre-recorded failure.
    pub fn check_and_record_failure(&self, ip: IpAddr, username: &str) -> RateCheck {
        let now = Instant::now();

        // --- Layer 1: Per-IP check + record ---
        let ip_block = {
            let mut map = self
                .ip_shard_for(ip)
                .lock()
                .unwrap_or_else(|e| e.into_inner());

            // Capacity check (fail-closed): unknown IP + shard full → block.
            if !map.contains_key(&ip) && map.len() >= IP_SHARD_CAPACITY {
                Some(CAPACITY_BLOCK_SECS)
            } else {
                let entry = map.entry(ip).or_insert_with(|| IpState::new(now));
                entry.maybe_restore(now);
                let blocked = check_state_locked(entry, now);
                if blocked.is_some() {
                    blocked
                } else {
                    // Allowed — optimistically record the failure now.
                    entry.last_failure = now;
                    entry.remaining = entry.remaining.saturating_sub(1);
                    if entry.remaining == 0 {
                        entry.windows_exhausted = entry.windows_exhausted.saturating_add(1);
                        entry.lockout = base_lockout_for_window(entry.windows_exhausted);
                        entry.locked_until = Some(now + entry.lockout);
                    }
                    None
                }
            }
        };

        // If IP layer blocked, return immediately — don't touch username.
        if let Some(secs) = ip_block {
            return RateCheck::Blocked {
                retry_after_secs: secs,
            };
        }

        // --- Layer 2: Per-Username check + record ---
        let username_block = {
            let mut map = self
                .username_shard_for(username)
                .lock()
                .unwrap_or_else(|e| e.into_inner());

            // Capacity check (fail-open): unknown username + shard full → skip.
            if !map.contains_key(username) && map.len() >= USERNAME_SHARD_CAPACITY {
                None
            } else {
                let entry = map
                    .entry(username.to_owned())
                    .or_insert_with(|| UsernameState::new(now));
                entry.maybe_restore(now);

                let was_locked = entry.locked_until.is_some();
                let username_locked_secs = check_state_locked(entry, now);
                if was_locked && entry.locked_until.is_none() {
                    entry.ip_attempts.clear();
                }

                match username_locked_secs {
                    Some(secs) => {
                        // Username is locked — check grace for this IP.
                        let grace_used = entry.ip_attempts.get(&ip).copied().unwrap_or(0);
                        if grace_used >= USERNAME_GRACE_PER_IP {
                            Some(secs)
                        } else {
                            // Still has grace — record failure + bump grace.
                            entry.last_failure = now;
                            entry.remaining = entry.remaining.saturating_sub(1);
                            if entry.remaining == 0 {
                                entry.windows_exhausted = entry.windows_exhausted.saturating_add(1);
                                entry.lockout = base_lockout_for_window(entry.windows_exhausted);
                                entry.locked_until = Some(now + entry.lockout);
                            }
                            if entry.ip_attempts.len() < MAX_GRACE_IPS_PER_USERNAME
                                || entry.ip_attempts.contains_key(&ip)
                            {
                                let counter = entry.ip_attempts.entry(ip).or_insert(0);
                                *counter = counter.saturating_add(1);
                            }
                            None // allowed (grace)
                        }
                    }
                    None => {
                        // Username not locked — record failure.
                        entry.last_failure = now;
                        entry.remaining = entry.remaining.saturating_sub(1);
                        if entry.remaining == 0 {
                            entry.windows_exhausted = entry.windows_exhausted.saturating_add(1);
                            entry.lockout = base_lockout_for_window(entry.windows_exhausted);
                            entry.locked_until = Some(now + entry.lockout);
                        }
                        if entry.ip_attempts.len() < MAX_GRACE_IPS_PER_USERNAME
                            || entry.ip_attempts.contains_key(&ip)
                        {
                            let counter = entry.ip_attempts.entry(ip).or_insert(0);
                            *counter = counter.saturating_add(1);
                        }
                        None
                    }
                }
            }
        };

        match username_block {
            Some(secs) => RateCheck::Blocked {
                retry_after_secs: secs,
            },
            None => RateCheck::Allowed,
        }
    }

    /// Record a failed login attempt for an IP + username pair.
    #[cfg(test)]
    pub fn record_failure(&self, ip: IpAddr, username: &str) {
        let now = Instant::now();

        // --- Per-IP failure ---
        {
            let mut map = self
                .ip_shard_for(ip)
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            // Fail-closed at capacity: don't insert new IPs when shard is full.
            if !map.contains_key(&ip) && map.len() >= IP_SHARD_CAPACITY {
                // Skip IP tracking but still do username tracking below.
            } else {
                let entry = map.entry(ip).or_insert_with(|| IpState::new(now));
                entry.last_failure = now;
                entry.remaining = entry.remaining.saturating_sub(1);
                if entry.remaining == 0 {
                    entry.windows_exhausted = entry.windows_exhausted.saturating_add(1);
                    entry.lockout = base_lockout_for_window(entry.windows_exhausted);
                    entry.locked_until = Some(now + entry.lockout);
                }
            }
        }

        // --- Per-Username failure ---
        {
            let mut map = self
                .username_shard_for(username)
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            // Fail-open at capacity: don't insert new usernames, skip tracking.
            if !map.contains_key(username) && map.len() >= USERNAME_SHARD_CAPACITY {
                return;
            }
            let entry = map
                .entry(username.to_owned())
                .or_insert_with(|| UsernameState::new(now));
            entry.last_failure = now;
            entry.remaining = entry.remaining.saturating_sub(1);
            if entry.remaining == 0 {
                entry.windows_exhausted = entry.windows_exhausted.saturating_add(1);
                entry.lockout = base_lockout_for_window(entry.windows_exhausted);
                entry.locked_until = Some(now + entry.lockout);
            }

            // Track per-(IP, username) grace counter.
            if entry.ip_attempts.len() < MAX_GRACE_IPS_PER_USERNAME
                || entry.ip_attempts.contains_key(&ip)
            {
                let counter = entry.ip_attempts.entry(ip).or_insert(0);
                *counter = counter.saturating_add(1);
            }
        }
    }

    /// Record a successful login — resets the IP's state entirely.
    /// Per-username state is NOT cleared (distributed attack may be ongoing).
    /// The IP's grace entry for this username is removed.
    pub fn record_success(&self, ip: IpAddr, username: &str) {
        // Clear per-IP state.
        {
            let mut map = self
                .ip_shard_for(ip)
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.remove(&ip);
        }

        // Remove this IP from the username's grace map (but keep username state).
        {
            let mut map = self
                .username_shard_for(username)
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = map.get_mut(username) {
                entry.ip_attempts.remove(&ip);
            }
        }
    }

    /// Periodic cleanup: remove entries that have been idle for >48 h.
    /// Call from a background thread.
    pub fn cleanup(&self) {
        let cutoff = Instant::now() - Duration::from_secs(48 * 3600);
        for shard in &self.ip_shards {
            let mut map = shard.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, v| v.last_failure > cutoff);
        }
        for shard in &self.username_shards {
            let mut map = shard.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, v| v.last_failure > cutoff);
        }
    }

    /// Total number of tracked IPs across all shards (for testing).
    #[cfg(test)]
    fn total_tracked_ips(&self) -> usize {
        self.ip_shards.iter().map(|s| s.lock().unwrap().len()).sum()
    }

    /// Total number of tracked usernames across all shards (for testing).
    #[cfg(test)]
    fn total_tracked_usernames(&self) -> usize {
        self.username_shards
            .iter()
            .map(|s| s.lock().unwrap().len())
            .sum()
    }

    /// Check if an IP is tracked in any shard (for testing).
    #[cfg(test)]
    fn contains_ip(&self, ip: IpAddr) -> bool {
        self.ip_shard_for(ip).lock().unwrap().contains_key(&ip)
    }

    /// Check if a username is tracked (for testing).
    #[cfg(test)]
    fn contains_username(&self, username: &str) -> bool {
        self.username_shard_for(username)
            .lock()
            .unwrap()
            .contains_key(username)
    }

    /// Get mutable access to an IP entry for test manipulation.
    #[cfg(test)]
    fn with_ip_entry<F, R>(&self, ip: IpAddr, f: F) -> Option<R>
    where
        F: FnOnce(&mut IpState) -> R,
    {
        let mut map = self.ip_shard_for(ip).lock().unwrap();
        map.get_mut(&ip).map(f)
    }

    /// Get mutable access to a username entry for test manipulation.
    #[cfg(test)]
    fn with_username_entry<F, R>(&self, username: &str, f: F) -> Option<R>
    where
        F: FnOnce(&mut UsernameState) -> R,
    {
        let mut map = self.username_shard_for(username).lock().unwrap();
        map.get_mut(username).map(f)
    }
}

/// Trait for shared lock/escalation state between IP and Username entries.
trait EscalationState {
    fn remaining(&self) -> u8;
    fn set_remaining(&mut self, v: u8);
    fn lockout(&self) -> Duration;
    fn locked_until(&self) -> Option<Instant>;
    fn set_locked_until(&mut self, v: Option<Instant>);
}

impl EscalationState for IpState {
    fn remaining(&self) -> u8 {
        self.remaining
    }
    fn set_remaining(&mut self, v: u8) {
        self.remaining = v;
    }
    fn lockout(&self) -> Duration {
        self.lockout
    }
    fn locked_until(&self) -> Option<Instant> {
        self.locked_until
    }
    fn set_locked_until(&mut self, v: Option<Instant>) {
        self.locked_until = v;
    }
}

impl EscalationState for UsernameState {
    fn remaining(&self) -> u8 {
        self.remaining
    }
    fn set_remaining(&mut self, v: u8) {
        self.remaining = v;
    }
    fn lockout(&self) -> Duration {
        self.lockout
    }
    fn locked_until(&self) -> Option<Instant> {
        self.locked_until
    }
    fn set_locked_until(&mut self, v: Option<Instant>) {
        self.locked_until = v;
    }
}

/// Check if a state is currently locked, handling lock expiry.
/// Returns `Some(retry_after_secs)` if blocked, `None` if allowed.
/// Mutates the entry to clear expired locks and restore budget.
fn check_state_locked(entry: &mut dyn EscalationState, now: Instant) -> Option<u64> {
    if let Some(until) = entry.locked_until() {
        if now < until {
            let secs = (until - now).as_secs() + 1;
            return Some(secs);
        }
        // Lock expired — clear it and give a fresh window budget.
        entry.set_locked_until(None);
        entry.set_remaining(WINDOW_BUDGET);
    }
    if entry.remaining() == 0 {
        // Shouldn't normally happen (lock should have been set), but be safe.
        let secs = entry.lockout().as_secs();
        entry.set_locked_until(Some(now + entry.lockout()));
        return Some(secs);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(a: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, a))
    }

    fn is_blocked(check: &RateCheck) -> bool {
        matches!(check, RateCheck::Blocked { .. })
    }

    fn retry_secs(check: &RateCheck) -> u64 {
        match check {
            RateCheck::Blocked { retry_after_secs } => *retry_after_secs,
            RateCheck::Allowed => 0,
        }
    }

    // ---------------------------------------------------------------
    // 1. Per-IP basics
    // ---------------------------------------------------------------

    #[test]
    fn first_attempts_allowed() {
        let rl = RateLimiter::new();
        // First check is always allowed (no entry yet).
        assert!(matches!(rl.check(ip(1), "user"), RateCheck::Allowed));
        // Record 4 failures — should still have 1 remaining.
        for _ in 0..4 {
            rl.record_failure(ip(1), "user");
            assert!(matches!(rl.check(ip(1), "user"), RateCheck::Allowed));
        }
    }

    #[test]
    fn locked_after_5_failures() {
        let rl = RateLimiter::new();
        for _ in 0..5 {
            assert!(matches!(rl.check(ip(1), "user"), RateCheck::Allowed));
            rl.record_failure(ip(1), "user");
        }
        let check = rl.check(ip(1), "user");
        assert!(is_blocked(&check));
        let secs = retry_secs(&check);
        assert!(secs >= 1 && secs <= 61, "expected ~60s, got {secs}");
    }

    #[test]
    fn different_ips_independent() {
        let rl = RateLimiter::new();
        // Lock ip(1) on username "a"
        for _ in 0..5 {
            rl.record_failure(ip(1), "a");
        }
        assert!(is_blocked(&rl.check(ip(1), "a")));
        // ip(2) with a different username should be fine
        assert!(matches!(rl.check(ip(2), "b"), RateCheck::Allowed));
    }

    #[test]
    fn success_resets() {
        let rl = RateLimiter::new();
        for _ in 0..5 {
            rl.record_failure(ip(1), "user");
        }
        assert!(is_blocked(&rl.check(ip(1), "user")));
        rl.record_success(ip(1), "user");
        assert!(matches!(rl.check(ip(1), "user"), RateCheck::Allowed));
    }

    #[test]
    fn lockout_triples() {
        let rl = RateLimiter::new();
        // First 5 failures → 1 min lockout.
        for _ in 0..5 {
            rl.record_failure(ip(1), "user");
        }
        // Manually expire the lock.
        rl.with_ip_entry(ip(1), |entry| {
            entry.locked_until = Some(Instant::now() - Duration::from_secs(1));
        });
        rl.with_username_entry("user", |entry| {
            entry.locked_until = Some(Instant::now() - Duration::from_secs(1));
        });
        // Now 3 more failures.
        for _ in 0..3 {
            assert!(matches!(rl.check(ip(1), "user"), RateCheck::Allowed));
            rl.record_failure(ip(1), "user");
        }
        let check = rl.check(ip(1), "user");
        assert!(is_blocked(&check));
        let secs = retry_secs(&check);
        // Second window: lockout should be 3 min (180s).
        assert!(secs >= 170 && secs <= 181, "expected ~180s, got {secs}");
    }

    #[test]
    fn base_lockout_escalation() {
        // 1min, 3min, 9min, 27min, ...
        assert_eq!(base_lockout_for_window(1), Duration::from_secs(60));
        assert_eq!(base_lockout_for_window(2), Duration::from_secs(180));
        assert_eq!(base_lockout_for_window(3), Duration::from_secs(540));
        assert_eq!(base_lockout_for_window(4), Duration::from_secs(1620));
        // Capped at 24h.
        assert_eq!(base_lockout_for_window(20), Duration::from_secs(86400));
    }

    #[test]
    fn cleanup_removes_stale() {
        let rl = RateLimiter::new();
        rl.record_failure(ip(1), "stale_user");
        // Move last_failure into the past for both IP and username.
        rl.with_ip_entry(ip(1), |entry| {
            entry.last_failure = Instant::now() - Duration::from_secs(49 * 3600);
        });
        rl.with_username_entry("stale_user", |entry| {
            entry.last_failure = Instant::now() - Duration::from_secs(49 * 3600);
        });
        rl.cleanup();
        assert!(!rl.contains_ip(ip(1)));
        assert!(!rl.contains_username("stale_user"));
    }

    #[test]
    fn capacity_limit_ip_fail_closed() {
        let rl = RateLimiter::new();
        // Fill IP shards to capacity.
        for i in 0..MAX_TRACKED_IPS {
            let a = (i >> 16) as u8;
            let b = (i >> 8) as u8;
            let c = i as u8;
            rl.record_failure(IpAddr::V4(Ipv4Addr::new(10, a, b, c)), "x");
        }
        assert!(rl.total_tracked_ips() <= MAX_TRACKED_IPS);

        // Find a new IP that maps to a full shard. With uniform distribution
        // across 16 shards and 100k entries, most shards will be at capacity.
        // Try a handful of IPs until we find one whose shard is full.
        let mut found_blocked = false;
        for i in 0u8..128 {
            let new_ip = IpAddr::V4(Ipv4Addr::new(192, 168, i, 1));
            if rl.contains_ip(new_ip) {
                continue;
            }
            let check = rl.check(new_ip, "unused_user");
            if is_blocked(&check) {
                assert_eq!(retry_secs(&check), CAPACITY_BLOCK_SECS);
                found_blocked = true;
                break;
            }
        }
        assert!(
            found_blocked,
            "expected at least one new IP to be blocked at capacity"
        );
    }

    // ---------------------------------------------------------------
    // Per-Username tests
    // ---------------------------------------------------------------

    #[test]
    fn username_lockout_after_distributed_attack() {
        let rl = RateLimiter::new();
        // 5 different IPs each fail once on "victim" → 5 total failures → username locked.
        for i in 1..=5 {
            rl.record_failure(ip(i), "victim");
        }
        // A 6th IP tries — username is locked, and this IP has 0 grace attempts
        // so far (never failed), but it's a new IP so grace_used = 0 < 3 → allowed.
        let check = rl.check(ip(6), "victim");
        // The 6th IP should be allowed (grace period).
        assert!(matches!(check, RateCheck::Allowed));
        // But the 1st IP (which contributed to the attack) has grace_used = 1
        // which is < 3, so it should also still be allowed.
        let check = rl.check(ip(1), "victim");
        assert!(matches!(check, RateCheck::Allowed));
    }

    #[test]
    fn username_grace_for_clean_ip() {
        let rl = RateLimiter::new();
        // Lock the username with 5 failures from ip(1).
        for _ in 0..5 {
            rl.record_failure(ip(1), "target");
        }
        // Username should now be locked.
        // A clean IP (ip(2)) with no history gets grace attempts.
        // First check: grace_used=0, allowed.
        assert!(matches!(rl.check(ip(2), "target"), RateCheck::Allowed));
        // Fail twice with ip(2) on "target" — grace_used becomes 1, then 2.
        rl.record_failure(ip(2), "target");
        assert!(matches!(rl.check(ip(2), "target"), RateCheck::Allowed));
        rl.record_failure(ip(2), "target");
        assert!(matches!(rl.check(ip(2), "target"), RateCheck::Allowed));
    }

    #[test]
    fn username_grace_exhausted_inherits_lockout() {
        let rl = RateLimiter::new();
        // Lock the username from ip(1).
        for _ in 0..5 {
            rl.record_failure(ip(1), "target");
        }
        // ip(2): use up 3 grace attempts.
        for _ in 0..3 {
            rl.record_failure(ip(2), "target");
        }
        // Now ip(2) has exhausted grace → should inherit username lockout.
        let check = rl.check(ip(2), "target");
        assert!(is_blocked(&check));
        let secs = retry_secs(&check);
        // The username lockout is at least the base lockout.
        assert!(secs >= 1, "expected positive retry_after, got {secs}");
    }

    #[test]
    fn username_lockout_independent_of_ip() {
        let rl = RateLimiter::new();
        // Lock only the username via distributed attack (5 different IPs).
        for i in 1..=5 {
            rl.record_failure(ip(i), "victim");
        }
        // ip(10) has no IP-level state. Username is locked.
        // ip(10) starts with grace_used=0 → allowed.
        assert!(matches!(rl.check(ip(10), "victim"), RateCheck::Allowed));
        // Use up 3 grace attempts on ip(10).
        for _ in 0..3 {
            rl.record_failure(ip(10), "victim");
        }
        // Now ip(10) should be blocked by username lockout.
        let check = rl.check(ip(10), "victim");
        assert!(is_blocked(&check));
    }

    #[test]
    fn username_success_does_not_clear_username_state() {
        let rl = RateLimiter::new();
        // Lock the username.
        for _ in 0..5 {
            rl.record_failure(ip(1), "target");
        }
        // Success on ip(1) clears IP state but not username state.
        rl.record_success(ip(1), "target");
        assert!(!rl.contains_ip(ip(1)));
        // Username should still be tracked.
        assert!(rl.contains_username("target"));
        // A new IP trying to exhaust grace should still face username lockout.
        for _ in 0..3 {
            rl.record_failure(ip(2), "target");
        }
        let check = rl.check(ip(2), "target");
        assert!(is_blocked(&check));
    }

    #[test]
    fn username_grace_resets_on_new_window() {
        let rl = RateLimiter::new();
        // Lock the username.
        for _ in 0..5 {
            rl.record_failure(ip(1), "target");
        }
        // ip(2) uses up grace.
        for _ in 0..3 {
            rl.record_failure(ip(2), "target");
        }
        assert!(is_blocked(&rl.check(ip(2), "target")));

        // Expire the username lockout to simulate window passing.
        rl.with_username_entry("target", |entry| {
            entry.locked_until = Some(Instant::now() - Duration::from_secs(1));
            // Give back budget so it's not immediately locked.
            entry.remaining = WINDOW_BUDGET;
        });

        // The check calls maybe_restore which won't fire (not 24h), but the
        // lockout is expired so username is not locked → grace doesn't matter.
        assert!(matches!(rl.check(ip(2), "target"), RateCheck::Allowed));

        // Now re-lock the username by exhausting the new 3-attempt budget.
        // We need to use different IPs to not also trigger ip(2)'s per-IP lockout.
        // Actually let's also expire ip(2)'s IP lock if any.
        rl.with_ip_entry(ip(2), |entry| {
            entry.locked_until = Some(Instant::now() - Duration::from_secs(1));
            entry.remaining = WINDOW_BUDGET;
        });

        // Exhaust username's new window budget from ip(3), ip(4), ip(5).
        for i in 3..=5 {
            rl.record_failure(ip(i), "target");
        }

        // Username is locked again. Now check that ip(2)'s grace was reset.
        // The grace counters are stored in ip_attempts. When lockout expired
        // above, we need to verify grace reset. The grace resets happen in
        // maybe_restore (after 24h) or when lockout expires + new window.
        // Since the lockout expired and `check` called maybe_restore, but
        // 24h hasn't passed. The grace reset happens explicitly when maybe_restore
        // fires. For the test, let's manually clear to simulate what would happen
        // after 24h of inactivity.
        //
        // Actually, per the spec: "When username lockout expires and new window
        // starts: grace counters reset." Let's verify by checking that the
        // entry's ip_attempts was cleared when the lockout expired in check().
        // The lockout expiry path in check() doesn't mutate — it's done in
        // maybe_restore. So let's test via maybe_restore by setting last_failure
        // far enough in the past.

        // Reset approach: move last_failure to trigger restore.
        rl.with_username_entry("target", |entry| {
            entry.last_failure = Instant::now() - Duration::from_secs(86401);
        });

        // Now check triggers maybe_restore which should clear ip_attempts.
        let check = rl.check(ip(2), "target");
        // After restore, username is not locked (restored to fresh window),
        // so result should be allowed.
        assert!(matches!(check, RateCheck::Allowed));

        // Verify grace map was actually cleared.
        let grace_empty = rl
            .with_username_entry("target", |entry| entry.ip_attempts.is_empty())
            .unwrap_or(true);
        assert!(grace_empty, "grace counters should be reset after restore");
    }

    #[test]
    fn username_capacity_fail_open() {
        let rl = RateLimiter::new();
        // Fill username shards to capacity.
        for i in 0..MAX_TRACKED_USERNAMES {
            let username = format!("user_{i}");
            rl.record_failure(ip(1), &username);
        }
        assert!(rl.total_tracked_usernames() <= MAX_TRACKED_USERNAMES);

        // A new username beyond capacity should be ALLOWED (fail-open).
        let check = rl.check(ip(2), "brand_new_user_not_tracked");
        // ip(2) might not be tracked for IP either (only ip(1) was used).
        // ip(2) is not in the IP table, and username capacity is full.
        // Per-IP: ip(2) not tracked → check capacity → ip shard might not be full
        // (only ip(1) was used for all failures). So IP layer: allowed.
        // Username layer: not tracked, at capacity → fail-open → allowed.
        assert!(matches!(check, RateCheck::Allowed));
    }

    #[test]
    fn both_ip_and_username_blocked_returns_worst() {
        let rl = RateLimiter::new();
        // Lock ip(1) with 5 failures → ~60s lockout.
        for _ in 0..5 {
            rl.record_failure(ip(1), "user_a");
        }

        // Now create a username lockout that's longer. Lock "user_b" with 5
        // failures from other IPs, then escalate it to a longer lockout.
        for i in 2..=6 {
            rl.record_failure(ip(i), "user_b");
        }
        // Expire username lockout and exhaust another window to get 3min lockout.
        rl.with_username_entry("user_b", |entry| {
            entry.locked_until = Some(Instant::now() - Duration::from_secs(1));
            entry.remaining = 0;
            entry.windows_exhausted = entry.windows_exhausted.saturating_add(1);
            entry.lockout = base_lockout_for_window(entry.windows_exhausted);
            entry.locked_until = Some(Instant::now() + entry.lockout);
            // Clear grace so ip(1) inherits immediately.
            entry.ip_attempts.insert(ip(1), USERNAME_GRACE_PER_IP);
        });

        // ip(1) is IP-blocked (~60s) and username-blocked (~180s or more).
        let check = rl.check(ip(1), "user_b");
        assert!(is_blocked(&check));
        let secs = retry_secs(&check);
        // Should return the longer of the two.
        assert!(
            secs > 61,
            "expected longer than IP-only lockout, got {secs}s"
        );
    }

    #[test]
    fn different_usernames_independent() {
        let rl = RateLimiter::new();
        // Lock username "alice" from distributed IPs.
        for i in 1..=5 {
            rl.record_failure(ip(i), "alice");
        }
        // "bob" should be unaffected. Use a clean IP.
        let check = rl.check(ip(100), "bob");
        assert!(matches!(check, RateCheck::Allowed));
    }
}
