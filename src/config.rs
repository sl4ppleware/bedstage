use ahash::AHashSet;
use serde::Deserialize;
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

use crate::auth::AuthState;

// ─── Config types ──────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub site: HashMap<String, SiteConfig>,
}

pub const MAX_REQUEST_BODY_BYTES: usize = 100 * 1024 * 1024; // 100 MB

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: String,
    #[serde(default = "default_listen_http")]
    pub listen_http: String,
    #[serde(default = "default_redirect")]
    pub redirect: bool,
    /// Replace X-Forwarded-For instead of appending (prevents client spoofing)
    #[serde(default = "default_replace_xff")]
    pub replace_xff: bool,
    /// Maximum request body size in bytes (default: 100 MB, 0 = unlimited)
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    /// Path to the users file (required if any site has auth enabled)
    #[serde(default)]
    pub users_file: Option<PathBuf>,
    /// HMAC secret for signing session cookies (required if any site has auth enabled)
    #[serde(default)]
    pub auth_secret: Option<String>,
    /// Access log file path (omit for stdout only)
    #[serde(default)]
    pub access_log: Option<PathBuf>,
    /// Access log format: "combined" (default) or "json"
    #[serde(default = "default_log_format")]
    pub log_format: String,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct SiteConfig {
    /// Upstream address(es). Single string or array of strings.
    #[serde(deserialize_with = "deserialize_upstream")]
    pub upstream: Vec<String>,
    /// Load balance strategy: "round-robin" (default) or "random"
    #[serde(default = "default_balance")]
    pub balance: String,
    /// TLS to the upstream backend (not the listener)
    #[serde(default)]
    pub upstream_tls: bool,
    /// SNI hostname for upstream TLS
    #[serde(default)]
    pub upstream_sni: Option<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub headers: HeadersConfig,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_read_timeout_ms")]
    pub read_timeout_ms: u64,
    #[serde(default = "default_write_timeout_ms")]
    pub write_timeout_ms: u64,
    /// Authentication configuration for this site
    #[serde(default)]
    pub auth: Option<AuthConfig>,
    /// Path-based locations within this site
    #[serde(default)]
    pub location: Vec<LocationConfig>,
    /// Static file serving configuration
    #[serde(default)]
    pub static_files: Option<StaticFilesConfig>,
    /// Canary routing configuration
    #[serde(default)]
    pub canary: Option<CanaryConfig>,
    /// Response compression configuration
    #[serde(default)]
    pub compress: Option<CompressConfig>,
    /// HTTP response cache configuration
    #[serde(default)]
    pub cache: Option<CacheConfig>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct StaticFilesConfig {
    /// Root directory for static files (must be absolute)
    pub root: PathBuf,
    /// Cache-Control for immutable assets (matched by extensions). Default: 1 year + immutable
    #[serde(default = "default_immutable_cache")]
    pub immutable_cache: String,
    /// Cache-Control for mutable content (html etc). Default: no-cache
    #[serde(default = "default_mutable_cache")]
    pub mutable_cache: String,
    /// Cache-Control fallback for everything else. Default: public, max-age=3600
    #[serde(default = "default_default_cache")]
    pub default_cache: String,
    /// Extensions treated as immutable (e.g. ["js", "css", "woff2"])
    #[serde(default = "default_immutable_extensions")]
    pub immutable_extensions: Vec<String>,
    /// Extensions treated as mutable (e.g. ["html", "htm"])
    #[serde(default = "default_mutable_extensions")]
    pub mutable_extensions: Vec<String>,
    /// Try pre-compressed .br/.gz variants. Default: true
    #[serde(default = "default_precompressed")]
    pub precompressed: bool,
}

fn default_immutable_cache() -> String {
    "public, max-age=31536000, immutable".into()
}
fn default_mutable_cache() -> String {
    "no-cache".into()
}
fn default_default_cache() -> String {
    "public, max-age=3600".into()
}
fn default_immutable_extensions() -> Vec<String> {
    [
        "js", "mjs", "css", "woff", "woff2", "ttf", "otf", "eot", "png", "jpg", "jpeg", "gif",
        "webp", "avif", "svg", "ico", "wasm",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}
fn default_mutable_extensions() -> Vec<String> {
    ["html", "htm", "xml", "json", "txt", "md"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}
fn default_precompressed() -> bool {
    true
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct CanaryConfig {
    /// Upstream address for canary traffic
    pub upstream: String,
    /// Percentage of traffic to send to canary (1-99)
    #[serde(default = "default_canary_weight")]
    pub weight: u8,
    /// Optional response header to tag canary responses
    #[serde(default)]
    pub header: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct CompressConfig {
    #[serde(default = "default_compress_min_size")]
    pub min_size: usize,
    #[serde(default = "default_compress_level")]
    pub level: u32,
    #[serde(default = "default_compress_types")]
    pub types: Vec<String>,
}

fn default_compress_min_size() -> usize {
    256
}
fn default_compress_level() -> u32 {
    4
}
pub fn default_compress_types() -> Vec<String> {
    [
        "text/html",
        "text/css",
        "text/plain",
        "text/xml",
        "text/javascript",
        "application/javascript",
        "application/json",
        "application/xml",
        "application/xhtml+xml",
        "application/wasm",
        "image/svg+xml",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct CacheConfig {
    /// Maximum cache size in bytes. Accepts numbers or strings like "64m", "1g".
    #[serde(
        default = "default_cache_max_bytes",
        deserialize_with = "deserialize_size"
    )]
    pub max_bytes: usize,
    /// Default TTL in seconds when upstream sends no Cache-Control.
    #[serde(default = "default_cache_ttl")]
    pub default_ttl: u64,
    /// Path prefixes to bypass caching (e.g. ["/api/", "/admin/"]).
    #[serde(default)]
    pub bypass: Vec<String>,
}

fn default_cache_max_bytes() -> usize {
    64 * 1024 * 1024
} // 64 MB
fn default_cache_ttl() -> u64 {
    300
}

/// Deserialize a size value: integer or string like "64m", "1g", "512k".
fn deserialize_size<'de, D: serde::Deserializer<'de>>(d: D) -> Result<usize, D::Error> {
    use serde::de;

    struct SizeVisitor;

    impl<'de> de::Visitor<'de> for SizeVisitor {
        type Value = usize;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a size in bytes (number) or string like '64m', '1g'")
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<usize, E> {
            Ok(v as usize)
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<usize, E> {
            if v < 0 {
                return Err(E::custom("size must be non-negative"));
            }
            Ok(v as usize)
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<usize, E> {
            parse_size(v).map_err(E::custom)
        }
    }

    d.deserialize_any(SizeVisitor)
}

/// Parse a human-readable size string: "64m", "1g", "512k", or plain number.
fn parse_size(s: &str) -> Result<usize, String> {
    let s = s.trim();
    if let Ok(n) = s.parse::<usize>() {
        return Ok(n);
    }
    let lower = s.to_ascii_lowercase();
    let (num_str, mult) =
        if let Some(n) = lower.strip_suffix("gb").or_else(|| lower.strip_suffix('g')) {
            (n, 1024 * 1024 * 1024)
        } else if let Some(n) = lower.strip_suffix("mb").or_else(|| lower.strip_suffix('m')) {
            (n, 1024 * 1024)
        } else if let Some(n) = lower.strip_suffix("kb").or_else(|| lower.strip_suffix('k')) {
            (n, 1024)
        } else {
            return Err(format!("invalid size: '{s}'"));
        };
    let n: usize = num_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid size: '{s}'"))?;
    Ok(n * mult)
}

/// Deserialize upstream as either a single string or array of strings.
fn deserialize_upstream<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de;

    struct UpstreamVisitor;

    impl<'de> de::Visitor<'de> for UpstreamVisitor {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a string or array of strings")
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Vec<String>, E> {
            Ok(vec![v.to_string()])
        }

        fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<String>, A::Error> {
            let mut v = Vec::new();
            while let Some(s) = seq.next_element::<String>()? {
                v.push(s);
            }
            Ok(v)
        }
    }

    deserializer.deserialize_any(UpstreamVisitor)
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct LocationConfig {
    /// Path prefix to match (must start with /)
    pub path: String,
    /// Upstream address for this location
    pub upstream: String,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_read_timeout_ms")]
    pub read_timeout_ms: u64,
    #[serde(default = "default_write_timeout_ms")]
    pub write_timeout_ms: u64,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct HeadersConfig {
    #[serde(default = "default_hsts")]
    pub hsts: bool,
    #[serde(default = "default_nosniff")]
    pub nosniff: bool,
    #[serde(default = "default_frame_options")]
    pub frame_options: String,
    #[serde(default = "default_referrer_policy")]
    pub referrer_policy: String,
}

impl Default for HeadersConfig {
    fn default() -> Self {
        Self {
            hsts: true,
            nosniff: true,
            frame_options: default_frame_options(),
            referrer_policy: default_referrer_policy(),
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_users: Vec<String>,
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    #[serde(default = "default_session_ttl_seconds")]
    pub session_ttl_seconds: u64,
}

// ─── Serde defaults (named per-field for clarity) ──────────────

fn default_listen_http() -> String {
    "0.0.0.0:80".into()
}
fn default_log_format() -> String {
    "combined".into()
}
fn default_balance() -> String {
    "round-robin".into()
}
fn default_canary_weight() -> u8 {
    10
}
fn default_max_body_bytes() -> usize {
    MAX_REQUEST_BODY_BYTES
}
fn default_redirect() -> bool {
    true
}
fn default_replace_xff() -> bool {
    true
}
fn default_hsts() -> bool {
    true
}
fn default_nosniff() -> bool {
    true
}
fn default_frame_options() -> String {
    "SAMEORIGIN".into()
}
fn default_referrer_policy() -> String {
    "strict-origin-when-cross-origin".into()
}
pub fn default_session_ttl_seconds() -> u64 {
    3600
}
/// Resolve a secret value. If it starts with `$ENV:`, read from environment.
pub fn resolve_secret(raw: &str) -> Result<String, String> {
    if let Some(var_name) = raw.strip_prefix("$ENV:") {
        std::env::var(var_name).map_err(|_| {
            format!(
                "auth_secret references $ENV:{var_name} but the environment variable is not set"
            )
        })
    } else {
        Ok(raw.to_string())
    }
}

pub fn default_connect_timeout_ms() -> u64 {
    5_000
}
pub fn default_read_timeout_ms() -> u64 {
    60_000
}
pub fn default_write_timeout_ms() -> u64 {
    60_000
}

// ─── Validation ────────────────────────────────────────────────

pub const FALLBACK_KEYS: &[&str] = &["default", "*", "_"];
pub const MAX_HOST_LEN: usize = 253;

const VALID_FRAME_OPTIONS: &[&str] = &["", "DENY", "SAMEORIGIN"];
const VALID_REFERRER_POLICIES: &[&str] = &[
    "",
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
];
const MIN_TIMEOUT_MS: u64 = 100;
const MAX_TIMEOUT_MS: u64 = 600_000;
const MIN_SESSION_TTL: u64 = 60;
const MAX_SESSION_TTL: u64 = 86400;

/// Collected validation errors. Validates the entire config at once
/// so users can fix all problems in one pass.
#[derive(Debug)]
pub struct ValidationErrors(Vec<String>);

impl fmt::Display for ValidationErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, e) in self.0.iter().enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            write!(f, "  - {e}")?;
        }
        Ok(())
    }
}

pub fn validate_config(
    config: &Config,
    auth_state: Option<&AuthState>,
) -> Result<(), ValidationErrors> {
    let mut errs = Vec::new();

    // Validate log format
    if !matches!(config.server.log_format.as_str(), "combined" | "json") {
        errs.push(format!(
            "invalid log_format '{}' — must be 'combined' or 'json'",
            config.server.log_format
        ));
    }

    // Validate access_log parent directory
    if let Some(ref path) = config.server.access_log {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                errs.push(format!(
                    "access_log parent directory '{}' does not exist",
                    parent.display()
                ));
            }
        }
    }

    // Validate listen addresses
    if config.server.listen.parse::<SocketAddr>().is_err() {
        errs.push(format!("invalid server.listen '{}'", config.server.listen));
    }

    if config.tls.is_some()
        && config.server.redirect
        && config.server.listen_http.parse::<SocketAddr>().is_err()
    {
        errs.push(format!(
            "invalid server.listen_http '{}'",
            config.server.listen_http
        ));
    }

    // Reject multiple fallback keys (e.g. both "default" and "*")
    let fallback_names: Vec<&String> = config
        .site
        .keys()
        .filter(|k| FALLBACK_KEYS.contains(&k.as_str()))
        .collect();
    if fallback_names.len() > 1 {
        let mut names: Vec<&str> = fallback_names.iter().map(|s| s.as_str()).collect();
        names.sort();
        errs.push(format!(
            "multiple fallback sites defined: {names:?} -- use only one of {FALLBACK_KEYS:?}"
        ));
    }

    // Check if any site has auth enabled
    let any_auth = config
        .site
        .values()
        .any(|s| s.auth.as_ref().is_some_and(|a| a.enabled));

    if any_auth {
        if config.server.users_file.is_none() {
            errs.push("server.users_file is required when any site has auth enabled".to_string());
        }
        match &config.server.auth_secret {
            None => errs
                .push("server.auth_secret is required when any site has auth enabled".to_string()),
            Some(s) => match resolve_secret(s) {
                Ok(resolved) if resolved.len() < 32 => errs.push(
                    "server.auth_secret must be at least 32 characters (after env resolution)"
                        .to_string(),
                ),
                Err(e) => errs.push(e),
                _ => {}
            },
        }
    }

    // Track all domain keys for duplicate detection
    let mut seen_domains: AHashSet<String> = AHashSet::new();

    for (name, site) in &config.site {
        // Upstream addresses
        let has_static = site.static_files.is_some();
        if site.upstream.is_empty() && !has_static {
            errs.push(format!(
                "site '{name}': upstream or static_files is required"
            ));
        }
        for addr in &site.upstream {
            if addr.parse::<SocketAddr>().is_err() {
                errs.push(format!("site '{name}': invalid upstream '{addr}'"));
            }
        }

        // Balance strategy
        if !matches!(site.balance.as_str(), "round-robin" | "random") {
            errs.push(format!(
                "site '{name}': invalid balance '{}' — must be 'round-robin' or 'random'",
                site.balance
            ));
        }

        // Static files
        if let Some(ref sf) = site.static_files {
            if !sf.root.is_absolute() {
                errs.push(format!(
                    "site '{name}': static_files.root must be an absolute path"
                ));
            } else if !sf.root.exists() {
                errs.push(format!(
                    "site '{name}': static_files.root '{}' does not exist",
                    sf.root.display()
                ));
            }
        }

        // Locations
        {
            let mut seen_paths: AHashSet<String> = AHashSet::new();
            for loc in &site.location {
                if !loc.path.starts_with('/') {
                    errs.push(format!(
                        "site '{name}': location path '{}' must start with /",
                        loc.path
                    ));
                }
                if !seen_paths.insert(loc.path.clone()) {
                    errs.push(format!(
                        "site '{name}': duplicate location path '{}'",
                        loc.path
                    ));
                }
                if loc.upstream.parse::<SocketAddr>().is_err() {
                    errs.push(format!(
                        "site '{name}': location '{}': invalid upstream '{}'",
                        loc.path, loc.upstream
                    ));
                }
                validate_timeout(
                    &mut errs,
                    name,
                    "location connect_timeout_ms",
                    loc.connect_timeout_ms,
                );
                validate_timeout(
                    &mut errs,
                    name,
                    "location read_timeout_ms",
                    loc.read_timeout_ms,
                );
                validate_timeout(
                    &mut errs,
                    name,
                    "location write_timeout_ms",
                    loc.write_timeout_ms,
                );
            }
        }

        // Compress validation
        if let Some(ref comp) = site.compress {
            if comp.level > 11 {
                errs.push(format!(
                    "site '{name}': compress.level must be 0-11, got {}",
                    comp.level
                ));
            }
            if comp.types.is_empty() {
                errs.push(format!("site '{name}': compress.types must not be empty"));
            }
        }

        // Cache validation
        if let Some(ref cache) = site.cache {
            if cache.max_bytes == 0 {
                errs.push(format!("site '{name}': cache.max_bytes must be > 0"));
            }
            if cache.default_ttl == 0 {
                errs.push(format!("site '{name}': cache.default_ttl must be > 0"));
            }
            for bp in &cache.bypass {
                if !bp.starts_with('/') {
                    errs.push(format!(
                        "site '{name}': cache.bypass path '{bp}' must start with /"
                    ));
                }
            }
        }

        // Canary
        if let Some(ref canary) = site.canary {
            if canary.upstream.parse::<SocketAddr>().is_err() {
                errs.push(format!(
                    "site '{name}': canary upstream '{}' is not a valid address",
                    canary.upstream
                ));
            }
            if canary.weight == 0 || canary.weight >= 100 {
                errs.push(format!(
                    "site '{name}': canary weight must be 1-99, got {}",
                    canary.weight
                ));
            }
        }

        // Timeouts
        validate_timeout(
            &mut errs,
            name,
            "connect_timeout_ms",
            site.connect_timeout_ms,
        );
        validate_timeout(&mut errs, name, "read_timeout_ms", site.read_timeout_ms);
        validate_timeout(&mut errs, name, "write_timeout_ms", site.write_timeout_ms);

        // Header values
        if !VALID_FRAME_OPTIONS.contains(&site.headers.frame_options.as_str()) {
            errs.push(format!(
                "site '{name}': invalid frame_options '{}' — must be one of {VALID_FRAME_OPTIONS:?}",
                site.headers.frame_options
            ));
        }
        if !VALID_REFERRER_POLICIES.contains(&site.headers.referrer_policy.as_str()) {
            errs.push(format!(
                "site '{name}': invalid referrer_policy '{}' — must be one of {VALID_REFERRER_POLICIES:?}",
                site.headers.referrer_policy
            ));
        }

        // SNI hostname validation (R4)
        if let Some(ref sni) = site.upstream_sni {
            if sni.is_empty() {
                errs.push(format!(
                    "site '{name}': upstream_sni is empty (omit the field instead)"
                ));
            } else if sni.len() > MAX_HOST_LEN {
                errs.push(format!(
                    "site '{name}': upstream_sni '{sni}' exceeds max length ({MAX_HOST_LEN})"
                ));
            } else if sni.bytes().any(|b| b < 0x20 || b == 0x7f || b == b' ') {
                errs.push(format!(
                    "site '{name}': upstream_sni '{sni}' contains invalid characters"
                ));
            } else if sni.contains('/') || sni.contains('\\') {
                errs.push(format!(
                    "site '{name}': upstream_sni '{sni}' is not a valid hostname"
                ));
            }
        }

        // Auth validation
        if let Some(ref auth) = site.auth {
            if auth.enabled {
                // Session TTL range
                if !(MIN_SESSION_TTL..=MAX_SESSION_TTL).contains(&auth.session_ttl_seconds) {
                    errs.push(format!(
                        "site '{name}': session_ttl_seconds = {} out of range [{MIN_SESSION_TTL}, {MAX_SESSION_TTL}]",
                        auth.session_ttl_seconds
                    ));
                }

                // Validate against loaded users if auth_state is available
                if let Some(state) = auth_state {
                    for user in &auth.allowed_users {
                        if !state.user_exists(user) {
                            errs.push(format!(
                                "site '{name}': allowed_users references unknown user '{user}'"
                            ));
                        }
                    }
                    for group in &auth.allowed_groups {
                        if !state.group_exists(group) {
                            errs.push(format!(
                                "site '{name}': allowed_groups references unknown group '{group}'"
                            ));
                        }
                    }
                }
            }
        }

        // Duplicate domain detection
        if !FALLBACK_KEYS.contains(&name.as_str()) {
            let key = name.to_lowercase();
            if !seen_domains.insert(key.clone()) {
                errs.push(format!("duplicate domain '{key}' (from site '{name}')"));
            }
        }

        // Alias validation
        for alias in &site.aliases {
            if alias.is_empty() {
                errs.push(format!("site '{name}': empty alias"));
                continue;
            }
            if alias.len() > MAX_HOST_LEN {
                errs.push(format!(
                    "site '{name}': alias '{alias}' exceeds max host length ({MAX_HOST_LEN})"
                ));
            }
            if alias.bytes().any(|b| b < 0x20 || b == 0x7f) {
                errs.push(format!(
                    "site '{name}': alias '{alias}' contains control characters"
                ));
            }
            let alias_key = alias.to_lowercase();
            if !seen_domains.insert(alias_key.clone()) {
                errs.push(format!(
                    "duplicate domain '{alias_key}' (alias in site '{name}')"
                ));
            }
        }
    }

    if errs.is_empty() {
        Ok(())
    } else {
        Err(ValidationErrors(errs))
    }
}

/// Validate the users file: all group members must reference defined users.
pub fn validate_users_file(users_file: &crate::auth::UsersFile) -> Result<(), ValidationErrors> {
    let mut errs = Vec::new();
    let user_names: AHashSet<&str> = users_file.user.keys().map(|s| s.as_str()).collect();
    for (group_name, group) in &users_file.group {
        for member in &group.members {
            if !user_names.contains(member.as_str()) {
                errs.push(format!(
                    "group '{group_name}': member '{member}' is not a defined user"
                ));
            }
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(ValidationErrors(errs))
    }
}

fn validate_timeout(errs: &mut Vec<String>, site: &str, field: &str, val: u64) {
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&val) {
        errs.push(format!(
            "site '{site}': {field} = {val} out of range [{MIN_TIMEOUT_MS}, {MAX_TIMEOUT_MS}]"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_config(toml_str: &str) -> Result<Config, toml::de::Error> {
        toml::from_str(toml_str)
    }

    // ── deny_unknown_fields ────────────────────────────────────

    #[test]
    fn rejects_unknown_server_field() {
        let r = parse_config(
            r#"
            [server]
            listen = "0.0.0.0:443"
            bogus = true
        "#,
        );
        assert!(r.is_err());
        assert!(r.unwrap_err().to_string().contains("unknown field"));
    }

    #[test]
    fn rejects_unknown_site_field() {
        let r = parse_config(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            upsream = "typo"
        "#,
        );
        assert!(r.is_err());
    }

    #[test]
    fn rejects_unknown_headers_field() {
        let r = parse_config(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            [site."x.com".headers]
            x_frame_options = "DENY"
        "#,
        );
        assert!(r.is_err());
    }

    #[test]
    fn rejects_unknown_tls_field() {
        let r = parse_config(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [tls]
            cert = "/a"
            key = "/b"
            chain = "/c"
        "#,
        );
        assert!(r.is_err());
    }

    // ── validate_config (now collects all errors) ──────────────

    #[test]
    fn validates_listen_addr() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "oops"
            [site."x.com"]
            upstream = "127.0.0.1:80"
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("invalid server.listen"));
    }

    #[test]
    fn validates_listen_http_addr() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            listen_http = "not-an-addr"
            [tls]
            cert = "/a"
            key = "/b"
            [site."x.com"]
            upstream = "127.0.0.1:80"
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("invalid server.listen_http"));
    }

    #[test]
    fn validates_upstream_addr() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "not-valid"
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("invalid upstream"));
    }

    #[test]
    fn validates_zero_timeout() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            connect_timeout_ms = 0
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("connect_timeout_ms"));
    }

    #[test]
    fn validates_huge_timeout() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            read_timeout_ms = 9999999
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("read_timeout_ms"));
    }

    #[test]
    fn validates_frame_options() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            [site."x.com".headers]
            frame_options = "GARBAGE"
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("invalid frame_options"));
    }

    #[test]
    fn validates_referrer_policy() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            [site."x.com".headers]
            referrer_policy = "yolo"
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("invalid referrer_policy"));
    }

    #[test]
    fn accepts_valid_config() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            redirect = false
            [site."x.com"]
            upstream = "127.0.0.1:80"
            upstream_tls = true
            aliases = ["www.x.com"]
            connect_timeout_ms = 3000
            read_timeout_ms = 30000
            write_timeout_ms = 30000
            [site."x.com".headers]
            hsts = false
            nosniff = true
            frame_options = "DENY"
            referrer_policy = "no-referrer"
        "#,
        )
        .unwrap();
        validate_config(&config, None).unwrap();
    }

    #[test]
    fn redirect_defaults_true() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
        "#,
        )
        .unwrap();
        assert!(config.server.redirect);
    }

    #[test]
    fn redirect_opt_out() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            redirect = false
            [site."x.com"]
            upstream = "127.0.0.1:80"
        "#,
        )
        .unwrap();
        assert!(!config.server.redirect);
    }

    #[test]
    fn replace_xff_defaults_true() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
        "#,
        )
        .unwrap();
        assert!(config.server.replace_xff);
    }

    #[test]
    fn replace_xff_opt_out() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            replace_xff = false
            [site."x.com"]
            upstream = "127.0.0.1:80"
        "#,
        )
        .unwrap();
        assert!(!config.server.replace_xff);
    }

    #[test]
    fn max_body_bytes_default() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
        "#,
        )
        .unwrap();
        assert_eq!(config.server.max_body_bytes, MAX_REQUEST_BODY_BYTES);
    }

    #[test]
    fn max_body_bytes_custom() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            max_body_bytes = 0
            [site."x.com"]
            upstream = "127.0.0.1:80"
        "#,
        )
        .unwrap();
        assert_eq!(config.server.max_body_bytes, 0);
    }

    #[test]
    fn upstream_sni_parsed() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:443"
            upstream_tls = true
            upstream_sni = "backend.internal"
        "#,
        )
        .unwrap();
        let site = config.site.get("x.com").unwrap();
        assert_eq!(site.upstream_sni.as_deref(), Some("backend.internal"));
    }

    #[test]
    fn upstream_sni_defaults_none() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
        "#,
        )
        .unwrap();
        let site = config.site.get("x.com").unwrap();
        assert!(site.upstream_sni.is_none());
    }

    // ── duplicate domain rejection ─────────────────────────────

    #[test]
    fn rejects_duplicate_alias_across_sites() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."a.com"]
            upstream = "127.0.0.1:80"
            aliases = ["shared.com"]
            [site."b.com"]
            upstream = "127.0.0.1:81"
            aliases = ["shared.com"]
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("duplicate domain"));
    }

    #[test]
    fn rejects_alias_duplicating_site_name() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."a.com"]
            upstream = "127.0.0.1:80"
            [site."b.com"]
            upstream = "127.0.0.1:81"
            aliases = ["a.com"]
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("duplicate domain"));
    }

    // ── alias validation ───────────────────────────────────────

    #[test]
    fn rejects_empty_alias() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."a.com"]
            upstream = "127.0.0.1:80"
            aliases = [""]
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("empty alias"));
    }

    #[test]
    fn rejects_alias_with_control_chars() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."a.com"]
            upstream = "127.0.0.1:80"
        "#,
        )
        .unwrap();
        let mut config = config;
        config.site.get_mut("a.com").unwrap().aliases = vec!["evil\x01host".to_string()];
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("control characters"));
    }

    #[test]
    fn rejects_alias_too_long() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."a.com"]
            upstream = "127.0.0.1:80"
        "#,
        )
        .unwrap();
        let mut config = config;
        config.site.get_mut("a.com").unwrap().aliases = vec!["a".repeat(254)];
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("exceeds max host length"));
    }

    // ── SNI validation (R4) ────────────────────────────────────

    #[test]
    fn rejects_empty_sni() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:443"
            upstream_sni = ""
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("upstream_sni is empty"));
    }

    #[test]
    fn rejects_sni_with_spaces() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:443"
            upstream_sni = "bad host"
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("invalid characters"));
    }

    #[test]
    fn rejects_sni_with_slashes() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:443"
            upstream_sni = "bad/host"
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("not a valid hostname"));
    }

    // ── collects multiple errors at once (C5) ──────────────────

    #[test]
    fn collects_multiple_errors() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "not-valid"
            [site."x.com"]
            upstream = "also-not-valid"
            connect_timeout_ms = 0
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("invalid server.listen"));
        assert!(msg.contains("invalid upstream"));
        assert!(msg.contains("connect_timeout_ms"));
    }

    // ── multiple fallback rejection ────────────────────────────

    #[test]
    fn rejects_multiple_fallback_keys() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."default"]
            upstream = "127.0.0.1:8000"
            [site."*"]
            upstream = "127.0.0.1:9000"
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("multiple fallback sites"));
    }

    #[test]
    fn accepts_single_fallback_key() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."default"]
            upstream = "127.0.0.1:8000"
            [site."example.com"]
            upstream = "127.0.0.1:9000"
        "#,
        )
        .unwrap();
        validate_config(&config, None).unwrap();
    }

    #[test]
    fn rejects_short_auth_secret() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            users_file = "/tmp/users.toml"
            auth_secret = "short"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            [site."x.com".auth]
            enabled = true
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("at least 32 characters"));
    }

    #[test]
    fn accepts_long_auth_secret() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            users_file = "/tmp/users.toml"
            auth_secret = "abcdefghijklmnopqrstuvwxyz012345"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            [site."x.com".auth]
            enabled = true
        "#,
        )
        .unwrap();
        // Should not error on auth_secret length (may error on missing users_file etc)
        let result = validate_config(&config, None);
        if let Err(e) = &result {
            assert!(!e.to_string().contains("auth_secret"));
        }
    }

    // ── resolve_secret ─────────────────────────────────────────

    #[test]
    fn resolve_secret_plain_value() {
        let result = resolve_secret("my-plain-secret");
        assert_eq!(result.unwrap(), "my-plain-secret");
    }

    #[test]
    fn resolve_secret_env_var() {
        std::env::set_var("BEDSTAGE_TEST_SECRET_42", "env-secret-value");
        let result = resolve_secret("$ENV:BEDSTAGE_TEST_SECRET_42");
        assert_eq!(result.unwrap(), "env-secret-value");
        std::env::remove_var("BEDSTAGE_TEST_SECRET_42");
    }

    #[test]
    fn resolve_secret_env_var_missing() {
        let result = resolve_secret("$ENV:BEDSTAGE_NONEXISTENT_VAR_XYZ");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("not set"));
    }

    #[test]
    fn resolve_secret_env_prefix_only() {
        // "$ENV:" with empty var name
        let result = resolve_secret("$ENV:");
        assert!(result.is_err());
    }

    #[test]
    fn resolve_secret_not_env_prefix() {
        // Strings that start with $ but not $ENV: are literal
        let result = resolve_secret("$NOT_ENV:foo");
        assert_eq!(result.unwrap(), "$NOT_ENV:foo");
    }

    // ── upstream array deserialization ──────────────────────────

    #[test]
    fn upstream_as_string() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
        "#,
        )
        .unwrap();
        assert_eq!(config.site["x.com"].upstream, vec!["127.0.0.1:80"]);
    }

    #[test]
    fn upstream_as_array() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = ["127.0.0.1:80", "127.0.0.1:81"]
        "#,
        )
        .unwrap();
        assert_eq!(config.site["x.com"].upstream.len(), 2);
    }

    // ── location validation ────────────────────────────────────

    #[test]
    fn rejects_location_path_without_slash() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            [[site."x.com".location]]
            path = "no-slash"
            upstream = "127.0.0.1:9001"
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("must start with /"));
    }

    #[test]
    fn rejects_duplicate_location_paths() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            [[site."x.com".location]]
            path = "/api"
            upstream = "127.0.0.1:9001"
            [[site."x.com".location]]
            path = "/api"
            upstream = "127.0.0.1:9002"
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("duplicate location"));
    }

    // ── canary validation ──────────────────────────────────────

    #[test]
    fn rejects_canary_weight_zero() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            [site."x.com".canary]
            upstream = "127.0.0.1:9999"
            weight = 0
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("canary weight"));
    }

    #[test]
    fn rejects_canary_weight_100() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            [site."x.com".canary]
            upstream = "127.0.0.1:9999"
            weight = 100
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("canary weight"));
    }

    // ── Compress config validation ─────────────────────────────

    #[test]
    fn rejects_compress_level_too_high() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            [site."x.com".compress]
            level = 12
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("compress.level"));
    }

    #[test]
    fn rejects_compress_empty_types() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            [site."x.com".compress]
            types = []
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("compress.types"));
    }

    #[test]
    fn accepts_valid_compress_config() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            [site."x.com".compress]
            level = 6
            min_size = 512
        "#,
        )
        .unwrap();
        assert!(validate_config(&config, None).is_ok());
    }

    // ── Cache config validation ────────────────────────────────

    #[test]
    fn rejects_cache_max_bytes_zero() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            [site."x.com".cache]
            max_bytes = 0
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("cache.max_bytes"));
    }

    #[test]
    fn rejects_cache_default_ttl_zero() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            [site."x.com".cache]
            default_ttl = 0
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("cache.default_ttl"));
    }

    #[test]
    fn rejects_cache_bypass_without_slash() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            [site."x.com".cache]
            bypass = ["api/"]
        "#,
        )
        .unwrap();
        let err = validate_config(&config, None).unwrap_err();
        assert!(err.to_string().contains("cache.bypass"));
    }

    #[test]
    fn accepts_valid_cache_config() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            [site."x.com".cache]
            max_bytes = 67108864
            default_ttl = 600
            bypass = ["/api/", "/admin/"]
        "#,
        )
        .unwrap();
        assert!(validate_config(&config, None).is_ok());
    }

    #[test]
    fn cache_max_bytes_human_readable() {
        let config: Config = toml::from_str(
            r#"
            [server]
            listen = "0.0.0.0:443"
            [site."x.com"]
            upstream = "127.0.0.1:80"
            [site."x.com".cache]
            max_bytes = "64m"
        "#,
        )
        .unwrap();
        assert!(validate_config(&config, None).is_ok());
        assert_eq!(
            config.site["x.com"].cache.as_ref().unwrap().max_bytes,
            64 * 1024 * 1024
        );
    }
}
