use ahash::{AHashMap, AHashSet};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use pingora_http::{Method, ResponseHeader};
use pingora_proxy::Session;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{debug, warn};

use crate::config::AuthConfig;
use crate::helpers::{hex_decode, hex_encode, percent_decode_form};

type HmacSha256 = Hmac<Sha256>;

// ─── Users file types ───────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct UsersFile {
    #[serde(default)]
    pub user: HashMap<String, UserEntry>,
    #[serde(default)]
    pub group: HashMap<String, GroupEntry>,
}

impl UsersFile {
    pub fn empty() -> Self {
        UsersFile {
            user: HashMap::new(),
            group: HashMap::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct UserEntry {
    pub password_hash: String,
}

#[derive(Debug, Deserialize)]
pub struct GroupEntry {
    pub members: Vec<String>,
}

// ─── Loaded auth state (immutable after startup) ────────────

#[derive(Debug)]
pub struct AuthState {
    /// username → bcrypt hash
    users: AHashMap<String, String>,
    /// group name → set of member usernames
    groups: AHashMap<String, AHashSet<String>>,
    /// HMAC signing key
    secret: Vec<u8>,
}

impl AuthState {
    /// Build from a parsed users file and the HMAC secret.
    pub fn new(users_file: &UsersFile, secret: &str) -> Self {
        let mut users = AHashMap::new();
        for (name, entry) in &users_file.user {
            users.insert(name.clone(), entry.password_hash.clone());
        }

        let mut groups = AHashMap::new();
        for (name, entry) in &users_file.group {
            let members: AHashSet<String> = entry.members.iter().cloned().collect();
            groups.insert(name.clone(), members);
        }

        AuthState {
            users,
            groups,
            secret: secret.as_bytes().to_vec(),
        }
    }

    /// Verify a username/password against the stored bcrypt hash.
    pub async fn verify_password(&self, username: &str, password: &str) -> bool {
        let password = password.to_string();
        match self.users.get(username) {
            Some(hash) => {
                let hash = hash.clone();
                tokio::task::spawn_blocking(move || {
                    bcrypt::verify(password, &hash).unwrap_or(false)
                })
                .await
                .unwrap_or(false)
            }
            None => {
                // Do a real bcrypt verify against a valid dummy hash so the
                // timing is indistinguishable from a real user lookup.
                tokio::task::spawn_blocking(move || {
                    let _ = bcrypt::verify(
                        password,
                        "$2b$12$WApznUPhDubN0oeveSXHp.Rf5BO9MBUMitjDMIoMBNUFKR3bsG0Oi",
                    );
                })
                .await
                .ok();
                false
            }
        }
    }

    /// Check if a user is authorized for a site with the given auth config.
    pub fn is_authorized(&self, username: &str, auth: &AuthConfig) -> bool {
        // Must be a known user
        if !self.users.contains_key(username) {
            return false;
        }
        // If no allowed_users and no allowed_groups, any authenticated user is allowed
        if auth.allowed_users.is_empty() && auth.allowed_groups.is_empty() {
            return true;
        }
        // Check direct user allowlist
        if auth.allowed_users.iter().any(|u| u == username) {
            return true;
        }
        // Check group membership
        for group_name in &auth.allowed_groups {
            if let Some(members) = self.groups.get(group_name) {
                if members.contains(username) {
                    return true;
                }
            }
        }
        false
    }

    /// Compute a password fingerprint for the given user.
    /// Returns the first 16 hex chars of SHA-256 of the user's bcrypt hash string.
    /// Returns None if the user does not exist.
    pub fn password_fingerprint(&self, username: &str) -> Option<String> {
        let hash = self.users.get(username)?;
        let digest = Sha256::digest(hash.as_bytes());
        Some(hex_encode(&digest)[..16].to_string())
    }

    /// Create a signed session cookie value for the given user and TTL.
    pub fn create_session_cookie(&self, username: &str, ttl_seconds: u64) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        let expiry = now.saturating_add(ttl_seconds);
        let fingerprint = self.password_fingerprint(username).unwrap_or_default();
        let payload = format!("{username}:{fingerprint}:{expiry}");
        let sig = self.sign(payload.as_bytes());
        let token = format!("{payload}:{sig}");
        URL_SAFE_NO_PAD.encode(token.as_bytes())
    }

    /// Validate a session cookie. Returns the username if valid.
    pub fn validate_session_cookie(&self, cookie_value: &str) -> Option<String> {
        let decoded = URL_SAFE_NO_PAD.decode(cookie_value).ok()?;
        let token = std::str::from_utf8(&decoded).ok()?;

        // token format: "username:fingerprint:expiry:signature"
        let last_colon = token.rfind(':')?;
        let payload = &token[..last_colon];
        let sig = &token[last_colon + 1..];

        // Verify HMAC signature (constant-time comparison via hmac crate)
        if !self.verify_signature(payload.as_bytes(), sig) {
            debug!("session cookie: invalid signature");
            return None;
        }

        // Parse payload: "username:fingerprint:expiry"
        let last_colon = payload.rfind(':')?;
        let prefix = &payload[..last_colon];
        let expiry_str = &payload[last_colon + 1..];
        let expiry: u64 = expiry_str.parse().ok()?;

        let colon = prefix.rfind(':')?;
        let username = &prefix[..colon];
        let fingerprint = &prefix[colon + 1..];

        // Check expiry
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        if now >= expiry {
            debug!(username = %username, "session cookie: expired");
            return None;
        }

        // Verify password fingerprint matches current state
        match self.password_fingerprint(username) {
            Some(current_fp) if current_fp == fingerprint => {}
            _ => {
                debug!(username = %username, "session cookie: fingerprint mismatch");
                return None;
            }
        }

        Some(username.to_string())
    }

    /// Compute HMAC-SHA256 signature, returned as hex string.
    fn sign(&self, data: &[u8]) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.secret).expect("HMAC accepts any key length");
        mac.update(data);
        let result = mac.finalize();
        hex_encode(result.into_bytes().as_slice())
    }

    /// Verify HMAC-SHA256 signature using constant-time comparison.
    fn verify_signature(&self, data: &[u8], sig_hex: &str) -> bool {
        let mut mac =
            HmacSha256::new_from_slice(&self.secret).expect("HMAC accepts any key length");
        mac.update(data);
        // Decode the hex signature to bytes for constant-time comparison
        match hex_decode(sig_hex) {
            Some(sig_bytes) => mac.verify_slice(&sig_bytes).is_ok(),
            None => false,
        }
    }

    /// Accessor: check if a username exists in the loaded users.
    pub fn user_exists(&self, username: &str) -> bool {
        self.users.contains_key(username)
    }

    /// Accessor: check if a group exists in the loaded groups.
    pub fn group_exists(&self, group_name: &str) -> bool {
        self.groups.contains_key(group_name)
    }

    /// Accessor: get members of a group.
    #[cfg(test)]
    pub fn group_members(&self, group_name: &str) -> Option<&AHashSet<String>> {
        self.groups.get(group_name)
    }
}

// ─── Cookie parsing ─────────────────────────────────────────

pub const COOKIE_NAME: &str = "bedstage_session";
const FLASH_COOKIE_NAME: &str = "bedstage_flash";

/// Extract a named cookie value from the request headers.
fn extract_cookie(session: &Session, name: &str) -> Option<String> {
    let cookie_header = session.req_header().headers.get("cookie")?;
    let cookie_str = cookie_header.to_str().ok()?;
    for part in cookie_str.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix('='))
        {
            let val = val.trim();
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

/// Extract the bedstage_session cookie value from the request headers.
pub fn extract_session_cookie(session: &Session) -> Option<String> {
    extract_cookie(session, COOKIE_NAME)
}

/// Extract the bedstage_flash cookie value from the request headers.
fn extract_flash_cookie(session: &Session) -> Option<String> {
    extract_cookie(session, FLASH_COOKIE_NAME)
}

// ─── Form parsing ───────────────────────────────────────────

/// Simple URL-encoded form parser. Handles `+` as space and basic `%XX` decoding.
pub fn parse_form(body: &[u8]) -> AHashMap<String, String> {
    let mut map = AHashMap::new();
    let s = match std::str::from_utf8(body) {
        Ok(s) => s,
        Err(_) => return map,
    };
    for pair in s.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, val) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        map.insert(percent_decode_form(key), percent_decode_form(val));
    }
    map
}

// ─── Login page HTML ────────────────────────────────────────

const LOGIN_TEMPLATE: &str = "<!DOCTYPE html>\
<html lang=en>\
<meta charset=utf-8>\
<meta name=viewport content=\"width=device-width,initial-scale=1\">\
<title>Login</title>\
<style>\
*{margin:0;padding:0;box-sizing:border-box}\
body{font-family:ui-monospace,'Cascadia Code','Source Code Pro',Menlo,Consolas,monospace;\
min-height:100vh;display:flex;align-items:center;justify-content:center;background:#eee;color:#222}\
form{width:340px}\
input:not([type=hidden]){font:inherit;font-size:16px;width:100%;padding:10px 0;border:0;border-bottom:2px solid #ccc;\
background:0 0;color:inherit;outline:0;margin-bottom:24px}\
input:not([type=hidden]):focus{border-color:#222}\
input::placeholder{color:#999}\
button{font:inherit;font-size:15px;padding:10px 28px;border:0;background:#222;color:#fff;cursor:pointer}\
button:hover{background:#444}\
.e{margin-bottom:20px;padding:8px 0;font-size:14px;color:#a94442}\
\
@media(prefers-color-scheme:dark){\
body{background:#1a1a1a;color:#e0e0e0}\
input:not([type=hidden]){border-color:#444}\
input:not([type=hidden]):focus{border-color:#e0e0e0}\
input::placeholder{color:#666}\
button{background:#e0e0e0;color:#1a1a1a}\
button:hover{background:#bbb}\
.e{color:#f5a5a5}\
\
}\
</style>\
<form method=POST>\
<input type=hidden name=__bs value=1>\
{error}\
<input name=username placeholder=Username autocomplete=username required autofocus>\
<input type=password name=password placeholder=Password autocomplete=current-password required>\
<button>Continue</button>\
\
</form>";

/// Escape HTML special characters to prevent XSS.
fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

/// Build login page HTML with optional error message.
fn login_page(error_msg: Option<&str>) -> Bytes {
    let error_html = match error_msg {
        Some(msg) => format!("<div class=e>{}</div>", html_escape(msg)),
        None => String::new(),
    };
    let html = LOGIN_TEMPLATE.replace("{error}", &error_html);
    Bytes::from(html)
}

// ─── Response helpers ───────────────────────────────────────

const LOGIN_CONTENT_TYPE: &str = "text/html; charset=utf-8";
const LOGIN_CACHE_CONTROL: &str = "no-store";
const LOGIN_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'";

/// Send the login page and clear the flash cookie.
async fn send_login_page_with_flash_clear(
    session: &mut Session,
    error_msg: Option<&str>,
) -> Result<(), Box<pingora_error::Error>> {
    let body = login_page(error_msg);
    let mut resp = ResponseHeader::build(401, None)?;
    resp.insert_header("Content-Type", LOGIN_CONTENT_TYPE)?;
    resp.insert_header("Cache-Control", LOGIN_CACHE_CONTROL)?;
    resp.insert_header("Content-Security-Policy", LOGIN_CSP)?;
    resp.insert_header("Content-Length", body.len().to_string())?;
    // Delete the flash cookie
    resp.insert_header(
        "Set-Cookie",
        format!("{FLASH_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict"),
    )?;
    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(body), true).await?;
    Ok(())
}

/// Set the session cookie on a response.
fn set_cookie_header(
    resp: &mut ResponseHeader,
    cookie_value: &str,
    ttl_seconds: u64,
) -> Result<(), Box<pingora_error::Error>> {
    resp.insert_header(
        "Set-Cookie",
        format!(
            "{COOKIE_NAME}={cookie_value}; Path=/; Max-Age={ttl_seconds}; HttpOnly; Secure; SameSite=Strict"
        ),
    )?;
    Ok(())
}

// ─── Rate limit response ────────────────────────────────────

/// Send a 429 with the login page showing a rate-limit message.
async fn send_rate_limited(
    session: &mut Session,
    retry_after_secs: u64,
) -> Result<(), Box<pingora_error::Error>> {
    let mins = retry_after_secs.div_ceil(60);
    let msg = if mins <= 1 {
        "Too many attempts. Try again in 1 minute.".to_string()
    } else {
        format!("Too many attempts. Try again in {mins} minutes.")
    };
    let body = login_page(Some(&msg));
    let mut resp = ResponseHeader::build(429, None)?;
    resp.insert_header("Content-Type", LOGIN_CONTENT_TYPE)?;
    resp.insert_header("Cache-Control", LOGIN_CACHE_CONTROL)?;
    resp.insert_header("Content-Security-Policy", LOGIN_CSP)?;
    resp.insert_header("Content-Length", body.len().to_string())?;
    resp.insert_header("Retry-After", retry_after_secs.to_string())?;
    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(body), true).await?;
    Ok(())
}

// ─── Auth request handling ──────────────────────────────────

/// The result of checking auth for a request.
pub enum AuthAction {
    /// Request is allowed to proceed to upstream.
    Allow,
    /// Auth handling produced a response (login page, redirect, etc.).
    /// The caller should return Ok(true) to stop the pipeline.
    Handled,
}

/// Hidden form field that identifies a bedstage login POST.
const LOGIN_MARKER: &str = "__bs";

/// Maximum login form body size (bytes). Prevents abuse of the
/// body-reading loop — forms larger than this are silently ignored.
const MAX_LOGIN_BODY: usize = 8192;

/// Maximum base64-encoded flash cookie length to decode.
/// Prevents oversized client-crafted cookies from wasting resources.
const MAX_FLASH_COOKIE_LEN: usize = 512;

/// Try to read a login form submission from the request body.
/// Returns Some(form) if this is a login POST (contains __bs marker).
async fn try_read_login_form(
    session: &mut Session,
) -> Result<Option<AHashMap<String, String>>, Box<pingora_error::Error>> {
    let read_body = async {
        let mut body_bytes = Vec::new();
        loop {
            let chunk = session.read_request_body().await?;
            match chunk {
                Some(b) => {
                    body_bytes.extend_from_slice(&b);
                    if body_bytes.len() > MAX_LOGIN_BODY {
                        return Ok(None);
                    }
                }
                None => break,
            }
        }
        let form = parse_form(&body_bytes);
        if form.contains_key(LOGIN_MARKER) {
            Ok(Some(form))
        } else {
            Ok(None)
        }
    };
    match tokio::time::timeout(Duration::from_secs(30), read_body).await {
        Ok(result) => result,
        Err(_) => Ok(None),
    }
}

/// Send a 303 redirect to the current URL, optionally setting cookies.
/// Used for PRG (Post/Redirect/Get) after every login POST.
async fn send_redirect(
    session: &mut Session,
    session_cookie: Option<(&str, u64)>,
    flash_msg: Option<&str>,
) -> Result<(), Box<pingora_error::Error>> {
    let raw_url = session
        .req_header()
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let current_url = if crate::helpers::is_safe_redirect_path(raw_url) {
        raw_url
    } else {
        "/"
    };

    let mut resp = ResponseHeader::build(303, None)?;
    resp.insert_header("Location", current_url)?;
    resp.insert_header("Content-Length", "0")?;
    resp.insert_header("Cache-Control", "no-store")?;

    if let Some((cookie_value, ttl)) = session_cookie {
        set_cookie_header(&mut resp, cookie_value, ttl)?;
    }

    if let Some(msg) = flash_msg {
        // Flash cookie: expires immediately after one redirect (Max-Age=60 as safety net)
        let encoded = URL_SAFE_NO_PAD.encode(msg.as_bytes());
        resp.append_header(
            "Set-Cookie",
            format!(
                "{FLASH_COOKIE_NAME}={encoded}; Path=/; Max-Age=60; HttpOnly; Secure; SameSite=Strict"
            ),
        )?;
    }

    session.write_response_header(Box::new(resp), true).await?;
    Ok(())
}

/// Main auth check for a request. Called from request_filter.
///
/// The login form is served inline on whatever URL the user visits.
/// No special paths — the URL never changes. A hidden form field
/// (`__bs`) distinguishes login POSTs from normal upstream POSTs.
///
/// All login POST outcomes (success, failure, error) use PRG:
/// POST → 303 redirect → GET. Error messages are carried via a
/// short-lived flash cookie to avoid the browser "Resend POST?" dialog.
///
/// Returns `AuthAction::Allow` if the request should proceed to upstream,
/// or `AuthAction::Handled` if a response was already sent.
pub async fn check_auth(
    session: &mut Session,
    auth_state: &AuthState,
    auth_config: &AuthConfig,
    client_ip: Option<IpAddr>,
    rate_limiter: Option<&crate::rate_limit::RateLimiter>,
) -> Result<AuthAction, Box<pingora_error::Error>> {
    // 1. Valid session cookie → allow through
    if let Some(cookie_value) = extract_session_cookie(session) {
        if let Some(username) = auth_state.validate_session_cookie(&cookie_value) {
            if auth_state.is_authorized(&username, auth_config) {
                debug!(username = %username, "auth: session valid");
                return Ok(AuthAction::Allow);
            }
            debug!(username = %username, "auth: session valid but not authorized");
        }
    }

    // 2. POST with login marker → always 303 redirect (PRG pattern)
    if session.req_header().method == Method::POST {
        if let Some(form) = try_read_login_form(session).await? {
            let username = form.get("username").map(|s| s.as_str()).unwrap_or("");
            let password = form.get("password").map(|s| s.as_str()).unwrap_or("");

            if username.is_empty() || password.is_empty() {
                send_redirect(session, None, Some("Username and password are required")).await?;
                return Ok(AuthAction::Handled);
            }

            // Atomic rate-limit check + pre-record failure (eliminates TOCTOU gap).
            if let (Some(ip), Some(rl)) = (client_ip, rate_limiter) {
                if let crate::rate_limit::RateCheck::Blocked { retry_after_secs } =
                    rl.check_and_record_failure(ip, username)
                {
                    warn!(ip = %ip, "login: rate limited");
                    send_rate_limited(session, retry_after_secs).await?;
                    return Ok(AuthAction::Handled);
                }
            }

            if !auth_state.verify_password(username, password).await {
                // Failure already recorded by check_and_record_failure above.
                warn!(username = %username, "login: invalid credentials");
                send_redirect(session, None, Some("Invalid username or password")).await?;
                return Ok(AuthAction::Handled);
            }

            if !auth_state.is_authorized(username, auth_config) {
                warn!(username = %username, "login: not authorized for site");
                send_redirect(session, None, Some("Invalid username or password")).await?;
                return Ok(AuthAction::Handled);
            }

            // Success: clear rate limit state and set session cookie.
            if let (Some(ip), Some(rl)) = (client_ip, rate_limiter) {
                rl.record_success(ip, username);
            }
            let cookie_value =
                auth_state.create_session_cookie(username, auth_config.session_ttl_seconds);
            send_redirect(
                session,
                Some((&cookie_value, auth_config.session_ttl_seconds)),
                None,
            )
            .await?;

            debug!(username = %username, "login: success");
            return Ok(AuthAction::Handled);
        }
        // POST without __bs marker: not a login form, but user is not
        // authenticated, so show login page (don't forward to upstream).
    }

    // 3. No valid session — show login page, check for flash error message
    let flash_msg = extract_flash_cookie(session).and_then(|encoded| {
        if encoded.len() > MAX_FLASH_COOKIE_LEN {
            return None;
        }
        URL_SAFE_NO_PAD
            .decode(&encoded)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
    });

    // Clear the flash cookie so it doesn't persist
    let error_ref = flash_msg.as_deref();
    send_login_page_with_flash_clear(session, error_ref).await?;
    Ok(AuthAction::Handled)
}

// ─── Tests ──────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn make_users_file() -> UsersFile {
        let mut users = HashMap::new();
        // bcrypt hash of "password123" (cost=4 for fast tests)
        let hash = bcrypt::hash("password123", 4).unwrap();
        users.insert(
            "alice".to_string(),
            UserEntry {
                password_hash: hash,
            },
        );
        users.insert(
            "bob".to_string(),
            UserEntry {
                password_hash: bcrypt::hash("bobpass", 4).unwrap(),
            },
        );

        let mut groups = HashMap::new();
        groups.insert(
            "admins".to_string(),
            GroupEntry {
                members: vec!["alice".to_string(), "bob".to_string()],
            },
        );
        groups.insert(
            "readonly".to_string(),
            GroupEntry {
                members: vec!["bob".to_string()],
            },
        );

        UsersFile {
            user: users,
            group: groups,
        }
    }

    fn make_auth_state() -> AuthState {
        AuthState::new(&make_users_file(), "test-secret-key-1234")
    }

    fn make_auth_config(allowed_users: Vec<&str>, allowed_groups: Vec<&str>) -> AuthConfig {
        AuthConfig {
            enabled: true,
            allowed_users: allowed_users.into_iter().map(String::from).collect(),
            allowed_groups: allowed_groups.into_iter().map(String::from).collect(),
            session_ttl_seconds: 3600,
        }
    }

    // ── password verification ───────────────────────────────

    #[tokio::test]
    async fn verify_correct_password() {
        let state = make_auth_state();
        assert!(state.verify_password("alice", "password123").await);
    }

    #[tokio::test]
    async fn verify_wrong_password() {
        let state = make_auth_state();
        assert!(!state.verify_password("alice", "wrongpassword").await);
    }

    #[tokio::test]
    async fn verify_unknown_user() {
        let state = make_auth_state();
        assert!(!state.verify_password("charlie", "password123").await);
    }

    // ── authorization ──────────────────────────────────────

    #[test]
    fn authorized_by_user_list() {
        let state = make_auth_state();
        let config = make_auth_config(vec!["alice"], vec![]);
        assert!(state.is_authorized("alice", &config));
        assert!(!state.is_authorized("bob", &config));
    }

    #[test]
    fn authorized_by_group() {
        let state = make_auth_state();
        let config = make_auth_config(vec![], vec!["admins"]);
        assert!(state.is_authorized("alice", &config));
        assert!(state.is_authorized("bob", &config));
    }

    #[test]
    fn authorized_any_user_when_no_restrictions() {
        let state = make_auth_state();
        let config = make_auth_config(vec![], vec![]);
        assert!(state.is_authorized("alice", &config));
        assert!(state.is_authorized("bob", &config));
    }

    #[test]
    fn unauthorized_unknown_user() {
        let state = make_auth_state();
        let config = make_auth_config(vec![], vec![]);
        assert!(!state.is_authorized("charlie", &config));
    }

    #[test]
    fn authorized_user_in_group_but_not_user_list() {
        let state = make_auth_state();
        let config = make_auth_config(vec!["alice"], vec!["readonly"]);
        // alice: in allowed_users
        assert!(state.is_authorized("alice", &config));
        // bob: not in allowed_users but in readonly group
        assert!(state.is_authorized("bob", &config));
    }

    // ── session cookies ────────────────────────────────────

    #[test]
    fn cookie_roundtrip() {
        let state = make_auth_state();
        let cookie = state.create_session_cookie("alice", 3600);
        let user = state.validate_session_cookie(&cookie);
        assert_eq!(user, Some("alice".to_string()));
    }

    #[test]
    fn cookie_expired() {
        let state = make_auth_state();
        // Create a cookie with 0 TTL (already expired: now >= now+0)
        let cookie = state.create_session_cookie("alice", 0);
        let user = state.validate_session_cookie(&cookie);
        assert!(user.is_none());
    }

    #[test]
    fn cookie_tampered() {
        let state = make_auth_state();
        let cookie = state.create_session_cookie("alice", 3600);
        let tampered = format!("{cookie}x");
        let user = state.validate_session_cookie(&tampered);
        assert!(user.is_none());
    }

    #[test]
    fn cookie_wrong_secret() {
        let state1 = make_auth_state();
        let users_file = make_users_file();
        let state2 = AuthState::new(&users_file, "different-secret");
        let cookie = state1.create_session_cookie("alice", 3600);
        let user = state2.validate_session_cookie(&cookie);
        assert!(user.is_none());
    }

    #[test]
    fn cookie_garbage_input() {
        let state = make_auth_state();
        assert!(state.validate_session_cookie("").is_none());
        assert!(state.validate_session_cookie("not-base64!!!").is_none());
        assert!(state.validate_session_cookie("dGVzdA").is_none()); // "test" base64
    }

    #[test]
    fn cookie_invalidated_by_password_change() {
        let users_file1 = make_users_file();
        let state1 = AuthState::new(&users_file1, "test-secret-key-1234");
        let cookie = state1.create_session_cookie("alice", 3600);

        // Create state2 with a different password hash for alice
        let mut users2 = HashMap::new();
        users2.insert(
            "alice".to_string(),
            UserEntry {
                password_hash: bcrypt::hash("newpassword", 4).unwrap(),
            },
        );
        users2.insert(
            "bob".to_string(),
            UserEntry {
                password_hash: bcrypt::hash("bobpass", 4).unwrap(),
            },
        );
        let users_file2 = UsersFile {
            user: users2,
            group: HashMap::new(),
        };
        let state2 = AuthState::new(&users_file2, "test-secret-key-1234");

        // Cookie from state1 should be invalid against state2 (fingerprint mismatch)
        let user = state2.validate_session_cookie(&cookie);
        assert!(user.is_none());
    }

    #[test]
    fn cookie_invalidated_by_user_deletion() {
        let users_file1 = make_users_file();
        let state1 = AuthState::new(&users_file1, "test-secret-key-1234");
        let cookie = state1.create_session_cookie("alice", 3600);

        // Create state2 without alice
        let mut users2 = HashMap::new();
        users2.insert(
            "bob".to_string(),
            UserEntry {
                password_hash: bcrypt::hash("bobpass", 4).unwrap(),
            },
        );
        let users_file2 = UsersFile {
            user: users2,
            group: HashMap::new(),
        };
        let state2 = AuthState::new(&users_file2, "test-secret-key-1234");

        // Cookie from state1 should be invalid against state2 (user deleted)
        let user = state2.validate_session_cookie(&cookie);
        assert!(user.is_none());
    }

    // ── password fingerprint ───────────────────────────────

    #[test]
    fn password_fingerprint_known_user() {
        let state = make_auth_state();
        let fp = state.password_fingerprint("alice");
        assert!(fp.is_some());
        let fp = fp.unwrap();
        assert_eq!(fp.len(), 16);
        // All hex chars
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn password_fingerprint_unknown_user() {
        let state = make_auth_state();
        assert!(state.password_fingerprint("charlie").is_none());
    }

    #[test]
    fn password_fingerprint_differs_for_different_hashes() {
        let state = make_auth_state();
        let fp_alice = state.password_fingerprint("alice").unwrap();
        let fp_bob = state.password_fingerprint("bob").unwrap();
        assert_ne!(fp_alice, fp_bob);
    }

    // ── form parsing ───────────────────────────────────────

    #[test]
    fn parse_simple_form() {
        let form = parse_form(b"username=alice&password=pass123");
        assert_eq!(form.get("username").unwrap(), "alice");
        assert_eq!(form.get("password").unwrap(), "pass123");
    }

    #[test]
    fn parse_form_with_plus_and_percent() {
        let form = parse_form(b"username=alice+bob&password=p%40ss");
        assert_eq!(form.get("username").unwrap(), "alice bob");
        assert_eq!(form.get("password").unwrap(), "p@ss");
    }

    #[test]
    fn parse_empty_form() {
        let form = parse_form(b"");
        assert!(form.is_empty());
    }

    #[test]
    fn parse_form_no_value() {
        let form = parse_form(b"key");
        assert_eq!(form.get("key").unwrap(), "");
    }

    #[test]
    fn url_decode_plus_and_percent() {
        assert_eq!(percent_decode_form("hello+world"), "hello world");
        assert_eq!(percent_decode_form("hello%20world"), "hello world");
        assert_eq!(percent_decode_form("%40%23"), "@#");
    }

    // ── hex encoding ───────────────────────────────────────

    #[test]
    fn hex_roundtrip() {
        let data = b"hello world";
        let encoded = hex_encode(data);
        let decoded = hex_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn hex_decode_invalid() {
        assert!(hex_decode("zz").is_none());
        assert!(hex_decode("abc").is_none()); // odd length
    }

    // ── login page HTML ────────────────────────────────────

    #[test]
    fn login_page_no_error() {
        let body = login_page(None);
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.contains("Continue"));
        assert!(!html.contains("class=e>"));
        assert!(html.contains("Login"));
        assert!(html.contains("name=__bs"));
    }

    #[test]
    fn login_page_with_error() {
        let body = login_page(Some("Bad password"));
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.contains("Bad password"));
        assert!(html.contains("class=e>"));
    }

    #[test]
    fn login_page_valid_html() {
        let body = login_page(None);
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("charset=utf-8"));
    }

    // ── users file parsing ─────────────────────────────────

    #[test]
    fn parse_users_file() {
        let toml_str = r#"
            [user.alice]
            password_hash = "$2b$12$test"

            [user.bob]
            password_hash = "$2b$12$test2"

            [group.admins]
            members = ["alice", "bob"]

            [group.readonly]
            members = ["bob"]
        "#;
        let users: UsersFile = toml::from_str(toml_str).unwrap();
        assert_eq!(users.user.len(), 2);
        assert_eq!(users.group.len(), 2);
        assert!(users.user.contains_key("alice"));
        assert_eq!(users.group["admins"].members, vec!["alice", "bob"]);
    }

    #[test]
    fn parse_users_file_empty() {
        let toml_str = "";
        let users: UsersFile = toml::from_str(toml_str).unwrap();
        assert!(users.user.is_empty());
        assert!(users.group.is_empty());
    }

    // ── AuthState accessors ────────────────────────────────

    #[test]
    fn auth_state_user_exists() {
        let state = make_auth_state();
        assert!(state.user_exists("alice"));
        assert!(state.user_exists("bob"));
        assert!(!state.user_exists("charlie"));
    }

    #[test]
    fn auth_state_group_exists() {
        let state = make_auth_state();
        assert!(state.group_exists("admins"));
        assert!(state.group_exists("readonly"));
        assert!(!state.group_exists("writers"));
    }

    #[test]
    fn auth_state_group_members() {
        let state = make_auth_state();
        let members = state.group_members("admins").unwrap();
        assert!(members.contains("alice"));
        assert!(members.contains("bob"));
        assert!(!members.contains("charlie"));
    }
}
