use std::path::{Path, PathBuf};

use crate::auth::UsersFile;

// ─── Standard paths ─────────────────────────────────────────

/// Config search order (highest priority first).
fn config_search_paths() -> Vec<PathBuf> {
    let mut paths = Vec::with_capacity(4);
    paths.push(PathBuf::from("/etc/bedstage/bedstage.toml"));
    if let Some(dir) = config_dir() {
        paths.push(dir.join("bedstage.toml"));
    }
    paths.push(PathBuf::from("bedstage.toml"));
    paths.push(PathBuf::from("config.toml"));
    paths
}

/// Users file search order.
fn users_search_paths() -> Vec<PathBuf> {
    let mut paths = Vec::with_capacity(3);
    paths.push(PathBuf::from("/etc/bedstage/users.toml"));
    if let Some(dir) = config_dir() {
        paths.push(dir.join("users.toml"));
    }
    paths.push(PathBuf::from("users.toml"));
    paths
}

/// $XDG_CONFIG_HOME/bedstage or ~/.config/bedstage
fn config_dir() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        return Some(PathBuf::from(xdg).join("bedstage"));
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config/bedstage"))
}

// ─── Resolve config ─────────────────────────────────────────

/// Resolve config path: explicit > $BEDSTAGE_CONFIG > search paths.
pub fn resolve_config(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if p.exists() {
            return Ok(p.to_path_buf());
        }
        return Err(format!("config not found: {}", p.display()));
    }

    if let Ok(val) = std::env::var("BEDSTAGE_CONFIG") {
        let p = PathBuf::from(&val);
        if p.exists() {
            return Ok(p);
        }
        return Err(format!("$BEDSTAGE_CONFIG={val}: file not found"));
    }

    for p in config_search_paths() {
        if p.exists() {
            return Ok(p);
        }
    }

    let searched = config_search_paths()
        .iter()
        .map(|p| format!("  {}", p.display()))
        .collect::<Vec<_>>()
        .join("\n");
    Err(format!("no config found, searched:\n{searched}"))
}

// ─── Resolve users file ─────────────────────────────────────

/// Find the users file. Priority:
/// 1. Explicit `-f` path
/// 2. `server.users_file` from the resolved config
/// 3. Standard search paths
/// 4. `./users.toml` fallback (for creation)
pub fn resolve_users_file(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }

    // Try to find config and read users_file from it.
    if let Ok(cfg_path) = resolve_config(None) {
        if let Some(p) = users_file_from_config(&cfg_path) {
            return p;
        }
        // Config exists but no users_file key → use users.toml next to config.
        let dir = cfg_path.parent().unwrap_or(Path::new("."));
        return dir.join("users.toml");
    }

    // No config — search standard locations.
    for p in users_search_paths() {
        if p.exists() {
            return p;
        }
    }

    // Nothing exists yet — default to current directory.
    PathBuf::from("users.toml")
}

/// Read `server.users_file` from a config file and resolve relative to config dir.
fn users_file_from_config(cfg_path: &Path) -> Option<PathBuf> {
    let raw = std::fs::read_to_string(cfg_path).ok()?;
    let cfg: crate::config::Config = toml::from_str(&raw).ok()?;
    let uf = cfg.server.users_file?;
    if uf.is_relative() {
        Some(cfg_path.parent().unwrap_or(Path::new(".")).join(uf))
    } else {
        Some(uf)
    }
}

// ─── Users file I/O ─────────────────────────────────────────

/// Load users file, returning empty if it doesn't exist.
pub fn load_users_file(path: &Path) -> Result<UsersFile, String> {
    match std::fs::read_to_string(path) {
        Ok(raw) => {
            toml::from_str(&raw).map_err(|e| format!("failed to parse {}: {e}", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(UsersFile::empty()),
        Err(e) => Err(format!("failed to read {}: {e}", path.display())),
    }
}

/// Write users file with sorted, deterministic output.
pub fn save_users_file(path: &Path, uf: &UsersFile) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
    }
    let content = serialize_users(uf);
    std::fs::write(path, content).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

/// Serialize to sorted, clean TOML.
fn serialize_users(uf: &UsersFile) -> String {
    let mut out = String::new();

    let mut users: Vec<_> = uf.user.iter().collect();
    users.sort_by_key(|(k, _)| k.as_str());
    for (name, entry) in &users {
        out.push_str("[user.");
        out.push_str(name);
        out.push_str("]\npassword_hash = \"");
        out.push_str(&entry.password_hash);
        out.push_str("\"\n\n");
    }

    let mut groups: Vec<_> = uf.group.iter().collect();
    groups.sort_by_key(|(k, _)| k.as_str());
    for (name, entry) in &groups {
        let members = entry
            .members
            .iter()
            .map(|m| format!("\"{m}\""))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str("[group.");
        out.push_str(name);
        out.push_str("]\nmembers = [");
        out.push_str(&members);
        out.push_str("]\n\n");
    }

    let trimmed = out.trim_end();
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}\n")
    }
}

// ─── Password input ─────────────────────────────────────────

/// Read a password from stdin. Hides input if interactive (TTY).
pub fn read_password(prompt: &str) -> Result<String, String> {
    use std::io::{BufRead, IsTerminal, Write};

    let stdin = std::io::stdin();

    if !stdin.is_terminal() {
        // Piped input — read one line.
        let mut line = String::new();
        stdin
            .lock()
            .read_line(&mut line)
            .map_err(|e| format!("failed to read: {e}"))?;
        let pw = line.trim_end_matches('\n').trim_end_matches('\r');
        if pw.is_empty() {
            return Err("empty password".into());
        }
        return Ok(pw.to_string());
    }

    // Interactive — disable echo.
    eprint!("{prompt}");
    std::io::stderr().flush().ok();

    let mut old: libc::termios = unsafe { std::mem::zeroed() };
    let fd = libc::STDIN_FILENO;
    let have_termios = unsafe { libc::tcgetattr(fd, &mut old) == 0 };

    if have_termios {
        let mut noecho = old;
        noecho.c_lflag &= !libc::ECHO;
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &noecho) };
    }

    let mut line = String::new();
    let result = stdin.lock().read_line(&mut line);

    if have_termios {
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &old) };
        eprintln!();
    }

    result.map_err(|e| format!("failed to read: {e}"))?;
    let pw = line.trim_end_matches('\n').trim_end_matches('\r');
    if pw.is_empty() {
        return Err("empty password".into());
    }
    Ok(pw.to_string())
}

// ─── Username validation ────────────────────────────────────

/// Usernames: 1–64 chars, alphanumeric + `_` `-` `.`, must start with letter/digit.
pub fn validate_username(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err("username must be 1–64 characters".into());
    }
    if !name.as_bytes()[0].is_ascii_alphanumeric() {
        return Err("username must start with a letter or digit".into());
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err("username may only contain letters, digits, '_', '-', '.'".into());
    }
    // Reject TOML-unsafe names (contain dots that would create nested tables)
    // Actually dots are fine in quoted TOML keys: [user."my.name"]
    // But we produce [user.name] unquoted, so reject dots in names.
    if name.contains('.') {
        return Err("username must not contain '.'".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_usernames() {
        assert!(validate_username("admin").is_ok());
        assert!(validate_username("bob-smith").is_ok());
        assert!(validate_username("user_42").is_ok());
        assert!(validate_username("A").is_ok());
    }

    #[test]
    fn invalid_usernames() {
        assert!(validate_username("").is_err());
        assert!(validate_username("_admin").is_err());
        assert!(validate_username("-admin").is_err());
        assert!(validate_username("a b").is_err());
        assert!(validate_username("a.b").is_err());
        assert!(validate_username(&"a".repeat(65)).is_err());
    }

    #[test]
    fn serialize_roundtrip() {
        let toml_str = "\
[user.admin]\n\
password_hash = \"$2b$12$abc\"\n\
\n\
[user.bob]\n\
password_hash = \"$2b$12$def\"\n\
\n\
[group.editors]\n\
members = [\"admin\", \"bob\"]\n";

        let uf: UsersFile = toml::from_str(toml_str).unwrap();
        assert_eq!(uf.user.len(), 2);
        assert_eq!(uf.group.len(), 1);

        let out = serialize_users(&uf);
        let uf2: UsersFile = toml::from_str(&out).unwrap();
        assert_eq!(uf2.user.len(), 2);
        assert_eq!(uf2.group.len(), 1);
        assert_eq!(
            uf2.user["admin"].password_hash,
            uf.user["admin"].password_hash
        );
    }

    #[test]
    fn serialize_empty() {
        let uf = UsersFile::empty();
        assert_eq!(serialize_users(&uf), "");
    }
}
