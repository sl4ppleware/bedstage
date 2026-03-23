mod access_log;
mod auth;
mod cache;
mod compress;
mod config;
mod error_page;
mod health;
mod helpers;
mod paths;
mod proxy;
mod rate_limit;
mod redirect;
mod router;
mod static_file;

use access_log::{AccessLogger, LogFormat};
use arc_swap::ArcSwap;
use auth::{AuthState, UserEntry, UsersFile};
use clap::{Parser, Subcommand};
use config::Config;
use health::HealthState;
use pingora_core::listeners::tls::TlsSettings;
use pingora_core::server::configuration::Opt as PingoraOpt;
use pingora_core::server::Server;
use pingora_proxy::http_proxy_service;
use proxy::Proxy;
use rate_limit::RateLimiter;
use redirect::HttpRedirect;
use router::Router;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{info, warn};

// ─── CLI ─────────────────────────────────────────────────────

#[derive(Parser)]
#[command(name = "bedstage", version, about = "Minimal production reverse proxy")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the proxy server (default)
    Run {
        /// Path to config file
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Validate configuration and exit
    Test {
        /// Path to config file
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Manage users
    User {
        #[command(subcommand)]
        action: UserAction,
    },
    /// Create default config
    Init,
    /// Reload running bedstage (send SIGHUP)
    Reload,
}

#[derive(Subcommand)]
enum UserAction {
    /// Add a new user
    Add {
        /// Username
        username: String,
        /// Path to users.toml (overrides config-based lookup)
        #[arg(short = 'f', long = "file")]
        file: Option<PathBuf>,
    },
    /// Remove a user
    #[command(alias = "rm")]
    Remove {
        /// Username
        username: String,
        /// Path to users.toml
        #[arg(short = 'f', long = "file")]
        file: Option<PathBuf>,
    },
    /// List users
    #[command(alias = "ls")]
    List {
        /// Path to users.toml
        #[arg(short = 'f', long = "file")]
        file: Option<PathBuf>,
    },
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Test { config }) => cmd_test(config.as_deref()),
        Some(Commands::Run { config }) => cmd_run(config.as_deref()),
        Some(Commands::User { action }) => cmd_user(action),
        Some(Commands::Init) => cmd_init(),
        Some(Commands::Reload) => cmd_reload(),
        None => cmd_run(None),
    }
}

// ─── bedstage test ───────────────────────────────────────────

fn cmd_test(explicit: Option<&Path>) {
    let config_path = paths::resolve_config(explicit).unwrap_or_else(|e| die(&e));
    match load_and_validate(&config_path) {
        Ok(_) => {
            println!("configuration ok ({})", config_path.display());
            std::process::exit(0);
        }
        Err(e) => die(&e),
    }
}

// ─── Config loading (shared by test & run) ─────────────────

struct LoadedConfig {
    cfg: Config,
    auth_state: Option<AuthState>,
}

fn load_and_validate(config_path: &Path) -> Result<LoadedConfig, String> {
    let raw = std::fs::read_to_string(config_path)
        .map_err(|e| format!("failed to read {}: {e}", config_path.display()))?;
    let cfg: Config = toml::from_str(&raw).map_err(|e| format!("config parse error: {e}"))?;

    if cfg.site.is_empty() {
        return Err("no sites defined in config".into());
    }

    let any_auth = cfg
        .site
        .values()
        .any(|s| s.auth.as_ref().is_some_and(|a| a.enabled));

    let auth_state = if any_auth {
        let users_path_raw = cfg
            .server
            .users_file
            .as_ref()
            .ok_or("server.users_file is required when any site has auth enabled")?;
        let users_path = if users_path_raw.is_relative() {
            config_path
                .parent()
                .unwrap_or(Path::new("."))
                .join(users_path_raw)
        } else {
            users_path_raw.clone()
        };
        let users_raw = std::fs::read_to_string(&users_path)
            .map_err(|e| format!("failed to read {}: {e}", users_path.display()))?;
        let users_file: UsersFile =
            toml::from_str(&users_raw).map_err(|e| format!("users file parse error: {e}"))?;
        if let Err(errs) = config::validate_users_file(&users_file) {
            return Err(format!("users file validation failed:\n{errs}"));
        }
        let raw_secret = cfg
            .server
            .auth_secret
            .as_ref()
            .ok_or("server.auth_secret is required when any site has auth enabled")?;
        let secret = config::resolve_secret(raw_secret)?;
        Some(AuthState::new(&users_file, &secret))
    } else {
        None
    };

    if let Err(errs) = config::validate_config(&cfg, auth_state.as_ref()) {
        return Err(format!("config validation failed:\n{errs}"));
    }

    Ok(LoadedConfig { cfg, auth_state })
}

// ─── bedstage run ────────────────────────────────────────────

fn cmd_run(explicit: Option<&Path>) {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "bedstage=info,pingora=warn".parse().unwrap()),
        )
        .init();

    let config_path = paths::resolve_config(explicit).unwrap_or_else(|e| die(&e));

    info!(config = %config_path.display(), "loading config");

    let loaded = load_and_validate(&config_path).unwrap_or_else(|e| die(&e));

    let cfg = loaded.cfg;

    let any_auth = cfg
        .site
        .values()
        .any(|s| s.auth.as_ref().is_some_and(|a| a.enabled));

    // Build shared state
    let router = Arc::new(ArcSwap::from_pointee(Router::from_config(&cfg.site)));

    let auth_state = loaded.auth_state.map(|state| {
        info!("auth state loaded");
        Arc::new(ArcSwap::from_pointee(state))
    });

    let rate_limiter = if any_auth {
        Some(Arc::new(RateLimiter::new()))
    } else {
        None
    };

    // Access logger
    let access_logger = {
        let fmt = LogFormat::from_str(&cfg.server.log_format);
        if let Some(ref path) = cfg.server.access_log {
            match AccessLogger::new(path, fmt) {
                Ok(l) => {
                    info!(path = %path.display(), "access log opened");
                    Some(Arc::new(l))
                }
                Err(e) => {
                    eprintln!("failed to open access log {}: {e}", path.display());
                    std::process::exit(1);
                }
            }
        } else {
            None
        }
    };

    let is_tls = cfg.tls.is_some();
    let do_redirect = is_tls && cfg.server.redirect;

    for (name, site) in &cfg.site {
        let auth_label = match &site.auth {
            Some(a) if a.enabled => "auth=on",
            _ => "auth=off",
        };
        let upstream_str = site.upstream.join(", ");
        info!(domain = %name, upstream = %upstream_str, %auth_label, "site loaded");
    }

    // Rate limiter cleanup thread
    if let Some(ref rl) = rate_limiter {
        let rl = Arc::clone(rl);
        std::thread::Builder::new()
            .name("rate-limit-cleanup".into())
            .spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
                rl.cleanup();
            })
            .expect("failed to spawn rate limiter cleanup thread");
    }

    // Health state: ArcSwap so SIGHUP can swap in new backends.
    let health_state = Arc::new(ArcSwap::from_pointee(HealthState::from_config(&cfg.site)));
    health::spawn_health_checker(Arc::clone(&health_state), None);

    // Response cache
    let any_cache = cfg.site.values().any(|s| s.cache.is_some());
    let cache = if any_cache {
        let total_max: usize = cfg
            .site
            .values()
            .filter_map(|s| s.cache.as_ref())
            .map(|c| c.max_bytes)
            .sum();
        info!(max_bytes = total_max, "response cache initialized");
        Some(Arc::new(cache::Cache::new(total_max)))
    } else {
        None
    };

    let mut server = Server::new(Some(PingoraOpt::default())).unwrap();
    server.bootstrap();

    let reloadable = Arc::new(ArcSwap::from_pointee(proxy::ReloadableConfig {
        replace_xff: cfg.server.replace_xff,
        max_body_bytes: cfg.server.max_body_bytes,
    }));

    let mut svc = http_proxy_service(
        &server.configuration,
        Proxy {
            router: Arc::clone(&router),
            is_tls,
            reloadable: Arc::clone(&reloadable),
            auth_state: auth_state.clone(),
            rate_limiter: rate_limiter.clone(),
            access_logger: access_logger.clone(),
            health_state: Arc::clone(&health_state),
            cache: cache.clone(),
        },
    );

    if let Some(tls) = &cfg.tls {
        let cert = tls.cert.to_str().unwrap_or_else(|| {
            eprintln!("TLS cert path is not valid UTF-8: {:?}", tls.cert);
            std::process::exit(1);
        });
        let key = tls.key.to_str().unwrap_or_else(|| {
            eprintln!("TLS key path is not valid UTF-8: {:?}", tls.key);
            std::process::exit(1);
        });
        let mut settings =
            TlsSettings::intermediate(cert, key).unwrap_or_else(|e| panic!("TLS: {e}"));
        settings.enable_h2();
        svc.add_tls_with_settings(&cfg.server.listen, None, settings);
        info!(addr = %cfg.server.listen, "HTTPS listener");
    } else {
        svc.add_tcp(&cfg.server.listen);
        info!(addr = %cfg.server.listen, "TCP listener");
    }
    server.add_service(svc);

    if do_redirect {
        let mut redirect_svc = http_proxy_service(
            &server.configuration,
            HttpRedirect {
                router: Arc::clone(&router),
            },
        );
        redirect_svc.add_tcp(&cfg.server.listen_http);
        info!(addr = %cfg.server.listen_http, "HTTP\u{2192}HTTPS redirect");
        server.add_service(redirect_svc);
    }

    // ─── Signal handlers ───────────────────────────────────────
    //
    // SIGHUP  → reload config.toml + users file + health state
    // SIGUSR1 → reopen access log (logrotate)

    {
        use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM, SIGUSR1};
        use signal_hook::iterator::Signals;

        let config_path = config_path.to_path_buf();
        let router_swap = Arc::clone(&router);
        let auth_swap = auth_state.clone();
        let health_swap = Arc::clone(&health_state);
        let access_log = access_logger.clone();
        let reloadable_swap = Arc::clone(&reloadable);
        let cache_for_signal = cache.clone();

        let mut signals = Signals::new([SIGHUP, SIGUSR1, SIGTERM, SIGINT])
            .expect("failed to register signal handlers");

        std::thread::Builder::new()
            .name("signal-handler".into())
            .spawn(move || {
                for sig in signals.forever() {
                    match sig {
                        SIGHUP => handle_reload(
                            &config_path,
                            &router_swap,
                            &auth_swap,
                            &health_swap,
                            &reloadable_swap,
                            &cache_for_signal,
                        ),
                        SIGUSR1 => {
                            if let Some(ref logger) = access_log {
                                logger.reopen();
                            }
                        }
                        SIGTERM | SIGINT => {
                            info!("shutdown signal received, flushing logs");
                            if let Some(ref logger) = access_log {
                                logger.flush();
                            }
                            unsafe {
                                libc::signal(sig, libc::SIG_DFL);
                                libc::raise(sig);
                            }
                        }
                        _ => {}
                    }
                }
            })
            .expect("failed to spawn signal handler thread");
    }

    // Systemd notify: READY=1
    sd_notify_ready();

    info!("bedstage ready");
    server.run_forever();
}

// ─── SIGHUP reload ──────────────────────────────────────────

fn handle_reload(
    config_path: &Path,
    router_swap: &Arc<ArcSwap<Router>>,
    auth_swap: &Option<Arc<ArcSwap<AuthState>>>,
    health_swap: &Arc<ArcSwap<HealthState>>,
    reloadable_swap: &Arc<ArcSwap<proxy::ReloadableConfig>>,
    cache: &Option<Arc<cache::Cache>>,
) {
    info!("SIGHUP received, reloading config");

    let loaded = match load_and_validate(config_path) {
        Ok(l) => l,
        Err(e) => {
            warn!("config reload failed: {e}");
            return;
        }
    };

    // Hot-reload replace_xff and max_body_bytes
    reloadable_swap.store(Arc::new(proxy::ReloadableConfig {
        replace_xff: loaded.cfg.server.replace_xff,
        max_body_bytes: loaded.cfg.server.max_body_bytes,
    }));

    // Swap router
    let new_router = Router::from_config(&loaded.cfg.site);
    router_swap.store(Arc::new(new_router));

    // Swap auth state
    if let (Some(ref swap), Some(new_state)) = (auth_swap, loaded.auth_state) {
        swap.store(Arc::new(new_state));
    }

    // Swap health state — the health checker thread picks this up next cycle.
    let new_health = HealthState::from_config(&loaded.cfg.site);
    health_swap.store(Arc::new(new_health));

    // Clear response cache so stale entries don't survive a config change.
    if let Some(ref c) = cache {
        c.clear();
        info!("response cache cleared");
    }

    let sites = loaded.cfg.site.len();
    info!(sites, "config reloaded successfully");
}

// ─── Systemd sd_notify ─────────────────────────────────────

fn sd_notify_ready() {
    if let Ok(addr) = std::env::var("NOTIFY_SOCKET") {
        use std::os::unix::net::UnixDatagram;
        let sock = match UnixDatagram::unbound() {
            Ok(s) => s,
            Err(_) => return,
        };
        let path = if let Some(stripped) = addr.strip_prefix('@') {
            format!("\0{stripped}")
        } else {
            addr.clone()
        };
        let _ = sock.send_to(b"READY=1", &path);
    }
}

// ─── User management ───────────────────────────────────────

const BCRYPT_COST: u32 = 12;

fn cmd_user(action: UserAction) {
    match action {
        UserAction::Add { username, file } => cmd_user_add(&username, file.as_deref()),
        UserAction::Remove { username, file } => cmd_user_rm(&username, file.as_deref()),
        UserAction::List { file } => cmd_user_ls(file.as_deref()),
    }
}

fn cmd_user_add(username: &str, explicit_file: Option<&Path>) {
    paths::validate_username(username).unwrap_or_else(|e| die(&e));

    let path = paths::resolve_users_file(explicit_file);
    let mut uf = paths::load_users_file(&path).unwrap_or_else(|e| die(&e));

    if uf.user.contains_key(username) {
        die(&format!("user '{username}' already exists"));
    }

    let password = paths::read_password("Password: ").unwrap_or_else(|e| die(&e));

    // Ask for confirmation on interactive TTY.
    if std::io::stdin().is_terminal() {
        let confirm = paths::read_password("Confirm:  ").unwrap_or_else(|e| die(&e));
        if password != confirm {
            die("passwords do not match");
        }
    }

    let hash =
        bcrypt::hash(&password, BCRYPT_COST).unwrap_or_else(|e| die(&format!("bcrypt error: {e}")));

    uf.user.insert(
        username.to_string(),
        UserEntry {
            password_hash: hash,
        },
    );
    paths::save_users_file(&path, &uf).unwrap_or_else(|e| die(&e));

    eprintln!("added user '{}' to {}", username, path.display());
}

fn cmd_user_rm(username: &str, explicit_file: Option<&Path>) {
    let path = paths::resolve_users_file(explicit_file);
    let mut uf = paths::load_users_file(&path).unwrap_or_else(|e| die(&e));

    if uf.user.remove(username).is_none() {
        die(&format!(
            "user '{username}' not found in {}",
            path.display()
        ));
    }

    // Remove from all groups.
    for group in uf.group.values_mut() {
        group.members.retain(|m| m != username);
    }

    paths::save_users_file(&path, &uf).unwrap_or_else(|e| die(&e));
    eprintln!("removed user '{}' from {}", username, path.display());
}

fn cmd_user_ls(explicit_file: Option<&Path>) {
    let path = paths::resolve_users_file(explicit_file);
    let uf = paths::load_users_file(&path).unwrap_or_else(|e| die(&e));

    if uf.user.is_empty() {
        eprintln!("no users in {}", path.display());
        return;
    }

    // Build reverse map: username → list of groups.
    let mut user_groups: std::collections::HashMap<&str, Vec<&str>> =
        std::collections::HashMap::new();
    for (gname, group) in &uf.group {
        for member in &group.members {
            user_groups
                .entry(member.as_str())
                .or_default()
                .push(gname.as_str());
        }
    }

    let mut names: Vec<&String> = uf.user.keys().collect();
    names.sort();

    for name in names {
        if let Some(groups) = user_groups.get(name.as_str()) {
            let mut gs = groups.clone();
            gs.sort();
            println!("{}  ({})", name, gs.join(", "));
        } else {
            println!("{}", name);
        }
    }
}

// ─── bedstage init ──────────────────────────────────────────

fn cmd_init() {
    let is_root = unsafe { libc::getuid() } == 0;
    let (dir, port) = if is_root {
        (PathBuf::from("/etc/bedstage"), 80)
    } else {
        let home = std::env::var("HOME").unwrap_or_else(|_| die("$HOME not set"));
        (PathBuf::from(home).join(".config/bedstage"), 8000)
    };

    let config_path = dir.join("bedstage.toml");
    let users_path = dir.join("users.toml");

    if config_path.exists() {
        die(&format!("config already exists: {}", config_path.display()));
    }

    std::fs::create_dir_all(&dir)
        .unwrap_or_else(|e| die(&format!("failed to create {}: {e}", dir.display())));

    let config_content = [
        "# bedstage — reverse proxy configuration",
        "# https://github.com/sl4ppleware/bedstage",
        "",
        "[server]",
        &format!("listen = \"0.0.0.0:{port}\""),
        "# users_file = \"users.toml\"",
        "# auth_secret = \"$ENV:BEDSTAGE_SECRET\"",
        "# access_log = \"/var/log/bedstage/access.log\"",
        "# log_format = \"combined\"",
        "",
        "# [tls]",
        "# cert = \"/etc/ssl/cert.pem\"",
        "# key = \"/etc/ssl/key.pem\"",
        "",
        "[site.\"localhost\"]",
        "upstream = \"127.0.0.1:8080\"",
        "",
        "# [site.\"example.com\"]",
        "# upstream = [\"10.0.0.1:8080\", \"10.0.0.2:8080\"]",
        "# balance = \"round-robin\"",
        "# aliases = [\"www.example.com\"]",
        "#",
        "# [site.\"example.com\".headers]",
        "# hsts = true",
        "# nosniff = true",
        "#",
        "# [site.\"example.com\".static_files]",
        "# root = \"/var/www/example\"",
        "# precompressed = true",
        "#",
        "# [site.\"example.com\".auth]",
        "# enabled = true",
        "# allowed_groups = [\"editors\"]",
        "",
    ]
    .join("\n");

    std::fs::write(&config_path, &config_content)
        .unwrap_or_else(|e| die(&format!("failed to write {}: {e}", config_path.display())));

    // Create empty users.toml only if it doesn't exist.
    if !users_path.exists() {
        std::fs::write(&users_path, "# managed by: bedstage user add <name>\n")
            .unwrap_or_else(|e| die(&format!("failed to write {}: {e}", users_path.display())));
    }

    eprintln!(
        "created {}\ncreated {}",
        config_path.display(),
        users_path.display()
    );
    eprintln!();
    eprintln!("edit your config:");
    eprintln!("  {}", config_path.display());
    eprintln!();
    eprintln!("then start:");
    eprintln!("  bedstage run");
}

// ─── bedstage reload ────────────────────────────────────────

fn cmd_reload() {
    let my_pid = std::process::id() as i32;
    let mut found = None;

    if let Ok(proc_dir) = std::fs::read_dir("/proc") {
        for entry in proc_dir.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            let pid: i32 = match s.parse() {
                Ok(p) => p,
                Err(_) => continue,
            };
            if pid == my_pid {
                continue;
            }
            let comm = format!("/proc/{pid}/comm");
            if let Ok(val) = std::fs::read_to_string(&comm) {
                if val.trim() == "bedstage" {
                    found = Some(pid);
                    break;
                }
            }
        }
    }

    let pid = found.unwrap_or_else(|| die("no running bedstage process found"));
    let ret = unsafe { libc::kill(pid, libc::SIGHUP) };
    if ret == 0 {
        eprintln!("reload signal sent to pid {pid}");
    } else {
        die(&format!(
            "failed to signal pid {pid}: {}",
            std::io::Error::last_os_error()
        ));
    }
}

// ─── Helpers ────────────────────────────────────────────────

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1);
}

use std::io::IsTerminal;
