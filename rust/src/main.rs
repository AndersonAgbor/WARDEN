//! WARDEN — outbound link interception and analysis agent (Rust core).
//!
//! CLI mirroring the Python implementation:
//!
//! ```text
//! warden run                      watch for outbound links
//! warden once <url>               analyze one URL now
//! warden dashboard                browse the full analysis output
//! warden stats | verify           inspect the local store
//! warden selftest                 verify the installation end to end
//! ```

//! The `warden` binary: CLI over the core library.

use serde_json::{json, Value};
use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
use argon2::Argon2;
use std::process::ExitCode;
use warden::agent::Agent;
use warden::capture::ClipBackend;
use warden::client::EndpointClient;
use warden::config::{self, Config};
use warden::notify::console_block;
use warden::{dashboard, logging, store, urlutil, VERSION};

#[derive(Default)]
struct Cli {
    command: String,
    config: Option<String>,
    endpoint: Option<String>,
    secret: Option<String>,
    token: Option<String>,
    style: Option<String>,
    threshold: Option<String>,
    dry_run: bool,
    no_verify: bool,
    verbose: bool,
    duration: Option<f64>,
    json: bool,
    no_popup: bool,
    source: String,
    host: String,
    /// Override for whichever server subcommand is running. 0 = use config.
    port: u16,
    dashboard: bool,
    dashboard_port: u16,
    hosts_mode: Option<String>,
    upstream: Option<String>,
    doh_mode: Option<String>,
    positional: Vec<String>,
    help: bool,
}

const USAGE: &str = "\
warden — outbound link interception, analysis, and verdict popups

USAGE:
    warden [OPTIONS] <COMMAND> [ARGS]

COMMANDS:
    run                 Watch for outbound links (blocking)
    once <url>          Analyze a single URL or text blob now
    dashboard           Serve the local analysis dashboard
    proxy               Intercepting forward proxy: block by destination, no TLS decryption
    dns                 Local DNS resolver: wildcard blocking + query visibility
    doh                 Defeat DNS-over-HTTPS by sinking its bootstrap (no root needed)
    hosts               System-wide blocking via the hosts file (needs root to write)
    stats               Show store counters and audit-chain status
    verify              Verify the audit hash chain
    purge               Delete ALL local data (FR-CF-09)
    selftest            Verify the installation end to end
    password reset      Set a new administrator password (hidden input)

OPTIONS:
    --config <path>     Path to config.toml
    --endpoint <url>    Analysis endpoint base URL
    --secret <s>        HMAC secret shared with the endpoint
    --token <t>         Bearer token for the endpoint
    --style <s>         auto | dialog | notification | console | none
    --threshold <t>     all | suspicious | malicious | none
    --dry-run           Capture and log, never transmit
    --no-verify         Skip verdict signature verification (unsafe)
    -v, --verbose       Debug logging

RUN OPTIONS:
    --duration <secs>   Stop after N seconds (default: until interrupted)
    --dashboard         Also serve the dashboard

ONCE OPTIONS:
    --json              Print raw JSON
    --no-popup          Do not display a popup
    --source <s>        Label the observation source (default: clipboard)

HOSTS OPTIONS:
    --status            Show whether the block and the sync service are installed
    --dry-run           Print exactly what would be written; change nothing
    --sync              Write the block now (needs root)
    --uninstall         Remove the block from the hosts file (needs root)
    --install-service   Install the root background sync (needs root)
    --uninstall-service Remove the background sync (needs root)

DASHBOARD OPTIONS:
    --host <h>          Bind address (default: 127.0.0.1)
    --port <p>          Port (default: 8788)
";

fn parse_args(argv: Vec<String>) -> Result<Cli, String> {
    let mut cli = Cli {
        source: "clipboard".into(),
        host: "127.0.0.1".into(),
        port: 0,
        dashboard_port: 8788,
        ..Default::default()
    };
    let mut i = 0;
    while i < argv.len() {
        let arg = argv[i].clone();
        // Helper closure is avoided here so `i` borrows stay simple.
        macro_rules! value {
            ($name:expr) => {{
                i += 1;
                argv.get(i)
                    .cloned()
                    .ok_or_else(|| format!("{} requires a value", $name))?
            }};
        }
        match arg.as_str() {
            "-h" | "--help" => cli.help = true,
            "-V" | "--version" => {
                println!("warden {VERSION}");
                std::process::exit(0);
            }
            "--config" => cli.config = Some(value!("--config")),
            "--endpoint" => cli.endpoint = Some(value!("--endpoint")),
            "--secret" => cli.secret = Some(value!("--secret")),
            "--token" => cli.token = Some(value!("--token")),
            "--style" => cli.style = Some(value!("--style")),
            "--threshold" => cli.threshold = Some(value!("--threshold")),
            "--duration" => {
                let raw = value!("--duration");
                cli.duration = Some(
                    raw.parse::<f64>()
                        .map_err(|_| format!("bad --duration {raw:?}"))?,
                );
            }
            "--source" => cli.source = value!("--source"),
            "--host" => cli.host = value!("--host"),
            "--port" => {
                let raw = value!("--port");
                cli.port = raw
                    .parse::<u16>()
                    .map_err(|_| format!("bad --port {raw:?}"))?;
            }
            "--dry-run" => cli.dry_run = true,
            // `warden hosts` modes -- only meaningful with the hosts command,
            // which validates that below.
            "--status" => cli.hosts_mode = Some("status".into()),
            "--sync" => cli.hosts_mode = Some("sync".into()),
            "--uninstall" => cli.hosts_mode = Some("uninstall".into()),
            "--install-service" => cli.hosts_mode = Some("install-service".into()),
            "--upstream" => cli.upstream = Some(value!("--upstream")),
            "--sink" => cli.doh_mode = Some("sink".into()),
            "--unsink" => cli.doh_mode = Some("unsink".into()),
            "--list" => cli.doh_mode = Some("list".into()),

            "--uninstall-service" => cli.hosts_mode = Some("uninstall-service".into()),
            "--no-verify" => cli.no_verify = true,
            "--dashboard" => cli.dashboard = true,
            "--dashboard-port" => {
                let raw = value!("--dashboard-port");
                cli.dashboard_port = raw
                    .parse::<u16>()
                    .map_err(|_| format!("bad --dashboard-port {raw:?}"))?;
            }
            "--json" => cli.json = true,
            "--no-popup" => cli.no_popup = true,
            "-v" | "--verbose" => cli.verbose = true,
            other if other.starts_with('-') => return Err(format!("unknown option {other}")),
            _ => {
                if cli.command.is_empty() {
                    cli.command = arg;
                } else {
                    cli.positional.push(arg);
                }
            }
        }
        i += 1;
    }
    Ok(cli)
}

fn load(cli: &Cli) -> Result<Config, String> {
    let mut cfg = Config::load(cli.config.as_deref().map(std::path::Path::new))?;
    if let Some(v) = &cli.endpoint {
        cfg.endpoint.base_url = v.clone();
    }
    if let Some(v) = &cli.secret {
        cfg.endpoint.signing_secret = v.clone();
    }
    if let Some(v) = &cli.token {
        cfg.endpoint.token = v.clone();
    }
    if let Some(v) = &cli.style {
        cfg.presentation.popup_style = v.clone();
    }
    if let Some(v) = &cli.threshold {
        cfg.presentation.threshold = v.clone();
    }
    if cli.dry_run {
        cfg.agent.dry_run = true;
    }
    if cli.no_verify {
        cfg.endpoint.verify_signature = false;
    }
    Ok(cfg)
}

fn store_path() -> std::path::PathBuf {
    config::data_dir().join("warden.db")
}

fn open_store(cfg: &Config) -> Result<store::Store, String> {
    store::Store::open(&store_path(), cfg.storage.audit_hash_chain)
}

// --------------------------------------------------------------------------- //
// Commands
// --------------------------------------------------------------------------- //
fn cmd_run(cli: &Cli, cfg: Config) -> Result<i32, String> {
    let cfg_run = cfg.clone();
    let store = open_store(&cfg)?;
    let dashboard_cfg = cfg.clone();
    let dashboard_cfg_path = cli
        .config
        .clone()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(config::default_config_path);
    let mut agent = Agent::new_default(cfg, store);
    agent.set_config_path(Some(dashboard_cfg_path.clone()));

    println!("WARDEN {VERSION} — watching for outbound links");
    println!("  endpoint : {}", agent.client.base_url());
    println!("  channels : {}", agent.channel_names().join(", "));
    println!("  store    : {}", store_path().display());

    if cli.dashboard {
        // Its own SQLite connection: WAL allows concurrent readers alongside
        // the agent's writer.
        let cfg2 = dashboard_cfg;
        let host = cli.host.clone();
        let port = if cli.port != 0 {
            cli.port
        } else {
            cli.dashboard_port
        };
        let cfg_path = dashboard_cfg_path;
        std::thread::spawn(move || {
            if let Ok(s) = open_store(&cfg2) {
                let _ = dashboard::serve(&s, &host, port, Some(cfg_path));
            }
        });
        println!("  dashboard: http://{}:{}", cli.host, cli.port);
    }

    // ── Interception subsystems ────────────────────────────────────────────
    // These used to require separate `warden proxy` / `warden dns` invocations.
    // Running them here means one process is the whole defence, which is what
    // "an app that runs in the background" should mean.
    let mut subsystem_notes = Vec::new();

    if cfg_run.proxy.enabled {
        let pcfg = cfg_run.clone();
        let port = pcfg.proxy.port;
        std::thread::spawn(move || {
            let proxy = warden::proxy::Proxy::new(pcfg);
            if let Err(e) = proxy.run() {
                // A bind failure must not take the agent down with it: capture
                // and DNS keep working even if the proxy cannot start.
                warden::log_error!("proxy", "proxy stopped: {e}");
                eprintln!("  !! proxy failed: {e}");
            }
        });
        subsystem_notes.push(format!(
            "proxy    : 127.0.0.1:{port} (block by destination)"
        ));
    }

    if cfg_run.dns.enabled {
        let dcfg = cfg_run.clone();
        let port = dcfg.dns.port;
        std::thread::spawn(move || {
            let server = warden::dns::DnsServer::new(&dcfg);
            if let Err(e) = server.run(port) {
                warden::log_error!("dns", "resolver stopped: {e}");
                eprintln!("  !! dns failed: {e}");
            }
        });
        subsystem_notes.push(format!(
            "dns      : 127.0.0.1:{port} (wildcards{}); needs root for port 53",
            if cfg_run.dns.wildcard_subdomains {
                " on"
            } else {
                " off"
            }
        ));
    }

    if cfg_run.enforcement.sink_doh_providers {
        subsystem_notes.push(format!(
            "doh      : {} provider hostnames sunk",
            warden::doh::DOH_PROVIDERS.len()
        ));
    }

    for note in &subsystem_notes {
        println!("  {note}");
    }
    if cfg_run.enforcement.enabled && !cfg_run.dns.enabled && !cfg_run.proxy.enabled {
        println!("  hint     : set [dns] enabled = true for wildcard blocking + query log");
    }

    println!("  Ctrl-C to stop.\n");

    agent.run(cli.duration);

    println!("\n--- session summary ---");
    let status = agent.status();
    if let Some(stats) = status.get("stats").and_then(|v| v.as_object()) {
        for (key, value) in stats {
            println!("  {key:<16} {value}");
        }
    }
    println!(
        "  {:<16} {}",
        "queue",
        status.get("queue").cloned().unwrap_or_default()
    );
    println!(
        "  {:<16} {}",
        "uptime_s",
        status.get("uptime_s").cloned().unwrap_or_default()
    );
    Ok(0)
}

fn cmd_once(cli: &Cli, cfg: Config) -> Result<i32, String> {
    let target = cli
        .positional
        .first()
        .cloned()
        .ok_or_else(|| "once requires a URL argument".to_string())?;

    let store = open_store(&cfg)?;
    let style = cfg.presentation.popup_style.clone();
    let mut agent = Agent::new(cfg, store, Vec::new());
    // `once` renders inline so the popup is visible before the process exits.
    agent.sync_popups = true;
    // This command already prints the verdict block, so a console-style popup
    // would just duplicate it. Only render a popup that adds something the
    // terminal does not show.
    agent.popups_enabled = !cli.no_popup && !matches!(style.as_str(), "console" | "none");

    let outcomes = agent.process_text(&target, &cli.source);
    if outcomes.is_empty() {
        eprintln!("No usable http(s) URL found in: {target:?}");
        return Ok(2);
    }

    if cli.json {
        let arr: Vec<Value> = outcomes
            .iter()
            .map(|o| {
                json!({
                    "observation": o.observation,
                    "verdict": o.verdict,
                    "disposition": o.disposition,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&arr).unwrap_or_default());
        return Ok(0);
    }

    let mut code = 0;
    for outcome in &outcomes {
        match &outcome.verdict {
            Some(verdict) => {
                println!("{}", console_block(verdict, &outcome.observation));
                if outcome.disposition == "cache_hit" {
                    println!("  (served from local cache — no network request)\n");
                } else {
                    println!();
                }
            }
            None => {
                eprintln!(
                    "Not analyzed ({}){}",
                    outcome.disposition,
                    outcome
                        .error
                        .as_deref()
                        .map(|e| format!(": {e}"))
                        .unwrap_or_default()
                );
                code = 3;
            }
        }
    }
    Ok(code)
}

fn cmd_dashboard(cli: &Cli, cfg: Config) -> Result<i32, String> {
    let store = open_store(&cfg)?;
    let dash_port = if cli.port != 0 { cli.port } else { 8788 };
    println!(
        "WARDEN dashboard on http://{}:{}  (Ctrl-C to stop)",
        cli.host, dash_port
    );
    let cfg_path = cli
        .config
        .clone()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(config::default_config_path);
    dashboard::serve(&store, &cli.host, dash_port, Some(cfg_path))
        .map_err(|e| format!("dashboard: {e}"))?;
    Ok(0)
}

fn cmd_stats(cfg: Config) -> Result<i32, String> {
    let store = open_store(&cfg)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&store.counters()).unwrap_or_default()
    );
    let (intact, checked) = store.verify_chain();
    println!(
        "audit chain: {} ({checked} records)",
        if intact { "intact" } else { "BROKEN" }
    );
    Ok(if intact { 0 } else { 1 })
}

/// FR-CF-09: the user must be able to erase everything the agent has stored.
fn cmd_purge(cfg: Config) -> Result<i32, String> {
    let store = open_store(&cfg)?;
    let before = store.counters();
    store.purge_all();
    let after = store.counters();
    println!("Purged all local data.");
    println!("  before: {before}");
    println!("  after : {after}");
    println!("  store : {}", store_path().display());
    Ok(0)
}

fn cmd_verify(cfg: Config) -> Result<i32, String> {
    let store = open_store(&cfg)?;
    let (intact, checked) = store.verify_chain();
    if intact {
        println!("OK: audit hash chain over {checked} records");
        Ok(0)
    } else {
        println!("FAILED: audit hash chain broken at record {checked}");
        Ok(1)
    }
}

fn cmd_selftest(_cli: &Cli, cfg: Config) -> Result<i32, String> {
    println!("WARDEN self-test (Rust core {VERSION})\n");
    let mut failures: Vec<String> = Vec::new();

    // 1. extraction + redaction
    let found = urlutil::extract_urls("see https://Example.COM/a?token=SECRET123&utm_source=x now");
    println!("  extract       : {found:?}");
    if found.is_empty() {
        failures.push("extract_urls found nothing".into());
    } else {
        let r = urlutil::redact(&found[0], &[], &[], true);
        println!("  redact        : {}  stripped={:?}", r.url, r.stripped);
        if r.url.contains("SECRET123") {
            failures.push("redaction leaked a secret value".into());
        }
        if !r.applied || !r.stripped.iter().any(|s| s == "utm_source") {
            failures.push("tracking parameter not stripped".into());
        }
        let host = urlutil::host_of(&urlutil::canonicalize(&found[0]));
        if host != "example.com" {
            failures.push(format!("canonicalize produced host {host:?}"));
        }
    }

    // 2. clipboard bridge
    #[cfg(target_os = "macos")]
    {
        if warden::capture::backend_macos::MacPasteboard::available() {
            let mut b = warden::capture::backend_macos::MacPasteboard::new();
            let start = std::time::Instant::now();
            for _ in 0..500 {
                b.token();
            }
            let per = start.elapsed().as_micros() as f64 / 500.0;
            let (app, _, _) = b.foreground();
            println!(
                "  clipboard     : NSPasteboard bridge ok ({per:.0} µs/poll), frontmost={app:?}"
            );
            if per > 200.0 {
                failures.push(format!("clipboard poll too slow ({per:.0} µs)"));
            }
        } else {
            failures.push("NSPasteboard bridge unavailable".into());
        }
    }
    #[cfg(target_os = "windows")]
    {
        let mut b = warden::capture::backend_windows::WindowsClipboard::new();
        println!(
            "  clipboard     : Win32 backend loaded (sequence={})",
            b.token()
        );
    }

    // 3. endpoint reachability
    let client = EndpointClient::new(&cfg);
    let healthy = client.health();
    println!(
        "  endpoint      : {}",
        if healthy {
            format!("reachable at {}", client.base_url())
        } else {
            format!("NOT reachable at {}", client.base_url())
        }
    );

    // 4. signed round trip — proves the HMAC contract matches the server
    if healthy {
        let mut c2 = EndpointClient::new(&cfg);
        let observation = json!({
            "observation_id": "00000000-0000-4000-8000-000000000001",
            "event_id": "00000000-0000-4000-8000-000000000002",
            "url": "https://example.com/selftest",
            "observed_at": warden::agent::iso8601_now(),
            "source": "clipboard",
            "attribution": "high",
            "context": {},
            "flags": [],
            "redaction": {"applied": false, "stripped_params": []},
            "client": {"version": VERSION, "contract_version": "1.0",
                       "os": warden::agent::os_tag(), "device_id": "00000000-0000-4000-8000-000000000003"}
        });
        let result = c2.analyze(&observation);
        if result.ok {
            println!(
                "  round trip    : verified verdict received ({})",
                result
                    .verdict
                    .as_ref()
                    .and_then(|v| v.get("verdict"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("?")
            );
        } else {
            failures.push(format!(
                "round trip failed: {} ({})",
                result.error.unwrap_or_default(),
                result.code.unwrap_or_default()
            ));
        }
        if cfg.endpoint.signing_secret.is_empty() && cfg.endpoint.verify_signature {
            failures.push("endpoint.signing_secret is empty — verdicts cannot be verified".into());
        }
    } else {
        failures.push(format!("endpoint not reachable at {}", client.base_url()));
    }

    println!();
    if failures.is_empty() {
        println!("All checks passed.");
        Ok(0)
    } else {
        println!("FAILED:");
        for f in &failures {
            println!("  - {f}");
        }
        Ok(1)
    }
}

// --------------------------------------------------------------------------- //
fn run() -> Result<i32, String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let cli = parse_args(argv)?;

    if cli.help {
        println!("{USAGE}");
        return Ok(0);
    }
    if cli.command.is_empty() {
        eprintln!("{USAGE}");
        return Ok(1);
    }

    // Password recovery must work even when the normal app config is damaged
    // or unavailable, so handle it before loading configuration.
    if cli.command == "password" {
        return cmd_password(&cli);
    }

    let cfg = load(&cli)?;
    if cli.verbose {
        logging::set_level("debug");
    } else {
        logging::set_level(&cfg.agent.log_level);
    }

    match cli.command.as_str() {
        "run" => cmd_run(&cli, cfg),
        "once" => cmd_once(&cli, cfg),
        "dashboard" => cmd_dashboard(&cli, cfg),
        "hosts" => cmd_hosts(&cli),
        "proxy" => cmd_proxy(&cli, cfg),
        "dns" => cmd_dns(&cli, cfg),
        "doh" => cmd_doh(&cli),
        "stats" => cmd_stats(cfg),
        "verify" => cmd_verify(cfg),
        "purge" => cmd_purge(cfg),
        "selftest" => cmd_selftest(&cli, cfg),
        other => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    }
}

fn cmd_password(cli: &Cli) -> Result<i32, String> {
    if cli.positional.as_slice() != ["reset"] {
        return Err(format!("usage: {} password reset", exe_name()));
    }

    eprintln!("Enter a new administrator password (minimum 12 characters). Input is hidden.");
    let password = rpassword::prompt_password("New password: ")
        .map_err(|e| format!("could not read password: {e}"))?;
    let confirm = rpassword::prompt_password("Confirm password: ")
        .map_err(|e| format!("could not read confirmation: {e}"))?;
    if password != confirm {
        return Err("passwords do not match; password was not changed".into());
    }
    if password.chars().count() < 12 {
        return Err("password must be at least 12 characters; password was not changed".into());
    }
    if password.len() > 256 {
        return Err("password must be 256 bytes or fewer; password was not changed".into());
    }

    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| format!("could not hash password: {e}"))?
        .to_string();
    let data_dir = config::data_dir();
    std::fs::create_dir_all(&data_dir)
        .map_err(|e| format!("could not create {}: {e}", data_dir.display()))?;
    let path = data_dir.join("admin_password.hash");
    std::fs::write(&path, hash)
        .map_err(|e| format!("could not write {}: {e}", path.display()))?;
    println!("Administrator password updated.");
    println!("Restart WARDEN for the dashboard to use the new password.");
    Ok(0)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code as u8),
        Err(message) => {
            eprintln!("warden: {message}");
            ExitCode::from(2)
        }
    }
}

// --------------------------------------------------------------------------- //
// `warden hosts` — system-wide blocking via the hosts file.
//
// The agent stays unprivileged; this command is the only thing that needs root,
// and it says so instead of trying to escalate.
// --------------------------------------------------------------------------- //
fn cmd_hosts(cli: &Cli) -> Result<i32, String> {
    // `--dry-run` is ALSO the global "agent never transmits" flag, so for the
    // hosts command it has to be disambiguated here rather than in the parser.
    let computed;
    let mode = match cli.hosts_mode.as_deref() {
        Some(m) => m,
        None if cli.dry_run => {
            computed = "dry-run".to_string();
            computed.as_str()
        }
        None => "status",
    };
    let path = warden::hosts_block::hosts_path();

    // Every mutating mode needs root. Report the exact command rather than
    // silently failing or attempting to escalate.
    let needs_root = matches!(
        mode,
        "sync" | "uninstall" | "install-service" | "uninstall-service"
    );
    if needs_root && !warden::hosts_block::is_root() {
        println!("This needs root. Re-run with sudo:\n");
        println!("  sudo {} hosts --{}", exe_name(), mode);
        return Ok(2);
    }

    match mode {
        "status" => {
            let domains = warden::hosts_block::status_at(&path)?;
            let svc = warden::service::status();
            println!("hosts file   : {}", path.display());
            println!("blocked      : {} domain(s)", domains.len());
            if !domains.is_empty() {
                let preview: Vec<&String> = domains.iter().take(8).collect();
                println!(
                    "               {}{}",
                    preview.iter().map(|d| d.as_str()).collect::<Vec<_>>().join(", "),
                    if domains.len() > 8 { ", …" } else { "" }
                );
            }
            println!("sync service : {}", if svc.installed { "installed" } else { "NOT installed" });
            println!("               {}", svc.detail);
            println!();
            println!("Note: a hosts block is bypassed by DNS-over-HTTPS (Chrome \"Secure DNS\").");
            println!("      The browser extension covers that case; the two are complementary.");
            if !svc.installed {
                println!();
                println!("Enable it with:");
                println!("  sudo {} hosts --sync              # write once", exe_name());
                println!("  sudo {} hosts --install-service   # keep it in sync", exe_name());
            }
            Ok(0)
        }
        "dry-run" => {
            let report = warden::hosts_block::sync(true)?;
            println!("--- preview for {} ---", report.path);
            println!("{}", report.preview);
            println!(
                "{} domain(s): +{} -{} (dry run, nothing written)",
                report.total, report.added, report.removed
            );
            Ok(0)
        }
        "sync" => {
            let report = warden::hosts_block::sync(false)?;
            if report.unchanged {
                println!("already in sync — {} domain(s), no change written", report.total);
            } else {
                println!(
                    "wrote {} — {} domain(s) (+{} -{})",
                    report.path, report.total, report.added, report.removed
                );
            }
            Ok(0)
        }
        "uninstall" => {
            // An empty domain list removes the block (splice semantics).
            let report = warden::hosts_block::sync_at(&path, &[], false)?;
            println!("removed the WARDEN block from {} ({} domain(s) unblocked)", report.path, report.removed);
            Ok(0)
        }
        "install-service" => {
            let spec = warden::service::ServiceSpec::new(
                std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?,
            );
            let msg = warden::service::install(&spec)?;
            println!("{msg}");
            println!("\nThe block will re-sync every {}s.", spec.interval_secs);
            Ok(0)
        }
        "uninstall-service" => {
            let msg = warden::service::uninstall()?;
            println!("{msg}");
            println!("The hosts block itself is untouched — remove it with `hosts --uninstall`.");
            Ok(0)
        }
        other => Err(format!(
            "unknown hosts mode {other:?}\n\n  warden hosts --status | --dry-run | --sync | --uninstall | --install-service | --uninstall-service"
        )),
    }
}

fn exe_name() -> String {
    std::env::current_exe()
        .ok()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "warden".into())
}

// --------------------------------------------------------------------------- //
// `warden proxy` — intercepting forward proxy.
// --------------------------------------------------------------------------- //
fn cmd_proxy(cli: &Cli, cfg: Config) -> Result<i32, String> {
    let port = if cli.port != 0 {
        cli.port
    } else {
        cfg.proxy.port
    };
    let mut cfg = cfg;
    cfg.proxy.port = port;

    println!("WARDEN proxy — intercepting forward proxy");
    println!("  listening : 127.0.0.1:{port}  (loopback only)");
    println!("  endpoint  : {}", cfg.endpoint.base_url);
    println!(
        "  analysis  : {}",
        if cfg.proxy.analyze_on_first_sight {
            "on — unseen hosts are classified once, then cached"
        } else {
            "off — only the local block list is enforced"
        }
    );
    println!();
    println!("Point a client at it, e.g.:");
    println!("  curl -x http://127.0.0.1:{port} https://example.com");
    println!("  # system-wide (needs admin):");
    println!("  sudo networksetup -setwebproxy Wi-Fi 127.0.0.1 {port}");
    println!("  sudo networksetup -setsecurewebproxy Wi-Fi 127.0.0.1 {port}");
    println!();
    println!("Nothing is decrypted: HTTPS is refused at CONNECT by host name.");
    println!("Ctrl-C to stop.");

    let proxy = warden::proxy::Proxy::new(cfg);
    proxy.run().map(|_| 0)
}

// --------------------------------------------------------------------------- //
// `warden dns` — local resolver with wildcard blocking and query logging.
// --------------------------------------------------------------------------- //
fn cmd_dns(cli: &Cli, cfg: Config) -> Result<i32, String> {
    let port = if cli.port != 0 {
        cli.port
    } else {
        cfg.dns.port
    };
    let mut cfg = cfg;
    cfg.dns.port = port;
    if let Some(u) = &cli.upstream {
        cfg.dns.upstream = u.clone();
    }

    println!("WARDEN DNS resolver");
    println!("  listening : 127.0.0.1:{port} (udp+tcp, loopback only)");
    println!("  upstream  : {}", cfg.dns.upstream);
    println!(
        "  wildcards : {}",
        if cfg.dns.wildcard_subdomains {
            "on — one entry blocks every subdomain of it"
        } else {
            "off — exact names only"
        }
    );
    println!(
        "  logging   : {}",
        if cfg.dns.log_queries {
            "on — every query, blocked or not"
        } else {
            "off"
        }
    );
    println!();
    println!("Try it without touching your system settings:");
    println!("  dig @127.0.0.1 -p {port} pornhub.com +short      # -> 0.0.0.0");
    println!("  dig @127.0.0.1 -p {port} example.com +short      # -> real answer");
    println!();
    if port == 53 {
        println!("Point the system at it (needs root):");
        println!("  sudo networksetup -setdnsservers Wi-Fi 127.0.0.1");
        println!("  sudo networksetup -setdnsservers Wi-Fi Empty     # revert");
    } else {
        println!("Port {port} is unprivileged — nothing system-wide is affected.");
    }
    println!();
    println!("Note: DNS-over-HTTPS bypasses this entirely, exactly like the hosts file.");
    println!("Ctrl-C to stop.");

    let server = warden::dns::DnsServer::new(&cfg);
    server.run(port).map(|_| 0)
}

// --------------------------------------------------------------------------- //
// `warden doh` — defeat DNS-over-HTTPS by sinking its bootstrap.
// --------------------------------------------------------------------------- //
fn cmd_doh(cli: &Cli) -> Result<i32, String> {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    let browsers = warden::doh::detect_browsers(std::path::Path::new(&home));

    match cli.doh_mode.as_deref().unwrap_or("status") {
        "list" => {
            println!(
                "Known DoH/DoT providers ({}):",
                warden::doh::DOH_PROVIDERS.len()
            );
            for p in warden::doh::DOH_PROVIDERS {
                println!("  {p}");
            }
            println!();
            println!("Sinking these breaks DoH, because a DoH client must resolve its");
            println!("own provider through the system resolver before it can use it.");
            Ok(0)
        }
        "sink" => {
            let mut bl = warden::enforcement::Blocklist::load(
                warden::enforcement::Blocklist::default_path(),
            );
            let mut added = 0;
            for p in warden::doh::DOH_PROVIDERS {
                if bl.add(p, "doh") {
                    added += 1;
                }
            }
            bl.save()?;
            println!(
                "sunk {added} DoH provider(s); block list now {} domain(s)",
                bl.len()
            );
            println!();
            println!("These now resolve to 0.0.0.0 through the DNS resolver and the");
            println!("hosts block. Chrome's default 'automatic' mode falls back to the");
            println!("system resolver; 'secure' mode fails closed and DNS stops.");
            println!();
            println!("Re-run your DNS resolver / hosts sync to pick this up:");
            println!("  warden dns            (and: sudo warden hosts --sync)");
            Ok(0)
        }
        "unsink" => {
            let mut bl = warden::enforcement::Blocklist::load(
                warden::enforcement::Blocklist::default_path(),
            );
            let mut removed = 0;
            for p in warden::doh::DOH_PROVIDERS {
                if bl.remove(p) {
                    removed += 1;
                }
            }
            bl.save()?;
            println!(
                "removed {removed} DoH provider(s); block list now {} domain(s)",
                bl.len()
            );
            println!("DoH is unblocked again — note that this re-opens the DoH bypass.");
            Ok(0)
        }
        _ => {
            println!("DNS-over-HTTPS status");
            println!();
            let mut hiding = 0;
            if browsers.is_empty() {
                println!("  no browser profiles found");
            }
            for b in &browsers {
                let mark = if b.state.hides_dns() {
                    "HIDES DNS"
                } else {
                    "ok"
                };
                if b.state.hides_dns() {
                    hiding += 1;
                }
                println!(
                    "  {:<8} {:<24} {:<10} {}",
                    b.browser,
                    b.profile,
                    b.state.as_str(),
                    mark
                );
                if b.state.hides_dns() {
                    println!("           -> {}", b.remedy);
                    if let Some(t) = &b.template {
                        println!("           -> template: {t}");
                    }
                }
            }
            if hiding > 0 {
                println!();
                println!(
                    "{hiding} profile(s) are configured to hide DNS from the system resolver."
                );
                println!("Two ways to close that, neither needing root for the mechanism:");
                println!("  1. turn Secure DNS off in the browser (above) — most reliable");
                println!("  2. warden doh --sink   — break the DoH bootstrap instead");
                println!();
                println!("DoH protects DNS from your network operator; local filtering needs");
                println!("DNS to be visible locally. You cannot have both.");
            } else if !browsers.is_empty() {
                println!();
                println!("All profiles use the system resolver, so DNS blocking applies.");
            }
            Ok(0)
        }
    }
}
