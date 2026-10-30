//! The privileged background service that keeps the system hosts file in sync.
//!
//! ## Why a separate service
//!
//! Writing `/etc/hosts` (or `%SystemRoot%\System32\drivers\etc\hosts`) needs
//! root/Administrator. The agent itself runs **unprivileged on purpose** and must
//! never escalate — so the split is:
//!
//! ```text
//!   agent (you)                         root service (installed once)
//!   ───────────                         ────────────────────────────
//!   observes -> verdict -> blocklist.json  ──▶  warden hosts --sync  ──▶  /etc/hosts
//! ```
//!
//! The agent writes `blocklist.json` as it always has. This module installs a
//! tiny root job that runs `warden hosts --sync` on a timer, so blocking keeps
//! working with **no browser extension installed at all**.
//!
//! ## Honest limits (also surfaced in the settings page)
//!
//! A hosts-file block is bypassed by:
//!   * **DNS-over-HTTPS / DNS-over-TLS** — Chrome's "Secure DNS" and Firefox's
//!     DoH resolve elsewhere entirely, so the hosts entry is never consulted.
//!     The browser extension is what covers that case.
//!   * apps with a hard-coded resolver or a hard-coded IP address.
//!   * a hosts file that has no wildcard support — we enumerate `domain` and
//!     `www.domain` only, so an arbitrary subdomain can still resolve.
//!
//! It is therefore **complementary** to the extension, not a replacement: the
//! hosts block covers every ordinary app on the machine, the extension covers
//! the browser even when DoH is on.
//!
//! SRS refs: extends §1.2 (enforcement) beyond the browser, C-06 (opt-in).

use std::path::PathBuf;

pub const SERVICE_LABEL: &str = "com.warden.hostssync";
pub const SYSTEMD_SERVICE: &str = "warden-hostssync.service";
pub const SYSTEMD_TIMER: &str = "warden-hostssync.timer";
pub const WINDOWS_TASK: &str = "WARDEN hosts sync";

/// Default sync cadence. Frequent enough to feel immediate, cheap enough to
/// ignore: the sync is a file read plus a no-op write when nothing changed.
pub const DEFAULT_INTERVAL_SECS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceFlavour {
    LaunchDaemon,
    Systemd,
    ScheduledTask,
    Unsupported,
}

pub fn flavour() -> ServiceFlavour {
    if cfg!(target_os = "macos") {
        ServiceFlavour::LaunchDaemon
    } else if cfg!(target_os = "linux") {
        ServiceFlavour::Systemd
    } else if cfg!(target_os = "windows") {
        ServiceFlavour::ScheduledTask
    } else {
        ServiceFlavour::Unsupported
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    /// Absolute path to the `warden` binary.
    pub program: PathBuf,
    pub interval_secs: u64,
}

impl ServiceSpec {
    pub fn new(program: PathBuf) -> Self {
        Self {
            program,
            interval_secs: DEFAULT_INTERVAL_SECS,
        }
    }

    /// The argument list the service runs. Kept as a method so every generator
    /// stays in agreement about what the job actually does.
    pub fn args(&self) -> Vec<String> {
        vec!["hosts".into(), "--sync".into()]
    }
}

// --------------------------------------------------------------------------- //
// macOS
// --------------------------------------------------------------------------- //
pub fn launchdaemon_plist(spec: &ServiceSpec) -> String {
    // Escape XML so a path containing & or < cannot produce a malformed plist.
    let exe = xml_escape(&spec.program.to_string_lossy());
    let args: String = spec
        .args()
        .iter()
        .map(|a| format!("        <string>{}</string>\n", xml_escape(a)))
        .collect();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{SERVICE_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
{args}    </array>
    <key>StartInterval</key>
    <integer>{}</integer>
    <key>RunAtLoad</key>
    <true/>
    <key>ProcessType</key>
    <string>Background</string>
    <key>StandardOutPath</key>
    <string>/var/log/{SERVICE_LABEL}.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/{SERVICE_LABEL}.log</string>
</dict>
</plist>
"#,
        spec.interval_secs
    )
}

pub fn launchdaemon_path() -> PathBuf {
    PathBuf::from(format!("/Library/LaunchDaemons/{SERVICE_LABEL}.plist"))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

// --------------------------------------------------------------------------- //
// Linux
// --------------------------------------------------------------------------- //
pub fn systemd_service(spec: &ServiceSpec) -> String {
    let mut cmd = shell_quote(&spec.program.to_string_lossy());
    for a in spec.args() {
        cmd.push(' ');
        cmd.push_str(&shell_quote(&a));
    }
    format!(
        r#"[Unit]
Description=WARDEN system-wide hosts block sync
Documentation=https://github.com/warden
After=network.target

[Service]
Type=oneshot
ExecStart={cmd}
Nice=10
"#
    )
}

pub fn systemd_timer(spec: &ServiceSpec) -> String {
    format!(
        r#"[Unit]
Description=Run the WARDEN hosts sync periodically

[Timer]
OnBootSec=1min
OnUnitActiveSec={}s
Unit={SYSTEMD_SERVICE}

[Install]
WantedBy=timers.target
"#,
        spec.interval_secs
    )
}

pub fn systemd_dir() -> PathBuf {
    PathBuf::from("/etc/systemd/system")
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:@".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

// --------------------------------------------------------------------------- //
// Windows
// --------------------------------------------------------------------------- //
/// `schtasks` argument list for a SYSTEM-level repeating task.
pub fn windows_task_args(spec: &ServiceSpec) -> Vec<String> {
    let minutes = (spec.interval_secs / 60).max(1);
    let mut tr = format!("\"{}\"", spec.program.to_string_lossy());
    for a in spec.args() {
        tr.push(' ');
        tr.push_str(&a);
    }
    vec![
        "/Create".into(),
        "/TN".into(),
        WINDOWS_TASK.into(),
        "/TR".into(),
        tr,
        "/SC".into(),
        "MINUTE".into(),
        "/MO".into(),
        minutes.to_string(),
        "/RU".into(),
        "SYSTEM".into(),
        "/RL".into(),
        "HIGHEST".into(),
        "/F".into(),
    ]
}

// --------------------------------------------------------------------------- //
// Install / uninstall / status
// --------------------------------------------------------------------------- //
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceStatus {
    pub installed: bool,
    pub path: String,
    pub detail: String,
}

/// Write the service definition and load it. Requires root; callers must check
/// [`crate::hosts_block::is_root`] first and print the `sudo` command otherwise.
pub fn install(spec: &ServiceSpec) -> Result<String, String> {
    match flavour() {
        ServiceFlavour::LaunchDaemon => {
            let path = launchdaemon_path();
            let body = launchdaemon_plist(spec);
            std::fs::write(&path, body).map_err(|e| format!("write {}: {e}", path.display()))?;
            // Best-effort load; report the manual command if launchctl is unavailable.
            let out = std::process::Command::new("launchctl")
                .args(["bootstrap", "system"])
                .arg(&path)
                .output();
            let loaded = matches!(&out, Ok(o) if o.status.success());
            Ok(format!(
                "wrote {}\nlaunchctl bootstrap system: {}\nif that failed, run:\n  sudo launchctl bootstrap system {}",
                path.display(),
                if loaded { "ok" } else { "failed (already loaded, or macOS < 10.10)" },
                path.display()
            ))
        }
        ServiceFlavour::Systemd => {
            let dir = systemd_dir();
            let svc = dir.join(SYSTEMD_SERVICE);
            let tmr = dir.join(SYSTEMD_TIMER);
            std::fs::write(&svc, systemd_service(spec))
                .map_err(|e| format!("write {}: {e}", svc.display()))?;
            std::fs::write(&tmr, systemd_timer(spec))
                .map_err(|e| format!("write {}: {e}", tmr.display()))?;
            let _ = std::process::Command::new("systemctl")
                .arg("daemon-reload")
                .output();
            let _ = std::process::Command::new("systemctl")
                .args(["enable", "--now", SYSTEMD_TIMER])
                .output();
            Ok(format!("wrote {}\nwrote {}", svc.display(), tmr.display()))
        }
        ServiceFlavour::ScheduledTask => {
            let out = std::process::Command::new("schtasks")
                .args(windows_task_args(spec))
                .output()
                .map_err(|e| format!("schtasks: {e}"))?;
            Ok(format!(
                "schtasks exit={} {}",
                out.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&out.stdout).trim()
            ))
        }
        ServiceFlavour::Unsupported => Err("no supported service manager on this platform".into()),
    }
}

pub fn uninstall() -> Result<String, String> {
    match flavour() {
        ServiceFlavour::LaunchDaemon => {
            let path = launchdaemon_path();
            let _ = std::process::Command::new("launchctl")
                .args(["bootout", "system"])
                .arg(&path)
                .output();
            match std::fs::remove_file(&path) {
                Ok(()) => Ok(format!("removed {}", path.display())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    Ok(format!("{} was not installed", path.display()))
                }
                Err(e) => Err(format!("remove {}: {e}", path.display())),
            }
        }
        ServiceFlavour::Systemd => {
            let _ = std::process::Command::new("systemctl")
                .args(["disable", "--now", SYSTEMD_TIMER])
                .output();
            let mut removed = Vec::new();
            for name in [SYSTEMD_TIMER, SYSTEMD_SERVICE] {
                let p = systemd_dir().join(name);
                if std::fs::remove_file(&p).is_ok() {
                    removed.push(p.display().to_string());
                }
            }
            let _ = std::process::Command::new("systemctl")
                .arg("daemon-reload")
                .output();
            Ok(if removed.is_empty() {
                "not installed".into()
            } else {
                format!("removed {}", removed.join(", "))
            })
        }
        ServiceFlavour::ScheduledTask => {
            let out = std::process::Command::new("schtasks")
                .args(["/Delete", "/TN", WINDOWS_TASK, "/F"])
                .output()
                .map_err(|e| format!("schtasks: {e}"))?;
            Ok(format!("schtasks exit={}", out.status.code().unwrap_or(-1)))
        }
        ServiceFlavour::Unsupported => Err("no supported service manager on this platform".into()),
    }
}

pub fn status() -> ServiceStatus {
    match flavour() {
        ServiceFlavour::LaunchDaemon => {
            let path = launchdaemon_path();
            let exists = path.exists();
            ServiceStatus {
                installed: exists,
                path: path.display().to_string(),
                detail: if exists {
                    "launchd will run `warden hosts --sync` on its interval".into()
                } else {
                    "not installed — system-wide blocking is inactive".into()
                },
            }
        }
        ServiceFlavour::Systemd => {
            let tmr = systemd_dir().join(SYSTEMD_TIMER);
            let exists = tmr.exists();
            ServiceStatus {
                installed: exists,
                path: tmr.display().to_string(),
                detail: if exists {
                    "systemd timer will run `warden hosts --sync`".into()
                } else {
                    "not installed — system-wide blocking is inactive".into()
                },
            }
        }
        ServiceFlavour::ScheduledTask => ServiceStatus {
            installed: false, // would need `schtasks /Query`, which the caller can run
            path: WINDOWS_TASK.into(),
            detail: format!("query with: schtasks /Query /TN \"{WINDOWS_TASK}\""),
        },
        ServiceFlavour::Unsupported => ServiceStatus {
            installed: false,
            path: String::new(),
            detail: "unsupported platform".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> ServiceSpec {
        ServiceSpec {
            program: PathBuf::from("/usr/local/bin/warden"),
            interval_secs: 60,
        }
    }

    #[test]
    fn plist_is_well_formed_and_runs_the_sync() {
        let p = launchdaemon_plist(&spec());
        assert!(p.starts_with("<?xml version=\"1.0\""));
        assert!(p.contains("<key>Label</key>"));
        assert!(p.contains(SERVICE_LABEL));
        assert!(p.contains("<key>StartInterval</key>"));
        assert!(p.contains("<integer>60</integer>"));
        assert!(p.contains("<string>/usr/local/bin/warden</string>"));
        assert!(p.contains("<string>hosts</string>"));
        assert!(p.contains("<string>--sync</string>"));
        assert!(p.contains("<key>RunAtLoad</key>"));
        assert!(p.ends_with("</plist>\n"));
        // Balanced tags -- a malformed plist makes launchd refuse the job.
        assert_eq!(p.matches("<dict>").count(), p.matches("</dict>").count());
        assert_eq!(p.matches("<array>").count(), p.matches("</array>").count());
    }

    #[test]
    fn plist_escapes_paths_that_would_break_xml() {
        let s = ServiceSpec {
            program: PathBuf::from("/tmp/a&b/<weird>/warden"),
            interval_secs: 60,
        };
        let p = launchdaemon_plist(&s);
        assert!(p.contains("a&amp;b"));
        assert!(p.contains("&lt;weird&gt;"));
        assert!(
            !p.contains("<weird>"),
            "raw angle brackets must not survive"
        );
    }

    #[test]
    fn systemd_units_agree_on_the_command() {
        let svc = systemd_service(&spec());
        assert!(svc.contains("Type=oneshot"));
        assert!(svc.contains("/usr/local/bin/warden hosts --sync"));
        let tmr = systemd_timer(&spec());
        assert!(tmr.contains("OnUnitActiveSec=60s"));
        assert!(tmr.contains(SYSTEMD_SERVICE));
    }

    #[test]
    fn shell_quoting_handles_spaces() {
        let s = ServiceSpec {
            program: PathBuf::from("/Users/a b/warden"),
            interval_secs: 60,
        };
        assert!(systemd_service(&s).contains("'/Users/a b/warden' hosts --sync"));
    }

    #[test]
    fn windows_task_targets_system_and_is_forced() {
        let a = windows_task_args(&spec());
        assert!(a.contains(&"/Create".to_string()));
        assert!(a.contains(&WINDOWS_TASK.to_string()));
        assert!(a.contains(&"SYSTEM".to_string()));
        assert!(a.contains(&"/F".to_string()));
        // /TR must carry the executable and the subcommand in one token.
        let tr = a
            .iter()
            .position(|x| x == "/TR")
            .map(|i| &a[i + 1])
            .unwrap();
        assert!(tr.contains("warden"));
        assert!(tr.contains("hosts"));
        assert!(tr.contains("--sync"));
    }

    #[test]
    fn interval_below_a_minute_becomes_one_minute_on_windows() {
        let s = ServiceSpec {
            program: PathBuf::from("/x/warden"),
            interval_secs: 10,
        };
        let a = windows_task_args(&s);
        let mo = a
            .iter()
            .position(|x| x == "/MO")
            .map(|i| &a[i + 1])
            .unwrap();
        assert_eq!(mo, "1");
    }

    #[test]
    fn status_reports_where_it_looks() {
        let st = status();
        match flavour() {
            ServiceFlavour::LaunchDaemon => {
                assert!(st.path.contains("LaunchDaemons"));
                assert!(st.path.ends_with(".plist"));
            }
            ServiceFlavour::Systemd => assert!(st.path.contains("systemd")),
            _ => {}
        }
    }
}
