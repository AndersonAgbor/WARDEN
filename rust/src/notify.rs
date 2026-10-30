//! Verdict presentation: the popup.
//!
//! Backends: `dialog` (native modal alert with a real action button),
//! `notification` (non-blocking), `console`, `none`.
//!
//! Nothing here ever opens a URL unless the *user* chose that action
//! (FR-UI-07), and the scheme is re-validated before opening (AB-03).
//!
//! SRS refs: FR-UI-01..FR-UI-10, NFR-U-03, AB-03, AB-05.

use crate::config::Config;
use crate::urlutil::{host_of, is_http_url, short_display};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PopupAction {
    Dismiss,
    Open,
    Timeout,
}

/// Verdicts that always alert regardless of quiet mode / threshold.
pub fn always_alert(verdict: &str) -> bool {
    matches!(
        verdict,
        "phishing" | "malware_distribution" | "blocked_by_policy"
    )
}

/// (severity word, is_alerting)
pub fn severity(verdict: &str) -> (&'static str, bool) {
    match verdict {
        "benign" => ("No known risk", false),
        "unknown" => ("Not enough information", false),
        "suspicious" => ("Suspicious", true),
        "phishing" => ("Phishing", true),
        "malware_distribution" => ("Malicious software", true),
        "scam" => ("Scam", true),
        "adult" => ("Adult content", false),
        "blocked_by_policy" => ("Blocked", true),
        _ => ("Analyzed", false),
    }
}

pub fn title_for(verdict: &Value) -> String {
    let name = verdict
        .get("verdict")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    if name == "benign" {
        return "Link looks safe".into();
    }
    let (label, alerting) = severity(name);
    if alerting {
        format!("{label} link detected")
    } else {
        format!("Link analyzed: {label}")
    }
}

fn confidence_word(value: f64) -> &'static str {
    if value >= 0.8 {
        "High"
    } else if value >= 0.5 {
        "Medium"
    } else if value > 0.0 {
        "Low"
    } else {
        "Unknown"
    }
}

/// Plain-language popup body. Never leads with a raw score (FR-UI-05).
pub fn body_for(verdict: &Value, observation: &Value) -> String {
    let mut lines: Vec<String> = Vec::new();

    if let Some(explanation) = verdict.get("explanation").and_then(|v| v.as_str()) {
        if !explanation.trim().is_empty() {
            lines.push(explanation.trim().to_string());
        }
    }

    let host = observation
        .get("host")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| {
            host_of(
                observation
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
            )
        });
    if !host.is_empty() {
        lines.push(String::new());
        lines.push(format!("Destination: {host}"));
    }

    let name = verdict
        .get("verdict")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let (label, _) = severity(name);
    let confidence = verdict
        .get("confidence")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    lines.push(format!(
        "Assessment: {label} · confidence {}",
        confidence_word(confidence)
    ));

    if let Some(source) = observation.get("source").and_then(|v| v.as_str()) {
        let app = observation
            .get("source_app")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let origin = if app.is_empty() {
            source.to_string()
        } else {
            format!("{source} ({app})")
        };
        lines.push(format!("Observed via: {origin}"));
    }

    if let Some(evidence) = verdict.get("evidence").and_then(|v| v.as_array()) {
        if !evidence.is_empty() {
            lines.push(String::new());
            for item in evidence.iter().take(3) {
                if let Some(summary) = item.get("summary").and_then(|v| v.as_str()) {
                    if !summary.trim().is_empty() {
                        lines.push(format!("• {}", summary.trim()));
                    }
                }
            }
        }
    }

    if let Some(chain) = verdict.get("redirect_chain").and_then(|v| v.as_array()) {
        if chain.len() > 1 {
            lines.push(String::new());
            let hops: Vec<String> = chain
                .iter()
                .take(4)
                .filter_map(|v| v.as_str())
                .map(|u| short_display(u, 40))
                .collect();
            lines.push(format!("Redirects: {}", hops.join(" → ")));
        }
    }

    lines.join("\n").trim().to_string()
}

pub fn console_block(verdict: &Value, observation: &Value) -> String {
    let name = verdict
        .get("verdict")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let (_, alerting) = severity(name);
    let marker = if alerting { "!!" } else { "--" };
    let width = 74;
    let bar = "=".repeat(width);
    let mut out = vec![
        bar.clone(),
        format!("{marker} {}", title_for(verdict)),
        bar.clone(),
    ];
    let host = observation
        .get("host")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_default();
    if !host.is_empty() {
        out.push(format!("  {}", short_display(&host, 68)));
        out.push(String::new());
    }
    for line in body_for(verdict, observation).lines() {
        out.push(if line.is_empty() {
            String::new()
        } else {
            format!("  {line}")
        });
    }
    out.push(bar);
    out.join("\n")
}

// --------------------------------------------------------------------------- //
// Backends
// --------------------------------------------------------------------------- //
#[cfg(target_os = "macos")]
const DIALOG_SCRIPT: &str = r#"
on run argv
    set theMsg to item 1 of argv
    set theTitle to item 2 of argv
    try
        display dialog theMsg with title theTitle buttons {"Dismiss", "Open anyway"} default button "Dismiss" with icon caution giving up after 25
        set theResult to result
        if gave up of theResult then return "timeout"
        return button returned of theResult
    on error number -128
        return "dismiss"
    end try
end run
"#;

#[cfg(target_os = "macos")]
const NOTIFY_SCRIPT: &str = r#"
on run argv
    set theMsg to item 1 of argv
    set theTitle to item 2 of argv
    display notification theMsg with title theTitle subtitle "WARDEN"
end run
"#;

#[cfg(target_os = "macos")]
fn osascript(script: &str, args: &[String]) -> String {
    let mut cmd = std::process::Command::new("osascript");
    cmd.arg("-e").arg(script);
    for a in args {
        cmd.arg(a);
    }
    match cmd.output() {
        Ok(out) => String::from_utf8_lossy(&out.stdout).trim().to_string(),
        Err(_) => String::new(),
    }
}

#[cfg(target_os = "windows")]
mod win {
    use std::os::raw::c_int;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "user32")]
    extern "system" {
        pub fn MessageBoxW(
            hwnd: *mut std::os::raw::c_void,
            text: *const u16,
            caption: *const u16,
            utype: u32,
        ) -> c_int;
    }

    pub fn wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// Returns true when the user chose "Yes".
    pub fn confirm(body: &str, title: &str) -> bool {
        const MB_YESNO: u32 = 0x4;
        const MB_ICONWARNING: u32 = 0x30;
        const MB_DEFBUTTON2: u32 = 0x100;
        const MB_TOPMOST: u32 = 0x40000;
        const MB_SETFOREGROUND: u32 = 0x10000;
        let text = wide(&format!("{body}\n\nOpen this link anyway?"));
        let caption = wide(title);
        let result = unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                caption.as_ptr(),
                MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_TOPMOST | MB_SETFOREGROUND,
            )
        };
        result == 6 // IDYES
    }

    /// Informational popup. `MessageBoxW` blocks until dismissed, so callers
    /// must run this off the capture thread.
    pub fn info(body: &str, title: &str) {
        const MB_OK: u32 = 0x0;
        const MB_ICONINFORMATION: u32 = 0x40;
        const MB_TOPMOST: u32 = 0x40000;
        const MB_SETFOREGROUND: u32 = 0x10000;
        let text = wide(body);
        let caption = wide(title);
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                caption.as_ptr(),
                MB_OK | MB_ICONINFORMATION | MB_TOPMOST | MB_SETFOREGROUND,
            );
        }
    }
}

/// Open a URL only after an explicit user action; scheme re-validated (AB-03).
fn open_url(url: &str) -> bool {
    if !is_http_url(url) {
        crate::log_warn!("notify", "refusing to open non-http(s) url");
        return false;
    }
    #[cfg(target_os = "macos")]
    let result = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let result = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let result = std::process::Command::new("xdg-open").arg(url).spawn();

    match result {
        Ok(_) => true,
        Err(e) => {
            crate::log_warn!("notify", "could not open url: {e}");
            false
        }
    }
}

#[derive(Clone)]
pub struct Notifier {
    style: String,
}

impl Notifier {
    pub fn new(cfg: &Config) -> Self {
        Self {
            style: cfg.presentation.popup_style.clone(),
        }
    }

    pub fn style_for(&self, verdict: &Value) -> String {
        if self.style != "auto" {
            return self.style.clone();
        }
        let name = verdict
            .get("verdict")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        if cfg!(target_os = "macos") {
            if always_alert(name) {
                "dialog".into()
            } else {
                "notification".into()
            }
        } else if cfg!(target_os = "windows") {
            "dialog".into()
        } else {
            "console".into()
        }
    }

    pub fn show(&self, verdict: &Value, observation: &Value) -> PopupAction {
        let style = self.style_for(verdict);
        match style.as_str() {
            "none" => PopupAction::Dismiss,
            "console" => {
                println!("{}", console_block(verdict, observation));
                PopupAction::Dismiss
            }
            "notification" => {
                self.notification(verdict, observation);
                PopupAction::Timeout
            }
            "dialog" => self.dialog(verdict, observation),
            other => {
                crate::log_warn!("notify", "unknown popup_style {other:?}; using console");
                println!("{}", console_block(verdict, observation));
                PopupAction::Dismiss
            }
        }
    }

    // `action` is reassigned only on macOS/Windows; on other platforms the
    // console fallback below leaves the initial value in place.
    #[allow(unused_mut, unused_assignments)]
    fn dialog(&self, verdict: &Value, observation: &Value) -> PopupAction {
        let title = title_for(verdict);
        let body = body_for(verdict, observation);
        let mut action = PopupAction::Dismiss;

        #[cfg(target_os = "macos")]
        {
            let out = osascript(DIALOG_SCRIPT, &[body, title]);
            action = match out.as_str() {
                "Open anyway" => PopupAction::Open,
                "timeout" => PopupAction::Timeout,
                _ => PopupAction::Dismiss,
            };
        }

        #[cfg(target_os = "windows")]
        {
            if win::confirm(&body, &format!("WARDEN — {title}")) {
                action = PopupAction::Open;
            }
        }

        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            println!("{}", console_block(verdict, observation));
        }

        if action == PopupAction::Open {
            open_url(
                observation
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
            );
        }
        action
    }

    fn notification(&self, verdict: &Value, observation: &Value) {
        // Only computed where they are used, so a Windows build has no dead
        // locals -- and, more to the point, Windows gets a real popup instead of
        // a console print that a hidden agent would never show.
        #[cfg(target_os = "macos")]
        {
            let title = title_for(verdict);
            let body = body_for(verdict, observation);
            let short: String = body.chars().take(400).collect();
            osascript(NOTIFY_SCRIPT, &[short, title]);
        }
        #[cfg(target_os = "windows")]
        {
            let title = title_for(verdict);
            let body = body_for(verdict, observation);
            // Off the capture thread: MessageBoxW blocks until dismissed.
            std::thread::spawn(move || win::info(&body, &title));
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            println!("{}", console_block(verdict, observation));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn verdict(name: &str) -> Value {
        json!({
            "verdict": name, "risk_score": 90, "confidence": 0.9,
            "explanation": "This link imitates a sign-in page.",
            "evidence": [{"summary": "Domain is a near-copy", "severity": "high"}],
            "redirect_chain": ["https://bit.ly/x", "https://evil.tld/x"],
        })
    }

    #[test]
    fn phishing_always_alerts() {
        assert!(always_alert("phishing"));
        assert!(always_alert("malware_distribution"));
        assert!(!always_alert("benign"));
        assert!(!always_alert("suspicious"));
    }

    #[test]
    fn title_reads_naturally() {
        assert_eq!(title_for(&verdict("benign")), "Link looks safe");
        assert!(title_for(&verdict("phishing")).contains("Phishing"));
    }

    #[test]
    fn body_includes_explanation_and_host() {
        let obs = json!({"host": "evil.tld", "source": "clipboard", "source_app": "Slack"});
        let body = body_for(&verdict("phishing"), &obs);
        assert!(body.contains("imitates a sign-in page"));
        assert!(body.contains("evil.tld"));
        assert!(body.contains("Slack"));
        assert!(body.contains("near-copy"));
    }

    #[test]
    fn body_never_leads_with_a_raw_score() {
        let obs = json!({"host": "evil.tld"});
        let body = body_for(&verdict("phishing"), &obs);
        assert!(
            !body.contains("90/100"),
            "raw score must not be the primary signal"
        );
        assert!(body.starts_with("This link imitates"));
    }

    #[test]
    fn confidence_is_worded_not_numeric() {
        let obs = json!({"host": "a.com"});
        let body = body_for(&verdict("phishing"), &obs);
        assert!(body.contains("confidence High"));
    }

    #[test]
    fn console_block_renders() {
        let obs = json!({"host": "evil.tld"});
        let out = console_block(&verdict("phishing"), &obs);
        assert!(out.contains("!!"));
        assert!(out.contains("evil.tld"));
    }

    #[test]
    fn non_http_urls_are_never_opened() {
        assert!(!open_url("javascript:alert(1)"));
        assert!(!open_url("file:///etc/passwd"));
        assert!(!open_url(""));
    }

    #[test]
    fn style_resolution_respects_explicit_config() {
        let mut cfg = Config::default();
        cfg.presentation.popup_style = "none".into();
        let n = Notifier::new(&cfg);
        assert_eq!(n.style_for(&verdict("phishing")), "none");
    }
}
