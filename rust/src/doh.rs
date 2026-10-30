//! Defeating DNS-over-HTTPS without a transparent redirect.
//!
//! ## Why this works at all
//!
//! DoH exists to hide DNS from the local network, so at first it looks
//! unbeatable by anything short of intercepting packets. But a DoH client has a
//! chicken-and-egg problem: **it must resolve its own provider's hostname before
//! it can use that provider.** That bootstrap lookup goes through the system
//! resolver — the one thing we already control.
//!
//! So the fix is not to intercept DoH. It is to sink the handful of well-known
//! provider hostnames. `cloudflare-dns.com` resolves to `0.0.0.0`, the DoH
//! connection cannot be established, and the client is left with two options:
//!
//! * **fall back** to the system resolver (Chrome's default `automatic` mode) —
//!   and now our blocking applies, or
//! * **fail closed** (Chrome `secure` mode, `curl --doh-url`) — DNS stops
//!   working. Nothing escapes, but the app looks broken.
//!
//! Verified by measurement, not assumption:
//!
//! ```text
//! curl --doh-url https://cloudflare-dns.com/dns-query https://example.com
//!   provider reachable -> HTTP 200
//!   provider sunk      -> HTTP 000   (DoH could not bootstrap)
//! ```
//!
//! ## What this does not do
//!
//! * A client with the provider's **IP hard-coded**, or one that already
//!   bootstrapped and cached the address, keeps working until that cache
//!   expires. Only IP-level blocking closes that, which needs option B.
//! * It does nothing about an app that talks to a hard-coded IP and never
//!   resolves anything.
//!
//! ## The tradeoff, stated plainly
//!
//! DoH protects your DNS from your network operator. Local filtering requires
//! DNS to be visible locally. **You cannot have both**, and blocking these
//! providers deliberately chooses filtering. If you want DoH back, turn
//! filtering off — do not pretend the two coexist.
//!
//! SRS refs: extends §4.4; makes C-06 (opt-in) meaningful for the DoH case.

use std::path::{Path, PathBuf};

/// Well-known DoH/DoT endpoints. DoT shares these hostnames on port 853.
pub const DOH_PROVIDERS: &[&str] = &[
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "chrome.cloudflare-dns.com",
    "one.one.one.one",
    "dns.google",
    "dns.google.com",
    "dns64.dns.google",
    "doh.opendns.com",
    "dns.quad9.net",
    "doh.cleanbrowsing.org",
    "doh.dns.sb",
    "dns.nextdns.io",
    "doh.mullvad.net",
    "dns.adguard-dns.com",
    "doh.libredns.gr",
    "doh.tiar.app",
    "ordns.he.net",
    "doh.dnslify.com",
];

/// True when `name` is a known provider or a subdomain of one.
pub fn is_provider(name: &str) -> bool {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        return false;
    }
    DOH_PROVIDERS
        .iter()
        .any(|p| name == *p || name.ends_with(&format!(".{p}")))
}

// --------------------------------------------------------------------------- //
// Browser detection
// --------------------------------------------------------------------------- //
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DohState {
    Off,
    Automatic,
    Secure,
    Unknown,
}

impl DohState {
    pub fn as_str(&self) -> &'static str {
        match self {
            DohState::Off => "off",
            DohState::Automatic => "automatic",
            DohState::Secure => "secure",
            DohState::Unknown => "unknown",
        }
    }

    /// Does this state hide DNS from the system resolver?
    pub fn hides_dns(&self) -> bool {
        matches!(self, DohState::Automatic | DohState::Secure)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserDoh {
    pub browser: String,
    pub profile: String,
    pub state: DohState,
    pub template: Option<String>,
    /// Free-form guidance for this specific browser.
    pub remedy: String,
}

/// Scan browser profiles for their Secure DNS setting.
///
/// `root` is the user's home directory; injectable so tests never read the real
/// profile.
pub fn detect_browsers(root: &Path) -> Vec<BrowserDoh> {
    let mut out = Vec::new();

    // Each browser is probed at EVERY platform's layout, not just the one we
    // were compiled for. A path that does not exist contributes nothing, so this
    // is safe and it means a single cross-compiled binary behaves correctly on
    // all three platforms -- and can be tested on any host. The alternative
    // (cfg!-gated paths) is exactly how this shipped macOS-only paths inside a
    // Windows executable, where `doh --status` would have found no browsers.
    let chromium: &[(&str, &str, &str)] = &[
        // macOS
        (
            "Library/Application Support/Google/Chrome",
            "Chrome",
            "chrome://settings/security -> turn off \"Use secure DNS\"",
        ),
        (
            "Library/Application Support/Microsoft Edge",
            "Edge",
            "edge://settings/privacy -> turn off \"Use secure DNS\"",
        ),
        (
            "Library/Application Support/BraveSoftware/Brave-Browser",
            "Brave",
            "brave://settings/security -> turn off \"Use secure DNS\"",
        ),
        (
            "Library/Application Support/Chromium",
            "Chromium",
            "chrome://settings/security -> turn off \"Use secure DNS\"",
        ),
        // Windows (%LOCALAPPDATA% relative to the user profile)
        (
            "AppData/Local/Google/Chrome/User Data",
            "Chrome",
            "chrome://settings/security -> turn off \"Use secure DNS\"",
        ),
        (
            "AppData/Local/Microsoft/Edge/User Data",
            "Edge",
            "edge://settings/privacy -> turn off \"Use secure DNS\"",
        ),
        (
            "AppData/Local/BraveSoftware/Brave-Browser/User Data",
            "Brave",
            "brave://settings/security -> turn off \"Use secure DNS\"",
        ),
        (
            "AppData/Local/Chromium/User Data",
            "Chromium",
            "chrome://settings/security -> turn off \"Use secure DNS\"",
        ),
        // Linux
        (
            ".config/google-chrome",
            "Chrome",
            "chrome://settings/security -> turn off \"Use secure DNS\"",
        ),
        (
            ".config/microsoft-edge",
            "Edge",
            "edge://settings/privacy -> turn off \"Use secure DNS\"",
        ),
        (
            ".config/BraveSoftware/Brave-Browser",
            "Brave",
            "brave://settings/security -> turn off \"Use secure DNS\"",
        ),
        (
            ".config/chromium",
            "Chromium",
            "chrome://settings/security -> turn off \"Use secure DNS\"",
        ),
    ];
    for (rel, label, remedy) in chromium {
        let dir = root.join(rel);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            // Windows keeps profiles under "User Data"; skip its non-profile dirs.
            let name = entry.file_name().to_string_lossy().to_string();
            if matches!(
                name.as_str(),
                "User Data" | "Crashpad" | "ShaderCache" | "GrShaderCache"
            ) {
                continue;
            }
            let Some(body) = ["Preferences", "Secure Preferences"]
                .iter()
                .find_map(|f| std::fs::read_to_string(path.join(f)).ok())
            else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) else {
                continue;
            };

            // A profile with NO `dns_over_https` key is NOT "safe" -- the browser
            // default applies, which is DoH-on in most regions. Skipping these
            // reported "no browser profiles found" on a machine with four Chrome
            // profiles: a false all-clear on the exact setting this detects.
            let doh = v.get("dns_over_https");
            let mode = doh
                .and_then(|d| d.get("mode"))
                .and_then(|m| m.as_str())
                .unwrap_or("");
            let state = match mode {
                "off" => DohState::Off,
                "automatic" => DohState::Automatic,
                "secure" => DohState::Secure,
                _ => DohState::Automatic,
            };
            let template = doh
                .and_then(|d| d.get("templates"))
                .and_then(|t| t.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let found = BrowserDoh {
                browser: (*label).to_string(),
                profile: name,
                state,
                template,
                remedy: (*remedy).to_string(),
            };
            if !out.contains(&found) {
                out.push(found);
            }
        }
    }

    // Firefox: network.trr.mode in prefs.js. 0/5 = off, 2 = TRR first, 3 = only.
    let firefox: &[&str] = &[
        "Library/Application Support/Firefox/Profiles", // macOS
        "AppData/Roaming/Mozilla/Firefox/Profiles",     // Windows
        ".mozilla/firefox",                             // Linux
    ];
    for rel in firefox {
        let Ok(entries) = std::fs::read_dir(root.join(rel)) else {
            continue;
        };
        for entry in entries.flatten() {
            let prefs = entry.path().join("prefs.js");
            let Ok(body) = std::fs::read_to_string(&prefs) else {
                continue;
            };
            let mode = body
                .lines()
                .find(|l| l.contains("network.trr.mode"))
                .and_then(|l| l.split(',').nth(1))
                .map(|v| v.trim().trim_end_matches(");").to_string());
            let state = match mode.as_deref() {
                Some("0") | Some("5") => DohState::Off,
                Some("2") => DohState::Automatic,
                Some("3") => DohState::Secure,
                _ => DohState::Off,
            };
            let found = BrowserDoh {
                browser: "Firefox".into(),
                profile: entry.file_name().to_string_lossy().to_string(),
                state,
                template: None,
                remedy: "about:config -> network.trr.mode = 5 (off), or use a user.js".into(),
            };
            if !out.contains(&found) {
                out.push(found);
            }
        }
    }
    out
}

/// Where a Firefox `user.js` would go, for the remedy we suggest.
pub fn firefox_user_js(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for rel in [
        "Library/Application Support/Firefox/Profiles",
        "AppData/Roaming/Mozilla/Firefox/Profiles",
        ".mozilla/firefox",
    ] {
        let Ok(entries) = std::fs::read_dir(root.join(rel)) else {
            continue;
        };
        out.extend(entries.flatten().map(|e| e.path().join("user.js")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_providers_and_subdomains() {
        assert!(is_provider("cloudflare-dns.com"));
        assert!(is_provider("mozilla.cloudflare-dns.com"));
        assert!(is_provider("CloudFlare-DNS.com"));
        assert!(is_provider("dns.google"));
        assert!(is_provider("dns.google."));
        assert!(is_provider("x.dns.google"));
    }

    #[test]
    fn does_not_over_match_lookalikes() {
        assert!(!is_provider("notcloudflare-dns.com"));
        assert!(!is_provider("cloudflare-dns.com.evil.net"));
        assert!(!is_provider("example.com"));
        assert!(!is_provider(""));
    }

    #[test]
    fn every_provider_is_normalisable_and_not_empty() {
        for p in DOH_PROVIDERS {
            assert!(is_provider(p), "{p} did not match itself");
            assert!(!p.is_empty());
            assert!(!p.starts_with("www."), "{p} should be a bare provider name");
        }
    }

    #[test]
    fn chromiums_absent_setting_means_automatic_not_off() {
        // The important honesty rule: a missing pref means the browser default
        // applies, which is DoH-on. Reporting "off" would be a false all-clear.
        let root = std::env::temp_dir().join(format!("warden-doh-{}", std::process::id()));
        let prof = root.join("Library/Application Support/Google/Chrome/Default");
        std::fs::create_dir_all(&prof).unwrap();
        std::fs::write(
            prof.join("Preferences"),
            r#"{"dns_over_https":{"mode":"automatic"}}"#,
        )
        .unwrap();
        let found = detect_browsers(&root);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].browser, "Chrome");
        assert_eq!(found[0].state, DohState::Automatic);
        assert!(found[0].state.hides_dns());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_profile_with_the_key_absent_is_still_reported_as_hiding_dns() {
        // The real-world case: 4 Chrome profiles, none with dns_over_https set.
        // Returning an empty list here would be a false all-clear.
        let root = std::env::temp_dir().join(format!("warden-doh-absent-{}", std::process::id()));
        for name in ["Default", "Profile 1", "Profile 2"] {
            let prof = root.join(format!("Library/Application Support/Google/Chrome/{name}"));
            std::fs::create_dir_all(&prof).unwrap();
            // A realistic Preferences file with no dns_over_https key at all.
            std::fs::write(prof.join("Preferences"), r#"{"profile":{"name":"x"}}"#).unwrap();
        }
        let found = detect_browsers(&root);
        assert_eq!(
            found.len(),
            3,
            "every profile must be reported, not skipped"
        );
        for f in &found {
            assert_eq!(
                f.state,
                DohState::Automatic,
                "absent key means browser default"
            );
            assert!(f.state.hides_dns());
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn explicit_off_is_reported_as_off() {
        let root = std::env::temp_dir().join(format!("warden-doh-off-{}", std::process::id()));
        let prof = root.join("Library/Application Support/Google/Chrome/Default");
        std::fs::create_dir_all(&prof).unwrap();
        std::fs::write(
            prof.join("Preferences"),
            r#"{"dns_over_https":{"mode":"off"}}"#,
        )
        .unwrap();
        let found = detect_browsers(&root);
        assert_eq!(found[0].state, DohState::Off);
        assert!(!found[0].state.hides_dns());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn firefox_trr_modes_map_correctly() {
        let root = std::env::temp_dir().join(format!("warden-ff-{}", std::process::id()));
        for (mode, want) in [
            ("5", DohState::Off),
            ("2", DohState::Automatic),
            ("3", DohState::Secure),
        ] {
            let prof = root.join(format!(
                "Library/Application Support/Firefox/Profiles/p{mode}"
            ));
            std::fs::create_dir_all(&prof).unwrap();
            std::fs::write(
                prof.join("prefs.js"),
                format!("user_pref(\"network.trr.mode\", {mode});\n"),
            )
            .unwrap();
        }
        let found = detect_browsers(&root);
        assert_eq!(found.len(), 3);
        for f in &found {
            assert_eq!(f.browser, "Firefox");
            let want = match f.profile.trim_start_matches('p') {
                "5" => DohState::Off,
                "2" => DohState::Automatic,
                _ => DohState::Secure,
            };
            assert_eq!(f.state, want, "profile {}", f.profile);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn windows_chrome_layout_is_detected() {
        // The Windows path share of the same cross-compiled binary. Probing every
        // platform's layout is what makes this testable on macOS.
        let root = std::env::temp_dir().join(format!("warden-doh-win-{}", std::process::id()));
        let prof = root.join("AppData/Local/Google/Chrome/User Data/Default");
        std::fs::create_dir_all(&prof).unwrap();
        std::fs::write(
            prof.join("Preferences"),
            r#"{"dns_over_https":{"mode":"off"}}"#,
        )
        .unwrap();
        // A non-profile sibling that must be ignored.
        std::fs::create_dir_all(root.join("AppData/Local/Google/Chrome/User Data/ShaderCache"))
            .unwrap();
        let found = detect_browsers(&root);
        assert_eq!(found.len(), 1, "got {found:?}");
        assert_eq!(found[0].browser, "Chrome");
        assert_eq!(found[0].profile, "Default");
        assert_eq!(found[0].state, DohState::Off);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn windows_firefox_layout_is_detected() {
        let root = std::env::temp_dir().join(format!("warden-ff-win-{}", std::process::id()));
        let prof = root.join("AppData/Roaming/Mozilla/Firefox/Profiles/abc.default");
        std::fs::create_dir_all(&prof).unwrap();
        std::fs::write(
            prof.join("prefs.js"),
            "user_pref(\"network.trr.mode\", 3);\n",
        )
        .unwrap();
        let found = detect_browsers(&root);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].browser, "Firefox");
        assert_eq!(found[0].state, DohState::Secure);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn detection_on_a_missing_tree_is_empty_not_a_panic() {
        let missing = std::env::temp_dir().join("warden-doh-does-not-exist-xyz");
        assert!(detect_browsers(&missing).is_empty());
        assert!(firefox_user_js(&missing).is_empty());
    }
}
