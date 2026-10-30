//! Enforcement: the blocklist the browser extension enforces.
//!
//! ## Scope, stated plainly
//!
//! Blocking works **only in the browser**, via `declarativeNetRequest` in the
//! extension. MV3 removed `webRequestBlocking`, so `declarativeNetRequest` is
//! the only blocking mechanism available to a normal extension.
//!
//! Nothing here can block a native app, a `curl` command, or another browser.
//! Doing that needs DNS filtering or a local proxy — a different architecture
//! that requires elevated privileges. This module does not pretend otherwise.
//!
//! The agent is the authority: it decides what is blocked and writes
//! `blocklist.json`; the extension asks the native host for that list and
//! installs dynamic rules. Enforcement is **off by default** (SRS C-06: the
//! agent must not modify the user's data path unless they opt in).
//!
//! SRS refs: §1.2 (enforcement was deferred to a v2 opt-in), C-06.

use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Normalise arbitrary user input to a bare hostname.
///
/// Accepts `https://Sub.Example.COM/path`, `Example.com:8443`, `www.a.com` and
/// returns `example.com` / `a.com`. Returns `None` for anything that is not a
/// plausible hostname, so a typo can never silently block the wrong thing.
pub fn normalize_domain(input: &str) -> Option<String> {
    let mut s = input.trim().to_lowercase();
    if s.is_empty() {
        return None;
    }
    // Strip a scheme.
    if let Some(idx) = s.find("://") {
        s = s[idx + 3..].to_string();
    }
    // Strip userinfo, then path/query/fragment.
    if let Some(idx) = s.rfind('@') {
        s = s[idx + 1..].to_string();
    }
    if let Some(idx) = s.find(['/', '?', '#']) {
        s = s[..idx].to_string();
    }
    // Strip a port (but leave IPv6 literals alone — they are not supported).
    if let Some(idx) = s.rfind(':') {
        if s[idx + 1..].chars().all(|c| c.is_ascii_digit()) && !s[idx + 1..].is_empty() {
            s = s[..idx].to_string();
        }
    }
    s = s.trim_end_matches('.').to_string();
    if let Some(stripped) = s.strip_prefix("www.") {
        s = stripped.to_string();
    }
    if s.is_empty() || s.len() > 253 || !s.contains('.') {
        return None;
    }
    // Hostname charset and shape: labels of [a-z0-9-], not starting/ending with '-'.
    let ok = s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    });
    if ok {
        Some(s)
    } else {
        None
    }
}

/// Load, mutate, and persist `blocklist.json`.
///
/// `Clone` so a long-running reader (the DNS resolver) can take a snapshot
/// without holding the lock across a disk read.
#[derive(Clone)]
pub struct Blocklist {
    path: PathBuf,
    domains: BTreeSet<String>,
    /// domain -> category ("adult", "custom", "policy", ...)
    categories: BTreeMap<String, BTreeSet<String>>,
}

impl Blocklist {
    pub fn at(path: PathBuf) -> Self {
        Self {
            path,
            domains: BTreeSet::new(),
            categories: BTreeMap::new(),
        }
    }

    pub fn default_path() -> PathBuf {
        crate::config::data_dir().join("blocklist.json")
    }

    /// Read the on-disk list. A missing or corrupt file yields an empty list
    /// rather than an error — the agent must start regardless.
    pub fn load(path: PathBuf) -> Self {
        let mut list = Self::at(path.clone());
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                if let Some(arr) = v.get("domains").and_then(|d| d.as_array()) {
                    for item in arr.iter().filter_map(|x| x.as_str()) {
                        if let Some(d) = normalize_domain(item) {
                            list.domains.insert(d);
                        }
                    }
                }
                // Fold in per-category entries too, so a hand-edited file works.
                if let Some(cats) = v.get("categories").and_then(|c| c.as_object()) {
                    for (cat, items) in cats {
                        if let Some(arr) = items.as_array() {
                            for item in arr.iter().filter_map(|x| x.as_str()) {
                                if let Some(d) = normalize_domain(item) {
                                    list.domains.insert(d.clone());
                                    list.categories.entry(d).or_default().insert(cat.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
        list
    }

    /// Add a domain. Returns true when it was not already present.
    pub fn add(&mut self, domain: &str, category: &str) -> bool {
        let Some(d) = normalize_domain(domain) else {
            return false;
        };
        self.categories
            .entry(d.clone())
            .or_default()
            .insert(category.to_string());
        self.domains.insert(d)
    }

    pub fn remove(&mut self, domain: &str) -> bool {
        let Some(d) = normalize_domain(domain) else {
            return false;
        };
        self.categories.remove(&d);
        self.domains.remove(&d)
    }

    pub fn contains(&self, domain: &str) -> bool {
        normalize_domain(domain)
            .map(|d| self.domains.contains(&d))
            .unwrap_or(false)
    }

    pub fn len(&self) -> usize {
        self.domains.len()
    }

    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    /// Sorted for determinism (the host and extension both rely on this).
    pub fn domains(&self) -> Vec<String> {
        self.domains.iter().cloned().collect()
    }

    pub fn category_of(&self, domain: &str) -> Option<&str> {
        let d = normalize_domain(domain)?;
        self.categories
            .get(&d)
            .and_then(|c| c.iter().next())
            .map(|s| s.as_str())
    }

    pub fn to_json(&self) -> Value {
        let mut cats: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (domain, set) in &self.categories {
            for c in set {
                cats.entry(c.clone()).or_default().push(domain.clone());
            }
        }
        for v in cats.values_mut() {
            v.sort();
            v.dedup();
        }
        json!({
            "version": 1,
            "updated_at": crate::store::now_secs(),
            "domains": self.domains(),
            "categories": cats,
        })
    }

    /// Atomic-ish write: temp file then rename, so the extension never reads a
    /// half-written list.
    pub fn save(&self) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
        }
        let text =
            serde_json::to_string_pretty(&self.to_json()).map_err(|e| format!("serialize: {e}"))?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, text).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &self.path)
            .map_err(|e| format!("rename to {}: {e}", self.path.display()))?;
        Ok(())
    }
}

/// Map a verdict to the enforcement category it should trigger, if any.
pub fn category_for(verdict: &Value, block_categories: &[String]) -> Option<String> {
    let name = verdict
        .get("verdict")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let cats: Vec<&str> = verdict
        .get("categories")
        .and_then(|c| c.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();

    let wanted = |c: &str| block_categories.iter().any(|b| b.eq_ignore_ascii_case(c));

    // An `adult` verdict always maps to the "adult" category.
    if name == "adult" && wanted("adult") {
        return Some("adult".to_string());
    }
    // Otherwise honour the verdict name itself if it is a configured category.
    if !name.is_empty() && wanted(name) {
        return Some(name.to_string());
    }
    // And any category from the analyzer that the user asked to block.
    for c in cats {
        if wanted(c) {
            return Some(c.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tmp(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("warden-bl-{tag}-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn normalizes_user_input() {
        assert_eq!(
            normalize_domain("https://Sub.Example.COM/path"),
            Some("sub.example.com".into())
        );
        assert_eq!(
            normalize_domain("Example.com:8443"),
            Some("example.com".into())
        );
        assert_eq!(normalize_domain("  www.a.com  "), Some("a.com".into()));
        assert_eq!(normalize_domain("user@evil.tld/x"), Some("evil.tld".into()));
        assert_eq!(normalize_domain("EXAMPLE.com."), Some("example.com".into()));
    }

    #[test]
    fn rejects_junk_so_a_typo_cannot_block_wrongly() {
        for bad in [
            "",
            "   ",
            "not a domain",
            "localhost",
            "http://",
            "a..b",
            "-bad.com",
            "bad-.com",
            "a b.com",
        ] {
            assert_eq!(normalize_domain(bad), None, "should reject {bad:?}");
        }
    }

    #[test]
    fn add_remove_and_dedupe() {
        let mut bl = Blocklist::at(tmp("add"));
        assert!(bl.add("Blocked.COM", "adult"));
        assert!(!bl.add("blocked.com", "adult"), "second add is not new");
        assert_eq!(bl.len(), 1);
        assert!(bl.contains("blocked.com"));
        assert!(bl.contains("https://blocked.com/x"));
        assert!(bl.remove("blocked.com"));
        assert!(!bl.contains("blocked.com"));
    }

    #[test]
    fn save_and_load_roundtrip() {
        let p = tmp("round");
        let mut bl = Blocklist::at(p.clone());
        bl.add("one.com", "adult");
        bl.add("two.com", "custom");
        bl.save().unwrap();

        let back = Blocklist::load(p.clone());
        assert_eq!(
            back.domains(),
            vec!["one.com".to_string(), "two.com".to_string()]
        );
        assert_eq!(back.category_of("one.com"), Some("adult"));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn missing_or_corrupt_file_is_empty_not_an_error() {
        let mut missing = tmp("missing");
        missing.set_extension("does-not-exist.json");
        assert!(Blocklist::load(missing).is_empty());

        let p = tmp("corrupt");
        std::fs::write(&p, b"{ not json at all").unwrap();
        assert!(Blocklist::load(p.clone()).is_empty());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn loads_a_categories_only_file() {
        // The native host accepts this shape, so the agent must too.
        let p = tmp("catsonly");
        std::fs::write(
            &p,
            br#"{"version":1,"categories":{"adult":["PornHub.com","www.x.com"]}}"#,
        )
        .unwrap();
        let bl = Blocklist::load(p.clone());
        assert_eq!(
            bl.domains(),
            vec!["pornhub.com".to_string(), "x.com".to_string()]
        );
        assert_eq!(bl.category_of("pornhub.com"), Some("adult"));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn json_shape_matches_the_frozen_protocol() {
        let mut bl = Blocklist::at(tmp("shape"));
        bl.add("b.com", "adult");
        bl.add("a.com", "adult");
        let v = bl.to_json();
        assert_eq!(v["version"], json!(1));
        assert_eq!(v["domains"], json!(["a.com", "b.com"])); // sorted
        assert_eq!(v["categories"]["adult"], json!(["a.com", "b.com"]));
        assert!(v["updated_at"].as_f64().unwrap() > 0.0);
    }

    #[test]
    fn category_mapping_honours_config() {
        let adult = json!({"verdict": "adult", "categories": ["adult_content"]});
        assert_eq!(
            category_for(&adult, &["adult".into()]),
            Some("adult".into())
        );
        // Not configured -> no enforcement.
        assert_eq!(category_for(&adult, &["malware".into()]), None);

        let phishing = json!({"verdict": "phishing", "categories": ["phishing"]});
        assert_eq!(
            category_for(&phishing, &["phishing".into()]),
            Some("phishing".into())
        );
        assert_eq!(category_for(&phishing, &["adult".into()]), None);

        // Case-insensitive config.
        assert_eq!(
            category_for(&adult, &["ADULT".into()]),
            Some("adult".into())
        );
    }

    #[test]
    fn benign_never_triggers_enforcement() {
        let benign = json!({"verdict": "benign", "categories": ["clean"]});
        assert_eq!(
            category_for(&benign, &["adult".into(), "phishing".into()]),
            None
        );
    }
}
