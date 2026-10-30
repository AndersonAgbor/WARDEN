//! URL extraction, canonicalization, and secret redaction.
//!
//! Port of `warden/urlutil.py` with behavioural parity. This module is the
//! security boundary between "text on the user's machine" and "bytes sent to
//! the analysis endpoint", and is deliberately pure: no I/O, no globals
//! mutated after initialisation.
//!
//! SRS refs: FR-NM-01..FR-NM-09, PR-01..PR-07, AB-01, AB-04.

use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;
use url::Url;

pub const REDACTED: &str = "REDACTED";

/// Parameter names whose *values* are stripped before transmission (PR-01).
const SENSITIVE_PARAMS: &[&str] = &[
    "token",
    "access_token",
    "id_token",
    "refresh_token",
    "auth",
    "authorization",
    "apikey",
    "api_key",
    "key",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "pwd",
    "session",
    "sessionid",
    "sid",
    "sig",
    "signature",
    "x-amz-signature",
    "x-amz-credential",
    "x-amz-security-token",
    "samlresponse",
    "code",
    "otp",
    "magic",
    "reset",
    "invite",
    "unsubscribe",
    "confirm",
    "ticket",
    "assertion",
    "jwt",
    "bearer",
    "private_token",
    "csrf",
    "csrf_token",
    "nonce",
    "state",
];

/// Tracking parameters removed entirely (FR-NM-05).
const TRACKING_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "utm_name",
    "utm_reader",
    "utm_social",
    "utm_brand",
    "fbclid",
    "gclid",
    "gclsrc",
    "dclid",
    "msclkid",
    "mc_eid",
    "mc_cid",
    "igshid",
    "yclid",
    "twclid",
    "ttclid",
    "wickedid",
    "_hsenc",
    "_hsmi",
    "vero_id",
    "oly_anon_id",
    "oly_enc_id",
    "mkt_tok",
    "trk",
    "trkcampaign",
    "sc_campaign",
    "sc_channel",
];

/// Redirector parameters whose value may itself be a URL (FR-NM-06).
const REDIRECT_PARAMS: &[&str] = &[
    "url",
    "u",
    "q",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "target",
    "dest",
    "destination",
    "link",
    "next",
    "continue",
    "goto",
    "out",
    "r",
    "return",
    "return_url",
    "returnurl",
    "callback",
    "forward",
];

const COMMON_TLDS: &[&str] = &[
    "com",
    "net",
    "org",
    "edu",
    "gov",
    "mil",
    "int",
    "io",
    "co",
    "dev",
    "app",
    "ai",
    "info",
    "biz",
    "me",
    "us",
    "uk",
    "de",
    "fr",
    "nl",
    "ru",
    "cn",
    "jp",
    "br",
    "au",
    "ca",
    "ch",
    "it",
    "es",
    "se",
    "no",
    "fi",
    "pl",
    "in",
    "xyz",
    "top",
    "site",
    "online",
    "shop",
    "store",
    "link",
    "click",
    "live",
    "news",
    "blog",
    "pro",
    "mobi",
    "name",
    "tv",
    "cc",
    "ws",
    "to",
    "ly",
    "gd",
    "sh",
    "so",
    "gg",
    "be",
    "at",
    "dk",
    "ie",
    "nz",
    "za",
    "mx",
    "ar",
    "cl",
    "kr",
    "sg",
    "hk",
    "tw",
    "th",
    "vn",
    "id",
    "ph",
    "my",
    "tr",
    "il",
    "sa",
    "ae",
    "eg",
    "ng",
    "ke",
    "gh",
    "pk",
    "bd",
    "lk",
    "np",
    "ua",
    "cz",
    "sk",
    "hu",
    "ro",
    "bg",
    "gr",
    "hr",
    "si",
    "rs",
    "lt",
    "lv",
    "ee",
    "is",
    "pt",
    "lu",
    "mt",
    "cy",
    "by",
    "kz",
    "uz",
    "az",
    "ge",
    "am",
    "md",
    "al",
    "mk",
    "ba",
    "tech",
    "cloud",
    "systems",
    "email",
    "tools",
    "works",
    "codes",
    "run",
    "page",
    "wiki",
    "network",
    "digital",
    "agency",
    "company",
    "solutions",
    "services",
    "consulting",
    "studio",
    "design",
    "media",
    "group",
    "team",
    "host",
    "space",
    "website",
    "world",
    "today",
    "life",
    "zone",
    "plus",
    "one",
    "art",
    "fun",
    "icu",
    "vip",
    "win",
    "bid",
    "loan",
    "download",
    "review",
    "stream",
    "gdn",
    "racing",
    "date",
    "faith",
    "party",
    "science",
    "cricket",
    "accountant",
    "men",
    "trade",
    "webcam",
    "country",
    "kim",
    "work",
    "rest",
    "mom",
    "sex",
    "adult",
    "xxx",
    "zip",
    "mov",
];

fn sensitive_set() -> &'static HashSet<&'static str> {
    static S: OnceLock<HashSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| SENSITIVE_PARAMS.iter().copied().collect())
}

fn tracking_set() -> &'static HashSet<&'static str> {
    static S: OnceLock<HashSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| TRACKING_PARAMS.iter().copied().collect())
}

fn tld_set() -> &'static HashSet<&'static str> {
    static S: OnceLock<HashSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| COMMON_TLDS.iter().copied().collect())
}

// --------------------------------------------------------------------------- //
// Regexes
// --------------------------------------------------------------------------- //
fn re_scheme() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:https?|ftp)://[^\s<>"'`{}|\\^\[\]]{3,}"#).expect("scheme regex")
    })
}

fn re_www() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r#"(?i)\bwww\.[a-z0-9][a-z0-9\-.]{1,250}\.[a-z]{2,24}(?::\d{1,5})?(?:/[^\s<>"'`{}|\\^\[\]]*)?"#,
        )
        .expect("www regex")
    })
}

fn re_bare() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?::\d{1,5})?(?:/[^\s<>"'`{}|\\^\[\]]*)?"#,
        )
        .expect("bare regex")
    })
}

fn re_has_scheme() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)^[a-z][a-z0-9+.\-]*://").expect("scheme detect"))
}

fn re_hex_or_b64() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^[A-Za-z0-9_\-]{20,}$").expect("token regex"))
}

fn re_jwt_like() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"^[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}$")
            .expect("jwt regex")
    })
}

// --------------------------------------------------------------------------- //
// Character hygiene
// --------------------------------------------------------------------------- //
/// Strip control characters, zero-width joiners, and bidi overrides (AB-01).
pub fn strip_dangerous(text: &str) -> String {
    text.chars()
        .filter(|c| {
            let cp = *c as u32;
            !(cp <= 0x08
                || cp == 0x0b
                || cp == 0x0c
                || (0x0e..=0x1f).contains(&cp)
                || cp == 0x7f
                || (0x200b..=0x200f).contains(&cp)
                || (0x202a..=0x202e).contains(&cp)
                || (0x2066..=0x2069).contains(&cp)
                || cp == 0xfeff)
        })
        .collect()
}

fn has_dangerous(text: &str) -> bool {
    strip_dangerous(text).len() != text.len()
}

fn trim_trailing(mut url: &str) -> &str {
    loop {
        let trimmed =
            url.trim_end_matches(['.', ',', ';', ':', '!', '?', '\'', '"', '>', '*', '_']);
        if trimmed.len() != url.len() {
            url = trimmed;
            continue;
        }
        let mut changed = false;
        for (open, close) in [('(', ')'), ('[', ']'), ('{', '}')] {
            if url.ends_with(close) && url.matches(close).count() > url.matches(open).count() {
                url = &url[..url.len() - close.len_utf8()];
                changed = true;
            }
        }
        if !changed {
            return url;
        }
    }
}

/// TLDs that are *also* common source-file extensions.
///
/// `.py` (Paraguay) and `.rs` (Serbia) are real ccTLDs, so `setup.py` and
/// `main.rs` parse as hostnames. Treating them as links wastes endpoint
/// requests and ships filenames — which can themselves be sensitive — off the
/// machine, so these require corroborating structure.
const FILE_EXT_TLDS: &[&str] = &["py", "rs", "sh", "pl", "md"];

/// Decide whether a bare match is a domain rather than a filename.
fn plausible_bare(candidate: &str) -> bool {
    let core = candidate.split('/').next().unwrap_or("");
    let core_no_port = match core.rfind(':') {
        Some(i) if core[i + 1..].chars().all(|c| c.is_ascii_digit()) => &core[..i],
        _ => core,
    };
    let labels: Vec<&str> = core_no_port.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let tld = labels[labels.len() - 1].to_lowercase();

    let has_path = candidate.contains('/');
    let has_port = core
        .rfind(':')
        .map(|i| !core[i + 1..].is_empty() && core[i + 1..].chars().all(|c| c.is_ascii_digit()))
        .unwrap_or(false);
    let has_userinfo = core.contains('@');

    // A known, unambiguous TLD is enough on its own.
    if tld_set().contains(tld.as_str()) && !FILE_EXT_TLDS.contains(&tld.as_str()) {
        return true;
    }
    // Otherwise require structural evidence that this really is a URL.
    has_path || has_port || has_userinfo
}

/// Return distinct, order-preserving URL candidates found in `text`.
///
/// Tolerates scheme-less URLs such as `example.com/path` (FR-NM-01).
pub fn extract_urls(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let cleaned = strip_dangerous(text);
    let cleaned: String = cleaned.chars().take(5_000_000).collect();

    // (start, end, raw)
    let mut spans: Vec<(usize, usize, String)> = Vec::new();
    for (re, bare) in [(re_scheme(), false), (re_www(), false), (re_bare(), true)] {
        for m in re.find_iter(&cleaned) {
            let raw = trim_trailing(m.as_str());
            if raw.len() < 4 {
                continue;
            }
            if bare && !plausible_bare(raw) {
                continue;
            }
            spans.push((m.start(), m.start() + raw.len(), raw.to_string()));
        }
    }

    // Prefer earlier, longer matches; drop overlaps.
    spans.sort_by(|a, b| a.0.cmp(&b.0).then((b.1 - b.0).cmp(&(a.1 - a.0))));

    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut last_end: isize = -1;
    for (start, end, raw) in spans {
        if (start as isize) < last_end {
            continue;
        }
        last_end = end as isize;
        let key = raw.to_lowercase().trim_end_matches('/').to_string();
        if seen.insert(key) {
            out.push(raw);
        }
    }
    out
}

// --------------------------------------------------------------------------- //
// Parsing helpers
// --------------------------------------------------------------------------- //
fn parse_loose(url: &str) -> Option<Url> {
    if url.is_empty() {
        return None;
    }
    let candidate = if re_has_scheme().is_match(url) {
        url.to_string()
    } else {
        format!("http://{url}")
    };
    Url::parse(&candidate).ok()
}

pub fn host_of(url: &str) -> String {
    parse_loose(url)
        .and_then(|u| u.host_str().map(|h| h.trim_end_matches('.').to_lowercase()))
        .unwrap_or_default()
}

/// True only for http/https; everything else is out of scope (FR-NM-02).
pub fn is_http_url(url: &str) -> bool {
    if url.is_empty() {
        return false;
    }
    match Url::parse(url) {
        Ok(u) => matches!(u.scheme(), "http" | "https") && u.host_str().is_some(),
        Err(_) => false,
    }
}

const SCRIPT_RANGES: &[(&str, u32, u32)] = &[
    ("latin", 0x0041, 0x024F),
    ("latin", 0x1E00, 0x1EFF),
    ("cyrillic", 0x0400, 0x052F),
    ("greek", 0x0370, 0x03FF),
    ("greek", 0x1F00, 0x1FFF),
    ("armenian", 0x0530, 0x058F),
    ("hebrew", 0x0590, 0x05FF),
    ("arabic", 0x0600, 0x06FF),
    ("han", 0x4E00, 0x9FFF),
];

fn scripts_in(host: &str) -> HashSet<&'static str> {
    let mut found = HashSet::new();
    for ch in host.chars() {
        let cp = ch as u32;
        for (name, lo, hi) in SCRIPT_RANGES {
            if cp >= *lo && cp <= *hi {
                found.insert(*name);
                break;
            }
        }
    }
    found
}

// --------------------------------------------------------------------------- //
// Canonicalization
// --------------------------------------------------------------------------- //
/// Stable canonical form, or `""` if the input is unusable.
///
/// Lowercases scheme/host, drops the fragment, strips default ports, and
/// punycode-encodes the host (FR-NM-03, FR-NM-04).
pub fn canonicalize(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let cleaned = strip_dangerous(raw);
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        return String::new();
    }
    let candidate = if re_has_scheme().is_match(cleaned) {
        cleaned.to_string()
    } else {
        format!("http://{cleaned}")
    };
    let Ok(mut u) = Url::parse(&candidate) else {
        return String::new();
    };
    if u.host_str().map(|h| h.is_empty()).unwrap_or(true) {
        return String::new();
    }
    u.set_fragment(None);
    let scheme = u.scheme().to_string();
    if let Some(port) = u.port() {
        if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
            let _ = u.set_port(None);
        }
    }
    let bare_host = u.path() == "/" && u.query().is_none();
    let mut s = u.to_string();
    if bare_host {
        s = s.trim_end_matches('/').to_string();
    }
    s
}

/// Safe, human-readable rendering with dangerous characters removed.
pub fn short_display(url: &str, limit: usize) -> String {
    let clean = strip_dangerous(url);
    let chars: Vec<char> = clean.chars().collect();
    if chars.len() <= limit {
        return clean;
    }
    let head = (limit as f64 * 0.6) as usize;
    let tail = limit.saturating_sub(head + 1);
    let h: String = chars[..head].iter().collect();
    let t: String = chars[chars.len() - tail..].iter().collect();
    format!("{h}…{t}")
}

// --------------------------------------------------------------------------- //
// Redirector unwrapping
// --------------------------------------------------------------------------- //
/// If a query parameter holds a nested http(s) URL, return it (FR-NM-06).
pub fn unwrap_redirector(url: &str) -> Option<String> {
    let u = Url::parse(url).ok()?;
    let mut best: Option<String> = None;
    for (name, value) in u.query_pairs() {
        if !REDIRECT_PARAMS.contains(&name.to_lowercase().as_str()) {
            continue;
        }
        let candidate = value.trim().to_string();
        if candidate.is_empty() {
            continue;
        }
        let lower = candidate.to_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            best = Some(candidate);
            break;
        }
        let head = candidate.split('?').next().unwrap_or("");
        if !head.starts_with('/')
            && candidate.contains('.')
            && re_bare().find(&candidate).map(|m| m.start()) == Some(0)
        {
            best = Some(format!("http://{candidate}"));
            break;
        }
    }
    let canon = canonicalize(best.as_deref()?);
    if canon.is_empty() {
        None
    } else {
        Some(canon)
    }
}

// --------------------------------------------------------------------------- //
// Redaction
// --------------------------------------------------------------------------- //
fn entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: std::collections::HashMap<char, usize> = std::collections::HashMap::new();
    for c in s.chars() {
        *counts.entry(c).or_insert(0) += 1;
    }
    let n = s.chars().count() as f64;
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

fn looks_secret(value: &str) -> bool {
    if value.chars().count() < 20 {
        return false;
    }
    if re_jwt_like().is_match(value) {
        return true;
    }
    re_hex_or_b64().is_match(value) && entropy(value) > 3.5
}

#[derive(Debug, Clone, PartialEq)]
pub struct RedactResult {
    pub url: String,
    pub stripped: Vec<String>,
    pub applied: bool,
}

/// Return the redacted URL plus the *names* of stripped parameters.
///
/// Secret values are never returned in any field (PR-02).
pub fn redact(
    url: &str,
    extra_sensitive: &[String],
    extra_tracking: &[String],
    strip_tracking: bool,
) -> RedactResult {
    let unchanged = RedactResult {
        url: url.to_string(),
        stripped: Vec::new(),
        applied: false,
    };
    let Ok(mut u) = Url::parse(url) else {
        return unchanged;
    };

    let mut sensitive: HashSet<String> = sensitive_set().iter().map(|s| s.to_string()).collect();
    for e in extra_sensitive {
        sensitive.insert(e.to_lowercase());
    }
    let mut tracking: HashSet<String> = tracking_set().iter().map(|s| s.to_string()).collect();
    for e in extra_tracking {
        tracking.insert(e.to_lowercase());
    }

    let mut stripped: Vec<String> = Vec::new();
    let mut applied = false;
    let mut kept: Vec<(String, String)> = Vec::new();

    for (name, value) in u.query_pairs() {
        let lname = name.to_lowercase();
        if sensitive.contains(&lname) || looks_secret(&value) {
            kept.push((name.to_string(), REDACTED.to_string()));
            stripped.push(name.to_string());
            applied = true;
        } else if strip_tracking && tracking.contains(&lname) {
            stripped.push(name.to_string());
            applied = true;
        } else {
            kept.push((name.to_string(), value.to_string()));
        }
    }

    if applied && !kept.is_empty() {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in &kept {
            ser.append_pair(k, v);
        }
        u.set_query(Some(&ser.finish()));
    } else if applied {
        u.set_query(None);
    }

    // Capability-bearing path segments (FR-NM-03 in Python; PR-03).
    let path = u.path().to_string();
    if !path.is_empty() {
        let mut changed = false;
        let segs: Vec<String> = path
            .split('/')
            .map(|seg| {
                if !seg.is_empty() && re_hex_or_b64().is_match(seg) && entropy(seg) > 3.5 {
                    changed = true;
                    REDACTED.to_string()
                } else {
                    seg.to_string()
                }
            })
            .collect();
        if changed {
            u.set_path(&segs.join("/"));
            applied = true;
        }
    }

    if !applied {
        return unchanged;
    }
    stripped.sort();
    stripped.dedup();
    RedactResult {
        url: u.to_string(),
        stripped,
        applied: true,
    }
}

// --------------------------------------------------------------------------- //
// Flags & hashing
// --------------------------------------------------------------------------- //
/// Extract the host exactly as written, WITHOUT IDNA/punycode normalisation.
///
/// `Url::parse` converts `аpple.com` (Cyrillic а) into `xn--pple-43d.com`, so
/// script analysis must run on the raw authority instead — otherwise
/// homoglyph hosts look like ordinary ASCII and `mixed_script_host` never
/// fires. This mirrors the Python side, where `urlsplit` preserves the host.
fn raw_host_of(url: &str) -> String {
    let s = strip_dangerous(url);
    let s = s.trim();
    let after_scheme = if re_has_scheme().is_match(s) {
        match s.find("://") {
            Some(i) => &s[i + 3..],
            None => s,
        }
    } else {
        s
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = match authority.rfind('@') {
        Some(i) => &authority[i + 1..],
        None => authority,
    };
    let host = if hostport.starts_with('[') {
        hostport
            .split(']')
            .next()
            .unwrap_or(hostport)
            .trim_start_matches('[')
            .to_string()
    } else {
        match hostport.rfind(':') {
            Some(i) if hostport[i + 1..].chars().all(|c| c.is_ascii_digit()) => {
                hostport[..i].to_string()
            }
            _ => hostport.to_string(),
        }
    };
    host.trim_end_matches('.').to_lowercase()
}

pub fn flags_for(url: &str, scheme_omitted: bool) -> Vec<String> {
    let mut flags = Vec::new();
    let raw_host = raw_host_of(url);
    let norm_host = host_of(url);
    let host = if raw_host.is_empty() {
        norm_host.clone()
    } else {
        raw_host
    };
    if host.is_empty() {
        return vec!["truncated".to_string()];
    }
    if scripts_in(&host).len() > 1 {
        flags.push("mixed_script_host".to_string());
    }
    if host.contains("xn--") || norm_host.contains("xn--") {
        flags.push("punycode_host".to_string());
    }
    if scheme_omitted {
        flags.push("scheme_omitted".to_string());
    }
    if has_dangerous(url) {
        flags.push("control_chars".to_string());
    }
    if url.len() > 8192 {
        flags.push("truncated".to_string());
    }
    flags
}

/// Stable content key used for dedup, cache, and idempotency (FR-DC-01).
pub fn url_hash(canonical_url: &str, salt: &str) -> String {
    let mut data = String::with_capacity(salt.len() + canonical_url.len());
    data.push_str(salt);
    data.push_str(canonical_url);
    crate::crypto::sha256_hex(data.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    // ---- extraction ---- //
    #[test]
    fn extracts_scheme_url() {
        assert_eq!(
            extract_urls("go to https://example.com/x now"),
            vec!["https://example.com/x"]
        );
    }

    #[test]
    fn extracts_bare_domain() {
        assert_eq!(
            extract_urls("see example.com/path"),
            vec!["example.com/path"]
        );
    }

    #[test]
    fn trims_trailing_punctuation() {
        assert_eq!(
            extract_urls("visit https://example.com."),
            vec!["https://example.com"]
        );
    }

    #[test]
    fn balances_parentheses() {
        assert_eq!(
            extract_urls("(see https://en.wikipedia.org/wiki/Foo_(bar))"),
            vec!["https://en.wikipedia.org/wiki/Foo_(bar)"]
        );
    }

    #[test]
    fn ignores_filenames() {
        assert!(extract_urls("edit config.toml and setup.py").is_empty());
        assert!(extract_urls("open index.js and main.rs").is_empty());
    }

    #[test]
    fn still_accepts_path_after_unknown_tld() {
        // structural evidence rescues an unknown suffix
        assert_eq!(
            extract_urls("see foo.museum/exhibit"),
            vec!["foo.museum/exhibit"]
        );
    }

    #[test]
    fn dedupes_repeats() {
        assert_eq!(extract_urls("https://a.com/x https://a.com/x").len(), 1);
    }

    #[test]
    fn strips_control_and_bidi() {
        let got = extract_urls("https://exa\u{0}mple.com/\u{202e}abc");
        assert!(got
            .iter()
            .all(|u| !u.contains('\u{0}') && !u.contains('\u{202e}')));
    }

    #[test]
    fn empty_input_is_empty() {
        assert!(extract_urls("").is_empty());
    }

    // ---- canonicalization ---- //
    #[test]
    fn lowercases_scheme_and_host() {
        assert_eq!(
            canonicalize("HTTPS://Example.COM/Path"),
            "https://example.com/Path"
        );
    }

    #[test]
    fn drops_fragment() {
        assert_eq!(canonicalize("https://a.com/x#frag"), "https://a.com/x");
    }

    #[test]
    fn strips_default_port() {
        assert_eq!(canonicalize("https://a.com:443/x"), "https://a.com/x");
    }

    #[test]
    fn keeps_non_default_port() {
        assert_eq!(canonicalize("https://a.com:8443/x"), "https://a.com:8443/x");
    }

    #[test]
    fn adds_scheme_when_missing() {
        assert_eq!(canonicalize("example.com/x"), "http://example.com/x");
    }

    #[test]
    fn idempotent() {
        let once = canonicalize("HTTPS://Example.COM:443/a?b=1#c");
        assert_eq!(canonicalize(&once), once);
    }

    #[test]
    fn garbage_is_empty() {
        for bad in ["", "   ", "http://", "::::"] {
            assert_eq!(canonicalize(bad), "", "input {bad:?}");
        }
    }

    #[test]
    fn preserves_userinfo_for_obfuscation_detection() {
        assert!(canonicalize("http://user@evil.tld/x").contains('@'));
    }

    #[test]
    fn punycodes_international_host() {
        let got = canonicalize("http://bücher.example/x");
        assert!(got.contains("xn--"), "expected punycode, got {got}");
    }

    // ---- redaction ---- //
    #[test]
    fn redacts_sensitive_value() {
        let r = redact("https://a.com/?token=SUPERSECRET", &[], &[], true);
        assert!(!r.url.contains("SUPERSECRET"));
        assert!(r.stripped.contains(&"token".to_string()));
        assert!(r.applied);
    }

    #[test]
    fn removes_tracking_param() {
        let r = redact("https://a.com/?utm_source=x&id=7", &[], &[], true);
        assert!(!r.url.contains("utm_source"));
        assert!(r.url.contains("id=7"));
    }

    #[test]
    fn redacts_jwt_like_value_under_unknown_name() {
        let jwt =
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW";
        let r = redact(&format!("https://a.com/?weird={jwt}"), &[], &[], true);
        assert!(!r.url.contains(jwt));
        assert!(r.applied);
    }

    #[test]
    fn redacts_high_entropy_path_segment() {
        let r = redact(
            "https://a.com/reset/AbCdEf0123456789XyZ0123456789",
            &[],
            &[],
            true,
        );
        assert!(!r.url.contains("AbCdEf0123456789XyZ0123456789"));
        assert!(r.applied);
    }

    #[test]
    fn clean_url_untouched() {
        let url = "https://example.com/page?id=42";
        let r = redact(url, &[], &[], true);
        assert_eq!(r.url, url);
        assert!(!r.applied);
    }

    #[test]
    fn never_returns_secret_in_stripped_names() {
        let r = redact("https://a.com/?token=LEAKME", &[], &[], true);
        assert!(!r.stripped.join(" ").contains("LEAKME"));
    }

    #[test]
    fn honours_extra_sensitive() {
        let r = redact("https://a.com/?corp=xyz", &v(&["corp"]), &[], true);
        assert!(!r.url.contains("xyz"));
        assert!(r.applied);
    }

    #[test]
    fn multiple_params_redacted_together() {
        let r = redact(
            "https://a.com/?token=AAA111&key=BBB222&id=3",
            &[],
            &[],
            true,
        );
        assert!(!r.url.contains("AAA111"), "token value leaked: {}", r.url);
        assert!(!r.url.contains("BBB222"), "key value leaked: {}", r.url);
        assert!(r.url.contains("id=3"));
        assert_eq!(r.stripped.len(), 2);
    }

    // ---- redirects, flags, helpers ---- //
    #[test]
    fn unwraps_redirector() {
        assert_eq!(
            unwrap_redirector("https://bit.ly/abc?url=https://evil.tld/x"),
            Some("https://evil.tld/x".to_string())
        );
    }

    #[test]
    fn unwrap_none_when_absent() {
        assert_eq!(unwrap_redirector("https://a.com/?x=1"), None);
    }

    #[test]
    fn flags_punycode() {
        assert!(flags_for("https://xn--80ak6aa92e.com/", false).contains(&"punycode_host".into()));
    }

    #[test]
    fn flags_mixed_script() {
        let host = "https://\u{0430}pple.com/"; // Cyrillic а
        assert!(flags_for(host, false).contains(&"mixed_script_host".into()));
    }

    #[test]
    fn host_of_keeps_userinfo_out() {
        assert_eq!(host_of("http://user@evil.tld/x"), "evil.tld");
    }

    #[test]
    fn only_http_schemes_accepted() {
        assert!(is_http_url("https://a.com/x"));
        assert!(is_http_url("http://a.com/x"));
        assert!(!is_http_url("javascript:alert(1)"));
        assert!(!is_http_url("ftp://a.com/x"));
        assert!(!is_http_url("data:text/html,x"));
    }

    #[test]
    fn hash_is_stable_and_salt_sensitive() {
        assert_eq!(url_hash("https://a.com", ""), url_hash("https://a.com", ""));
        assert_ne!(
            url_hash("https://a.com", ""),
            url_hash("https://a.com", "salt")
        );
    }

    #[test]
    fn short_display_truncates() {
        let long = "https://example.com/".to_string() + &"a".repeat(200);
        let got = short_display(&long, 40);
        assert!(got.chars().count() <= 41);
        assert!(got.contains('…'));
    }
}
