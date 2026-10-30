//! `warden-nmh` — browser **native messaging host** for WARDEN.
//!
//! Chrome/Edge/Brave/Chromium launch this executable and speak the native
//! messaging protocol over stdin/stdout:
//!
//! ```text
//! [ 4-byte native-endian u32 length ][ length bytes of UTF-8 JSON ]
//! ```
//!
//! Everything the host *reports to a human* goes to **stderr**. Chrome requires
//! stdout to carry nothing but framed messages, so a stray `println!` would
//! corrupt the channel for good.
//!
//! Each valid observation is appended — as one complete JSON line — to the
//! agent's spool file (`warden::capture::default_spool_path()`), which the
//! running agent watches. The spool record shape is the one `SpoolChannel`
//! consumes, plus `kind` and `page_origin` so the audit trail keeps the
//! provenance of the observation. See `src/capture/spool.rs`.
//!
//! Two design points worth stating:
//!
//! * **Attribution is `high`.** The browser tells us the destination context
//!   directly (which tab, which page did the fetching), unlike the clipboard
//!   channel which only knows what was copied (FR-CB-08).
//! * **A per-install token** at `<data_dir>/nmh-token` lets the extension prove
//!   it is talking to *this* installation. The host is the authority for the
//!   token; the extension may not send one yet, but a *wrong* one is always
//!   rejected.
//!
//! The channel is mostly one-way, with exactly one exception: the extension can
//! send `{"v":1,"kind":"get_blocklist"}` and the host answers with **one**
//! framed `{"v":1,"blocklist":[...]}` before exiting. That is how the extension
//! learns what to block: MV3 removed `webRequestBlocking`, so blocking happens
//! through `declarativeNetRequest` and the agent's blocklist is the authority.
//!
//! SRS refs: FR-BX-01, FR-NM-02, PR-01, NFR-M-01.

use argon2::{password_hash::PasswordHash, Argon2, PasswordVerifier};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use warden::config;
use warden::{log_debug, log_info, log_warn, logging};

// --------------------------------------------------------------------------- //
// Limits and constants
// --------------------------------------------------------------------------- //

/// Hard cap on one inbound message. Bounds memory against a hostile or buggy
/// length prefix; 8 MiB is far above any legitimate browser observation.
const MAX_MESSAGE_BYTES: u32 = 8 * 1024 * 1024;

/// Longest URL we will spool. Beyond this it is not a URL, it is an attack.
const MAX_URL_CHARS: usize = 8192;

/// `SpoolChannel` truncates every string field to 200 chars when it reads a
/// line; doing it here keeps the record honest about what the agent will see.
const FIELD_CHARS: usize = 200;

/// Native messaging host name — the key the browser looks up in its own
/// configuration and registry.
const HOST_NAME: &str = "com.warden.agent";

/// The only message version we speak (the "frozen" interface).
const PROTOCOL_VERSION: u64 = 1;

/// The one `kind` that asks a question instead of reporting an observation.
const KIND_GET_BLOCKLIST: &str = "get_blocklist";
const KIND_ADMIN_AUTH: &str = "admin_auth";

/// Hard cap on the blocklist handed to the extension. The extension compiles
/// every entry into a `declarativeNetRequest` rule, so this bounds its work as
/// well as ours.
const MAX_BLOCKLIST: usize = 5000;

/// Per-install token length in bytes (hex-encoded, so twice this in chars).
const TOKEN_BYTES: usize = 32;

/// Placeholder that MUST be replaced with the real extension ID before the
/// browser will spawn the host. Both Chrome and Firefox accept only a 32-char
/// `a`-`p` ID here, so a placeholder is necessarily inert — that is deliberate:
/// an install never silently matches the wrong extension.
const PLACEHOLDER_EXTENSION_ID: &str = "<PLACEHOLDER_EXTENSION_ID>";

// --------------------------------------------------------------------------- //
// Protocol
// --------------------------------------------------------------------------- //

/// One message from the extension. Derived, not hand-parsed, so that a
/// *missing* field is a clean deserialization error rather than a panic.
///
/// Unknown fields are ignored on purpose: the extension can add context
/// without breaking an older host.
#[derive(Debug, Clone, Deserialize, Default, PartialEq)]
struct Message {
    #[serde(default)]
    v: Option<u64>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    page_origin: Option<String>,
    #[serde(default)]
    tab_title: Option<String>,
    #[serde(default)]
    browser: Option<String>,
    /// Accepted and carried through for the audit trail; the host does not act
    /// on wall-clock time (the agent timestamps the observation on ingest).
    #[serde(default)]
    #[allow(dead_code)]
    ts: Option<i64>,
    /// Optional until the extension ships it; when present it must match.
    #[serde(default)]
    token: Option<String>,
}

/// Why an inbound message was rejected. Rendered at `warn` level; the URL is
/// never included (only the reason), per the logging requirement.
#[derive(Debug, PartialEq, Eq)]
enum Reject {
    NotAnObject(String),
    WrongVersion(Option<u64>),
    MissingUrl,
    UrlTooLong(usize),
    NonHttpScheme,
    BadToken,
}

impl Reject {
    fn reason(&self) -> String {
        match self {
            Reject::NotAnObject(e) => format!("not a usable message object: {e}"),
            Reject::WrongVersion(Some(v)) => format!("unsupported protocol version {v}"),
            Reject::WrongVersion(None) => "missing or non-numeric protocol version".into(),
            Reject::MissingUrl => "missing or empty url".into(),
            Reject::UrlTooLong(n) => format!("url is {n} chars (limit {MAX_URL_CHARS})"),
            Reject::NonHttpScheme => "url scheme is not http/https".into(),
            Reject::BadToken => "token mismatch".into(),
        }
    }
}

/// Parse and validate one inbound payload.
///
/// `expected` is the per-install token: `Some` when the host could load one,
/// `None` when the token file is unavailable (in which case no token claim can
/// be checked, but the message is still only accepted if it carries none).
///
/// Order matters: cheap structural checks first, and the token check last so
/// that a rejected payload never reaches the spool.
fn validate(raw: &str, expected: Option<&str>) -> Result<Message, Reject> {
    if raw.len() > MAX_MESSAGE_BYTES as usize {
        return Err(Reject::NotAnObject("payload exceeds the size limit".into()));
    }
    let value: Value = serde_json::from_str(raw)
        .map_err(|e| Reject::NotAnObject(format!("invalid JSON ({e})")))?;
    if !value.is_object() {
        return Err(Reject::NotAnObject(
            "top-level JSON is not an object".into(),
        ));
    }
    let msg: Message = serde_json::from_value(value)
        .map_err(|e| Reject::NotAnObject(format!("unexpected field types ({e})")))?;

    if msg.v != Some(PROTOCOL_VERSION) {
        return Err(Reject::WrongVersion(msg.v));
    }

    let url = msg.url.as_deref().unwrap_or("");
    if url.is_empty() {
        return Err(Reject::MissingUrl);
    }
    if url.chars().count() > MAX_URL_CHARS {
        return Err(Reject::UrlTooLong(url.chars().count()));
    }
    // Never spool a non-http(s) scheme: `file:`, `javascript:`, `data:` and
    // `chrome-extension:` are all noise at best and a local-path leak at worst.
    if !is_http_url(url) {
        return Err(Reject::NonHttpScheme);
    }

    // A *wrong* token is always fatal. Absence is tolerated for now so an
    // extension that predates the token can still deliver observations.
    if let Some(supplied) = msg.token.as_deref().filter(|t| !t.is_empty()) {
        match expected {
            Some(want) if want == supplied => {}
            _ => return Err(Reject::BadToken),
        }
    }

    Ok(msg)
}

/// True only for absolute http/https URLs with a host.
///
/// Unlike `warden::urlutil::is_http_url` (which parses loosely and will assume
/// a scheme), the host is strict here: an extension message states its URL in
/// full, so a scheme-less string is a bug, not a bare host to be upgraded.
fn is_http_url(url: &str) -> bool {
    match url::Url::parse(url) {
        Ok(u) => {
            matches!(u.scheme(), "http" | "https") && u.host_str().is_some_and(|h| !h.is_empty())
        }
        Err(_) => false,
    }
}

/// Host for the info-level log line. The full URL is never logged.
fn log_host(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(u) => u.host_str().unwrap_or("(no host)").to_string(),
        Err(_) => "(unparseable)".to_string(),
    }
}

// --------------------------------------------------------------------------- //
// Framing
// --------------------------------------------------------------------------- //

/// Encode one message into native-messaging framing.
fn encode_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_ne_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decode framing from an in-memory buffer: `(payload, bytes consumed)`.
/// The streaming path uses `read_frame`; this is the inverse of `encode_frame`
/// and keeps the framing contract testable in one place.
#[cfg(test)]
fn decode_frame(buf: &[u8]) -> Option<(&[u8], usize)> {
    if buf.len() < 4 {
        return None;
    }
    let len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if buf.len() < 4 + len {
        return None;
    }
    Some((&buf[4..4 + len], 4 + len))
}

/// Outcome of reading one frame from a stream.
enum FrameState {
    /// A complete frame.
    Message(Vec<u8>),
    /// Clean end of stream. Exit 0.
    Eof,
    /// The stream ended mid-frame. Exit 0, but say so.
    Truncated,
    /// The length prefix is beyond `MAX_MESSAGE_BYTES`; unrecoverable.
    Oversized(u32),
}

/// Outcome of filling a fixed-size buffer from a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Filled {
    /// Every requested byte arrived.
    Complete,
    /// The stream ended before a single byte arrived — a clean EOF between
    /// frames, which is how the browser says "no more messages".
    CleanEof,
    /// The stream ended with some, but not all, of the bytes. Never valid.
    Truncated,
}

/// Fill `buf` completely, distinguishing a clean EOF from a torn frame.
fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<Filled> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                return Ok(if filled == 0 {
                    Filled::CleanEof
                } else {
                    Filled::Truncated
                });
            }
            Ok(n) => filled += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(Filled::Complete)
}

/// Read one framed message. Never panics and never allocates more than the
/// advertised (bounded) length.
fn read_frame<R: Read>(reader: &mut R) -> std::io::Result<FrameState> {
    let mut header = [0u8; 4];
    match read_exact_or_eof(reader, &mut header)? {
        Filled::Complete => {}
        Filled::CleanEof => return Ok(FrameState::Eof),
        Filled::Truncated => return Ok(FrameState::Truncated),
    }
    let len = u32::from_ne_bytes(header);
    if len > MAX_MESSAGE_BYTES {
        return Ok(FrameState::Oversized(len));
    }
    let mut body = vec![0u8; len as usize];
    match read_exact_or_eof(reader, &mut body)? {
        Filled::Complete => Ok(FrameState::Message(body)),
        // A zero-length body is complete; reaching here means the stream
        // ended after the header, which is a torn frame in both cases.
        Filled::CleanEof | Filled::Truncated => Ok(FrameState::Truncated),
    }
}

// --------------------------------------------------------------------------- //
// Spool record
// --------------------------------------------------------------------------- //

/// Friendly browser name. Unknown values are passed through unchanged so a new
/// browser shows up in the audit trail rather than as "unknown".
fn browser_name(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "chrome" | "google chrome" | "google-chrome" => "Chrome".to_string(),
        "edge" | "msedge" | "microsoft edge" | "microsoft-edge" => "Edge".to_string(),
        "brave" | "brave-browser" => "Brave".to_string(),
        "firefox" | "mozilla firefox" => "Firefox".to_string(),
        "chromium" => "Chromium".to_string(),
        "" => "Browser".to_string(),
        _ => raw.trim().to_string(),
    }
}

/// Truncate on a char boundary (never mid-codepoint) and trim.
fn clip(s: &str) -> String {
    s.chars().take(FIELD_CHARS).collect()
}

/// Build the spool record the agent's `SpoolChannel` consumes.
///
/// `{"url", "source", "app", "title", "attribution", "kind", "page_origin"}`
/// — the first five are the documented shape, the last two preserve the
/// browser's own provenance.
fn spool_record(msg: &Message) -> Value {
    let url = msg.url.clone().unwrap_or_default();
    let browser = msg.browser.clone().unwrap_or_default();
    json!({
        "url": clip(&url),
        "source": "browser",
        "app": browser_name(&browser),
        "title": clip(msg.tab_title.as_deref().unwrap_or("")),
        "attribution": "high",
        "kind": clip(msg.kind.as_deref().unwrap_or("")),
        "page_origin": clip(msg.page_origin.as_deref().unwrap_or("")),
    })
}

/// Append one record to the spool as a single atomic line.
///
/// The agent polls the file concurrently and treats a line without a trailing
/// newline as a partial write that it will retry, so the record — newline
/// included — must reach the file in one `write_all`.
fn append_spool_line(path: &Path, record: &Value) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut line = serde_json::to_vec(record).map_err(std::io::Error::other)?;
    line.push(b'\n');
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)?;
    file.write_all(&line)?;
    file.flush()
}

// --------------------------------------------------------------------------- //
// Per-install token
// --------------------------------------------------------------------------- //

fn token_path() -> PathBuf {
    config::data_dir().join("nmh-token")
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Read the per-install token, creating it if absent. The host is the
/// authority for this value.
fn load_or_create_token(path: &Path) -> std::io::Result<String> {
    if let Ok(existing) = std::fs::read_to_string(path) {
        let trimmed = existing.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }

    let mut raw = [0u8; TOKEN_BYTES];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut raw);
    let token = hex_encode(&raw);

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    // Create with 0600 *before* any bytes are written, so the secret is never
    // world-readable, not even for an instant.
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(token.as_bytes())?;
    file.write_all(b"\n")?;
    file.flush()?;

    // `mode()` only applies at creation: re-assert it in case a previous run
    // (or a copy) left a wider mode behind.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }

    Ok(token)
}

/// The token if it is available, else `None` (validation still runs; only
/// token *claims* become unverifiable).
fn load_token_optional() -> Option<String> {
    match load_or_create_token(&token_path()) {
        Ok(t) => Some(t),
        Err(e) => {
            log_warn!(
                "nmh",
                "cannot load per-install token ({}): {e}",
                token_path().display()
            );
            None
        }
    }
}

// --------------------------------------------------------------------------- //
// Blocklist (the one request/response exchange)
// --------------------------------------------------------------------------- //

/// The agent-owned blocklist file. The agent writes it; this host only reads.
fn blocklist_path() -> PathBuf {
    config::data_dir().join("blocklist.json")
}

/// Normalise one blocklist entry into a bare lowercase hostname, or `None` when
/// it is not one.
///
/// Applied to every entry that comes out of the file *and* to the entries of
/// the reply, so the extension can trust the whole list. The single character
/// whitelist is what rejects schemes, paths, ports, spaces, credentials and
/// non-ASCII homoglyphs at once.
fn sanitize_domain(raw: &str) -> Option<String> {
    let mut host = raw.trim().to_ascii_lowercase();
    while let Some(rest) = host.strip_prefix("www.") {
        host = rest.to_string();
    }
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    // No empty, leading-hyphen or trailing-hyphen label: that rejects "..",
    // a leading/trailing dot and anything else that is not a hostname.
    let bad_label =
        |label: &str| label.is_empty() || label.starts_with('-') || label.ends_with('-');
    if host.split('.').any(bad_label) {
        return None;
    }
    Some(host)
}

/// Read `path` and return the normalised blocklist: lowercase bare hostnames,
/// deduplicated, sorted, capped.
///
/// Never fails. A missing, unreadable, malformed or wrongly-shaped file yields
/// an empty list — the reply shape is the caller's guarantee, not this one's.
/// Taking the path as a parameter also means tests never touch the real data
/// directory.
fn read_blocklist(path: &Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<Value>(&text) else {
        return Vec::new();
    };
    if !value.is_object() {
        return Vec::new();
    }

    let mut raw: Vec<String> = Vec::new();
    match value.get("domains").and_then(Value::as_array) {
        // The documented shape. The top-level array wins outright, even when
        // empty, so a blocklist the agent intentionally cleared can never be
        // resurrected from a stale `categories` map.
        Some(domains) => raw.extend(domains.iter().filter_map(Value::as_str).map(str::to_string)),
        // Be liberal: a file with only `categories` is flattened instead.
        None => {
            if let Some(categories) = value.get("categories").and_then(Value::as_object) {
                for list in categories.values().filter_map(Value::as_array) {
                    raw.extend(list.iter().filter_map(Value::as_str).map(str::to_string));
                }
            }
        }
    }

    let mut out: Vec<String> = raw.iter().filter_map(|d| sanitize_domain(d)).collect();
    out.sort();
    out.dedup();
    out.truncate(MAX_BLOCKLIST);
    out
}

/// The domains to answer one parsed request with. Pure, so the version check
/// and the read are testable without a process or a real data dir.
fn blocklist_for(request: &Value, path: &Path) -> Vec<String> {
    if request.get("v").and_then(Value::as_u64) != Some(PROTOCOL_VERSION) {
        return Vec::new();
    }
    read_blocklist(path)
}

/// Render the frozen reply. `blocklist` is always present and always an array.
///
/// Written out by hand so the frame matches the frozen protocol byte for byte
/// (`v` first): `serde_json`'s default map sorts keys, which is semantically
/// irrelevant but not the specified wire form. Every entry has already passed
/// `sanitize_domain`, so it is `[a-z0-9.-]` and needs no escaping; the fallback
/// keeps even an impossible serialization an array.
fn blocklist_reply(domains: &[String]) -> String {
    let list = serde_json::to_string(domains).unwrap_or_else(|_| "[]".to_string());
    format!("{{\"v\":{PROTOCOL_VERSION},\"blocklist\":{list}}}")
}

/// `Some(request)` when a payload asks for the blocklist, `None` when it is an
/// observation. Unparseable payloads are `None` on purpose: they then take the
/// existing observation path, which rejects and logs them exactly as before.
fn blocklist_request(raw: &str) -> Option<Value> {
    let value: Value = serde_json::from_str(raw).ok()?;
    let is_request = value.get("kind").and_then(Value::as_str) == Some(KIND_GET_BLOCKLIST);
    if is_request {
        Some(value)
    } else {
        None
    }
}

/// Credential verification is performed by the native host, so the browser
/// extension never receives or stores the administrator password hash.
fn admin_auth_request(raw: &str) -> Option<Value> {
    let value: Value = serde_json::from_str(raw).ok()?;
    (value.get("kind").and_then(Value::as_str) == Some(KIND_ADMIN_AUTH)).then_some(value)
}

fn verify_admin_auth(request: &Value) -> bool {
    if request.get("v").and_then(Value::as_u64) != Some(PROTOCOL_VERSION)
        || request.get("username").and_then(Value::as_str) != Some("Admin")
    {
        return false;
    }
    let Some(password) = request.get("password").and_then(Value::as_str) else {
        return false;
    };
    if password.is_empty() || password.len() > 256 {
        return false;
    }
    let Ok(hash) = std::fs::read_to_string(config::data_dir().join("admin_password.hash")) else {
        return false;
    };
    let Ok(parsed_hash) = PasswordHash::new(hash.trim()) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok()
}

fn answer_admin_auth(request: &Value) -> ExitCode {
    let authorized = verify_admin_auth(request);
    if write_frame(&json!({"v": PROTOCOL_VERSION, "authorized": authorized}).to_string()) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Answer one request and exit. Chrome resolves `sendNativeMessage` when the
/// host replies *or* exits, so staying on stdin afterwards only makes the
/// extension wait.
fn answer_blocklist(request: &Value) -> ExitCode {
    let domains = blocklist_for(request, &blocklist_path());
    log_info!(
        "nmh",
        "{} -> {} domain(s)",
        KIND_GET_BLOCKLIST,
        domains.len()
    );
    if write_frame(&blocklist_reply(&domains)) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

// --------------------------------------------------------------------------- //
// Host mode
// --------------------------------------------------------------------------- //

/// Read framed messages from stdin until EOF, spooling each valid one.
///
/// Returns the process exit code. Nothing here may panic: the browser is on
/// the other end of the pipe.
fn run_host(token: Option<String>) -> ExitCode {
    let spool = warden::capture::default_spool_path();
    log_info!("nmh", "host ready (spool {})", spool.display());

    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let mut accepted: u64 = 0;
    let mut rejected: u64 = 0;

    loop {
        match read_frame(&mut reader) {
            Ok(FrameState::Message(bytes)) => {
                // The extension promises UTF-8; anything else is malformed.
                let raw = match std::str::from_utf8(&bytes) {
                    Ok(s) => s,
                    Err(_) => {
                        rejected += 1;
                        log_warn!("nmh", "rejected: payload is not valid UTF-8");
                        continue;
                    }
                };
                // The one kind that expects an answer. Everything else — known
                // or unknown — stays fire-and-forget and is handled below.
                if let Some(request) = blocklist_request(raw) {
                    return answer_blocklist(&request);
                }
                if let Some(request) = admin_auth_request(raw) {
                    return answer_admin_auth(&request);
                }
                match validate(raw, token.as_deref()) {
                    Ok(msg) => {
                        let url = msg.url.clone().unwrap_or_default();
                        let kind = msg.kind.clone().unwrap_or_default();
                        // Info level: host only, never the full URL.
                        log_info!("nmh", "{} observation for {}", kind, log_host(&url));
                        log_debug!("nmh", "payload bytes: {}", bytes.len());
                        let record = spool_record(&msg);
                        match append_spool_line(&spool, &record) {
                            Ok(()) => accepted += 1,
                            Err(e) => {
                                rejected += 1;
                                log_warn!("nmh", "cannot append to spool: {e}");
                            }
                        }
                    }
                    Err(reject) => {
                        rejected += 1;
                        log_warn!("nmh", "rejected message: {}", reject.reason());
                    }
                }
            }
            Ok(FrameState::Eof) => {
                log_info!(
                    "nmh",
                    "stdin closed — exiting ({accepted} spooled, {rejected} rejected)"
                );
                return ExitCode::SUCCESS;
            }
            Ok(FrameState::Truncated) => {
                log_warn!("nmh", "stdin closed mid-frame — exiting");
                return ExitCode::SUCCESS;
            }
            Ok(FrameState::Oversized(len)) => {
                log_warn!(
                    "nmh",
                    "length prefix {len} exceeds {MAX_MESSAGE_BYTES} bytes — exiting"
                );
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                log_warn!("nmh", "stdin error: {e} — exiting");
                return ExitCode::SUCCESS;
            }
        }
    }
}

/// Write one framed message to stdout. Every byte written here is protocol;
/// diagnostics go through `logging`, which is stderr-only.
///
/// This is the reply path for `get_blocklist`; nothing else writes to stdout.
fn write_frame(payload: &str) -> bool {
    let framed = encode_frame(payload.as_bytes());
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    if let Err(e) = out.write_all(&framed).and_then(|_| out.flush()) {
        log_warn!("nmh", "cannot write to stdout: {e}");
        return false;
    }
    true
}

// --------------------------------------------------------------------------- //
// Install / uninstall
// --------------------------------------------------------------------------- //

/// Native-messaging host directories, per browser, for this OS.
fn manifest_targets() -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();

    #[cfg(target_os = "macos")]
    {
        let base = config::data_dir()
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        for (name, vendor) in [
            ("Chrome", "Google/Chrome"),
            ("Chromium", "Chromium"),
            ("Edge", "Microsoft Edge"),
            ("Brave", "BraveSoftware/Brave-Browser"),
        ] {
            out.push((
                name.to_string(),
                base.join(vendor)
                    .join("NativeMessagingHosts")
                    .join(format!("{HOST_NAME}.json")),
            ));
        }
    }

    #[cfg(target_os = "windows")]
    {
        // One manifest file under the data dir; each browser is pointed at it
        // through its own registry key.
        let path = config::data_dir().join(format!("{HOST_NAME}.json"));
        for name in ["Chrome", "Chromium", "Edge", "Brave"] {
            out.push((name.to_string(), path.clone()));
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let base = std::env::var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                std::env::var("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("."))
                    .join(".config")
            });
        for (name, vendor) in [
            ("Chrome", "google-chrome"),
            ("Chromium", "chromium"),
            ("Edge", "microsoft-edge"),
            ("Brave", "BraveSoftware/Brave-Browser"),
        ] {
            out.push((
                name.to_string(),
                base.join(vendor)
                    .join("NativeMessagingHosts")
                    .join(format!("{HOST_NAME}.json")),
            ));
        }
    }

    out
}

/// The registry keys a Windows install must write, one per browser.
#[cfg(target_os = "windows")]
fn registry_keys() -> Vec<(&'static str, String)> {
    vec![
        (
            "Chrome",
            format!("HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts\\{HOST_NAME}"),
        ),
        (
            "Chromium",
            format!("HKCU\\Software\\Chromium\\NativeMessagingHosts\\{HOST_NAME}"),
        ),
        (
            "Edge",
            format!("HKCU\\Software\\Microsoft\\Edge\\NativeMessagingHosts\\{HOST_NAME}"),
        ),
        (
            "Brave",
            format!(
                "HKCU\\Software\\BraveSoftware\\Brave-Browser\\NativeMessagingHosts\\{HOST_NAME}"
            ),
        ),
    ]
}

/// Absolute path to the executable the browser should spawn.
fn host_exe_path() -> PathBuf {
    std::env::current_exe()
        .and_then(|p| std::fs::canonicalize(&p).or(Ok(p)))
        .unwrap_or_else(|_| PathBuf::from("warden-nmh"))
}

/// Chrome extension IDs are exactly 32 characters drawn from `a`-`p`.
///
/// Chrome derives an unpacked extension's ID from the absolute path of its
/// directory, so it is stable for a given checkout.
pub(crate) fn validate_extension_id(id: &str) -> Result<(), String> {
    if id.len() != 32 {
        return Err(format!("expected 32 characters, got {}", id.len()));
    }
    if let Some(bad) = id.chars().find(|c| !('a'..='p').contains(c)) {
        return Err(format!("invalid character {bad:?} (only a-p are used)"));
    }
    Ok(())
}

fn build_manifest(exe: &Path, extension_id: &str) -> Value {
    json!({
        "name": HOST_NAME,
        "description": "WARDEN browser observation host",
        "path": exe.to_string_lossy(),
        "type": "stdio",
        // ONLY a 32-char Chrome extension ID is accepted here. Pass
        // `--install --extension-id <id>`; without it the placeholder is
        // written and the browser will refuse to launch this host.
        "allowed_origins": [format!("chrome-extension://{extension_id}/")],
    })
}

fn install(extension_id: Option<String>, user_data_dir: Option<String>) -> ExitCode {
    let allowed = match extension_id {
        Some(id) => match validate_extension_id(&id) {
            Ok(()) => id,
            Err(e) => {
                eprintln!("FAIL: {id:?} is not a valid Chrome extension ID: {e}");
                eprintln!("      Find yours at chrome://extensions (enable Developer mode).");
                return ExitCode::FAILURE;
            }
        },
        None => {
            eprintln!(
                "WARN: no --extension-id given, so the manifest allows only the literal \
                 placeholder {PLACEHOLDER_EXTENSION_ID}. The browser will NOT launch this \
                 host until you re-run:  warden-nmh --install --extension-id <your-id>"
            );
            PLACEHOLDER_EXTENSION_ID.to_string()
        }
    };
    let exe = host_exe_path();
    let manifest = build_manifest(&exe, &allowed);
    let text = match serde_json::to_string_pretty(&manifest) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("FAIL: cannot serialize manifest: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut failures = 0usize;
    let mut written = 0usize;

    for (browser, path) in manifest_targets() {
        if let Some(parent) = path.parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                eprintln!("FAIL [{browser}] cannot create {}: {e}", parent.display());
                failures += 1;
                continue;
            }
        }
        match std::fs::write(&path, format!("{text}\n")) {
            Ok(()) => {
                println!("wrote [{browser}] {}", path.display());
                written += 1;
            }
            Err(e) => {
                eprintln!("FAIL [{browser}] cannot write {}: {e}", path.display());
                failures += 1;
            }
        }
    }

    // A Chrome started with --user-data-dir=<dir> looks for native messaging
    // hosts in <dir>/NativeMessagingHosts, NOT in the product directory.
    // Without this an otherwise-correct install is invisible to that browser.
    if let Some(udd) = user_data_dir {
        let path = PathBuf::from(&udd)
            .join("NativeMessagingHosts")
            .join(format!("{HOST_NAME}.json"));
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        match std::fs::write(&path, format!("{text}\n")) {
            Ok(()) => {
                println!("wrote [custom user-data-dir] {}", path.display());
                written += 1;
            }
            Err(e) => {
                eprintln!(
                    "FAIL [custom user-data-dir] cannot write {}: {e}",
                    path.display()
                );
                failures += 1;
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::process::Command;
        // The manifest is shared; register every browser key against it.
        let manifest_path = config::data_dir().join(format!("{HOST_NAME}.json"));
        for (browser, key) in registry_keys() {
            let status = Command::new("reg")
                .args(["add", &key, "/ve", "/t", "REG_SZ", "/d"])
                .arg(manifest_path.as_os_str())
                .arg("/f")
                .status();
            match status {
                Ok(s) if s.success() => println!(
                    "registered [{browser}] {key} -> {}",
                    manifest_path.display()
                ),
                Ok(s) => {
                    eprintln!("FAIL [{browser}] reg.exe exited with {s}");
                    failures += 1;
                }
                Err(e) => {
                    eprintln!("FAIL [{browser}] cannot run reg.exe: {e}");
                    failures += 1;
                }
            }
        }
    }

    println!();
    println!("manifest ({} target(s) written):", written);
    println!("{text}");
    println!();
    println!("NEXT STEP — the manifest will NOT load until you replace the placeholder:");
    println!("  {PLACEHOLDER_EXTENSION_ID}  ->  the real extension ID");
    println!("Find it at chrome://extensions with Developer mode on (it is the 32-char a-p id).");
    println!("Then edit the \"allowed_origins\" value in each file listed above.");
    println!("Verify with: {} --self-test", exe.display());

    if failures == 0 {
        ExitCode::SUCCESS
    } else {
        eprintln!("{failures} target(s) failed");
        ExitCode::FAILURE
    }
}

fn uninstall() -> ExitCode {
    let mut failures = 0usize;
    let mut seen: Vec<PathBuf> = Vec::new();

    for (browser, path) in manifest_targets() {
        // Windows shares one manifest across browsers; delete it once.
        if seen.contains(&path) {
            continue;
        }
        seen.push(path.clone());
        match std::fs::remove_file(&path) {
            Ok(()) => println!("removed [{browser}] {}", path.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                println!("absent  [{browser}] {}", path.display())
            }
            Err(e) => {
                eprintln!("FAIL [{browser}] cannot remove {}: {e}", path.display());
                failures += 1;
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::process::Command;
        for (browser, key) in registry_keys() {
            match Command::new("reg").args(["delete", &key, "/f"]).status() {
                Ok(s) if s.success() => println!("unregistered [{browser}] {key}"),
                Ok(_) => println!("absent       [{browser}] {key}"),
                Err(e) => {
                    eprintln!("FAIL [{browser}] cannot run reg.exe: {e}");
                    failures += 1;
                }
            }
        }
    }

    println!(
        "The per-install token was left in place: {}",
        token_path().display()
    );
    if failures == 0 {
        ExitCode::SUCCESS
    } else {
        eprintln!("{failures} target(s) failed");
        ExitCode::FAILURE
    }
}

// --------------------------------------------------------------------------- //
// Self-test
// --------------------------------------------------------------------------- //

/// Append a synthetic record and read it back through the same path the agent
/// uses. This is how the host is verified without a browser attached.
fn self_test() -> ExitCode {
    let spool = warden::capture::default_spool_path();
    let sample = Message {
        v: Some(PROTOCOL_VERSION),
        kind: Some("navigation".to_string()),
        url: Some("https://self-test.warden.invalid/nmh".to_string()),
        page_origin: Some("https://self-test.warden.invalid".to_string()),
        tab_title: Some("WARDEN nmh self-test".to_string()),
        browser: Some("chrome".to_string()),
        ts: Some(0),
        token: None,
    };

    let validated = match validate(
        &serde_json::to_string(&json!({
            "v": 1,
            "kind": "navigation",
            "url": "https://self-test.warden.invalid/nmh",
            "page_origin": "https://self-test.warden.invalid",
            "tab_title": "WARDEN nmh self-test",
            "browser": "chrome",
            "ts": 0,
        }))
        .unwrap_or_default(),
        None,
    ) {
        Ok(m) => m,
        Err(r) => {
            eprintln!("FAIL validation of the synthetic message: {}", r.reason());
            return ExitCode::FAILURE;
        }
    };
    let record = spool_record(&validated);

    let start = std::fs::metadata(&spool).map(|m| m.len()).unwrap_or(0);
    if let Err(e) = append_spool_line(&spool, &record) {
        eprintln!("FAIL append to {}: {e}", spool.display());
        return ExitCode::FAILURE;
    }
    eprintln!(
        "wrote synthetic record at byte {start} of {}",
        spool.display()
    );

    // Read back exactly the appended line.
    let mut failures: Vec<String> = Vec::new();
    let mut read_back: Option<Value> = None;
    match std::fs::File::open(&spool) {
        Err(e) => failures.push(format!("cannot reopen spool: {e}")),
        Ok(mut file) => {
            if let Err(e) = file.seek(SeekFrom::Start(start)) {
                failures.push(format!("cannot seek to appended record: {e}"));
            } else {
                let mut line = String::new();
                let mut reader = BufReader::new(file);
                match reader.read_line(&mut line) {
                    Ok(0) => failures.push("appended line is missing".into()),
                    Ok(_) => {
                        if !line.ends_with('\n') {
                            failures.push(
                                "appended line has no trailing newline (partial write)".into(),
                            );
                        }
                        match serde_json::from_str::<Value>(line.trim_end()) {
                            Ok(v) => read_back = Some(v),
                            Err(e) => {
                                failures.push(format!("appended line is not valid JSON: {e}"))
                            }
                        }
                    }
                    Err(e) => failures.push(format!("cannot read back: {e}")),
                }
            }
        }
    }

    // Exactly the fields the agent's SpoolChannel consumes must be present.
    if let Some(v) = &read_back {
        for (field, want) in [
            ("url", sample.url.clone().unwrap_or_default()),
            ("source", "browser".to_string()),
            ("app", "Chrome".to_string()),
            ("title", sample.tab_title.clone().unwrap_or_default()),
            ("attribution", "high".to_string()),
            ("kind", "navigation".to_string()),
            (
                "page_origin",
                sample.page_origin.clone().unwrap_or_default(),
            ),
        ] {
            match v.get(field).and_then(Value::as_str) {
                Some(got) if got == want => {}
                Some(got) => failures.push(format!("{field}: expected {want:?}, read {got:?}")),
                None => failures.push(format!("{field}: missing from the record")),
            }
        }
    }
    if failures.is_empty() {
        let Ok(text) = serde_json::to_string(read_back.as_ref().unwrap_or(&json!({}))) else {
            eprintln!("FAIL cannot render the read-back record");
            return ExitCode::FAILURE;
        };
        eprintln!("read  {}", text);
        eprintln!(
            "PASS nmh self-test: spool record appended and readable at {}",
            spool.display()
        );
        ExitCode::SUCCESS
    } else {
        for f in &failures {
            eprintln!("  - {f}");
        }
        eprintln!("FAIL nmh self-test ({} check(s) failed)", failures.len());
        ExitCode::FAILURE
    }
}

// --------------------------------------------------------------------------- //
// CLI
// --------------------------------------------------------------------------- //

const USAGE: &str = "\
warden-nmh — WARDEN browser native-messaging host

USAGE:
    warden-nmh [SUBCOMMAND]

With no arguments the host runs the native-messaging loop on stdin/stdout
(this is the form the browser invokes; stdout carries framed messages only).

SUBCOMMANDS:
    --install       Write/refresh the native-messaging host manifest for
                    Chrome, Chromium, Edge and Brave, and print what was written
    --uninstall     Remove those manifests (and the Windows registry keys)
    --print-token   Print the per-install token (for extension provisioning)
    --self-test     Append a synthetic record to the spool and read it back
    -h, --help      Show this help

ENVIRONMENT:
    WARDEN_NMH_LOG  Log level: error | warn | info | debug (default info).
                    All diagnostics go to stderr; never to stdout.
";

fn print_usage(to_stderr: bool) {
    if to_stderr {
        eprint!("{USAGE}");
    } else {
        print!("{USAGE}");
    }
}

fn main() -> ExitCode {
    let level = std::env::var("WARDEN_NMH_LOG").unwrap_or_else(|_| "info".to_string());
    logging::set_level(&level);

    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |flag: &str| args.iter().any(|a| a == flag);

    if has("--help") || has("-h") {
        print_usage(false);
        return ExitCode::SUCCESS;
    }
    if has("--install") {
        // Accept either `--install --extension-id <id>` or `--install <id>`.
        let mut it = args.iter();
        let mut ext_id = None;
        while let Some(a) = it.next() {
            if a == "--extension-id" {
                ext_id = it.next().cloned();
                break;
            }
        }
        if ext_id.is_none() {
            if let Some(i) = args.iter().position(|a| a == "--install") {
                if let Some(next) = args.get(i + 1) {
                    if !next.starts_with('-') {
                        ext_id = Some(next.clone());
                    }
                }
            }
        }
        let udd = args
            .iter()
            .position(|a| a == "--user-data-dir")
            .and_then(|i| args.get(i + 1))
            .cloned();
        return install(ext_id, udd);
    }
    if has("--uninstall") {
        return uninstall();
    }
    if has("--print-token") {
        match load_or_create_token(&token_path()) {
            Ok(t) => {
                println!("{t}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!(
                    "FAIL cannot create token at {}: {e}",
                    token_path().display()
                );
                ExitCode::FAILURE
            }
        }
    } else if has("--self-test") {
        self_test()
    } else if let Some(unknown) = args.iter().find(|a| a.starts_with('-')) {
        eprintln!("unknown option: {unknown}");
        print_usage(true);
        ExitCode::FAILURE
    } else {
        run_host(load_token_optional())
    }
}

// --------------------------------------------------------------------------- //
// Tests
// --------------------------------------------------------------------------- //

#[cfg(test)]
mod tests {
    use super::*;

    fn good_json() -> String {
        json!({
            "v": 1,
            "kind": "navigation",
            "url": "https://app.slack.com/client/T1/C1",
            "page_origin": "https://app.slack.com",
            "tab_title": "general | Slack",
            "browser": "chrome",
            "ts": 1712345678901i64,
        })
        .to_string()
    }

    // -- framing ---------------------------------------------------------- //

    #[test]
    fn frame_round_trip() {
        let payload = br#"{"v":1,"url":"https://example.com"}"#;
        let framed = encode_frame(payload);
        assert_eq!(framed.len(), 4 + payload.len());
        // Native-endian length prefix, per the protocol.
        assert_eq!(&framed[..4], &(payload.len() as u32).to_ne_bytes());
        let (body, consumed) = decode_frame(&framed).expect("complete frame must decode");
        assert_eq!(body, payload);
        assert_eq!(consumed, framed.len());
    }

    #[test]
    fn frame_round_trip_empty_and_unicode() {
        let framed = encode_frame(b"");
        let (body, consumed) = decode_frame(&framed).unwrap();
        assert!(body.is_empty());
        assert_eq!(consumed, 4);

        let payload = "{\"title\":\"café ☕ 日本\"}".as_bytes().to_vec();
        let framed = encode_frame(&payload);
        let (body, _) = decode_frame(&framed).unwrap();
        assert_eq!(body, payload.as_slice());
    }

    #[test]
    fn decode_frame_needs_the_whole_frame() {
        let framed = encode_frame(b"hello");
        assert!(decode_frame(&framed[..3]).is_none(), "short header");
        assert!(decode_frame(&framed[..6]).is_none(), "short body");
        assert!(decode_frame(&framed).is_some());
    }

    #[test]
    fn read_frame_reports_eof_and_truncation() {
        // Empty stream: a clean EOF, not an empty frame.
        let mut empty: &[u8] = b"";
        assert!(matches!(read_frame(&mut empty).unwrap(), FrameState::Eof));

        // Two header bytes then EOF: truncated, never a bogus empty frame.
        let mut partial_header: &[u8] = &[3, 0];
        assert!(matches!(
            read_frame(&mut partial_header).unwrap(),
            FrameState::Truncated
        ));

        // Full header promising 5 bytes, but only 2 arrive: truncated.
        let mut partial_body: &[u8] = &[5, 0, 0, 0, b'h', b'i'];
        assert!(matches!(
            read_frame(&mut partial_body).unwrap(),
            FrameState::Truncated
        ));

        // A zero-length frame is a *complete* frame with an empty body.
        let mut zero: &[u8] = &[0, 0, 0, 0];
        match read_frame(&mut zero).unwrap() {
            FrameState::Message(b) => assert!(b.is_empty()),
            other => panic!("expected an empty message, got {}", describe(&other)),
        }

        // A real frame is consumed exactly once; the next read is a clean EOF.
        let framed = encode_frame(b"{\"v\":1}");
        let mut full: &[u8] = &framed;
        match read_frame(&mut full).unwrap() {
            FrameState::Message(b) => assert_eq!(b, b"{\"v\":1}"),
            other => panic!("expected a message, got {}", describe(&other)),
        }
        assert!(full.is_empty(), "the frame must have been consumed exactly");
        assert!(matches!(read_frame(&mut full).unwrap(), FrameState::Eof));

        // Two frames back to back both decode, in order.
        let mut two: Vec<u8> = encode_frame(b"one");
        two.extend_from_slice(&encode_frame(b"two"));
        let mut cur: &[u8] = &two;
        match read_frame(&mut cur).unwrap() {
            FrameState::Message(b) => assert_eq!(b, b"one"),
            other => panic!("expected `one`, got {}", describe(&other)),
        }
        match read_frame(&mut cur).unwrap() {
            FrameState::Message(b) => assert_eq!(b, b"two"),
            other => panic!("expected `two`, got {}", describe(&other)),
        }
        assert!(matches!(read_frame(&mut cur).unwrap(), FrameState::Eof));
    }

    #[test]
    fn oversized_length_prefix_is_rejected_not_allocated() {
        let mut buf: &[u8] = &u32::MAX.to_ne_bytes();
        match read_frame(&mut buf).unwrap() {
            FrameState::Oversized(n) => assert_eq!(n, u32::MAX),
            other => panic!("expected oversized, got {}", describe(&other)),
        }
    }

    /// Helper for panic messages in the framing tests.
    fn describe(state: &FrameState) -> &'static str {
        match state {
            FrameState::Message(_) => "message",
            FrameState::Eof => "eof",
            FrameState::Truncated => "truncated",
            FrameState::Oversized(_) => "oversized",
        }
    }

    // -- validation ------------------------------------------------------- //

    #[test]
    fn accepts_a_well_formed_message() {
        let msg = validate(&good_json(), None).expect("must accept");
        assert_eq!(msg.v, Some(1));
        assert_eq!(msg.kind.as_deref(), Some("navigation"));
        assert_eq!(msg.browser.as_deref(), Some("chrome"));
    }

    #[test]
    fn rejects_non_object_json() {
        for payload in ["[]", "\"a string\"", "42", "null", "true"] {
            match validate(payload, None) {
                Err(Reject::NotAnObject(_)) => {}
                other => panic!("{payload} must be rejected, got {other:?}"),
            }
        }
        assert!(matches!(
            validate("not json", None),
            Err(Reject::NotAnObject(_))
        ));
        assert!(matches!(validate("", None), Err(Reject::NotAnObject(_))));
    }

    #[test]
    fn rejects_bad_version() {
        let mut v: Value = serde_json::from_str(&good_json()).unwrap();
        v["v"] = json!(2);
        assert_eq!(
            validate(&v.to_string(), None),
            Err(Reject::WrongVersion(Some(2)))
        );

        let mut v: Value = serde_json::from_str(&good_json()).unwrap();
        v.as_object_mut().unwrap().remove("v");
        assert_eq!(
            validate(&v.to_string(), None),
            Err(Reject::WrongVersion(None))
        );

        // A non-numeric version is a type error, not a panic.
        let mut v: Value = serde_json::from_str(&good_json()).unwrap();
        v["v"] = json!("1");
        assert!(matches!(
            validate(&v.to_string(), None),
            Err(Reject::NotAnObject(_))
        ));
    }

    #[test]
    fn rejects_missing_or_empty_url() {
        let mut v: Value = serde_json::from_str(&good_json()).unwrap();
        v.as_object_mut().unwrap().remove("url");
        assert_eq!(validate(&v.to_string(), None), Err(Reject::MissingUrl));

        let mut v: Value = serde_json::from_str(&good_json()).unwrap();
        v["url"] = json!("");
        assert_eq!(validate(&v.to_string(), None), Err(Reject::MissingUrl));

        let mut v: Value = serde_json::from_str(&good_json()).unwrap();
        v["url"] = json!(null);
        assert_eq!(validate(&v.to_string(), None), Err(Reject::MissingUrl));
    }

    #[test]
    fn rejects_non_http_schemes() {
        for url in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<script>1</script>",
            "chrome-extension://abcdefghijklmnop/page.html",
            "ftp://example.com/x",
            "ws://example.com/socket",
            "example.com/no-scheme",
            "//example.com/protocol-relative",
        ] {
            let mut v: Value = serde_json::from_str(&good_json()).unwrap();
            v["url"] = json!(url);
            assert_eq!(
                validate(&v.to_string(), None),
                Err(Reject::NonHttpScheme),
                "{url} must not be spooled"
            );
        }
    }

    #[test]
    fn accepts_both_http_schemes() {
        for url in [
            "http://example.com/a",
            "https://example.com/a?b=c#d",
            "https://127.0.0.1:8443/x",
        ] {
            let mut v: Value = serde_json::from_str(&good_json()).unwrap();
            v["url"] = json!(url);
            assert!(
                validate(&v.to_string(), None).is_ok(),
                "{url} must be accepted"
            );
        }
    }

    #[test]
    fn rejects_oversized_url() {
        let long = format!("https://example.com/{}", "a".repeat(MAX_URL_CHARS));
        assert!(long.chars().count() > MAX_URL_CHARS);
        let mut v: Value = serde_json::from_str(&good_json()).unwrap();
        v["url"] = json!(long);
        match validate(&v.to_string(), None) {
            Err(Reject::UrlTooLong(n)) => assert!(n > MAX_URL_CHARS),
            other => panic!("expected UrlTooLong, got {other:?}"),
        }
    }

    #[test]
    fn url_at_the_limit_is_accepted() {
        let prefix = "https://example.com/";
        let url = format!("{prefix}{}", "a".repeat(MAX_URL_CHARS - prefix.len()));
        assert_eq!(url.chars().count(), MAX_URL_CHARS);
        let mut v: Value = serde_json::from_str(&good_json()).unwrap();
        v["url"] = json!(url);
        assert!(validate(&v.to_string(), None).is_ok());
    }

    #[test]
    fn token_absent_is_allowed_but_wrong_is_rejected() {
        // No token field at all.
        assert!(validate(&good_json(), Some("deadbeef")).is_ok());
        // Empty token is treated as absent.
        let mut v: Value = serde_json::from_str(&good_json()).unwrap();
        v["token"] = json!("");
        assert!(validate(&v.to_string(), Some("deadbeef")).is_ok());
        // Correct token.
        let mut v: Value = serde_json::from_str(&good_json()).unwrap();
        v["token"] = json!("deadbeef");
        assert!(validate(&v.to_string(), Some("deadbeef")).is_ok());
        // Wrong token.
        let mut v: Value = serde_json::from_str(&good_json()).unwrap();
        v["token"] = json!("cafebabe");
        assert_eq!(
            validate(&v.to_string(), Some("deadbeef")),
            Err(Reject::BadToken)
        );
        // Token supplied but the host has none loaded: cannot verify, so reject.
        assert_eq!(validate(&v.to_string(), None), Err(Reject::BadToken));
    }

    #[test]
    fn validation_never_panics_on_junk() {
        let junk = [
            "{}",
            "{\"v\":1}",
            "{\"v\":1,\"url\":123}",
            "{\"v\":1,\"url\":{}}",
            "{\"v\":1,\"url\":[],\"kind\":7}",
            "{\"v\":-1,\"url\":\"https://x.com\"}",
            "{\"v\":1.5,\"url\":\"https://x.com\"}",
            "{\"v\":1,\"url\":\"https://x.com\",\"browser\":null}",
            "{\"v\":1,\"url\":\"https://x.com\",\"tab_title\":42}",
            "{\"v\":1,\"url\":\"https://x.com\",\"page_origin\":[\"a\"]}",
            "\u{feff}{\"v\":1,\"url\":\"https://x.com\"}",
        ];
        for payload in junk {
            let _ = validate(payload, Some("tok"));
        }
    }

    #[test]
    fn unknown_kind_is_preserved_not_dropped() {
        // A future extension kind must still reach the audit trail.
        let mut v: Value = serde_json::from_str(&good_json()).unwrap();
        v["kind"] = json!("service_worker_fetch");
        let msg = validate(&v.to_string(), None).expect("unknown kind must be accepted");
        let record = spool_record(&msg);
        assert_eq!(record["kind"], json!("service_worker_fetch"));
    }

    // -- browser mapping -------------------------------------------------- //

    #[test]
    fn browser_name_mapping() {
        assert_eq!(browser_name("chrome"), "Chrome");
        assert_eq!(browser_name("Chrome"), "Chrome");
        assert_eq!(browser_name("CHROME"), "Chrome");
        assert_eq!(browser_name("edge"), "Edge");
        assert_eq!(browser_name("msedge"), "Edge");
        assert_eq!(browser_name("brave"), "Brave");
        assert_eq!(browser_name("firefox"), "Firefox");
        assert_eq!(browser_name("chromium"), "Chromium");
        // Unknown and empty values are handled without inventing a name.
        assert_eq!(browser_name("vivaldi"), "vivaldi");
        assert_eq!(browser_name(""), "Browser");
        assert_eq!(browser_name("  edge  "), "Edge");
    }

    // -- spool record ----------------------------------------------------- //

    #[test]
    fn spool_record_mapping_matches_the_agent_shape() {
        let msg = validate(&good_json(), None).unwrap();
        let record = spool_record(&msg);
        assert_eq!(record["url"], json!("https://app.slack.com/client/T1/C1"));
        assert_eq!(record["source"], json!("browser"));
        assert_eq!(record["app"], json!("Chrome"));
        assert_eq!(record["title"], json!("general | Slack"));
        assert_eq!(record["attribution"], json!("high"));
        // Provenance the plain shape would lose.
        assert_eq!(record["kind"], json!("navigation"));
        assert_eq!(record["page_origin"], json!("https://app.slack.com"));
        // Nothing else, so a future agent cannot be surprised by this record.
        assert_eq!(record.as_object().unwrap().len(), 7);
    }

    #[test]
    fn spool_record_truncates_title_at_200_chars() {
        let long_title = "t".repeat(500);
        let mut v: Value = serde_json::from_str(&good_json()).unwrap();
        v["tab_title"] = json!(long_title);
        v["browser"] = json!("edge");
        let record = spool_record(&validate(&v.to_string(), None).unwrap());
        assert_eq!(
            record["title"].as_str().unwrap().chars().count(),
            FIELD_CHARS
        );
        assert_eq!(record["app"], json!("Edge"));
    }

    #[test]
    fn spool_record_truncates_on_char_boundaries() {
        // 200 multi-byte chars: must not split a codepoint.
        let mut v: Value = serde_json::from_str(&good_json()).unwrap();
        v["tab_title"] = json!("é".repeat(300));
        let record = spool_record(&validate(&v.to_string(), None).unwrap());
        let title = record["title"].as_str().unwrap();
        assert_eq!(title.chars().count(), FIELD_CHARS);
        assert_eq!(title.len(), FIELD_CHARS * 2, "each é is 2 bytes");
    }

    #[test]
    fn spool_record_handles_absent_optional_fields() {
        let minimal = json!({"v": 1, "url": "https://example.com/x"}).to_string();
        let record = spool_record(&validate(&minimal, None).unwrap());
        assert_eq!(record["url"], json!("https://example.com/x"));
        assert_eq!(record["title"], json!(""));
        assert_eq!(record["kind"], json!(""));
        assert_eq!(record["page_origin"], json!(""));
        assert_eq!(record["app"], json!("Browser"));
    }

    #[test]
    fn appended_lines_are_complete_and_parseable() {
        let dir = std::env::temp_dir().join(format!("warden-nmh-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("spool.jsonl");
        let _ = std::fs::remove_file(&path);

        let msg = validate(&good_json(), None).unwrap();
        append_spool_line(&path, &spool_record(&msg)).expect("append must succeed");
        append_spool_line(&path, &spool_record(&msg)).expect("append must succeed");

        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.ends_with('\n'),
            "a line without a newline is a partial write"
        );
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        for line in lines {
            let rec: Value = serde_json::from_str(line).expect("each line must be valid JSON");
            assert_eq!(rec["source"], json!("browser"));
            assert_eq!(rec["attribution"], json!("high"));
        }

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn append_creates_missing_parent_directories() {
        let dir = std::env::temp_dir()
            .join(format!("warden-nmh-nested-{}", std::process::id()))
            .join("a")
            .join("b");
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("spool.jsonl");
        let msg = validate(&good_json(), None).unwrap();
        append_spool_line(&path, &spool_record(&msg)).expect("must create parents");
        assert!(path.exists());
        let _ = std::fs::remove_dir_all(dir.parent().unwrap().parent().unwrap());
    }

    // -- token ------------------------------------------------------------ //

    #[test]
    fn token_is_created_once_and_is_32_byte_hex() {
        let dir = std::env::temp_dir().join(format!("warden-nmh-token-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("nmh-token");
        let _ = std::fs::remove_file(&path);

        let first = load_or_create_token(&path).expect("must create");
        assert_eq!(first.len(), TOKEN_BYTES * 2);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(
            load_or_create_token(&path).unwrap(),
            first,
            "must be stable"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), first);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "the token must not be world-readable");
        }

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn token_is_regenerated_when_the_file_is_empty() {
        let dir = std::env::temp_dir().join(format!("warden-nmh-token2-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("nmh-token");
        std::fs::write(&path, b"").unwrap();
        let token = load_or_create_token(&path).expect("must recover");
        assert_eq!(token.len(), TOKEN_BYTES * 2);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    // -- manifest --------------------------------------------------------- //

    #[test]
    fn manifest_is_well_formed() {
        let id = "hngnpoiiaeadpjddligfnaklkapcpnbg";
        let manifest = build_manifest(Path::new("/opt/warden/warden-nmh"), id);
        assert_eq!(manifest["name"], json!(HOST_NAME));
        assert_eq!(manifest["type"], json!("stdio"));
        assert_eq!(manifest["path"], json!("/opt/warden/warden-nmh"));
        let origins = manifest["allowed_origins"].as_array().unwrap();
        assert_eq!(origins.len(), 1);
        assert_eq!(origins[0], json!(format!("chrome-extension://{id}/")));
    }

    #[test]
    fn default_manifest_still_uses_an_obvious_placeholder() {
        // Without --extension-id the origin must be obviously fake, never a
        // plausible-looking id that silently half-works.
        let manifest = build_manifest(
            Path::new("/opt/warden/warden-nmh"),
            PLACEHOLDER_EXTENSION_ID,
        );
        let origin = manifest["allowed_origins"][0].as_str().unwrap();
        assert!(origin.contains("PLACEHOLDER"), "got {origin}");
    }

    #[test]
    fn extension_id_validation_accepts_real_ids_and_rejects_junk() {
        // A real ID: 32 chars, a-p only.
        assert!(validate_extension_id("hngnpoiiaeadpjddligfnaklkapcpnbg").is_ok());
        assert!(validate_extension_id("abcdefghijklmnopabcdefghijklmnop").is_ok());
        // Too short / too long.
        assert!(validate_extension_id("abcdefghijklmnop").is_err());
        assert!(validate_extension_id(&"a".repeat(33)).is_err());
        // Out-of-range characters (q-z, digits, uppercase) are rejected.
        assert!(validate_extension_id("qbcdefghijklmnopabcdefghijklmnop").is_err());
        assert!(validate_extension_id("0bcdefghijklmnopabcdefghijklmnop").is_err());
        assert!(validate_extension_id("Abcdefghijklmnopabcdefghijklmnop").is_err());
        // The placeholder must NOT validate, so it can never be installed as if real.
        assert!(validate_extension_id(PLACEHOLDER_EXTENSION_ID).is_err());
    }

    #[test]
    fn manifest_targets_cover_every_supported_browser() {
        let targets = manifest_targets();
        let names: Vec<String> = targets.iter().map(|(b, _)| b.clone()).collect();
        for want in ["Chrome", "Chromium", "Edge", "Brave"] {
            assert!(names.contains(&want.to_string()), "missing {want}");
        }
        for (_, path) in &targets {
            assert!(path
                .to_string_lossy()
                .ends_with(&format!("{HOST_NAME}.json")));
        }
    }

    #[test]
    fn log_host_reports_only_the_hostname() {
        assert_eq!(
            log_host("https://app.slack.com/client/T1/secret?token=x"),
            "app.slack.com"
        );
        assert_eq!(log_host("not a url"), "(unparseable)");
    }

    // -- blocklist -------------------------------------------------------- //

    /// A unique, empty directory per test. `read_blocklist` takes a path, so
    /// nothing here can touch the real `<data_dir>` — the previous generation
    /// of tests wrote into the live profile and polluted it.
    fn temp_blocklist_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("warden-nmh-bl-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn write_blocklist(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("blocklist.json");
        std::fs::write(&path, body).expect("temp blocklist");
        path
    }

    #[test]
    fn reply_is_always_a_versioned_array() {
        let dir = temp_blocklist_dir("shape");
        let path = dir.join("blocklist.json"); // absent to begin with

        let bodies: [Option<&str>; 8] = [
            None,              // missing file
            Some(""),          // empty file
            Some("{not json"), // malformed JSON
            Some("[1,2,3]"),   // JSON, but not an object
            Some("null"),
            Some("42"),
            Some(r#"{"domains":"example.com"}"#), // wrong type for `domains`
            Some(r#"{"domains":[1,null,{},""]}"#), // junk entries
        ];
        for body in bodies {
            match body {
                None => {
                    let _ = std::fs::remove_file(&path);
                }
                Some(b) => std::fs::write(&path, b).expect("temp blocklist"),
            }
            let raw = blocklist_reply(&read_blocklist(&path));
            assert!(
                raw.starts_with("{\"v\":1,\"blocklist\":["),
                "wire form: {raw}"
            );
            let reply: Value = serde_json::from_str(&raw).expect("valid reply");
            assert_eq!(reply["v"], json!(1), "{body:?}");
            let list = reply["blocklist"].as_array().unwrap_or_else(|| {
                panic!(
                    "{body:?} must reply with an array, got {:?}",
                    reply["blocklist"]
                )
            });
            assert!(
                list.is_empty(),
                "{body:?} must reply with an empty array, got {list:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reply_wire_form_is_frozen() {
        assert_eq!(blocklist_reply(&[]), r#"{"v":1,"blocklist":[]}"#);
        assert_eq!(
            blocklist_reply(&["example.com".to_string(), "other.example".to_string()]),
            r#"{"v":1,"blocklist":["example.com","other.example"]}"#
        );
    }

    #[test]
    fn reads_domains_and_flattens_categories_only_files() {
        let dir = temp_blocklist_dir("read");

        // The documented shape: sanitised, deduplicated, sorted; `categories`
        // is ignored while `domains` is present.
        let path = write_blocklist(
            &dir,
            r#"{"version":1,"updated_at":1770000000.0,"domains":["b.com","A.com","b.com"],"categories":{"adult":["ignored.com"]}}"#,
        );
        assert_eq!(
            read_blocklist(&path),
            vec!["a.com".to_string(), "b.com".to_string()]
        );

        // Present but empty: a cleared blocklist is never resurrected from a
        // stale `categories` map.
        let path = write_blocklist(
            &dir,
            r#"{"domains":[],"categories":{"adult":["stale.com"]}}"#,
        );
        assert!(read_blocklist(&path).is_empty());

        // Missing entirely: flatten every category array.
        let path = write_blocklist(
            &dir,
            r#"{"version":1,"categories":{"adult":["zzz.com","aaa.com"],"custom":["mmm.com"],"bad":"nope","empty":[]}}"#,
        );
        assert_eq!(read_blocklist(&path), vec!["aaa.com", "mmm.com", "zzz.com"]);

        // Present but not an array: treated as missing, so fall back.
        let path = write_blocklist(
            &dir,
            r#"{"domains":null,"categories":{"custom":["only.com"]}}"#,
        );
        assert_eq!(read_blocklist(&path), vec!["only.com"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitizer_keeps_only_bare_lowercase_hostnames() {
        for (raw, want) in [
            ("example.com", Some("example.com")),
            ("UP.COM", Some("up.com")),
            ("  spaced.com  ", Some("spaced.com")),
            ("www.a.com", Some("a.com")),
            ("WWW.Sub.Example.CO.UK", Some("sub.example.co.uk")),
            ("my-host.example.com", Some("my-host.example.com")),
            ("localhost", Some("localhost")),
            // Dropped: scheme, path, port, query, credentials, spaces, junk.
            ("http://x.com", None),
            ("https://x.com", None),
            ("x.com/path", None),
            ("x.com:8080", None),
            ("x.com?q=1", None),
            ("user@x.com", None),
            ("x com", None),
            ("", None),
            ("   ", None),
            ("www.", None),
            (".", None),
            ("..", None),
            (".x.com", None),
            ("x..com", None),
            ("x.com.", None),
            ("-x.com", None),
            ("café.com", None),
            ("exam\u{200b}ple.com", None),
        ] {
            assert_eq!(sanitize_domain(raw).as_deref(), want, "sanitize({raw:?})");
        }
    }

    #[test]
    fn blocklist_is_deduplicated_sorted_and_capped() {
        let dir = temp_blocklist_dir("cap");
        let mut domains: Vec<String> = (0..(MAX_BLOCKLIST + 500))
            .map(|i| format!("host{}.example", i % (MAX_BLOCKLIST + 100)))
            .collect();
        // A duplicate and junk that must not consume the cap.
        domains.push("HOST0.EXAMPLE".to_string());
        domains.push("http://junk.com".to_string());
        let path = write_blocklist(&dir, &json!({ "domains": domains }).to_string());

        let out = read_blocklist(&path);
        assert_eq!(out.len(), MAX_BLOCKLIST, "the cap must be enforced");
        assert!(
            out.windows(2).all(|w| w[0] < w[1]),
            "output must be sorted and deduplicated"
        );
        assert!(out
            .iter()
            .all(|d| sanitize_domain(d).as_deref() == Some(d.as_str())));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn get_blocklist_needs_protocol_version_1() {
        let dir = temp_blocklist_dir("version");
        let path = write_blocklist(&dir, r#"{"domains":["blocked.com"]}"#);

        let good: Value = serde_json::from_str(r#"{"v":1,"kind":"get_blocklist"}"#).unwrap();
        assert_eq!(blocklist_for(&good, &path), vec!["blocked.com".to_string()]);

        for bad in [
            json!({"v": 2, "kind": "get_blocklist"}),
            json!({"kind": "get_blocklist"}),
            json!({"v": "1", "kind": "get_blocklist"}),
            json!({"v": null, "kind": "get_blocklist"}),
        ] {
            assert!(
                blocklist_for(&bad, &path).is_empty(),
                "{bad} must reply empty"
            );
            let reply: Value =
                serde_json::from_str(&blocklist_reply(&blocklist_for(&bad, &path))).unwrap();
            assert_eq!(reply, json!({"v": 1, "blocklist": []}), "{bad}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_get_blocklist_is_a_request() {
        assert!(blocklist_request(r#"{"v":1,"kind":"get_blocklist"}"#).is_some());
        // No version: still routed as a request, then answered empty.
        assert!(blocklist_request(r#"{"kind":"get_blocklist"}"#).is_some());
        // Observations, unknown kinds and junk keep the old observation path.
        assert!(blocklist_request(&good_json()).is_none());
        assert!(blocklist_request(
            r#"{"v":1,"kind":"service_worker_fetch","url":"https://x.com"}"#
        )
        .is_none());
        assert!(blocklist_request(r#"{"v":1,"kind":"GET_BLOCKLIST"}"#).is_none());
        assert!(blocklist_request("not json").is_none());
        assert!(blocklist_request("").is_none());
        assert!(blocklist_request("[]").is_none());
    }

    #[test]
    fn navigation_observation_still_spools() {
        let dir = temp_blocklist_dir("nav");
        let spool = dir.join("spool.jsonl");

        assert!(
            blocklist_request(&good_json()).is_none(),
            "navigation is not a request"
        );
        let msg = validate(&good_json(), None).expect("navigation must still validate");
        append_spool_line(&spool, &spool_record(&msg)).expect("must spool");

        let text = std::fs::read_to_string(&spool).expect("spool must exist");
        let record: Value = serde_json::from_str(text.trim_end()).expect("valid JSON line");
        assert_eq!(record["url"], json!("https://app.slack.com/client/T1/C1"));
        assert_eq!(record["kind"], json!("navigation"));
        assert_eq!(record["source"], json!("browser"));
        assert_eq!(record["attribution"], json!("high"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
