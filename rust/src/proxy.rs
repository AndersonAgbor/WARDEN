//! Intercepting forward proxy — blocks by destination before any traffic flows.
//!
//! ## What it can and cannot see
//!
//! For **plain HTTP** the proxy sees the full request: method, URL, path, query
//! and headers.
//!
//! For **HTTPS** it sees only the `CONNECT host:443` line. That is the whole
//! point of TLS, and it is enough to **block a destination by name** — which is
//! what a domain blocker actually needs. It does **not** decrypt anything: no
//! local root CA, no MITM, nothing installed in the trust store, and pinned apps
//! keep working.
//!
//! ## Fail-open, by explicit choice
//!
//! Unknown destinations are **allowed** unless the classifier says otherwise.
//! The alternative (fail closed) turns any classifier hiccup into "the internet
//! is broken". Fail-open means a brand-new bad host can be reached once; it is
//! then analysed, added to the blocklist, and refused from then on.
//!
//! ## Why this is safe to run
//!
//! Every internal error path **allows** the connection rather than dropping it,
//! so a bug here degrades to "no blocking", never to "no network". The listener
//! binds `127.0.0.1` only, so it is not reachable from the network.
//!
//! ## Scope: this only sees traffic that is *routed to it*
//!
//! A proxy is opt-in per client. Pointing the macOS system proxy at it covers
//! most apps; apps that ignore the system proxy (or use QUIC/HTTP3) are not
//! covered without a `pf` redirect, which needs root. See the README.
//!
//! SRS refs: extends §4.3; FR-AN-11 (the agent never fetches the URL itself).

use crate::client::EndpointClient;
use crate::config::Config;
use crate::enforcement::Blocklist;
use serde_json::json;
use std::collections::HashMap;
use std::io::{BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Hard cap so a runaway client cannot exhaust threads.
pub const DEFAULT_MAX_CONNECTIONS: usize = 200;
const HEADER_LIMIT: usize = 32 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Block { category: String, reason: String },
}

impl Decision {
    pub fn is_block(&self) -> bool {
        matches!(self, Decision::Block { .. })
    }
}

/// One parsed request line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `CONNECT host:port HTTP/1.1` — HTTPS tunnel.
    Connect { host: String, port: u16 },
    /// `GET http://host/path HTTP/1.1` — absolute-form, the normal proxy case.
    Absolute {
        method: String,
        host: String,
        port: u16,
        target: String,
    },
    /// `GET /path HTTP/1.1` — origin-form; only meaningful behind a transparent
    /// redirect, where we cannot know the host.
    Origin { method: String, target: String },
}

/// Parse the first line of a proxy request. Pure and total.
pub fn parse_request_line(line: &str) -> Option<Request> {
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    if method.is_empty() || target.is_empty() {
        return None;
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(&target, 443);
        if host.is_empty() {
            return None;
        }
        return Some(Request::Connect { host, port });
    }
    if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        let default_port = if target.starts_with("https://") {
            443
        } else {
            80
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = split_host_port(authority, default_port);
        if host.is_empty() {
            return None;
        }
        return Some(Request::Absolute {
            method,
            host,
            port,
            target: path.to_string(),
        });
    }
    Some(Request::Origin { method, target })
}

fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    // IPv6 literal: [::1]:443
    if let Some(end) = authority.find(']') {
        let host = authority[..=end]
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_lowercase();
        let port = authority[end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        return (host, port);
    }
    match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
            (h.to_lowercase(), p.parse().unwrap_or(default_port))
        }
        _ => (authority.to_lowercase(), default_port),
    }
}

/// Classifies destinations, with caching so a host is analysed at most once.
pub struct Classifier {
    blocklist: Blocklist,
    blocklist_seen_at: Instant,
    cache: HashMap<String, Decision>,
    /// Hosts we have already asked the endpoint about, to avoid repeats.
    asked: HashMap<String, Instant>,
    pub analysed: u64,
}

impl Classifier {
    pub fn new() -> Self {
        Self {
            blocklist: Blocklist::load(Blocklist::default_path()),
            blocklist_seen_at: Instant::now(),
            cache: HashMap::new(),
            asked: HashMap::new(),
            analysed: 0,
        }
    }

    /// Re-read the blocklist at most every few seconds, so a domain the agent
    /// blocks mid-session starts being refused without restarting the proxy.
    fn refresh_blocklist(&mut self) {
        if self.blocklist_seen_at.elapsed() < Duration::from_secs(5) {
            return;
        }
        self.blocklist = Blocklist::load(Blocklist::default_path());
        self.blocklist_seen_at = Instant::now();
    }

    /// Decide whether to allow `host`. **Fails open** on any uncertainty.
    pub fn decide(
        &mut self,
        host: &str,
        client: Option<&mut EndpointClient>,
        analyze: bool,
    ) -> Decision {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return Decision::Allow;
        }
        self.refresh_blocklist();

        if self.blocklist.contains(&host) {
            let category = self
                .blocklist
                .category_of(&host)
                .unwrap_or("blocked")
                .to_string();
            let d = Decision::Block {
                category,
                reason: "This domain is on the WARDEN block list.".into(),
            };
            self.cache.insert(host, d.clone());
            return d;
        }
        if let Some(cached) = self.cache.get(&host) {
            return cached.clone();
        }
        // Loopback and link-local are never worth analysing or blocking.
        if is_local_name(&host) {
            self.cache.insert(host, Decision::Allow);
            return Decision::Allow;
        }
        if !analyze {
            // Cache it: the blocklist check above runs first, so a host blocked
            // later is still caught even though this allow is remembered.
            let d = Decision::Allow;
            self.cache.insert(host, d.clone());
            return d;
        }
        let Some(client) = client else {
            return Decision::Allow;
        };
        // Ask the endpoint once per host. Any failure => allow.
        self.analysed += 1;
        self.asked.insert(host.clone(), Instant::now());
        let decision = classify_remote(client, &host);
        self.cache.insert(host.clone(), decision.clone());
        decision
    }

    pub fn cached_len(&self) -> usize {
        self.cache.len()
    }

    pub fn blocklist_len(&self) -> usize {
        self.blocklist.len()
    }
}

impl Default for Classifier {
    fn default() -> Self {
        Self::new()
    }
}

fn is_local_name(host: &str) -> bool {
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local()
        }
        Err(_) => false,
    }
}

/// Ask the endpoint about a bare host. Returns Allow on any problem.
fn classify_remote(client: &mut EndpointClient, host: &str) -> Decision {
    let observation = json!({
        "event_id": uuid::Uuid::new_v4().to_string(),
        "observation_id": uuid::Uuid::new_v4().to_string(),
        "url": format!("https://{host}/"),
        "url_display": host,
        "observed_at": crate::agent::iso8601_now(),
        "source": "network",
        "attribution": "low",
        "context": {},
        // `host_only` tells the analyzer this came from passive network
        // metadata, where a bare IP/host is expected rather than a lure.
        "flags": ["host_only", "proxy_intercept"],
        "redaction": {"applied": false, "stripped_params": []},
        "client": {
            "version": env!("CARGO_PKG_VERSION"),
            "contract_version": "1.0",
            "os": crate::agent::os_tag(),
            "device_id": "00000000-0000-4000-8000-000000000000",
        },
    });
    match client.analyze(&observation) {
        r if r.ok => {
            let verdict = r.verdict.unwrap_or_else(|| json!({}));
            let name = verdict
                .get("verdict")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let action = verdict
                .get("recommended_action")
                .and_then(|v| v.as_str())
                .unwrap_or("allow");
            let category = verdict
                .get("categories")
                .and_then(|c| c.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .unwrap_or(name)
                .to_string();
            // Only a positive block/recommendation stops traffic. `warn` and
            // `allow` both pass: this is fail-open by design.
            if action == "block" || action == "quarantine" || name == "adult" {
                let reason = verdict
                    .get("explanation")
                    .and_then(|v| v.as_str())
                    .unwrap_or("This destination was flagged by the analysis service.")
                    .chars()
                    .take(300)
                    .collect::<String>();
                Decision::Block { category, reason }
            } else {
                Decision::Allow
            }
        }
        // Transport failure, timeout, bad signature: allow. Fail-open.
        _ => Decision::Allow,
    }
}

/// Counters for the dashboard.
#[derive(Default)]
pub struct ProxyStats {
    pub connections: AtomicU64,
    pub blocked: AtomicU64,
    pub tunnelled: AtomicU64,
    pub forwarded: AtomicU64,
}

pub struct Proxy {
    cfg: Config,
    classifier: Arc<Mutex<Classifier>>,
    stats: Arc<ProxyStats>,
    shutdown: Arc<AtomicBool>,
    client: Arc<Mutex<EndpointClient>>,
}

impl Proxy {
    pub fn new(cfg: Config) -> Self {
        let client = EndpointClient::new(&cfg);
        Self {
            cfg,
            classifier: Arc::new(Mutex::new(Classifier::new())),
            stats: Arc::new(ProxyStats::default()),
            shutdown: Arc::new(AtomicBool::new(false)),
            client: Arc::new(Mutex::new(client)),
        }
    }

    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        self.shutdown.clone()
    }

    pub fn stats(&self) -> Arc<ProxyStats> {
        self.stats.clone()
    }

    /// Serve until the shutdown flag is set. Binds loopback only.
    pub fn run(&self) -> Result<(), String> {
        let port = self.cfg.proxy.port;
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let listener = TcpListener::bind(bind)
            .map_err(|e| format!("cannot bind {bind}: {e} (is another proxy using it?)"))?;
        crate::log_info!("proxy", "listening on http://{bind} (loopback only)");
        for incoming in listener.incoming() {
            if self.shutdown.load(Ordering::Relaxed) {
                break;
            }
            let Ok(stream) = incoming else { continue };
            if self.stats.connections.load(Ordering::Relaxed)
                >= self.cfg.proxy.max_connections as u64
            {
                crate::log_warn!("proxy", "connection cap reached; refusing new connection");
                continue;
            }
            let classifier = self.classifier.clone();
            let stats = self.stats.clone();
            let client = self.client.clone();
            let analyze = self.cfg.proxy.analyze_on_first_sight;
            let timeout = Duration::from_millis(self.cfg.proxy.analysis_timeout_ms);
            std::thread::spawn(move || {
                stats.connections.fetch_add(1, Ordering::Relaxed);
                if let Err(e) = handle(stream, classifier, stats.clone(), client, analyze, timeout)
                {
                    crate::log_debug!("proxy", "connection ended: {e}");
                }
            });
        }
        Ok(())
    }
}

fn handle(
    client_stream: TcpStream,
    classifier: Arc<Mutex<Classifier>>,
    stats: Arc<ProxyStats>,
    client: Arc<Mutex<EndpointClient>>,
    analyze: bool,
    timeout: Duration,
) -> std::io::Result<()> {
    let _ = client_stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = client_stream.set_write_timeout(Some(IO_TIMEOUT));
    let mut reader = BufReader::new(client_stream.try_clone()?);
    let (head, extra) = read_head(&mut reader)?;
    if head.is_empty() {
        return Ok(());
    }
    let first = head.lines().next().unwrap_or("").to_string();
    let Some(request) = parse_request_line(&first) else {
        return respond_error(
            client_stream,
            400,
            "Bad Request",
            "Malformed proxy request.",
        );
    };

    match request {
        Request::Connect { host, port } => {
            if decide(&classifier, &client, &host, analyze, timeout).is_block() {
                stats.blocked.fetch_add(1, Ordering::Relaxed);
                crate::log_info!("proxy", "BLOCKED https connect to {host}:{port}");
                return respond_blocked(client_stream, &host);
            }
            let upstream =
                match TcpStream::connect_timeout(&to_socket_addr(&host, port)?, CONNECT_TIMEOUT) {
                    Ok(s) => s,
                    Err(e) => {
                        return respond_error(
                            client_stream,
                            502,
                            "Bad Gateway",
                            &format!("Could not reach {host}: {e}"),
                        )
                    }
                };
            let mut ok = client_stream.try_clone()?;
            ok.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
            ok.flush()?;
            stats.tunnelled.fetch_add(1, Ordering::Relaxed);
            crate::log_debug!("proxy", "tunnel established to {host}:{port}");
            tunnel(client_stream, upstream);
            Ok(())
        }
        Request::Absolute {
            method,
            host,
            port,
            target,
        } => {
            if decide(&classifier, &client, &host, analyze, timeout).is_block() {
                stats.blocked.fetch_add(1, Ordering::Relaxed);
                crate::log_info!("proxy", "BLOCKED http {method} to {host}");
                return respond_blocked(client_stream, &host);
            }
            stats.forwarded.fetch_add(1, Ordering::Relaxed);
            forward_http(client_stream, &head, &extra, &method, &target, &host, port)
        }
        Request::Origin { .. } => respond_error(
            client_stream,
            400,
            "Bad Request",
            "WARDEN is a forward proxy: configure it as your HTTP/HTTPS proxy, \
             or use a transparent redirect for origin-form requests.",
        ),
    }
}

fn decide(
    classifier: &Arc<Mutex<Classifier>>,
    client: &Arc<Mutex<EndpointClient>>,
    host: &str,
    analyze: bool,
    _timeout: Duration,
) -> Decision {
    let mut guard = match classifier.lock() {
        Ok(g) => g,
        // A poisoned lock must never break the network: allow.
        Err(_) => return Decision::Allow,
    };
    if analyze {
        if let Ok(mut c) = client.lock() {
            guard.decide(host, Some(&mut c), true)
        } else {
            guard.decide(host, None, false)
        }
    } else {
        guard.decide(host, None, false)
    }
}

fn to_socket_addr(host: &str, port: u16) -> std::io::Result<SocketAddr> {
    use std::net::ToSocketAddrs;
    (host, port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no address"))
}

/// Read the header block (and any body bytes the reader buffered).
fn read_head(reader: &mut BufReader<TcpStream>) -> std::io::Result<(String, Vec<u8>)> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        if buf.len() > HEADER_LIMIT {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "header too large",
            ));
        }
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) => return Err(e),
        }
    }
    let head = String::from_utf8_lossy(&buf).to_string();
    // Read EXACTLY Content-Length bytes of body.
    //
    // Do NOT use read_to_end here: a request with no body (the common case)
    // would block until the client closes, while the client is waiting for our
    // response. That is a deadlock, and it hung every plain-HTTP request until
    // the end-to-end test caught it.
    let len = content_length(&head);
    let mut body = vec![0u8; len];
    if len > 0 {
        let mut filled = 0usize;
        while filled < len {
            match reader.read(&mut body[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) => return Err(e),
            }
        }
        body.truncate(filled);
    }
    Ok((head, body))
}

/// Case-insensitive Content-Length, clamped so a hostile header cannot make us
/// allocate arbitrarily.
fn content_length(head: &str) -> usize {
    for line in head.lines() {
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            if let Ok(n) = v.trim().parse::<usize>() {
                return n.min(8 * 1024 * 1024);
            }
        }
    }
    0
}

/// Bidirectional copy until either side closes.
fn tunnel(a: TcpStream, b: TcpStream) {
    let (a2, b2) = match (a.try_clone(), b.try_clone()) {
        (Ok(a2), Ok(b2)) => (a2, b2),
        _ => return,
    };
    let t = std::thread::spawn(move || {
        let mut from = a2;
        let mut to = b;
        let _ = std::io::copy(&mut from, &mut to);
        let _ = to.shutdown(std::net::Shutdown::Write);
    });
    let mut from = b2;
    let mut to = a;
    let _ = std::io::copy(&mut from, &mut to);
    let _ = to.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

fn forward_http(
    mut client_stream: TcpStream,
    head: &str,
    extra: &[u8],
    method: &str,
    target: &str,
    host: &str,
    port: u16,
) -> std::io::Result<()> {
    let mut upstream = TcpStream::connect_timeout(&to_socket_addr(host, port)?, CONNECT_TIMEOUT)?;
    let _ = upstream.set_read_timeout(Some(IO_TIMEOUT));
    // Rewrite to origin-form and drop hop-by-hop headers.
    let mut out = format!("{method} {target} HTTP/1.1\r\n");
    let mut saw_host = false;
    for line in head.lines().skip(1) {
        if line.trim().is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:")
            || lower.starts_with("connection:")
            || lower.starts_with("keep-alive:")
        {
            continue;
        }
        if lower.starts_with("host:") {
            saw_host = true;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    if !saw_host {
        out.push_str(&format!("Host: {host}\r\n"));
    }
    out.push_str("Connection: close\r\n\r\n");
    upstream.write_all(out.as_bytes())?;
    if !extra.is_empty() {
        upstream.write_all(extra)?;
    }
    upstream.flush()?;
    let mut response = Vec::new();
    let _ = upstream.read_to_end(&mut response);
    client_stream.write_all(&response)?;
    client_stream.flush()
}

fn respond_blocked(mut stream: TcpStream, host: &str) -> std::io::Result<()> {
    let body = format!(
        "<!doctype html><meta charset=utf-8><title>Blocked</title>\
         <body style=\"font:15px system-ui;padding:40px;max-width:38em;margin:auto\">\
         <h1 style=\"font-size:20px\">Blocked by WARDEN</h1>\
         <p><code>{host}</code> is on the block list, so the connection was never opened.</p>\
         <p style=\"color:#666\">Nothing was decrypted. WARDEN refused the destination by name \
         before any traffic was sent. Change this in the agent settings.</p></body>"
    );
    let resp = format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

fn respond_error(mut stream: TcpStream, code: u16, reason: &str, msg: &str) -> std::io::Result<()> {
    let body = format!("{msg}\n");
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_connect() {
        assert_eq!(
            parse_request_line("CONNECT example.com:443 HTTP/1.1"),
            Some(Request::Connect {
                host: "example.com".into(),
                port: 443
            })
        );
        assert_eq!(
            parse_request_line("CONNECT Example.COM HTTP/1.1"),
            Some(Request::Connect {
                host: "example.com".into(),
                port: 443
            })
        );
    }

    #[test]
    fn parses_absolute_form() {
        assert_eq!(
            parse_request_line("GET http://example.com/a?b=1 HTTP/1.1"),
            Some(Request::Absolute {
                method: "GET".into(),
                host: "example.com".into(),
                port: 80,
                target: "/a?b=1".into()
            })
        );
        assert_eq!(
            parse_request_line("GET https://example.com:8443/x HTTP/1.1"),
            Some(Request::Absolute {
                method: "GET".into(),
                host: "example.com".into(),
                port: 8443,
                target: "/x".into()
            })
        );
    }

    #[test]
    fn parses_ipv6_authority() {
        assert_eq!(
            parse_request_line("CONNECT [::1]:8443 HTTP/1.1"),
            Some(Request::Connect {
                host: "::1".into(),
                port: 8443
            })
        );
    }

    #[test]
    fn origin_form_is_recognised_not_guessed() {
        assert!(matches!(
            parse_request_line("GET /index.html HTTP/1.1"),
            Some(Request::Origin { .. })
        ));
    }

    #[test]
    fn junk_never_panics() {
        for s in [
            "",
            "   ",
            "GET",
            "CONNECT",
            "CONNECT :443",
            "GET http:// HTTP/1.1",
            "\0\0",
        ] {
            let _ = parse_request_line(s);
        }
    }

    #[test]
    fn blocked_domain_is_refused_from_the_local_list() {
        let mut c = Classifier::new();
        // Simulate a blocklist entry without touching the real file.
        c.blocklist.add("blocked.example", "adult");
        assert!(c.blocklist.contains("blocked.example"));
        let d = c.decide("blocked.example", None, false);
        assert!(d.is_block(), "expected block, got {d:?}");
        match d {
            Decision::Block { category, .. } => assert_eq!(category, "adult"),
            _ => unreachable!(),
        }
    }

    #[test]
    fn unknown_host_fails_open_when_analysis_is_off() {
        let mut c = Classifier::new();
        assert_eq!(
            c.decide("definitely-not-blocked.example", None, false),
            Decision::Allow
        );
    }

    #[test]
    fn unknown_host_fails_open_when_there_is_no_client() {
        let mut c = Classifier::new();
        assert_eq!(c.decide("no-client.example", None, true), Decision::Allow);
    }

    #[test]
    fn loopback_and_private_are_never_analysed_or_blocked() {
        for h in [
            "localhost",
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "::1",
            "printer.local",
        ] {
            assert_eq!(
                Decision::Allow,
                Classifier::new().decide(h, None, true),
                "{h}"
            );
        }
    }

    #[test]
    fn decisions_are_cached() {
        let mut c = Classifier::new();
        c.decide("cached.example", None, false);
        assert!(c.cached_len() >= 1);
    }

    #[test]
    fn content_length_is_parsed_case_insensitively_and_clamped() {
        assert_eq!(
            content_length("POST / HTTP/1.1\r\nContent-Length: 42\r\n\r\n"),
            42
        );
        assert_eq!(
            content_length("POST / HTTP/1.1\r\ncontent-length: 7\r\n\r\n"),
            7
        );
        assert_eq!(
            content_length("GET / HTTP/1.1\r\n\r\n"),
            0,
            "no body must read nothing"
        );
        assert_eq!(
            content_length("Content-Length: 99999999999\r\n"),
            8 * 1024 * 1024
        );
        assert_eq!(content_length("Content-Length: abc\r\n"), 0);
    }

    #[test]
    fn empty_host_is_allowed_not_blocked() {
        assert_eq!(Classifier::new().decide("", None, true), Decision::Allow);
    }
}
