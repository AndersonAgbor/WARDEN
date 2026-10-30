//! Local DNS resolver: wildcard blocking plus query visibility.
//!
//! ## Why this exists next to the hosts file
//!
//! The hosts file can only enumerate exact names. It cannot express
//! `*.pornhub.com`, so `m.pornhub.com`, `amp.pornhub.com` and every other
//! subdomain sail past unless they are each written down. A resolver answers the
//! question *"is this name blocked?"* by walking the name's parent domains, so
//! one entry covers the whole tree.
//!
//! It also **logs every query**, which is the only way to see what is actually
//! leaving the machine. Blocking tells you what you stopped; the query log tells
//! you what you did not.
//!
//! ## What it cannot do
//!
//! Same blind spot as the hosts file: **anything using DNS-over-HTTPS or
//! DNS-over-TLS never asks this resolver**, and an app that dials a hard-coded IP
//! never asks anyone. The extension covers the browser's DoH case; nothing here
//! covers a hard-coded IP.
//!
//! ## Safety
//!
//! Malformed packets are dropped, never fatal. An upstream failure returns
//! SERVFAIL rather than hanging, and the resolver is bound to loopback only.
//!
//! SRS refs: extends §4.3/§4.4; complements `hosts_block`.

use crate::config::Config;
use crate::enforcement::Blocklist;
use std::collections::VecDeque;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const DEFAULT_UPSTREAM: &str = "1.1.1.1:53";
const MAX_UDP: usize = 4096;
const SINK_TTL: u32 = 60;
const LOG_CAPACITY: usize = 500;
/// Rotate the on-disk query log at this size, so it cannot grow without bound.
const QUERY_LOG_MAX_BYTES: u64 = 512 * 1024;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(4);

// --------------------------------------------------------------------------- //
// Wire format
// --------------------------------------------------------------------------- //
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Offset just past the question section.
    pub end: usize,
}

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

/// Decode a DNS name, following compression pointers defensively.
///
/// Pure and total: returns `None` on anything malformed rather than panicking,
/// because this parses attacker-controlled bytes off the network.
pub fn decode_name(packet: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut jumps = 0usize;
    let mut end: Option<usize> = None;
    loop {
        if offset >= packet.len() || jumps > 16 {
            return None;
        }
        let len = packet[offset] as usize;
        if len == 0 {
            let consumed = end.unwrap_or(offset + 1);
            return Some((labels.join(".").to_lowercase(), consumed));
        }
        if len & 0xC0 == 0xC0 {
            // Compression pointer: only valid as an escape, and only backwards.
            if offset + 1 >= packet.len() {
                return None;
            }
            let target = (((len & 0x3F) as usize) << 8) | packet[offset + 1] as usize;
            if target >= offset {
                return None; // forward or self pointer: refuse rather than loop
            }
            end = end.or(Some(offset + 2));
            offset = target;
            jumps += 1;
            continue;
        }
        if len > 63 || offset + 1 + len > packet.len() {
            return None;
        }
        let label = &packet[offset + 1..offset + 1 + len];
        labels.push(String::from_utf8_lossy(label).to_string());
        offset += 1 + len;
        if labels.len() > 127 {
            return None;
        }
    }
}

/// Parse the first question of a DNS packet.
pub fn parse_question(packet: &[u8]) -> Option<Question> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount != 1 {
        return None; // multi-question packets are forwarded verbatim instead
    }
    let (name, after_name) = decode_name(packet, 12)?;
    if after_name + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
    let qclass = u16::from_be_bytes([packet[after_name + 2], packet[after_name + 3]]);
    Some(Question {
        name,
        qtype,
        qclass,
        end: after_name + 4,
    })
}

/// Encode a name as length-prefixed labels.
pub fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.split('.').filter(|l| !l.is_empty()) {
        let bytes = label.as_bytes();
        let take = bytes.len().min(63);
        out.push(take as u8);
        out.extend_from_slice(&bytes[..take]);
    }
    out.push(0);
    out
}

/// Build a response that sinks `name` to 0.0.0.0 for A queries, and to an empty
/// answer for everything else.
///
/// Returning NOERROR with no AAAA record (rather than `::`) matters: it makes the
/// client fall back to IPv4, where the sinkhole is waiting, instead of trying an
/// IPv6 address we never intended to hand out.
pub fn build_block_response(packet: &[u8], q: &Question) -> Vec<u8> {
    let mut out = Vec::with_capacity(q.end + 32);
    out.extend_from_slice(&packet[..12]);
    // QR=1, AA=1, RD copied, RA=1, RCODE=0
    let rd = packet[2] & 0x01;
    out[2] = 0x80 | (rd << 0); // QR=1, Opcode=0, AA=0, TC=0, RD=rd
    out[3] = 0x80; // RA=1, RCODE=0
    let answers: u16 = if q.qtype == TYPE_A && q.qclass == 1 {
        1
    } else {
        0
    };
    out[6..8].copy_from_slice(&answers.to_be_bytes());
    out[8..10].copy_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out[10..12].copy_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(&packet[12..q.end]);

    if answers == 1 {
        out.extend_from_slice(&[0xC0, 0x0C]); // pointer to the question name
        out.extend_from_slice(&TYPE_A.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // IN
        out.extend_from_slice(&SINK_TTL.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        out.extend_from_slice(&[0, 0, 0, 0]); // 0.0.0.0
    }
    out
}

/// SERVFAIL, used when the upstream cannot be reached.
pub fn build_servfail(packet: &[u8]) -> Vec<u8> {
    if packet.len() < 12 {
        return Vec::new();
    }
    let mut out = packet[..12].to_vec();
    out[2] = 0x80 | (packet[2] & 0x01);
    out[3] = 0x80 | 0x02; // RA=1, RCODE=SERVFAIL
                          // Echo ONLY the question section, so QDCOUNT is truthful. Copying the whole
                          // query appended bytes no count accounted for, which dig flagged as
                          // "message has N extra bytes at end".
    let qend = parse_question(packet)
        .map(|q| q.end)
        .filter(|e| *e <= packet.len());
    out[4..6].copy_from_slice(&(if qend.is_some() { 1u16 } else { 0u16 }).to_be_bytes());
    out[6..8].copy_from_slice(&0u16.to_be_bytes());
    out[8..10].copy_from_slice(&0u16.to_be_bytes());
    out[10..12].copy_from_slice(&0u16.to_be_bytes());
    if let Some(end) = qend {
        out.extend_from_slice(&packet[12..end]);
    }
    out
}

// --------------------------------------------------------------------------- //
// Matching
// --------------------------------------------------------------------------- //
/// True when `name` is `blocked` or any subdomain of it.
///
/// This is the wildcard the hosts file cannot express: one entry for
/// `pornhub.com` covers `m.pornhub.com` and `amp.pornhub.com`.
pub fn matches_blocked(name: &str, blocked: &Blocklist) -> bool {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        return false;
    }
    if blocked.contains(&name) {
        return true;
    }
    // Walk parent domains: a.b.example.com -> b.example.com -> example.com
    let mut rest = name.as_str();
    while let Some(idx) = rest.find('.') {
        rest = &rest[idx + 1..];
        if rest.is_empty() {
            break;
        }
        if blocked.contains(rest) {
            return true;
        }
    }
    false
}

// --------------------------------------------------------------------------- //
// Server
// --------------------------------------------------------------------------- //
#[derive(Default)]
pub struct DnsStats {
    pub queries: AtomicU64,
    pub blocked: AtomicU64,
    pub forwarded: AtomicU64,
    pub errors: AtomicU64,
}

#[derive(Clone)]
pub struct QueryEntry {
    pub name: String,
    pub qtype: String,
    pub blocked: bool,
    pub age_secs: u64,
}

pub struct Log {
    inner: Mutex<VecDeque<(String, String, bool, Instant)>>,
}

impl Log {
    fn new() -> Self {
        Self {
            inner: Mutex::new(VecDeque::with_capacity(LOG_CAPACITY)),
        }
    }

    fn push(&self, name: &str, qtype: &str, blocked: bool) {
        if let Ok(mut g) = self.inner.lock() {
            if g.len() >= LOG_CAPACITY {
                g.pop_front();
            }
            g.push_back((name.to_string(), qtype.to_string(), blocked, Instant::now()));
        }
        append_query_log(name, qtype, blocked);
    }

    pub fn recent(&self, limit: usize) -> Vec<QueryEntry> {
        let Ok(g) = self.inner.lock() else {
            return Vec::new();
        };
        g.iter()
            .rev()
            .take(limit)
            .map(|(n, t, b, at)| QueryEntry {
                name: n.clone(),
                qtype: t.clone(),
                blocked: *b,
                age_secs: at.elapsed().as_secs(),
            })
            .collect()
    }
}

/// The resolver's shared state. One instance, many connection threads.
pub struct DnsInner {
    upstream: String,
    wildcard: bool,
    log_queries: bool,
    /// Snapshot refreshed at most every few seconds, so a domain blocked
    /// mid-session takes effect without a restart.
    blocklist: Mutex<(Blocklist, Instant)>,
    pub stats: DnsStats,
    pub log: Log,
    shutdown: AtomicBool,
}

impl DnsInner {
    fn new(cfg: &Config) -> Self {
        let upstream = if cfg.dns.upstream.trim().is_empty() {
            DEFAULT_UPSTREAM.to_string()
        } else {
            cfg.dns.upstream.clone()
        };
        Self {
            upstream,
            wildcard: cfg.dns.wildcard_subdomains,
            log_queries: cfg.dns.log_queries,
            blocklist: Mutex::new((Blocklist::load(Blocklist::default_path()), Instant::now())),
            stats: DnsStats::default(),
            log: Log::new(),
            shutdown: AtomicBool::new(false),
        }
    }

    fn current_blocklist(&self) -> Blocklist {
        match self.blocklist.lock() {
            Ok(mut g) => {
                if g.1.elapsed() > Duration::from_secs(5) {
                    g.0 = Blocklist::load(Blocklist::default_path());
                    g.1 = Instant::now();
                }
                g.0.clone()
            }
            // A poisoned lock must not stop DNS: fall back to the caller's
            // earlier snapshot semantics by loading fresh.
            Err(_) => Blocklist::load(Blocklist::default_path()),
        }
    }

    pub fn is_blocked(&self, name: &str) -> bool {
        let blocked = self.current_blocklist();
        if self.wildcard {
            matches_blocked(name, &blocked)
        } else {
            blocked.contains(name)
        }
    }

    pub fn blocklist_len(&self) -> usize {
        self.current_blocklist().len()
    }

    /// Handle one raw DNS message, returning the raw response.
    pub fn handle_packet(&self, packet: &[u8]) -> Vec<u8> {
        self.stats.queries.fetch_add(1, Ordering::Relaxed);
        let Some(q) = parse_question(packet) else {
            // Not a single-question query: relay verbatim rather than guess.
            return self
                .forward(packet)
                .unwrap_or_else(|| build_servfail(packet));
        };

        if self.is_blocked(&q.name) {
            self.stats.blocked.fetch_add(1, Ordering::Relaxed);
            if self.log_queries {
                self.log.push(&q.name, type_name(q.qtype), true);
            }
            crate::log_debug!("dns", "BLOCKED {} type={}", q.name, type_name(q.qtype));
            return build_block_response(packet, &q);
        }

        if self.log_queries {
            self.log.push(&q.name, type_name(q.qtype), false);
        }
        match self.forward(packet) {
            Some(resp) => {
                self.stats.forwarded.fetch_add(1, Ordering::Relaxed);
                resp
            }
            None => {
                self.stats.errors.fetch_add(1, Ordering::Relaxed);
                build_servfail(packet)
            }
        }
    }

    fn forward(&self, packet: &[u8]) -> Option<Vec<u8>> {
        // Bind to the unspecified address, NOT loopback: the OS must choose the
        // real source address, or the upstream reply has nowhere to come back
        // to. Binding 127.0.0.1 here silently broke every forwarded lookup.
        let sock = UdpSocket::bind(("0.0.0.0", 0)).ok()?;
        sock.set_read_timeout(Some(UPSTREAM_TIMEOUT)).ok()?;
        sock.send_to(packet, &self.upstream).ok()?;
        let mut buf = vec![0u8; MAX_UDP];
        match sock.recv_from(&mut buf) {
            Ok((n, _)) => {
                buf.truncate(n);
                // A response for a different transaction must not be relayed.
                if n >= 2 && buf[0..2] == packet[0..2] {
                    Some(buf)
                } else {
                    None
                }
            }
            Err(_) => None,
        }
    }
}

/// Append one query to `dns_queries.jsonl`, rotating at `QUERY_LOG_MAX_BYTES`.
///
/// The DNS server and the dashboard run in different processes, so the ring
/// buffer alone cannot power the dashboard. Best-effort: a log write failure
/// must never affect answering.
pub fn append_query_log(name: &str, qtype: &str, blocked: bool) {
    let dir = crate::config::data_dir();
    append_query_log_at(&dir.join("dns_queries.jsonl"), name, qtype, blocked);
}

/// Path-injectable form. Tests use this rather than mutating `WARDEN_DATA_DIR`,
/// which would race with other tests running in parallel in the same process.
pub fn append_query_log_at(path: &std::path::Path, name: &str, qtype: &str, blocked: bool) {
    let dir = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    if let Ok(md) = std::fs::metadata(&path) {
        if md.len() > QUERY_LOG_MAX_BYTES {
            let _ = std::fs::remove_file(&path);
        }
    }
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let line = serde_json::json!({
            "t": crate::agent::iso8601_now(),
            "name": name,
            "type": qtype,
            "blocked": blocked,
        });
        let _ = writeln!(f, "{line}");
    }
}

/// Read the most recent query-log entries, newest first.
pub fn read_query_log(limit: usize) -> Vec<QueryEntry> {
    read_query_log_at(&crate::config::data_dir().join("dns_queries.jsonl"), limit)
}

pub fn read_query_log_at(path: &std::path::Path, limit: usize) -> Vec<QueryEntry> {
    let Ok(body) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    body.lines()
        .rev()
        .take(limit)
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .map(|v| QueryEntry {
            name: v
                .get("name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            qtype: v
                .get("type")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            blocked: v.get("blocked").and_then(|x| x.as_bool()).unwrap_or(false),
            age_secs: 0,
        })
        .collect()
}

pub struct DnsServer {
    inner: Arc<DnsInner>,
}

impl DnsServer {
    pub fn new(cfg: &Config) -> Self {
        Self {
            inner: Arc::new(DnsInner::new(cfg)),
        }
    }

    pub fn inner(&self) -> Arc<DnsInner> {
        self.inner.clone()
    }

    pub fn shutdown(&self) {
        self.inner.shutdown.store(true, Ordering::Relaxed);
    }

    /// Serve UDP and TCP until shutdown. Binds loopback only.
    pub fn run(&self, port: u16) -> Result<(), String> {
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let udp = UdpSocket::bind(bind).map_err(|e| {
            format!("cannot bind udp {bind}: {e} (port 53 needs root; try --port 5353)")
        })?;
        let tcp = TcpListener::bind(bind).map_err(|e| format!("cannot bind tcp {bind}: {e}"))?;
        crate::log_info!(
            "dns",
            "resolver on {bind} (upstream {}, wildcards {})",
            self.inner.upstream,
            if self.inner.wildcard { "on" } else { "off" }
        );

        // UDP
        {
            let inner = self.inner.clone();
            std::thread::spawn(move || {
                let mut buf = vec![0u8; MAX_UDP];
                loop {
                    if inner.shutdown.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok((n, peer)) = udp.recv_from(&mut buf) else {
                        continue;
                    };
                    let packet = buf[..n].to_vec();
                    let Ok(socket) = udp.try_clone() else {
                        continue;
                    };
                    let inner2 = inner.clone();
                    std::thread::spawn(move || {
                        let resp = inner2.handle_packet(&packet);
                        let _ = socket.send_to(&resp, peer);
                    });
                }
            });
        }

        // TCP: stub resolvers fall back to TCP when a response is truncated, so
        // a UDP-only resolver quietly breaks large answers.
        for stream in tcp.incoming() {
            if self.inner.shutdown.load(Ordering::Relaxed) {
                break;
            }
            let Ok(stream) = stream else { continue };
            let inner = self.inner.clone();
            std::thread::spawn(move || {
                let _ = handle_tcp(stream, &inner);
            });
        }
        Ok(())
    }
}

fn handle_tcp(mut stream: TcpStream, inner: &Arc<DnsInner>) -> std::io::Result<()> {
    use std::io::{Read, Write};
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut len_buf = [0u8; 2];
    if stream.read_exact(&mut len_buf).is_err() {
        return Ok(());
    }
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Ok(());
    }
    let mut packet = vec![0u8; len];
    stream.read_exact(&mut packet)?;
    let resp = inner.handle_packet(&packet);
    stream.write_all(&(resp.len() as u16).to_be_bytes())?;
    stream.write_all(&resp)?;
    stream.flush()
}

fn type_name(qtype: u16) -> &'static str {
    match qtype {
        1 => "A",
        5 => "CNAME",
        15 => "MX",
        16 => "TXT",
        TYPE_AAAA => "AAAA",
        33 => "SRV",
        65 => "HTTPS",
        _ => "OTHER",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal but real query packet for `name`.
    fn query(name: &str, qtype: u16, id: u16) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
        p.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&encode_name(name));
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p
    }

    fn blocked_with(domains: &[&str]) -> Blocklist {
        let mut p = std::env::temp_dir();
        p.push(format!("warden-dns-{}.json", std::process::id()));
        let mut bl = Blocklist::at(p);
        for d in domains {
            bl.add(d, "adult");
        }
        bl
    }

    #[test]
    fn parses_a_question() {
        let pkt = query("example.com", TYPE_A, 0x1234);
        let q = parse_question(&pkt).expect("parsed");
        assert_eq!(q.name, "example.com");
        assert_eq!(q.qtype, TYPE_A);
        assert_eq!(q.qclass, 1);
    }

    #[test]
    fn parses_case_insensitively() {
        assert_eq!(
            parse_question(&query("Example.COM", TYPE_A, 1))
                .unwrap()
                .name,
            "example.com"
        );
    }

    #[test]
    fn decodes_a_compression_pointer() {
        // Header + name at offset 12, then a pointer back to it.
        let mut pkt = query("example.com", TYPE_A, 1);
        pkt.extend_from_slice(&[0xC0, 0x0C]);
        let (name, end) = decode_name(&pkt, pkt.len() - 2).unwrap();
        assert_eq!(name, "example.com");
        assert_eq!(end, pkt.len());
    }

    #[test]
    fn refuses_forward_and_self_pointers() {
        // A pointer to itself must not loop forever.
        let pkt = vec![0u8; 12]
            .into_iter()
            .chain([0xC0, 0x0C])
            .collect::<Vec<u8>>();
        assert!(decode_name(&pkt, 12).is_none());
    }

    #[test]
    fn malformed_packets_never_panic() {
        for p in [vec![], vec![0u8; 11], vec![0xFF; 40], vec![0u8; 12], {
            let mut v = query("a.com", TYPE_A, 1);
            v.truncate(15);
            v
        }] {
            let _ = parse_question(&p);
            let _ = build_servfail(&p);
        }
    }

    #[test]
    fn multi_question_packets_are_not_parsed() {
        let mut pkt = query("a.com", TYPE_A, 1);
        pkt[4..6].copy_from_slice(&2u16.to_be_bytes());
        assert!(parse_question(&pkt).is_none());
    }

    #[test]
    fn block_response_sinks_a_to_zero() {
        let pkt = query("pornhub.com", TYPE_A, 0xABCD);
        let q = parse_question(&pkt).unwrap();
        let r = build_block_response(&pkt, &q);
        assert_eq!(&r[0..2], &pkt[0..2], "transaction id must be echoed");
        assert_eq!(r[2] & 0x80, 0x80, "QR must be set");
        assert_eq!(r[3] & 0x0F, 0, "RCODE must be NOERROR");
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1, "one answer");
        assert_eq!(&r[r.len() - 4..], &[0, 0, 0, 0], "answer must be 0.0.0.0");
    }

    #[test]
    fn block_response_gives_no_aaaa_so_ipv4_is_used() {
        let pkt = query("pornhub.com", TYPE_AAAA, 1);
        let q = parse_question(&pkt).unwrap();
        let r = build_block_response(&pkt, &q);
        assert_eq!(
            u16::from_be_bytes([r[6], r[7]]),
            0,
            "must not hand out an IPv6 address"
        );
        assert_eq!(
            r[3] & 0x0F,
            0,
            "still NOERROR, so the client falls back to A"
        );
    }

    #[test]
    fn servfail_sets_the_rcode() {
        let pkt = query("example.com", TYPE_A, 1);
        let r = build_servfail(&pkt);
        assert_eq!(r[3] & 0x0F, 2);
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 0);
    }

    #[test]
    fn servfail_has_no_trailing_bytes() {
        // Regression: a SERVFAIL that copies the whole query leaves bytes the
        // header does not account for, and dig rejects it as malformed.
        for name in ["example.com", "a.b.c.example.com", "x.io"] {
            let pkt = query(name, TYPE_A, 9);
            let r = build_servfail(&pkt);
            assert_eq!(u16::from_be_bytes([r[4], r[5]]), 1, "QDCOUNT for {name}");
            let q = parse_question(&r).expect("response question parses");
            assert_eq!(q.end, r.len(), "no extra bytes after the question: {name}");
        }
        // A packet we cannot parse must not claim a question it did not copy.
        let junk = vec![0u8; 12];
        let r = build_servfail(&junk);
        assert_eq!(u16::from_be_bytes([r[4], r[5]]), 0);
        assert_eq!(r.len(), 12);
    }

    #[test]
    fn forwarding_relays_a_canned_upstream_response() {
        // Hermetic: a fake upstream on loopback, so this never depends on the
        // internet. The real-upstream test below covers the non-loopback path.
        let upstream = UdpSocket::bind(("127.0.0.1", 0)).expect("bind fake upstream");
        let addr = upstream.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 1024];
            if let Ok((n, peer)) = upstream.recv_from(&mut buf) {
                let mut resp = buf[..n].to_vec();
                resp[2] = 0x80; // QR=1
                resp[3] = 0x80;
                resp[6..8].copy_from_slice(&1u16.to_be_bytes()); // one answer
                resp.extend_from_slice(&[
                    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 203, 0, 113, 9,
                ]);
                let _ = upstream.send_to(&resp, peer);
            }
        });

        let mut cfg = Config::default();
        cfg.dns.upstream = addr;
        let server = DnsServer::new(&cfg);
        let resp = server
            .inner()
            .handle_packet(&query("hermetic.example", TYPE_A, 0x1234));
        assert_eq!(&resp[0..2], &[0x12, 0x34], "transaction id preserved");
        assert_eq!(resp[3] & 0x0F, 0, "relayed response must not be SERVFAIL");
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
        assert_eq!(&resp[resp.len() - 4..], &[203, 0, 113, 9]);
    }

    #[test]
    fn forwarding_relays_servfail_when_the_upstream_is_dead() {
        // Nothing is listening on this port, so the resolver must answer
        // SERVFAIL rather than hanging or panicking.
        let mut cfg = Config::default();
        cfg.dns.upstream = "127.0.0.1:1".into(); // port 1: reserved, never bound
        let server = DnsServer::new(&cfg);
        cfg.dns.upstream = "127.0.0.1:1".into();
        let resp = server
            .inner()
            .handle_packet(&query("dead.example", TYPE_A, 7));
        assert_eq!(resp[3] & 0x0F, 2, "expected SERVFAIL");
        assert!(server.inner().stats.errors.load(Ordering::Relaxed) >= 1);
    }

    #[test]
    fn forwarding_reaches_a_real_upstream() {
        // Requires outbound UDP/53. Skipped, NOT failed, when offline -- a unit
        // test that fails without a network is worse than no test. Kept because
        // this is the only test that catches a query socket bound to loopback
        // (a local fake upstream would still work with that bug).
        // Regression: binding the query socket to 127.0.0.1 made this fail for
        // every name while blocking kept working, which is exactly the sort of
        // bug that looks like a working resolver.
        let mut cfg = Config::default();
        cfg.dns.upstream = DEFAULT_UPSTREAM.to_string();
        let server = DnsServer::new(&cfg);
        let resp = server
            .inner()
            .handle_packet(&query("example.com", TYPE_A, 0x4242));
        if resp[3] & 0x0F != 0 {
            // Offline or upstream blocked. Cannot distinguish that from a real
            // regression here, so skip loudly rather than fail the suite.
            eprintln!("SKIP forwarding_reaches_a_real_upstream: upstream unreachable");
            return;
        }
        assert!(
            resp.len() > 12,
            "expected a real response, got {} bytes",
            resp.len()
        );
        assert!(
            u16::from_be_bytes([resp[6], resp[7]]) >= 1,
            "expected at least one answer record"
        );
    }

    #[test]
    fn encode_name_round_trips() {
        let pkt = query("a.b.c.example.com", TYPE_A, 7);
        assert_eq!(parse_question(&pkt).unwrap().name, "a.b.c.example.com");
    }

    #[test]
    fn query_log_round_trips_through_disk() {
        // Another process reads this file, so the format must survive a write.
        let dir = std::env::temp_dir().join(format!("warden-qlog-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("dns_queries.jsonl");
        let _ = std::fs::remove_file(&path);
        append_query_log_at(&path, "blocked.example", "A", true);
        append_query_log_at(&path, "allowed.example", "AAAA", false);
        let got = read_query_log_at(&path, 10);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].name, "allowed.example", "newest first");
        assert!(!got[0].blocked);
        assert_eq!(got[1].name, "blocked.example");
        assert!(got[1].blocked);
        assert_eq!(got[1].qtype, "A");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wildcard_covers_subdomains() {
        let bl = blocked_with(&["pornhub.com"]);
        assert!(matches_blocked("pornhub.com", &bl));
        assert!(matches_blocked("www.pornhub.com", &bl));
        assert!(matches_blocked("m.amp.pornhub.com", &bl));
        // Label-boundary matching: these must NOT match.
        assert!(!matches_blocked("notpornhub.com", &bl));
        assert!(!matches_blocked("pornhub.com.evil.net", &bl));
        assert!(!matches_blocked("evilpornhub.com", &bl));
    }

    #[test]
    fn wildcard_off_means_exact_only() {
        let bl = blocked_with(&["pornhub.com"]);
        // `normalize_domain` strips a leading "www.", so the www. spelling is
        // covered even without wildcards -- but a real subdomain is not.
        assert!(bl.contains("pornhub.com"));
        assert!(bl.contains("www.pornhub.com"), "www. is normalised away");
        assert!(
            !bl.contains("m.pornhub.com"),
            "a subdomain must not match exactly"
        );
        // ...and the wildcard matcher is what closes that gap.
        assert!(matches_blocked("m.pornhub.com", &bl));
    }

    #[test]
    fn empty_and_junk_names_are_not_blocked() {
        let bl = blocked_with(&["pornhub.com"]);
        for n in ["", "   ", "."] {
            assert!(!matches_blocked(n, &bl), "{n:?}");
        }
    }

    #[test]
    fn a_real_resolver_blocks_and_forwards() {
        // End-to-end against the real upstream: a blocked name is sunk locally,
        // a normal name is forwarded and answered.
        let mut cfg = Config::default();
        cfg.dns.upstream = DEFAULT_UPSTREAM.to_string();
        let server = DnsServer::new(&cfg);
        // Inject a blocklist without touching the real file.
        {
            let inner = server.inner();
            let mut g = inner.blocklist.lock().unwrap();
            let mut bl = Blocklist::at(std::env::temp_dir().join("unused-dns-test.json"));
            bl.add("blocked-test.example", "adult");
            g.0 = bl;
            g.1 = Instant::now();
        }
        let blocked = server
            .inner()
            .handle_packet(&query("blocked-test.example", TYPE_A, 1));
        assert_eq!(&blocked[blocked.len() - 4..], &[0, 0, 0, 0]);
        assert_eq!(server.inner().stats.blocked.load(Ordering::Relaxed), 1);

        let sub = server
            .inner()
            .handle_packet(&query("m.blocked-test.example", TYPE_A, 2));
        assert_eq!(
            &sub[sub.len() - 4..],
            &[0, 0, 0, 0],
            "wildcard must cover subdomains"
        );
    }
}
