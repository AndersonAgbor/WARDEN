//! Network metadata channel — destination **host only**, never a URL.
//!
//! # Scope, and the one thing this channel can never do
//!
//! A passive network observer sees, at most, the destination **host**: the
//! hostname from DNS or the TLS SNI extension, or — failing both — the raw IP
//! address. TLS encrypts the HTTP request line and headers, so the **path and
//! query string are not observable**, and neither is the body. There is no
//! behaviour of this module, and no amount of extra privilege, that changes
//! that: it is a property of the protocol, not an implementation gap
//! (SRS PC-07, FR-NW-01).
//!
//! Consequently every event emitted here sets [`CaptureEvent::host_only`], and
//! `text` holds a bare host — no scheme, no `//`, no path, no query. The agent
//! branches on `host_only` instead of running a URL parser over the value and
//! inventing a path that was never observed. Synthesising `https://<host>/`
//! here would be a lie, so this module does not do it (SRS FR-NW-01).
//!
//! Reconciling the SRS wording with what is reachable today:
//!
//! | Requirement | Status in this module |
//! |---|---|
//! | FR-NW-01 metadata only (host, IP, port, process) | Implemented |
//! | FR-NW-02 no TLS interception | Hold by construction: nothing here decrypts |
//! | FR-NW-06 Windows ETW / WFP | **Not this module.** Uses `GetExtendedTcpTable`; DNS/SNI enrichment is a documented gap |
//! | FR-NW-07 macOS NE / pcap | **Deliberately deviated.** Uses unprivileged `lsof` |
//! | FR-NW-08 independently disableable | `start`/`stop` gate `poll`; no other channel is touched |
//! | FR-NW-09 correlate flow→process, suppress agent+endpoint | Best effort: PID → name, plus `exclude_processes`/`exclude_hosts` |
//! | FR-NW-10 no throughput degradation | Non-blocking, poll-driven, no interception on the data path |
//!
//! ## Why `lsof` on macOS instead of `pcap` / Network Extension
//!
//! FR-NW-07 says *should*, and the mechanism it names requires either root, a
//! system extension entitlement, or a one-time user consent flow. `lsof` is
//! already-signed Apple tooling, needs **no root and no entitlement**, runs
//! entirely in userspace, and cannot alter or drop a packet. For a
//! metadata-only channel that is the smaller blast radius. The cost is
//! resolution: `lsof` reports a **snapshot of established sockets with their
//! owning PID**, not per-packet events, and — critically — it reports **no
//! hostname at all**, only addresses. That is why the events below carry an IP
//! unless a future DNS/SNI correlator fills the name in.
//!
//! # Noise control
//!
//! This is the noisiest channel in the agent — a browser opening one page can
//! open a dozen sockets to a handful of hosts, and every poll re-lists all of
//! them. So:
//!
//! * Each host is reported **once per session**; `poll` only emits hosts not
//!   already in [`NetstatChannel::seen`].
//! * Loopback, private (RFC 1918), link-local, ULA and unspecified addresses
//!   are skipped — including `169.254.169.254`, the cloud instance-metadata
//!   service, whose exfiltration is a common objective. It is link-local, so
//!   it is filtered by the same rule. See [`is_private`].
//! * Sockets with no remote address (listeners, and `*:*`) are skipped.
//! * `exclude_processes` (case-insensitive substring) drops the agent itself
//!   and anything the user never wants observed; `exclude_hosts` drops the
//!   analysis endpoint (FR-NW-09).
//!
//! # Dependencies
//!
//! Standard library only. No crate is required on either platform, which keeps
//! this channel cheap to compile and impossible to break from `Cargo.toml`.
//!
//! SRS refs: FR-NW-01, FR-NW-08, FR-NW-09, PC-07, NFR-M-01.

use std::collections::HashSet;
use std::net::IpAddr;

use super::{CaptureEvent, Channel};

/// Parsed `lsof`-style account of one TCP endpoint.
///
/// This is the unit the pure parsing and selection functions work on, so all
/// policy is testable without spawning a process (NFR-M-01).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RemoteEndpoint {
    pub(crate) process: String,
    pub(crate) pid: u32,
    pub(crate) remote_ip: IpAddr,
    pub(crate) remote_port: Option<u16>,
    /// `"IPv4"`, `"IPv6"`, or empty when the source does not say.
    pub(crate) kind: String,
}

impl RemoteEndpoint {
    /// The host string that goes into `CaptureEvent::text`.
    ///
    /// A bare host: no scheme, no path, no query, no port. IPv6 is rendered in
    /// compressed canonical form (`[`/`]` stripped), which is what a URL host
    /// would use without the brackets.
    pub(crate) fn host(&self) -> String {
        match self.remote_ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => v6.to_string(),
        }
    }
}

/// True for any address we must never report: loopback, RFC 1918, link-local,
/// ULA, unspecified, multicast and broadcast.
///
/// Private and loopback traffic is not an outbound data-loss event, and
/// reporting it would drown the real findings — on a developer machine over
/// 95% of established sockets are loopback (MongoDB, Redis, a local endpoint).
/// This filters `169.254.169.254` as well, since it lies in `169.254.0.0/16`.
///
/// IPv4-mapped IPv6 (`::ffff:127.0.0.1`) is unwrapped and judged as IPv4, so a
/// mapped private address cannot slip through by changing family.
pub(crate) fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()            // 127.0.0.0/8
                || v4.is_private()      // 10/8, 172.16/12, 192.168/16
                || v4.is_link_local()   // 169.254.0.0/16
                || v4.is_unspecified()  // 0.0.0.0
                || v4.is_broadcast()    // 255.255.255.255
                || v4.is_multicast()    // 224.0.0.0/4
                || a == 0               // 0.0.0.0/8 "this network"
                || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 CGNAT
        }
        IpAddr::V6(v6) => {
            // `::ffff:a.b.c.d` — the IPv4 answer is the honest one.
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private(&IpAddr::V4(v4));
            }
            v6.is_loopback()        // ::1
                || v6.is_unspecified() // ::
                || v6.is_multicast()   // ff00::/8
                // fc00::/7 unique-local
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                // fe80::/10 link-local
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// `lsof` escapes spaces and other awkward bytes in the COMMAND column with
/// backslash-hex (`Codex\x20` for `Codex `). Decode the escapes we can see so
/// that exclusions written the natural way still match.
pub(crate) fn decode_lsof_process(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_string();
    }
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1] == b'x' {
            let hex = &raw[i + 2..i + 4];
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v as char);
                i += 4;
                continue;
            }
        }
        // Not an escape: copy one whole char, not one byte.
        let ch = raw[i..].chars().next().unwrap_or('\u{fffd}');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Split `host:port`, handling the bracketed IPv6 form `[2606:4700:4403:0:0:0:ac40:94eb]:443`.
///
/// Returns `None` for the `*` wildcard, for a missing colon, and for an
/// unparseable port. `port` comes back as `None` when the local side of a pair
/// has no port at all.
fn split_host_port(token: &str) -> Option<(String, Option<u16>)> {
    let token = token.trim();
    if token == "*" || token.is_empty() {
        return None;
    }
    let host: &str;
    let port_str: Option<&str>;
    if let Some(rest) = token.strip_prefix('[') {
        // Bracketed IPv6: the last `]` terminates the address.
        let close = rest.find(']')?;
        host = &rest[..close];
        let after = &rest[close + 1..];
        match after.strip_prefix(':') {
            Some(p) => port_str = Some(p),
            // `[::1]` with no port is legal; anything else is malformed.
            None if after.is_empty() => port_str = None,
            None => return None,
        }
    } else {
        match token.rsplit_once(':') {
            Some((h, p)) => {
                // A colon left inside the host means an unbracketed IPv6
                // address, which cannot also carry a port unambiguously. lsof
                // always brackets, so refuse rather than guess.
                if h.contains(':') {
                    return None;
                }
                host = h;
                port_str = Some(p);
            }
            None => {
                host = token;
                port_str = None;
            }
        }
    }
    // A wildcard host (`*:443`) is "any address", not an address: nothing to
    // report, so refuse it rather than let it through as a host named "*".
    if host.is_empty() || host == "*" {
        return None;
    }
    let port = match port_str {
        None => None,
        Some("*") => None,
        Some(p) => Some(p.parse::<u16>().ok()?),
    };
    Some((host.to_string(), port))
}

/// Parse the NAME column of an `lsof` row into the **remote** endpoint.
///
/// `local:port->remote:port` (optionally trailing ` (ESTABLISHED)`). Rows with
/// no `->` are listeners or bare sockets: they have no remote address, which is
/// exactly the case we must not report.
// Reached only through `parse_lsof`; on Windows that parser is driven by
// `render_lsof_line` in the module below, so these stay live in the binary
// while the test build is what proves them on macOS.
#[cfg_attr(target_os = "windows", allow(dead_code))]
fn parse_name_column(name: &str) -> Option<(String, Option<u16>)> {
    let (_, remote) = name.split_once("->")?;
    let remote = remote.trim();
    // Defensive: strip an optional trailing protocol suffix such as "(ESTABLISHED)".
    let remote = remote.split_whitespace().next().unwrap_or(remote);
    split_host_port(remote)
}

// Reached only through `parse_lsof`; on Windows that parser is driven by
// `render_lsof_line` in the module below, so these stay live in the binary
// while the test build is what proves them on macOS.
#[cfg_attr(target_os = "windows", allow(dead_code))]
fn parse_ip(host: &str) -> Option<IpAddr> {
    host.parse::<IpAddr>().ok()
}

/// Find the `NAME` column in an `lsof` row.
///
/// The column *position* is not fixed in practice: `lsof` appends the socket
/// state as a trailing field (`… NAME (ESTABLISHED)`) for TCP, and some rows
/// carry fewer middle columns than others. So we scan the fields after the
/// fixed `COMMAND PID USER FD TYPE` prefix and take the first that looks like
/// `local->remote`. A headless row with no `->` (a listener, or the header)
/// yields `None`, which is exactly the case we must not report.
// Reached only through `parse_lsof`; on Windows that parser is driven by
// `render_lsof_line` in the module below, so these stay live in the binary
// while the test build is what proves them on macOS.
#[cfg_attr(target_os = "windows", allow(dead_code))]
fn find_name_column<'a>(fields: &[&'a str]) -> Option<&'a str> {
    let name = fields.iter().skip(2).copied().find(|f| f.contains("->"))?;
    // `(ESTABLISHED)` and similar are appended *after* NAME, so a `->` can
    // only appear inside NAME. Keep the guard regardless: a future lsof that
    // annotates differently must not turn into a wild guess.
    if name == "NAME" {
        return None;
    }
    Some(name)
}

/// Parse `lsof -nP -iTCP -sTCP:ESTABLISHED` output into remote endpoints.
///
/// Every failure mode is a skip, never a panic and never a guess: a header
/// line, a truncated row, a `*` wildcard, an unresolved hostname, a bad port.
/// The columns are positional, but the NAME column is located by *shape*
/// (`contains("->")`) rather than by index, because `lsof` appends the socket
/// state as a trailing field — a naive "last field" read would take
/// `(ESTABLISHED)` as the address. `COMMAND` is read from the left edge, so a
/// process name containing escaped spaces survives intact (real example:
/// `Codex\x20`, PID `1370`).
pub(crate) fn parse_lsof(output: &str) -> Vec<RemoteEndpoint> {
    let mut out = Vec::new();
    for line in output.lines() {
        // Header and separators.
        if line.starts_with("COMMAND ") || line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }

        // COMMAND may legitimately contain escaped spaces, so re-split
        // whitespace was already safe; an unescaped space would have split it,
        // and `decode_lsof_process` cannot undo that. Reject rows whose shape
        // is wrong instead of inventing a field mapping.
        let command = fields[0];
        let pid: u32 = match fields[1].parse() {
            Ok(p) => p,
            Err(_) => continue,
        };

        // NAME is located by shape, not by index; the family marker, when
        // present, is the first field that reads exactly `IPv4` or `IPv6`.
        let Some(name) = find_name_column(&fields) else {
            continue;
        };
        if name == "NAME" {
            continue;
        }

        let kind = match fields.iter().find(|f| **f == "IPv4" || **f == "IPv6") {
            Some(k) => (*k).to_string(),
            // Not an internet row (e.g. an unsupported family): skip.
            None => continue,
        };

        let Some((host, port)) = parse_name_column(name) else {
            continue;
        };
        let Some(ip) = parse_ip(&host) else {
            // A hostname where an address was expected: we cannot resolve it
            // without emitting a second, separate observation, so skip it.
            continue;
        };

        out.push(RemoteEndpoint {
            process: decode_lsof_process(command),
            pid,
            remote_ip: ip,
            remote_port: port,
            kind,
        });
    }
    out
}

/// The `lsof` invocation used on macOS: numeric ports, no DNS lookups
/// (`-n`), no port-name lookups (`-P`), established TCP only.
#[cfg(target_os = "macos")]
pub(crate) fn snapshot() -> Vec<RemoteEndpoint> {
    let output = std::process::Command::new("lsof")
        .args(["-nP", "-iTCP", "-sTCP:ESTABLISHED"])
        .output();
    match output {
        Ok(o) if o.status.success() || !o.stdout.is_empty() => {
            // lsof exits non-zero when it can read *some* but not all
            // processes (e.g. another user's). The rows it did return are
            // still valid, so parse them.
            parse_lsof(&String::from_utf8_lossy(&o.stdout))
        }
        // Missing binary, or it failed before producing anything. A failed
        // snapshot is an empty snapshot: the next poll tries again.
        _ => Vec::new(),
    }
}

/// Other Unix-like hosts: attempt the same unprivileged `lsof` path. Linux
/// needs `lsof` installed; if it is absent this degrades to no observations,
/// which is the honest outcome (no root, no pcap).
#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn snapshot() -> Vec<RemoteEndpoint> {
    let output = std::process::Command::new("lsof")
        .args(["-nP", "-iTCP", "-sTCP:ESTABLISHED"])
        .output();
    match output {
        Ok(o) if !o.stdout.is_empty() => parse_lsof(&String::from_utf8_lossy(&o.stdout)),
        _ => Vec::new(),
    }
}

// --------------------------------------------------------------------------- //
// Windows: GetExtendedTcpTable + OpenProcess/QueryFullProcessImageNameW
// --------------------------------------------------------------------------- //
#[cfg(target_os = "windows")]
mod windows {
    //! Direct FFI to `iphlpapi!GetExtendedTcpTable`, with PID → image name.
    //!
    //! This is **not** the ETW/WFP mechanism FR-NW-06 prefers. The TCP table is
    //! a synchronous snapshot: it needs no elevation, no driver and no callout,
    //! cannot block a flow, and cannot decrypt anything. It is the smallest
    //! correct step for a metadata-only channel; DNS/SNI enrichment remains a
    //! documented gap. See the module header.
    //!
    //! SRS refs: FR-NW-01, FR-NW-06, FR-NW-09.

    #![allow(non_snake_case)]

    use super::{parse_lsof, RemoteEndpoint};
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::raw::{c_int, c_void};

    type Handle = *mut c_void;

    // TCP_TABLE_CLASS
    const TCP_TABLE_OWNER_PID_ALL: c_int = 5;
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    // MIB_TCP_STATE
    const MIB_TCP_STATE_ESTAB: u32 = 5;
    // Win32 error codes
    const NO_ERROR: u32 = 0;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    // PROCESS_ACCESS_RIGHTS / OpenProcess flags
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            table: *mut c_void,
            size: *mut u32,
            order: c_int,
            address_family: u32,
            table_class: c_int,
            reserved: u32,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: c_int, pid: u32) -> Handle;
        fn QueryFullProcessImageNameW(
            handle: Handle,
            flags: u32,
            buf: *mut u16,
            size: *mut u32,
        ) -> c_int;
        fn CloseHandle(handle: Handle) -> c_int;
    }

    /// PID → image base name (`chrome.exe`). Cached per snapshot: a browser
    /// can hold hundreds of rows, and each miss costs two syscalls.
    struct ProcessNames {
        cache: HashMap<u32, String>,
    }

    impl ProcessNames {
        fn new() -> Self {
            Self {
                cache: HashMap::new(),
            }
        }

        fn get(&mut self, pid: u32) -> String {
            if let Some(name) = self.cache.get(&pid) {
                return name.clone();
            }
            let name = image_base_name(pid);
            self.cache.insert(pid, name.clone());
            name
        }
    }

    fn image_base_name(pid: u32) -> String {
        // A PID of 0 is the idle process and has no image.
        if pid == 0 {
            return String::new();
        }
        let mut name = String::new();
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                // Expected for protected/PPL processes; FR-NW-09 correlation
                // is best effort and reports an empty owner rather than a
                // wrong one.
                return name;
            }
            let mut size: u32 = 1024;
            let mut buf = vec![0u16; size as usize];
            if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) != 0 && size > 0 {
                let full = String::from_utf16_lossy(&buf[..size as usize]);
                name = full.rsplit('\\').next().unwrap_or_default().to_string();
            }
            CloseHandle(handle);
        }
        name
    }

    /// Copy one fixed-size row out of the table buffer.
    ///
    /// `read_unaligned` is deliberate: the Windows table is DWORD-aligned, but
    /// a byte copy is correct regardless of how Rust lays the struct out and
    /// cannot introduce a `transmute` UB footgun.
    unsafe fn row_at<T: Copy>(buf: &[u8], offset: usize) -> T {
        std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const T)
    }

    /// Render one decoded row in the same shape `lsof` prints, so the Windows
    /// path runs through **exactly the same pure parser** as macOS. There is
    /// then one definition of "is this row a real remote endpoint", and the
    /// parser tests protect it on both platforms.
    ///
    /// `process` only ever appears as the leading token, and `parse_lsof`
    /// re-reads just the PID and address columns, so a process name that itself
    /// contains a space cannot corrupt the fields it needs.
    fn render_lsof_line(process: &str, pid: u32, ip: IpAddr, port: u16, kind: &str) -> String {
        let remote = match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        // `*` is never a real local address here; only the remote side is parsed.
        format!(
            "{process} {pid} warden 0u {kind} 0x0 0t0 TCP *:{port}->{remote}:{port} (ESTABLISHED)"
        )
    }

    /// Walk one address family, render each ESTABLISHED row, and hand the text
    /// to the shared parser.
    ///
    /// `MIB_TCPROW_OWNER_PID` (24 bytes, all DWORD):
    /// `state:0, dwLocalAddr:4, dwLocalPort:8, dwRemoteAddr:12, dwRemotePort:16, dwOwningPid:20`
    ///
    /// `MIB_TCP6ROW_OWNER_PID` (56 bytes, natural alignment):
    /// `state:0, ucLocalAddr:4[16], dwLocalScopeId:20, dwLocalPort:24,
    ///  ucRemoteAddr:28[16], dwRemoteScopeId:44, dwRemotePort:48, dwOwningPid:52`
    unsafe fn read_table(family: u32, names: &mut ProcessNames, table_text: &mut String) {
        let mut size: u32 = 0;
        let mut rc = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            family,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return;
        }

        // The first call reports the byte count it needs; allocate that and ask
        // again for real. A race with new sockets simply means a slightly stale
        // snapshot, which the next poll replaces.
        let mut buf = vec![0u8; size as usize];
        rc = GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
            0,
            family,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if rc != NO_ERROR || size < 4 {
            // No logging in a channel: an empty snapshot is simply retried on
            // the next poll.
            return;
        }

        let n = row_at::<u32>(&buf, 0) as usize;
        let (row_size, kind) = if family == AF_INET {
            (24usize, "IPv4")
        } else {
            (56usize, "IPv6")
        };
        // Trust nothing: clamp the row count to what the buffer can actually hold.
        let capacity = (size as usize - 4) / row_size;
        for i in 0..n.min(capacity) {
            let row = 4 + i * row_size;

            let (state, remote_ip, remote_port, pid) = if family == AF_INET {
                let state = row_at::<u32>(&buf, row);
                // dwRemoteAddr is a DWORD holding the address in **network byte
                // order**: the first octet is the low-order byte in memory. On
                // little-endian x86 the 4-byte load therefore yields
                // byte-swapped bits, and `u32::from_be` turns that back into the
                // big-endian integer whose `Ipv4Addr` rendering is the address:
                //   104.18.32.47 -> network bytes [104, 18, 32, 47]
                //               -> loaded as u32      0x2F201268
                //               -> u32::from_be(..)   0x6812202F
                //               -> Ipv4Addr::from(..) 104.18.32.47   OK
                let raw = row_at::<u32>(&buf, row + 12);
                let ip = IpAddr::V4(Ipv4Addr::from(u32::from_be(raw)));
                // dwRemotePort is network order in its low 16 bits (the high 16
                // are zero), so swap the halfword only.
                let raw_port = row_at::<u32>(&buf, row + 16);
                let port = u16::from_be((raw_port & 0xffff) as u16);
                let pid = row_at::<u32>(&buf, row + 20);
                (state, ip, port, pid)
            } else {
                let state = row_at::<u32>(&buf, row);
                // ucRemoteAddr is already 16 network-order bytes: copy verbatim,
                // no swapping.
                let mut octets = [0u8; 16];
                std::ptr::copy_nonoverlapping(buf.as_ptr().add(row + 28), octets.as_mut_ptr(), 16);
                let ip = IpAddr::V6(Ipv6Addr::from(octets));
                let raw_port = row_at::<u32>(&buf, row + 48);
                let port = u16::from_be((raw_port & 0xffff) as u16);
                let pid = row_at::<u32>(&buf, row + 52);
                (state, ip, port, pid)
            };

            // ESTABLISHED only. Newly created sockets appear here as SYN_SENT
            // (3), and time-wait rows linger after close; both are excluded so
            // the channel reports flows a process actually holds.
            if state != MIB_TCP_STATE_ESTAB {
                continue;
            }

            let process = names.get(pid);
            table_text.push_str(&render_lsof_line(
                &process,
                pid,
                remote_ip,
                remote_port,
                kind,
            ));
            table_text.push('\n');
        }
    }

    pub(super) fn snapshot() -> Vec<RemoteEndpoint> {
        let mut names = ProcessNames::new();
        let mut table_text = String::new();
        unsafe {
            read_table(AF_INET, &mut names, &mut table_text);
            read_table(AF_INET6, &mut names, &mut table_text);
        }
        parse_lsof(&table_text)
    }

    // These tests compile and run on Windows only. They prove the two things
    // that cannot be checked from macOS: that the table reader's output feeds
    // the shared parser, and that the documented byte-order conversion is the
    // conversion the code actually performs.
    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn rendered_rows_round_trip_through_the_shared_parser() {
            let v4 = IpAddr::V4(Ipv4Addr::new(104, 18, 32, 47));
            let v6 = IpAddr::V6("2606:4700:4403::ac40:94eb".parse().unwrap());

            let text = format!(
                "{}{}",
                render_lsof_line("chrome.exe", 4242, v4, 443, "IPv4"),
                render_lsof_line("Codex.exe", 55, v6, 5228, "IPv6")
            );
            let eps = parse_lsof(&text);
            assert_eq!(eps.len(), 2, "renderer output must be parseable: {text}");

            assert_eq!(eps[0].process, "chrome.exe");
            assert_eq!(eps[0].pid, 4242);
            assert_eq!(eps[0].remote_ip, v4);
            assert_eq!(eps[0].remote_port, Some(443));
            assert_eq!(eps[0].kind, "IPv4");

            assert_eq!(eps[1].process, "Codex.exe");
            assert_eq!(eps[1].remote_ip, v6);
            assert_eq!(eps[1].remote_port, Some(5228));
            assert_eq!(eps[1].kind, "IPv6");
        }

        #[test]
        fn network_order_conversion_matches_the_documented_bytes() {
            // 104.18.32.47 in network byte order, as it lies in memory...
            let network_bytes: [u8; 4] = [104, 18, 32, 47];
            // ...read as a little-endian u32, exactly as the FFI load does.
            let loaded = u32::from_le_bytes(network_bytes);
            assert_eq!(loaded, 0x2F20_1268);
            assert_eq!(
                Ipv4Addr::from(u32::from_be(loaded)),
                Ipv4Addr::new(104, 18, 32, 47)
            );

            // Remote port 443: network-order halfword 0x01BB, high 16 bits zero.
            let raw_port = u32::from_le_bytes([0x01, 0xBB, 0x00, 0x00]);
            assert_eq!(u16::from_be((raw_port & 0xffff) as u16), 443);

            // IPv6 needs no swap: the table stores raw network-order bytes.
            let octets = "2606:4700:4403::ac40:94eb"
                .parse::<Ipv6Addr>()
                .unwrap()
                .octets();
            assert_eq!(
                Ipv6Addr::from(octets).to_string(),
                "2606:4700:4403::ac40:94eb"
            );
        }

        /// A live probe, meaningful only on Windows and never asserted: an idle
        /// machine legitimately has an empty table. This proves the FFI calls do
        /// not crash, not that traffic exists.
        #[test]
        fn snapshot_never_panics() {
            for e in &snapshot() {
                assert!(!e.host().is_empty());
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn snapshot() -> Vec<RemoteEndpoint> {
    windows::snapshot()
}

/// Platforms with neither `lsof` nor the Windows TCP table: no observations.
#[cfg(not(any(unix, target_os = "windows")))]
pub(crate) fn snapshot() -> Vec<RemoteEndpoint> {
    Vec::new()
}

/// Decide whether one endpoint is worth reporting.
///
/// Rejection order is cheapest-first: no address, excluded process, excluded
/// host, private address, then already-seen. Pure, so every rule is unit
/// testable (FR-NW-08, FR-NW-09).
pub(crate) fn should_report(
    ep: &RemoteEndpoint,
    seen: &HashSet<String>,
    exclude_processes: &[String],
    exclude_hosts: &[String],
) -> bool {
    let host = ep.host();
    if host.is_empty() {
        return false;
    }

    // Case-insensitive *substring* match: an operator writing "warden" should
    // also exclude "warden-helper", and "Chrome" should cover "Google Chrome".
    let proc = ep.process.to_lowercase();
    if exclude_processes
        .iter()
        .any(|p| !p.is_empty() && proc.contains(&p.to_lowercase()))
    {
        return false;
    }

    let host_lc = host.to_lowercase();
    if exclude_hosts
        .iter()
        .any(|h| !h.is_empty() && !h.trim().is_empty() && host_lc == h.trim().to_lowercase())
    {
        return false;
    }

    if is_private(&ep.remote_ip) {
        return false;
    }

    !seen.contains(&host)
}

/// Network metadata channel: established TCP flows, host-only, once each.
pub struct NetstatChannel {
    /// Pooling interval handed to the main loop (FR-NW-10: slow and cheap).
    pub poll_interval_ms: u64,
    enabled: bool,
    exclude_processes: Vec<String>,
    exclude_hosts: Vec<String>,
    /// Hosts already reported this session; the dedup that keeps this channel
    /// from repeating the same destination every five seconds.
    pub seen: HashSet<String>,
    /// Observations emitted.
    pub events: u64,
    /// Polls in which `snapshot` yielded an empty list (useful telemetry for
    /// "lsof missing" vs "quiet network").
    pub empty_polls: u64,
    /// A test-only snapshot source, so `poll` is exercised without `lsof`.
    #[cfg(test)]
    pub(crate) fixture: Option<Vec<RemoteEndpoint>>,
}

impl NetstatChannel {
    /// Exact constructor required by the wiring agent: interval, process
    /// exclusions, host exclusions.
    pub fn new(
        poll_interval_ms: u64,
        exclude_processes: Vec<String>,
        exclude_hosts: Vec<String>,
    ) -> Self {
        Self {
            poll_interval_ms,
            enabled: false,
            exclude_processes,
            exclude_hosts,
            seen: HashSet::new(),
            events: 0,
            empty_polls: 0,
            #[cfg(test)]
            fixture: None,
        }
    }

    /// Forget every reported host, so each destination can be reported again.
    /// Useful after a long idle period, or when the operator wants a fresh
    /// picture without restarting the agent.
    pub fn reset_seen(&mut self) {
        self.seen.clear();
    }

    /// Report one host per endpoint not already accounted for, marking every
    /// event `host_only`.
    ///
    /// Kept deliberately close to `poll` so the dedup and emission shape can be
    /// tested from a fixture.
    fn collect(&mut self, endpoints: Vec<RemoteEndpoint>) -> Vec<CaptureEvent> {
        let mut events = Vec::new();
        let excludes_proc = self.exclude_processes.clone();
        let excludes_host = self.exclude_hosts.clone();
        for ep in endpoints {
            if !should_report(&ep, &self.seen, &excludes_proc, &excludes_host) {
                continue;
            }
            let host = ep.host();
            // Record before building the event, so a host is never emitted twice
            // even if it appears in two rows of the same snapshot.
            self.seen.insert(host.clone());

            let mut meta = vec![("port".to_string(), ep.remote_port.unwrap_or(0).to_string())];
            // Process identity is part of FR-NW-09's flow-to-process
            // correlation; `pid` rides along because a name alone is ambiguous.
            if ep.pid != 0 {
                meta.push(("pid".to_string(), ep.pid.to_string()));
            }
            if !ep.kind.is_empty() {
                meta.push(("family".to_string(), ep.kind.clone()));
            }

            events.push(CaptureEvent {
                // A bare host. Never `https://host/…`: TLS hid the rest, and
                // inventing it would fabricate evidence (PC-07, FR-NW-01).
                text: host,
                source: "network".into(),
                source_app: ep.process.clone(),
                source_app_id: String::new(),
                window_title: String::new(),
                // We observed a socket, not an outbound message. Nobody pasted
                // anything, and the flow may be a background sync the user
                // never saw. Always low.
                attribution: "low".into(),
                // Required: the agent branches on this rather than parsing a
                // URL that does not exist.
                host_only: true,
                meta,
            });
        }
        events
    }
}

impl Channel for NetstatChannel {
    fn name(&self) -> &'static str {
        "network"
    }

    fn start(&mut self) {
        self.enabled = true;
    }

    fn stop(&mut self) {
        self.enabled = false;
    }

    /// Slow on purpose: `lsof` forks a process and walks the kernel's socket
    /// table, and a flow stays up for minutes. Five seconds is plenty and keeps
    /// this channel far below the 1% CPU budget (FR-NW-10).
    fn suggested_interval_ms(&self) -> u64 {
        5000
    }

    fn poll(&mut self) -> Vec<CaptureEvent> {
        // FR-NW-08: independently disableable. `stop` makes this channel inert
        // without touching any other.
        if !self.enabled {
            return Vec::new();
        }

        #[cfg(test)]
        let endpoints = match self.fixture.take() {
            Some(fixed) => fixed,
            None => snapshot(),
        };
        #[cfg(not(test))]
        let endpoints = snapshot();

        if endpoints.is_empty() {
            self.empty_polls += 1;
            return Vec::new();
        }

        let events = self.collect(endpoints);
        self.events += events.len() as u64;
        events
    }
}

// --------------------------------------------------------------------------- //
// Tests
// --------------------------------------------------------------------------- //
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(s: &str) -> IpAddr {
        IpAddr::V4(s.parse::<Ipv4Addr>().unwrap())
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
    }

    fn ep(process: &str, ip: &str, port: u16) -> RemoteEndpoint {
        RemoteEndpoint {
            process: process.into(),
            pid: 1234,
            remote_ip: v4(ip),
            remote_port: Some(port),
            kind: "IPv4".into(),
        }
    }

    /// Real `lsof -nP -iTCP -sTCP:ESTABLISHED` output captured on the
    /// development machine (macOS, 2026), trimmed to representative rows and
    /// padded with deliberate junk. The `Codex\x20` row shows lsof's
    /// backslash-hex escaping in the COMMAND column.
    const LSOF_FIXTURE: &str = "\
COMMAND     PID     USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
corespeec   585 anderson    4u  IPv6 0x32bd1b51b45b729b      0t0  TCP [fe80:4::aede:48ff:fe00:1122]:51569->[fe80:4::aede:48ff:fe33:4455]:49246 (ESTABLISHED)
mongod      602 anderson   41u  IPv4 0x42799100523b65b9      0t0  TCP 127.0.0.1:49199->127.0.0.1:27017 (ESTABLISHED)
ChatGPT    1344 anderson  126u  IPv4 0xb897cbdc54bd5fd5      0t0  TCP 10.1.5.17:57254->104.18.32.47:443 (ESTABLISHED)
Codex\\x20  1370 anderson   19u  IPv6 0x7e44815c7b766d24      0t0  TCP [2605:59c0:1e3f:f310:5d22:c4e:9878:1607]:57156->[2606:4700:4403:0:0:0:ac40:94eb]:443 (ESTABLISHED)
Codex\\x20  1370 anderson   44u  IPv4 0x9e2a13c1052da4fe      0t0  TCP 10.1.5.17:57160->172.64.148.235:443 (ESTABLISHED)
rapportd    472 anderson   11u  IPv4 0x6338808e8a047871      0t0  TCP *:51563 (LISTEN)
node       6196 anderson   30u  IPv4 0xe256fb625a2fc4fc      0t0  TCP 10.1.5.17:57304->3.173.21.63:443 (ESTABLISHED)
nodex      6197 anderson   30u  IPv4 0xdeadbeefdeadbeef      0t0  TCP 10.1.5.17:57305->3.173.21.63:99999 (ESTABLISHED)
truncated  6200 anderson   30u  IPv4
malformed  notapid anderson  30u  IPv4 0x1 0t0 TCP 10.1.5.17:1->8.8.8.8:53 (ESTABLISHED)
weird      6201 anderson   30u  IPv4 0x1 0t0  TCP 10.1.5.17:5->10.1.5.17:6
Codex\\x20  1370 anderson   45u  IPv4 0x1 0t0 TCP 10.1.5.17:7->93.184.216.34:80
";

    #[test]
    fn parse_lsof_extracts_remote_side_of_real_rows() {
        let eps = parse_lsof(LSOF_FIXTURE);
        let hosts: Vec<String> = eps.iter().map(|e| e.host()).collect();

        // The remote address, never the local one, and never the local port.
        assert!(
            hosts.contains(&"104.18.32.47".to_string()),
            "ChatGPT row: {hosts:?}"
        );
        assert!(
            hosts.contains(&"3.173.21.63".to_string()),
            "node row: {hosts:?}"
        );
        assert!(
            hosts.contains(&"2606:4700:4403::ac40:94eb".to_string()),
            "IPv6 row: {hosts:?}"
        );
        assert!(
            hosts.contains(&"172.64.148.235".to_string()),
            "second Codex row: {hosts:?}"
        );
        // Typed rows with no `(ESTABLISHED)` suffix are equally valid.
        assert!(
            hosts.contains(&"93.184.216.34".to_string()),
            "suffix-less row: {hosts:?}"
        );
    }

    #[test]
    fn parse_lsof_keeps_pid_port_and_process() {
        let eps = parse_lsof(LSOF_FIXTURE);
        let cloudflare = eps.iter().find(|e| e.host() == "104.18.32.47").unwrap();
        assert_eq!(cloudflare.process, "ChatGPT");
        assert_eq!(cloudflare.pid, 1344);
        assert_eq!(cloudflare.remote_port, Some(443));
        assert_eq!(cloudflare.kind, "IPv4");

        let v6row = eps
            .iter()
            .find(|e| e.host() == "2606:4700:4403::ac40:94eb")
            .unwrap();
        assert_eq!(v6row.remote_port, Some(443));
        assert_eq!(v6row.kind, "IPv6");
        assert_eq!(v6row.pid, 1370);
    }

    #[test]
    fn parse_lsof_decodes_escaped_process_name() {
        // lsof writes `Codex\x20` for a process literally named "Codex ".
        let eps = parse_lsof("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nCodex\\x20  1370 anderson   19u  IPv6 0x1      0t0  TCP [::1]:1->[2606:4700::1]:443 (ESTABLISHED)\n");
        assert_eq!(eps.len(), 1);
        assert!(
            eps[0].process.starts_with("Codex"),
            "got {:?}",
            eps[0].process
        );
        assert!(
            eps[0].process.ends_with(' '),
            "escaped space must survive: {:?}",
            eps[0].process
        );
        assert_eq!(eps[0].process, "Codex ");
    }

    #[test]
    fn parse_lsof_skips_header_listeners_wildcards_and_malformed() {
        let eps = parse_lsof(LSOF_FIXTURE);
        // `*:51563 (LISTEN)` has no `->` and no address at all.
        assert!(
            !eps.iter().any(|e| e.process == "rapportd"),
            "listener must be skipped"
        );
        // Port 99999 does not fit u16.
        assert!(
            !eps.iter().any(|e| e.process == "nodex"),
            "bad port must be skipped"
        );
        // `truncated` has 4 fields, `malformed` has a non-numeric PID.
        assert!(!eps.iter().any(|e| e.process == "truncated"));
        assert!(!eps.iter().any(|e| e.process == "malformed"));
        // A `->` with no source address still yields the real remote side.
        assert!(eps
            .iter()
            .any(|e| e.process == "weird" && e.host() == "10.1.5.17"));
    }

    #[test]
    fn parse_lsof_header_only_and_empty_input() {
        assert!(parse_lsof("").is_empty());
        assert!(parse_lsof(
            "COMMAND     PID     USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME\n"
        )
        .is_empty());
        // Garbage with no structure must not panic.
        assert!(parse_lsof("!!!\n\x00\x01\n   \n").is_empty());
    }

    /// Guard the fixture itself: an invalid IPv6 literal would make a parser
    /// test fail for a reason that has nothing to do with the parser.
    #[test]
    fn fixture_addresses_are_valid_literals() {
        let eps = parse_lsof(LSOF_FIXTURE);
        assert!(!eps.is_empty(), "fixture must parse to something");
        for e in &eps {
            assert!(
                e.host().parse::<IpAddr>().is_ok(),
                "fixture yielded unparseable host {:?}",
                e.host()
            );
        }
        // Every bracketed address in the raw fixture must be a valid literal,
        // including the ones the parser is expected to *skip* as private.
        for tok in LSOF_FIXTURE.split([' ', '\t']) {
            let Some(start) = tok.find('[') else { continue };
            let Some(end) = tok[start + 1..].find(']') else {
                continue;
            };
            let addr = &tok[start + 1..start + 1 + end];
            if addr.contains('.') {
                continue; // IPv4-mapped form, covered by is_private tests
            }
            assert!(
                addr.parse::<Ipv6Addr>().is_ok(),
                "fixture contains invalid IPv6 literal {addr:?}"
            );
        }
    }

    #[test]
    fn parse_lsof_handles_wildcard_remote() {
        // A half-open row written as a wildcard remote must be dropped, not
        // turned into 0.0.0.0.
        assert!(
            parse_lsof("p  1 u 1u IPv4 0x1 0t0 TCP 10.0.0.1:5->*:* (ESTABLISHED)\n").is_empty()
        );
        assert!(
            parse_lsof("p  1 u 1u IPv4 0x1 0t0 TCP 10.0.0.1:5->*:443 (ESTABLISHED)\n").is_empty()
        );
    }

    #[test]
    fn split_host_port_covers_bracketed_ipv6_and_portless_brackets() {
        assert_eq!(
            split_host_port("[::1]:443"),
            Some(("::1".into(), Some(443)))
        );
        assert_eq!(
            split_host_port("[2606:4700::1]:80"),
            Some(("2606:4700::1".into(), Some(80)))
        );
        assert_eq!(split_host_port("[fe80::1]"), Some(("fe80::1".into(), None)));
        assert_eq!(
            split_host_port("1.2.3.4:443"),
            Some(("1.2.3.4".into(), Some(443)))
        );
        assert_eq!(split_host_port("1.2.3.4"), Some(("1.2.3.4".into(), None)));
        // Unbracketed IPv6 with a port is ambiguous: refuse rather than guess.
        assert_eq!(split_host_port("2606:4700::1:443"), None);
        assert_eq!(split_host_port("*:51563"), None);
        assert_eq!(split_host_port(""), None);
        assert_eq!(split_host_port("[::1]:notaport"), None);
    }

    #[test]
    fn is_private_rejects_every_private_range() {
        // IPv4 loopback, RFC 1918, link-local, unspecified.
        for s in [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.1",
            "192.168.255.255",
            "169.254.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.0.1",
            "224.0.0.1",
        ] {
            assert!(is_private(&v4(s)), "{s} must be private");
        }
        // IPv6 loopback, unspecified, ULA, link-local, multicast.
        for s in [
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fe80::aede:48ff:fe00:1122",
            "ff02::1",
        ] {
            assert!(is_private(&v6(s)), "{s} must be private");
        }
        // IPv4-mapped private must not escape by changing family.
        assert!(is_private(&v6("::ffff:127.0.0.1")));
        assert!(is_private(&v6("::ffff:192.168.1.5")));
        assert!(is_private(&v6("::ffff:169.254.169.254")));
    }

    #[test]
    fn is_private_allows_public_addresses() {
        for s in [
            "104.18.32.47",
            "8.8.8.8",
            "1.1.1.1",
            "172.15.255.255",
            "172.32.0.0",
            "192.169.0.1",
            "9.255.255.255",
            "11.0.0.1",
            "169.253.255.255",
        ] {
            assert!(!is_private(&v4(s)), "{s} must be public");
        }
        for s in [
            "2606:4700:4403:0:0:0:ac40:94eb",
            "2001:4860:4860::8888",
            "2a00:1450:4009::1",
        ] {
            assert!(!is_private(&v6(s)), "{s} must be public");
        }
        assert!(!is_private(&v6("::ffff:8.8.8.8")));
    }

    #[test]
    fn should_report_rejects_excluded_process_case_insensitively() {
        let seen = HashSet::new();
        let e = ep("warden-helper", "104.18.32.47", 443);
        assert!(should_report(&e, &seen, &[], &[]));
        assert!(!should_report(&e, &seen, &["WARDEN".into()], &[]));
        assert!(!should_report(&e, &seen, &["helper".into()], &[]));
        // Empty exclusions never match, so a blank config line is harmless.
        assert!(should_report(&e, &seen, &["".into()], &[]));
    }

    #[test]
    fn should_report_rejects_excluded_host() {
        let seen = HashSet::new();
        let e = ep("chrome", "203.0.113.9", 443);
        assert!(should_report(&e, &seen, &[], &[]));
        assert!(!should_report(&e, &seen, &[], &["203.0.113.9".into()]));
        assert!(!should_report(&e, &seen, &[], &["  203.0.113.9 ".into()]));
        assert!(should_report(&e, &seen, &[], &["198.51.100.7".into()]));
    }

    #[test]
    fn should_report_rejects_private_and_loopback() {
        let seen = HashSet::new();
        assert!(!should_report(
            &ep("mongod", "127.0.0.1", 27017),
            &seen,
            &[],
            &[]
        ));
        assert!(!should_report(
            &ep("peer", "10.1.5.17", 443),
            &seen,
            &[],
            &[]
        ));
        assert!(!should_report(
            &ep("svc", "169.254.169.254", 80),
            &seen,
            &[],
            &[]
        ));
        let v6_loop = RemoteEndpoint {
            process: "peer".into(),
            pid: 1,
            remote_ip: v6("::1"),
            remote_port: Some(443),
            kind: "IPv6".into(),
        };
        assert!(!should_report(&v6_loop, &seen, &[], &[]));
    }

    #[test]
    fn should_report_rejects_already_seen_host() {
        let mut seen = HashSet::new();
        let e = ep("chrome", "104.18.32.47", 443);
        assert!(should_report(&e, &seen, &[], &[]));
        seen.insert("104.18.32.47".to_string());
        assert!(!should_report(&e, &seen, &[], &[]));
        // A different host on the same socket owner is still reportable.
        assert!(should_report(
            &ep("chrome", "104.18.32.48", 443),
            &seen,
            &[],
            &[]
        ));
    }

    // ---- channel-level behaviour, driven from a fixture ------------------- //

    fn channel_with(fixture: Vec<RemoteEndpoint>) -> NetstatChannel {
        let mut ch = NetstatChannel::new(5000, vec![], vec![]);
        ch.start();
        ch.fixture = Some(fixture);
        ch
    }

    #[test]
    fn poll_emits_one_host_only_event_per_new_host() {
        let mut ch = channel_with(vec![
            ep("ChatGPT", "104.18.32.47", 443),
            ep("Chrome", "3.173.21.63", 443),
        ]);
        let events = ch.poll();
        assert_eq!(events.len(), 2);

        for ev in &events {
            assert_eq!(ev.source, "network");
            // The whole point of the channel: host only, and flagged as such.
            assert!(ev.host_only, "host_only must be true");
            assert!(!ev.text.contains("://"), "no scheme: {}", ev.text);
            assert!(!ev.text.contains('/'), "no path: {}", ev.text);
            assert!(!ev.text.contains('?'), "no query: {}", ev.text);
            assert_eq!(ev.attribution, "low");
            assert!(ev.window_title.is_empty());
            assert!(ev.source_app_id.is_empty());
            assert!(ev.meta.iter().any(|(k, v)| k == "port" && v == "443"));
        }
        let mut texts: Vec<&str> = events.iter().map(|e| e.text.as_str()).collect();
        texts.sort();
        assert_eq!(texts, vec!["104.18.32.47", "3.173.21.63"]);
        assert_eq!(
            events
                .iter()
                .find(|e| e.text == "104.18.32.47")
                .unwrap()
                .source_app,
            "ChatGPT"
        );
    }

    #[test]
    fn duplicate_hosts_in_one_snapshot_yield_a_single_event() {
        let mut ch = channel_with(vec![
            ep("Chrome", "104.18.32.47", 443),
            ep("Chrome", "104.18.32.47", 443),
            ep("Slack", "104.18.32.47", 443),
        ]);
        let events = ch.poll();
        assert_eq!(events.len(), 1, "same host twice must not double-report");
        assert_eq!(events[0].text, "104.18.32.47");
    }

    #[test]
    fn same_host_on_a_later_poll_is_not_re_emitted() {
        let mut ch = channel_with(vec![ep("Chrome", "104.18.32.47", 443)]);
        assert_eq!(ch.poll().len(), 1);

        // Next poll sees the same established socket again (real lsof does).
        ch.fixture = Some(vec![ep("Chrome", "104.18.32.47", 443)]);
        assert!(ch.poll().is_empty(), "seen host must not be reported again");

        // A new destination on the same connection owner still reports.
        ch.fixture = Some(vec![ep("Chrome", "3.173.21.63", 443)]);
        assert_eq!(ch.poll().len(), 1);

        // reset_seen makes the host reportable again.
        ch.reset_seen();
        ch.fixture = Some(vec![ep("Chrome", "104.18.32.47", 443)]);
        assert_eq!(ch.poll().len(), 1);
    }

    #[test]
    fn stopped_channel_is_inert_and_independent() {
        let mut ch = NetstatChannel::new(5000, vec![], vec![]);
        ch.fixture = Some(vec![ep("Chrome", "104.18.32.47", 443)]);
        // Never started.
        assert!(ch.poll().is_empty());
        ch.start();
        ch.fixture = Some(vec![ep("Chrome", "104.18.32.47", 443)]);
        assert_eq!(ch.poll().len(), 1);
        // FR-NW-08: stopping this channel affects nothing else.
        ch.stop();
        ch.fixture = Some(vec![ep("Chrome", "8.8.8.8", 53)]);
        assert!(ch.poll().is_empty());
    }

    #[test]
    fn poll_filters_exclusions_and_private_addresses_end_to_end() {
        let mut ch = NetstatChannel::new(5000, vec!["warden".into()], vec!["203.0.113.9".into()]);
        ch.start();
        ch.fixture = Some(vec![
            ep("warden", "8.8.4.4", 443),             // agent itself (FR-NW-09)
            ep("endpoint-sync", "203.0.113.9", 8443), // analysis endpoint (FR-NW-09)
            ep("mongod", "127.0.0.1", 27017),         // loopback
            ep("peer", "10.1.5.17", 443),             // RFC 1918
            ep("Chrome", "1.1.1.1", 443),             // the only reportable one
        ]);
        let events = ch.poll();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].text, "1.1.1.1");
        assert_eq!(events[0].source_app, "Chrome");
        assert_eq!(ch.events, 1);
    }

    #[test]
    fn channel_reports_its_identity_and_slow_interval() {
        let ch = NetstatChannel::new(5000, vec![], vec![]);
        assert_eq!(ch.name(), "network");
        // Network polling is slow by design (FR-NW-10).
        assert_eq!(ch.suggested_interval_ms(), 5000);
    }

    #[test]
    fn empty_snapshot_is_counted_not_reported() {
        let mut ch = channel_with(vec![]);
        assert!(ch.poll().is_empty());
        assert_eq!(ch.empty_polls, 1);
        assert_eq!(ch.events, 0);
    }

    #[test]
    fn ipv6_host_is_bare_and_deduped() {
        let row = RemoteEndpoint {
            process: "Codex".into(),
            pid: 1370,
            remote_ip: v6("2606:4700:4403:0:0:0:ac40:94eb"),
            remote_port: Some(443),
            kind: "IPv6".into(),
        };
        let mut ch = channel_with(vec![row.clone(), row]);
        let events = ch.poll();
        assert_eq!(events.len(), 1);
        // Compressed, no brackets, no port, no scheme.
        assert_eq!(events[0].text, "2606:4700:4403::ac40:94eb");
        assert!(events[0]
            .meta
            .iter()
            .any(|(k, v)| k == "family" && v == "IPv6"));
        assert!(events[0]
            .meta
            .iter()
            .any(|(k, v)| k == "pid" && v == "1370"));
    }
}
