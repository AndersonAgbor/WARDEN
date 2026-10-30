//! System-wide blocking: the managed WARDEN block in the OS hosts file.
//!
//! ## Why this exists
//!
//! [`crate::enforcement`] blocks *inside the browser only*, via
//! `declarativeNetRequest` in the extension. That requires the extension to be
//! installed at all. The hosts file is the one blocking surface every OS
//! already honours for **every** TCP client — a browser, `curl`, a native app —
//! with no extension installed. Entries are unprivileged to *generate* and need
//! root/Administrator only to *install*, which is why the mechanism lives here
//! and the elevated sync is a small root-side job.
//!
//! This module is only the mechanism: render, splice, strip, extract, plus one
//! atomic file write. Deciding *what* is blocked stays in
//! [`crate::enforcement::Blocklist`]; [`sync`] reads that list and mirrors it.
//!
//! ## The managed block
//!
//! Exactly one region — delimited by [`BEGIN_MARKER`] and [`END_MARKER`] — is
//! ours. Every byte outside those two lines is preserved verbatim, so a user's
//! `127.0.0.1 localhost` lines, their comments and their blank lines all
//! survive a sync. A line only counts as a marker when it equals the constant
//! apart from trailing whitespace; near-misses (`## >>> WARDEN ...`, extra
//! text) are user content and are never matched.
//!
//! ## Address families and `www.`
//!
//! Each blocked name is pinned for IPv4 (`0.0.0.0`) and IPv6 (`::`). Some
//! stub resolvers try AAAA first, so an unpinned `::` line would let an
//! "IPv6-only" answer defeat the block. hosts files have **no wildcard
//! support**, so a name and its `www.`/bare counterpart are separate entries;
//! [`render_block`] writes both spellings.
//!
//! ## What this deliberately does not handle
//!
//! * **Symlinked hosts file** — the atomic `rename` replaces the *symlink*
//!   with a regular file instead of writing through it. Not detected.
//! * **Network filesystems (NFS/SMB)** — `rename` is not guaranteed atomic
//!   there; a crash mid-sync could leave the old or the new file, never a
//!   partial one, but the stronger guarantee does not hold.
//! * **Extended metadata** (xattrs, SELinux labels, ACLs) is not copied to the
//!   replacement file. Only mode, and best-effort uid/gid, are.
//! * **Resolver caches** — a name resolved just before the sync can stay
//!   cached for a while. Flushing is the CLI's job.
//! * **Wildcards beyond one label** — `www.` + domain and its bare form only.
//!   `m.` / `amp.` variants must be listed as their own domains.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::enforcement::{normalize_domain, Blocklist};

/// First line of the managed region. Exact match (modulo trailing whitespace).
pub const BEGIN_MARKER: &str = "# >>> WARDEN system block - do not edit by hand >>>";
/// Last line of the managed region.
pub const END_MARKER: &str = "# <<< WARDEN system block <<<";
/// IPv4 sink address — the "black hole" that is routable but never answers.
pub const SINK_V4: &str = "0.0.0.0";
/// IPv6 sink address.
pub const SINK_V6: &str = "::";

/// What one sync did (or would do, under `dry_run`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SyncReport {
    /// Domains newly present.
    pub added: usize,
    /// Domains no longer wanted.
    pub removed: usize,
    /// Domains in the block AFTER this sync.
    pub total: usize,
    /// True if the file needed no edit.
    pub unchanged: bool,
    pub path: String,
    pub dry_run: bool,
    /// The block text that was (or would be) written.
    pub preview: String,
}

// ---------------------------------------------------------------------------
// Paths and privilege
// ---------------------------------------------------------------------------

/// Platform hosts file: `/etc/hosts` on unix, `%SystemRoot%\System32\drivers\etc\hosts`
/// on Windows.
pub fn hosts_path() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from("/etc/hosts")
    }
    #[cfg(windows)]
    {
        let root = std::env::var("SystemRoot")
            .or_else(|_| std::env::var("windir"))
            .unwrap_or_else(|_| r"C:\Windows".to_string());
        PathBuf::from(root).join(r"System32\drivers\etc\hosts")
    }
    #[cfg(not(any(unix, windows)))]
    {
        PathBuf::from("/etc/hosts")
    }
}

/// Are we root/Administrator? On Windows return false (would need a UAC check
/// we cannot do here), so callers must treat "not root" as "cannot write".
pub fn is_root() -> bool {
    #[cfg(unix)]
    {
        // Declared directly so this module needs no extra crate.
        extern "C" {
            fn geteuid() -> u32;
        }
        unsafe { geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

// ---------------------------------------------------------------------------
// Pure text operations
// ---------------------------------------------------------------------------

/// Normalise, dedupe and sort the caller's domains. Anything
/// [`normalize_domain`] rejects is dropped, matching how `Blocklist::load`
/// treats a hand-edited file.
fn wanted_domains(domains: &[String]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for d in domains {
        if let Some(d) = normalize_domain(d) {
            set.insert(d);
        }
    }
    set.into_iter().collect()
}

/// The hostnames actually written for `domains`: every logical domain plus its
/// `www.`/bare counterpart. hosts files have no wildcards, so
/// `example.com` and `www.example.com` are independent names.
fn hostnames(domains: &[String]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for d in wanted_domains(domains) {
        set.insert(d.clone());
        match d.strip_prefix("www.") {
            // `www.x.com` → also the bare `x.com`.
            Some(bare) => {
                set.insert(bare.to_string());
            }
            // `x.com` → also `www.x.com`.
            None => {
                set.insert(format!("www.{d}"));
            }
        }
    }
    set.into_iter().collect()
}

/// Render just the managed block (markers included). Pure.
///
/// An empty (or entirely invalid) domain list renders nothing at all — callers
/// use that as the signal to remove the block rather than leave empty markers.
pub fn render_block(domains: &[String]) -> String {
    let hosts = hostnames(domains);
    if hosts.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    out.push_str(BEGIN_MARKER);
    out.push('\n');
    out.push_str("# Managed by WARDEN. Change blocks through the agent, not by hand.\n");
    out.push_str("# Pinned for both address families: some resolvers try AAAA first, so a\n");
    out.push_str("# missing :: line would let an IPv6 answer defeat the block.\n");
    out.push_str("# hosts files have no wildcards, so each blocked name is written for\n");
    out.push_str("# both its bare and www. spellings.\n");
    for h in &hosts {
        out.push_str(SINK_V4);
        out.push(' ');
        out.push_str(h);
        out.push('\n');
        out.push_str(SINK_V6);
        out.push(' ');
        out.push_str(h);
        out.push('\n');
    }
    out.push_str(END_MARKER);
    out.push('\n');
    out
}

/// Remove the managed block entirely. Pure.
///
/// A file with no block is returned unchanged, byte for byte.
pub fn strip(existing: &str) -> String {
    let lines = split_lines(existing);
    let Some((begin, end)) = find_block(&lines) else {
        return existing.to_string();
    };
    let mut out: Vec<String> = lines[..begin].to_vec();
    let after = &lines[end + 1..];
    // Collapse at most one blank line at the seam: if the block sat *between*
    // two blank lines, keeping both would leave a hole where it was. WARDEN
    // itself never writes a surrounding blank line, so this only fires on a
    // hand-edited file.
    if is_blank(out.last()) && is_blank(after.first()) {
        out.pop();
    }
    out.extend(after.iter().cloned());
    out.concat()
}

/// Replace any existing managed block with one for `domains`. Pure.
///
/// Every byte outside the markers is untouched. An empty `domains` slice
/// removes the block instead of writing empty markers.
pub fn splice(existing: &str, domains: &[String]) -> String {
    let lines = split_lines(existing);
    let block = render_block(domains);
    let found = find_block(&lines);

    if found.is_none() && block.is_empty() {
        // Nothing to remove and nothing to add: return the input verbatim.
        return existing.to_string();
    }

    let block_lines = split_lines(&block);
    match found {
        None => {
            // Append. The prefix is copied out unmodified; only a missing final
            // newline is added, because otherwise the block would join the last
            // line.
            let mut out = lines;
            if let Some(last) = out.last_mut() {
                if !last.ends_with('\n') {
                    last.push('\n');
                }
            }
            out.extend(block_lines);
            out.concat()
        }
        Some((begin, end)) => {
            let mut out: Vec<String> = lines[..begin].to_vec();
            let after = &lines[end + 1..];
            if block_lines.is_empty() && is_blank(out.last()) && is_blank(after.first()) {
                out.pop();
            }
            out.extend(block_lines);
            out.extend(after.iter().cloned());
            out.concat()
        }
    }
}

/// Domains currently in the managed block. Pure.
///
/// The generated `www.` mirror lines are collapsed back into their bare domain,
/// so `extract(&render_block(&d)) == normalized(d)` — the list round-trips. A
/// `www.` name that appears *without* its bare form (a hand-edit) is kept.
/// Returns an empty list when there is no block.
pub fn extract(existing: &str) -> Vec<String> {
    let lines = split_lines(existing);
    let Some((begin, end)) = find_block(&lines) else {
        return Vec::new();
    };
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for line in &lines[begin + 1..end] {
        for token in line.split_whitespace() {
            if token.starts_with('#') {
                break; // trailing comment
            }
            if is_ip_literal(token) {
                continue;
            }
            if let Some(h) = looks_like_host(token) {
                seen.insert(h);
            }
        }
    }
    seen.iter()
        .filter(|h| match h.strip_prefix("www.") {
            Some(bare) => !seen.contains(bare),
            None => true,
        })
        .cloned()
        .collect()
}

// ---------------------------------------------------------------------------
// File operations
// ---------------------------------------------------------------------------

/// Domains currently in the managed block at `path`. A missing file is an empty
/// list; an unreadable one is an `Err`.
pub fn status_at(path: &Path) -> Result<Vec<String>, String> {
    Ok(extract(&read_hosts(path)?))
}

/// Sync the managed block at `path` to exactly `domains`.
///
/// Atomic: written to a temp file in the same directory, then renamed over the
/// target, so an interrupted run can never leave a truncated hosts file. The
/// target's mode (and, best effort, uid/gid) is carried onto the replacement.
/// With `dry_run` nothing is written but the report is fully populated.
pub fn sync_at(path: &Path, domains: &[String], dry_run: bool) -> Result<SyncReport, String> {
    let existing = read_hosts(path)?;
    let before = extract(&existing);
    let wanted = wanted_domains(domains);
    let updated = splice(&existing, &wanted);
    let unchanged = updated == existing;

    if !unchanged && !dry_run {
        write_atomic(path, &updated)?;
    }

    let after = extract(&updated);
    let before_set: BTreeSet<&String> = before.iter().collect();
    let after_set: BTreeSet<&String> = after.iter().collect();

    Ok(SyncReport {
        added: after_set.difference(&before_set).count(),
        removed: before_set.difference(&after_set).count(),
        total: after.len(),
        unchanged,
        path: path.display().to_string(),
        dry_run,
        preview: render_block(&wanted),
    })
}

/// Read the real blocklist (`enforcement::Blocklist::default_path()`) and sync it.
pub fn sync(dry_run: bool) -> Result<SyncReport, String> {
    let list = Blocklist::load(Blocklist::default_path());
    sync_at(&hosts_path(), &list.domains(), dry_run)
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

/// Split into lines *with* their terminators, so concatenating the pieces
/// reproduces the input byte for byte.
fn split_lines(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    text.split_inclusive('\n').map(|s| s.to_string()).collect()
}

/// The line without its terminator and without trailing whitespace.
fn line_body(line: &str) -> &str {
    line.trim_end_matches(|c| c == '\n' || c == '\r').trim_end()
}

fn is_blank(line: Option<&String>) -> bool {
    line.map(|l| l.trim().is_empty()).unwrap_or(false)
}

/// Locate the managed block as inclusive line indices.
///
/// Only `BEGIN_MARKER` starts a block. An unterminated block (BEGIN with no
/// END) is treated as a damaged managed region that runs to EOF, so a sync
/// repairs it rather than nesting a second block inside it. A stray `END_MARKER`
/// with no BEGIN is user content and is left alone.
fn find_block(lines: &[String]) -> Option<(usize, usize)> {
    let begin = lines.iter().position(|l| line_body(l) == BEGIN_MARKER)?;
    match lines
        .iter()
        .enumerate()
        .skip(begin + 1)
        .find(|(_, l)| line_body(l) == END_MARKER)
    {
        Some((end, _)) => Some((begin, end)),
        None => Some((begin, lines.len() - 1)),
    }
}

/// Sink addresses, and anything that is plainly an address rather than a name.
fn is_ip_literal(token: &str) -> bool {
    if token.contains(':') {
        return true; // "::", "::1", "fe80::1", ...
    }
    let labels: Vec<&str> = token.split('.').collect();
    labels.len() == 4
        && labels
            .iter()
            .all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_digit()))
}

/// Hostname-shaped enough to be a real blocked name (mirrors the shape rules of
/// [`normalize_domain`], minus its `www.` stripping, which `extract` needs).
fn looks_like_host(token: &str) -> Option<String> {
    let t = token.trim().trim_end_matches('.').to_lowercase();
    if t.is_empty() || t.len() > 253 || !t.contains('.') {
        return None;
    }
    let ok = t.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    });
    if ok {
        Some(t)
    } else {
        None
    }
}

/// Read as lossy UTF-8: a hosts file with a stray non-UTF-8 byte must not make
/// the agent panic. A missing file is treated as empty so a sync can create it.
fn read_hosts(path: &Path) -> Result<String, String> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}

/// Write `contents` to `path` atomically, preserving mode/ownership.
fn write_atomic(path: &Path, contents: &str) -> Result<(), String> {
    use std::io::Write;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    std::fs::create_dir_all(&parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;

    let name = path
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_else(|| "hosts".to_string());
    let tmp = parent.join(format!(".{name}.warden.tmp.{}", std::process::id()));

    let write = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("write {}: {e}", tmp.display()));
    }

    // Carry over the original mode/ownership *before* the rename, so the hosts
    // file never spends time root-only (which would break DNS for others).
    if let Ok(md) = std::fs::metadata(path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // Best effort: needs CAP_CHOWN, silently ignored otherwise.
            #[cfg(unix)]
            extern "C" {
                fn chown(path: *const std::os::raw::c_char, uid: u32, gid: u32) -> i32;
            }
            if let Ok(c) = std::ffi::CString::new(tmp.as_os_str().as_encoded_bytes()) {
                unsafe {
                    chown(c.as_ptr(), md.uid(), md.gid());
                }
            }
        }
        let _ = std::fs::set_permissions(&tmp, md.permissions());
    }

    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "rename {} -> {}: {e}",
            tmp.display(),
            path.display()
        ));
    }

    // Best effort: flush the directory entry too, so the rename survives a
    // power loss on the filesystems that support it.
    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(&parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// A throwaway directory under the real temp dir. Never `/etc/hosts`.
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "warden-hosts-test-{}-{}-{}",
                std::process::id(),
                tag,
                n
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn file(&self, name: &str) -> PathBuf {
            self.path.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn d(s: &str) -> String {
        s.to_string()
    }

    /// The realistic macOS hosts file used for the byte-for-byte checks.
    const REALISTIC: &str = "##\n\
# Host Database\n\
#\n\
# localhost is used to configure the loopback interface\n\
# when the system is booting.  Do not change this entry.\n\
##\n\
127.0.0.1\tlocalhost\n\
255.255.255.255\tbroadcasthost\n\
::1             localhost\n";

    fn marker_line_count(text: &str, marker: &str) -> usize {
        text.split_inclusive('\n')
            .filter(|l| line_body(l) == marker)
            .count()
    }

    #[test]
    fn splice_inserts_block_and_preserves_every_line() {
        let out = splice(REALISTIC, &[d("pornhub.com")]);
        let expected = format!("{REALISTIC}{}", render_block(&[d("pornhub.com")]));
        assert_eq!(out, expected, "exact expected output");
        // Every pre-existing byte survives, in order.
        assert!(out.starts_with(REALISTIC));
        assert_eq!(
            out.len(),
            REALISTIC.len() + render_block(&[d("pornhub.com")]).len()
        );
        assert_eq!(marker_line_count(&out, BEGIN_MARKER), 1);
        assert_eq!(marker_line_count(&out, END_MARKER), 1);
        for line in [
            "127.0.0.1\tlocalhost",
            "255.255.255.255\tbroadcasthost",
            "::1             localhost",
        ] {
            assert!(out.contains(line), "missing {line:?}");
        }
    }

    #[test]
    fn splice_replaces_existing_block_instead_of_duplicating() {
        let first = splice(REALISTIC, &[d("a.com"), d("b.com")]);
        let second = splice(&first, &[d("c.com")]);
        assert_eq!(marker_line_count(&second, BEGIN_MARKER), 1);
        assert_eq!(marker_line_count(&second, END_MARKER), 1);
        assert!(!second.contains("a.com"));
        assert!(!second.contains("b.com"));
        assert!(second.contains("0.0.0.0 c.com"));
        assert!(second.starts_with(REALISTIC));
        // Replacing in place, with content after the block, keeps that content.
        let tailed = format!("{}{}tail-line\n", REALISTIC, render_block(&[d("a.com")]));
        let redone = splice(&tailed, &[d("z.com")]);
        assert!(redone.ends_with("tail-line\n"));
        assert!(redone.contains("0.0.0.0 z.com"));
        assert_eq!(marker_line_count(&redone, BEGIN_MARKER), 1);
    }

    #[test]
    fn splice_is_idempotent() {
        let once = splice(REALISTIC, &[d("a.com"), d("www.b.com")]);
        let twice = splice(&once, &[d("a.com"), d("www.b.com")]);
        assert_eq!(once, twice);
    }

    #[test]
    fn strip_removes_block_and_keeps_surroundings() {
        let spliced = splice(REALISTIC, &[d("pornhub.com")]);
        assert_eq!(strip(&spliced), REALISTIC);
        // Content after the block is untouched.
        let middle = format!(
            "head\n{}mid\n{tail}",
            render_block(&[d("a.com")]),
            tail = "end-dns\n"
        );
        let stripped = strip(&middle);
        assert_eq!(stripped, "head\nmid\nend-dns\n");
    }

    #[test]
    fn strip_without_block_is_a_noop() {
        assert_eq!(strip(REALISTIC), REALISTIC);
        assert_eq!(strip(""), "");
        assert_eq!(strip("127.0.0.1 localhost"), "127.0.0.1 localhost");
    }

    #[test]
    fn splice_with_empty_list_removes_the_block() {
        let spliced = splice(REALISTIC, &[d("a.com")]);
        let removed = splice(&spliced, &[]);
        assert_eq!(removed, REALISTIC);
        assert!(!removed.contains(BEGIN_MARKER));
        assert!(!removed.contains(END_MARKER));
        // No block, empty list: unchanged.
        assert_eq!(splice(REALISTIC, &[]), REALISTIC);
        // A list of only-invalid entries also removes rather than empties.
        assert_eq!(splice(&spliced, &[d("junk")]), REALISTIC);
    }

    #[test]
    fn extract_round_trips_and_tolerates_hand_edits() {
        let domains = vec![d("a.com"), d("b.com"), d("example.org")];
        let block = render_block(&domains);
        assert_eq!(extract(&block), domains);
        // Hand-edit: unrelated lines and a comment inside the block.
        let hand = block.replace(
            END_MARKER,
            "# a hand-added note\n0.0.0.0 hand.edited.example\n:: hand.edited.example\n127.0.0.1 localhost\n",
        );
        let mut expected = domains.clone();
        expected.push(d("hand.edited.example"));
        expected.sort();
        assert_eq!(extract(&hand), expected);
        // A lone www. name with no bare form is kept.
        let lonely =
            splice(&REALISTIC, &[d("a.com")]).replace(END_MARKER, "0.0.0.0 www.lonely.example\n");
        assert!(extract(&lonely).contains(&d("www.lonely.example")));
        // No block / empty input.
        assert!(extract(REALISTIC).is_empty());
        assert!(extract("").is_empty());
    }

    #[test]
    fn render_block_pins_both_families_sorted_deduped_with_www() {
        let block = render_block(&[d("b.com"), d("a.com"), d("A.com"), d("")]);
        let hosts: Vec<&str> = block
            .split_inclusive('\n')
            .map(line_body)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        assert_eq!(
            hosts,
            vec![
                "0.0.0.0 a.com",
                ":: a.com",
                "0.0.0.0 b.com",
                ":: b.com",
                "0.0.0.0 www.a.com",
                ":: www.a.com",
                "0.0.0.0 www.b.com",
                ":: www.b.com",
            ]
        );
        assert!(block.starts_with(BEGIN_MARKER));
        assert!(block.ends_with(&format!("{END_MARKER}\n")));
        // `www.x.com` yields the bare form too, and never double-prefixes.
        let www = render_block(&[d("www.x.com")]);
        assert!(www.contains("0.0.0.0 x.com\n"));
        assert!(www.contains("0.0.0.0 www.x.com\n"));
        assert!(!www.contains("www.www."));
        // Empty in, nothing out.
        assert_eq!(render_block(&[]), "");
        assert!(!render_block(&[]).contains(BEGIN_MARKER));
    }

    #[test]
    fn sync_at_creates_missing_file_and_counts_correctly() {
        let dir = TempDir::new("counts");
        let path = dir.file("hosts");
        assert!(!path.exists());

        let first = sync_at(&path, &[d("a.com"), d("b.com")], false).unwrap();
        assert!(path.exists());
        assert_eq!(first.added, 2);
        assert_eq!(first.removed, 0);
        assert_eq!(first.total, 2);
        assert!(!first.unchanged);
        assert_eq!(first.path, path.display().to_string());
        assert!(!first.dry_run);
        assert_eq!(status_at(&path).unwrap(), vec![d("a.com"), d("b.com")]);

        // Shrink: one removed.
        let second = sync_at(&path, &[d("a.com")], false).unwrap();
        assert_eq!(second.added, 0);
        assert_eq!(second.removed, 1);
        assert_eq!(second.total, 1);
        assert!(!second.unchanged);

        // Same list again: no edit at all, identical bytes.
        let before = std::fs::read(&path).unwrap();
        let third = sync_at(&path, &[d("a.com")], false).unwrap();
        assert!(
            third.unchanged,
            "second run with same domains must be unchanged"
        );
        assert_eq!(third.added, 0);
        assert_eq!(third.removed, 0);
        assert_eq!(third.total, 1);
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn sync_at_preserves_the_file_it_did_not_own() {
        let dir = TempDir::new("preserve");
        let path = dir.file("hosts");
        std::fs::write(&path, REALISTIC).unwrap();
        let rep = sync_at(&path, &[d("pornhub.com")], false).unwrap();
        assert_eq!(rep.added, 1);
        assert_eq!(rep.total, 1);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(REALISTIC));
        assert_eq!(strip(&text), REALISTIC);
    }

    #[test]
    fn sync_at_dry_run_writes_nothing_but_previews() {
        let dir = TempDir::new("dryrun");
        let path = dir.file("hosts");
        std::fs::write(&path, REALISTIC).unwrap();
        let before = std::fs::read(&path).unwrap();

        let rep = sync_at(&path, &[d("x.com")], true).unwrap();
        assert!(rep.dry_run);
        assert!(!rep.unchanged);
        assert_eq!(rep.added, 1);
        assert_eq!(rep.total, 1);
        assert!(rep.preview.contains("0.0.0.0 x.com"));
        assert!(rep.preview.contains(":: x.com"));
        assert!(rep.preview.starts_with(BEGIN_MARKER));
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "dry run must not write"
        );
        assert!(status_at(&path).unwrap().is_empty());

        // Dry run on a missing file must not create it.
        let missing = dir.file("nope");
        let rep = sync_at(&missing, &[d("y.com")], true).unwrap();
        assert!(!rep.unchanged);
        assert!(!missing.exists(), "dry run must not create the file");
    }

    #[cfg(unix)]
    #[test]
    fn sync_at_preserves_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new("mode");
        for mode in [0o644u32, 0o640, 0o600] {
            let path = dir.file(&format!("hosts-{mode:o}"));
            std::fs::write(&path, REALISTIC).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let rep = sync_at(&path, &[d("x.com")], false).unwrap();
            assert!(!rep.unchanged);
            let got = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
            assert_eq!(got, mode, "mode must be carried onto the replacement");
        }
        // A brand new file gets sane, world-readable permissions elsewhere; we
        // only assert it is readable by us.
        let fresh = dir.file("fresh");
        sync_at(&fresh, &[d("x.com")], false).unwrap();
        assert!(std::fs::read_to_string(&fresh)
            .unwrap()
            .contains("0.0.0.0 x.com"));
    }

    #[test]
    fn near_miss_markers_are_user_content() {
        let weird = "## >>> WARDEN system block - do not edit by hand >>>\n\
# >>> WARDEN system block >>>\n\
# <<< WARDEN system block <<<   (not ours)\n\
127.0.0.1 localhost\n";
        let out = splice(weird, &[d("evil.com")]);
        for line in [
            "## >>> WARDEN system block - do not edit by hand >>>",
            "# >>> WARDEN system block >>>",
            "# <<< WARDEN system block <<<   (not ours)",
        ] {
            assert!(out.contains(line), "{line:?} must survive");
        }
        assert_eq!(marker_line_count(&out, BEGIN_MARKER), 1);
        assert_eq!(marker_line_count(&out, END_MARKER), 1);
        assert_eq!(strip(&out), weird);
    }

    #[test]
    fn stray_end_marker_without_begin_is_user_content() {
        let weird = format!("127.0.0.1 localhost\n{END_MARKER}\n");
        let out = splice(&weird, &[d("a.com")]);
        assert!(out.starts_with(&weird));
        assert_eq!(marker_line_count(&out, BEGIN_MARKER), 1);
        assert_eq!(strip(&out), weird);
    }

    #[test]
    fn unterminated_block_is_repaired_not_nested() {
        let damaged = format!("{REALISTIC}{BEGIN_MARKER}\n0.0.0.0 stale.com\n");
        let out = splice(&damaged, &[d("fresh.com")]);
        assert_eq!(marker_line_count(&out, BEGIN_MARKER), 1);
        assert!(!out.contains("stale.com"));
        assert!(out.contains("0.0.0.0 fresh.com"));
        assert!(out.starts_with(REALISTIC));
    }

    #[test]
    fn sync_at_normalises_and_dedupes_domains() {
        let dir = TempDir::new("normalise");
        let path = dir.file("hosts");
        let rep = sync_at(
            &path,
            &[
                d("HTTP://WWW.Example.COM/path"),
                d("junk"),
                d("example.com"),
            ],
            false,
        )
        .unwrap();
        assert_eq!(rep.added, 1, "junk dropped, duplicates collapsed");
        assert_eq!(rep.total, 1);
        assert_eq!(status_at(&path).unwrap(), vec![d("example.com")]);
        assert_eq!(
            extract(&std::fs::read_to_string(&path).unwrap()),
            vec![d("example.com")]
        );
        // ...and it is written for both families and both spellings.
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("0.0.0.0 example.com\n"));
        assert!(text.contains(":: www.example.com\n"));
    }

    #[test]
    fn invalid_utf8_is_lossy_not_fatal() {
        let dir = TempDir::new("utf8");
        let path = dir.file("hosts");
        std::fs::write(&path, vec![0xffu8, 0xfe, b'\n', b'1', b'2', b'7']).unwrap();
        assert!(status_at(&path).is_ok());
        let rep = sync_at(&path, &[d("a.com")], false).unwrap();
        assert_eq!(rep.added, 1);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.ends_with(&format!("{END_MARKER}\n")));
    }

    #[test]
    fn unreadable_path_is_an_error_not_a_panic() {
        let dir = TempDir::new("unreadable");
        let as_dir = dir.file("a-directory");
        std::fs::create_dir(&as_dir).unwrap();
        assert!(status_at(&as_dir).is_err());
        assert!(sync_at(&as_dir, &[d("a.com")], false).is_err());
    }

    #[test]
    fn missing_final_newline_is_repaired_without_losing_the_line() {
        let path_content = "127.0.0.1 localhost";
        let out = splice(path_content, &[d("a.com")]);
        assert!(out.starts_with("127.0.0.1 localhost\n"));
        assert_eq!(strip(&out), "127.0.0.1 localhost\n");
        // Empty file, first sync.
        let block = splice("", &[d("a.com")]);
        assert_eq!(block, render_block(&[d("a.com")]));
        assert_eq!(strip(&block), "");
    }

    #[test]
    fn hosts_path_and_root_are_platform_sane() {
        let p = hosts_path();
        assert!(p.is_absolute());
        #[cfg(unix)]
        assert_eq!(p, PathBuf::from("/etc/hosts"));
        // Whatever it returns, we never write to it in tests.
        assert!(!p.to_string_lossy().contains("warden-hosts-test"));
        let _ = is_root(); // must not panic on any platform
    }
}
