//! Native desktop application capture channel (SRS §4.4, FR-NA-01..FR-NA-06).
//!
//! # What this channel does — and the deliberate limits
//!
//! **FR-NA-05: this module NEVER captures keystrokes.** There is no event tap,
//! no `CGEventTap`, no `SetWindowsHookEx`, no hook, no logger, and no
//! incremental observation of typing anywhere in this file. `poll()` reads the
//! *current value* of one already-focused editable element, on demand, at ~1 Hz.
//! If the user types nine characters and then stops, this channel sees one
//! string — not nine events. Nothing here observes the transition between two
//! values.
//!
//! **FR-NA-03: observation is allowlist-only.** `poll()` checks the allowlist
//! *first*, before it evaluates any `#[cfg]` branch, so when the allowlist is
//! empty (the default) no OS API is reached at all — not even a permission
//! probe. There is no window enumeration anywhere in this file; the channel
//! never walks, lists, or scans arbitrary windows.
//!
//! **FR-NA-06: off by default.** `new()` returns a stopped channel. `start()`
//! is the explicit, per-channel enable; `poll()` returns nothing until the
//! owner calls it. The owner must also supply a non-empty allowlist.
//!
//! **FR-NA-04: honest coverage.** Slack, Teams, WhatsApp Desktop, Discord and
//! Signal expose no supported public API for reading outbound messages; for
//! those applications this channel is best-effort at most, and the clipboard
//! channel is the honest mechanism. FR-NA-01's Outlook Object Model observer is
//! *not* implemented here — see the notes at the bottom of this file.
//!
//! # Allowlist matching
//!
//! [`is_allowlisted`] is case-insensitive and supports:
//!
//! * an exact application name — `"Microsoft Outlook"`;
//! * a pattern with `*` wildcards — `"*Outlook*"`, `"Mail*"`, `"Microsoft *"`.
//!   `*` matches any run of characters, including an empty one, and a pattern
//!   is only honoured when it contains at least one non-`*` character of
//!   length >= 2. A bare `"*"` (or `"a"`, or `" * "`) therefore matches
//!   nothing, so a typo cannot silently widen observation to every app.
//!
//! # Fail closed
//!
//! Every FFI call is checked. A failure at any step yields no events and no
//! panic; the next poll simply tries again. On macOS, a missing Accessibility
//! grant is logged once at `warn` and then reported by silence — never masked
//! by a fake event.
//!
//! SRS refs: FR-NA-02, FR-NA-03, FR-NA-04, FR-NA-05, FR-NA-06.

use crate::capture::{CaptureEvent, Channel};

// NOTE on `cfg` layout: this module compiles on *every* platform. Only the
// platform-specific FFI lives behind `#[cfg(target_os = ...)]` blocks. The
// policy half of the channel — the allowlist gate in `poll()` and every pure
// helper it calls — is deliberately platform-independent, so FR-NA-03/06
// containment and its tests hold on any host, including CI.

/// Longest accepted composed-text payload, in characters.
///
/// The 1 Hz poll must never hand an unbounded string to the normalizer (which
/// has its own 8192-byte limit, FR-NM-03); truncating here keeps a pathological
/// "select all in a huge document" composed value from bloating the pipeline.
pub(crate) const MAX_TEXT_CHARS: usize = 8192;

/// FR-NA-02 asks for a window title in the event. Keep it short and bounded.
pub(crate) const MAX_TITLE_CHARS: usize = 200;

/// Approximate length of an app name after which a pattern is treated as a
/// typo rather than a wildcard. Two characters is the shortest meaningful
/// name; anything shorter cannot distinguish applications.
const MIN_PATTERN_LEN: usize = 2;

/// The Accessibility-permission warning is emitted at most once per process.
/// A 1 Hz poll that logged every failure would bury the log (and the log is
/// the only honest signal here — FR-NA-02 says do not degrade silently).
#[cfg(target_os = "macos")]
static AX_PERMISSION_WARNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

// ---------------------------------------------------------------------------
// Pure helpers (testable without any OS API)
// ---------------------------------------------------------------------------

/// Normalise a composed value read from a UI element.
///
/// Returns `None` when there is nothing worth reporting: an empty value, a
/// whitespace-only value, or a value consisting solely of zero-width
/// formatting characters (which some editors leave behind after a paste).
/// Otherwise returns the trimmed value, truncated to [`MAX_TEXT_CHARS`] and
/// with NUL removed.
///
/// Pure function of its input — no OS access, safe to call in tests.
pub(crate) fn normalize_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim_matches(|c: char| c.is_whitespace() || is_invisible(c));
    if trimmed.is_empty() {
        return None;
    }
    let cleaned: String = trimmed
        .chars()
        .filter(|c| *c != '\0')
        .take(MAX_TEXT_CHARS)
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

/// Zero-width / BOM-ish characters that carry no observable content.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{2060}' | '\u{feff}'
    )
}

/// Truncate a window title to `max` characters. Pure.
pub(crate) fn truncate_title(title: &str, max: usize) -> String {
    title.chars().take(max).collect()
}

/// Case-insensitive allowlist check (FR-NA-03).
///
/// Supports exact names and `*` wildcard patterns; see the module docs for the
/// exact rules. An empty allowlist always returns `false`, which is what makes
/// the default configuration inert.
pub(crate) fn is_allowlisted(app_name: &str, allowlist: &[String]) -> bool {
    let name = app_name.trim().to_lowercase();
    if name.is_empty() {
        return false;
    }
    allowlist.iter().any(|pattern| {
        let p = pattern.trim().to_lowercase();
        // Reject degenerate patterns so they cannot act as "match everything".
        if p.chars().filter(|c| *c != '*').count() < MIN_PATTERN_LEN {
            return false;
        }
        if p.contains('*') {
            wildcard_match(&p, &name)
        } else {
            p == name
        }
    })
}

/// Match `pattern` against `text`, where `pattern`'s `*` matches any run of
/// characters including the empty one.
///
/// Implementation note: instead of a recursive or backtracking matcher, the
/// pattern is split on `*` and the fragments are consumed in order, each found
/// at or after the current cursor. For this pattern language that is exact and
/// linear — fragments cannot overlap and order is fixed, so a greedy
/// left-to-right scan finds a match iff one exists.
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let anchored_start = !pattern.starts_with('*');
    let anchored_end = !pattern.ends_with('*');
    let fragments: Vec<&str> = pattern.split('*').filter(|f| !f.is_empty()).collect();

    if fragments.is_empty() {
        return false;
    }

    let mut cursor = 0usize;
    for (i, frag) in fragments.iter().enumerate() {
        if i == 0 && anchored_start {
            if !text.starts_with(frag) {
                return false;
            }
            cursor = frag.len();
            continue;
        }
        match text[cursor..].find(frag) {
            Some(pos) => cursor += pos + frag.len(),
            None => return false,
        }
    }

    if anchored_end {
        // The final fragment must land exactly at the end of the text.
        return text.ends_with(fragments[fragments.len() - 1]);
    }
    true
}

// ---------------------------------------------------------------------------
// The channel
// ---------------------------------------------------------------------------

/// Native application channel: allowlist-only, off by default, never captures
/// keystrokes.
pub struct NativeAppChannel {
    /// User-visible allowlist of application names (FR-NA-03).
    allowlist: Vec<String>,
    /// Explicit per-channel enable (FR-NA-06). `false` until `start()`.
    enabled: bool,
    /// Previous composed value, so a steady field is emitted once rather than
    /// once per tick. This is *not* incremental observation: two values are
    /// compared, no intermediate state is ever read.
    last_text: Option<String>,
    /// macOS: reused AppKit bridge for the frontmost-application question.
    #[cfg(target_os = "macos")]
    foreground: crate::capture::backend_macos::MacPasteboard,
}

impl NativeAppChannel {
    /// Construct a stopped, allowlist-restricted channel.
    ///
    /// An empty `allowlist` produces a channel that can never emit: this is the
    /// FR-NA-06 default, and the check is made before any FFI.
    pub fn new(allowlist: Vec<String>) -> Self {
        Self {
            allowlist,
            enabled: false,
            last_text: None,
            #[cfg(target_os = "macos")]
            foreground: crate::capture::backend_macos::MacPasteboard::new(),
        }
    }

    /// True when the channel could not be doing anything even if started: the
    /// FR-NA-06 default state. Useful for the UI to render "no applications
    /// selected" without reaching into private state.
    pub fn is_inert(&self) -> bool {
        self.allowlist.is_empty()
    }

    /// Number of allowlisted applications (not patterns).
    pub fn allowlist_len(&self) -> usize {
        self.allowlist.len()
    }

    fn emit(
        &mut self,
        app: String,
        app_id: String,
        title: String,
        text: String,
    ) -> Vec<CaptureEvent> {
        if self.last_text.as_deref() == Some(text.as_str()) {
            return Vec::new();
        }
        self.last_text = Some(text.clone());
        vec![CaptureEvent {
            text,
            source: "native".into(),
            source_app: app,
            source_app_id: app_id,
            window_title: truncate_title(&title, MAX_TITLE_CHARS),
            // We are reading the compose field itself, not inferring a paste,
            // so this channel is the only one allowed to claim "high"
            // (compare FR-CB-08, where the clipboard never may).
            attribution: "high".into(),
            host_only: false,
            meta: vec![("channel".into(), "ax".into())],
        }]
    }
}

impl Channel for NativeAppChannel {
    fn name(&self) -> &'static str {
        "native"
    }

    fn start(&mut self) {
        self.enabled = true;
    }

    fn stop(&mut self) {
        self.enabled = false;
        // Forget the last value so a restart re-reads the field rather than
        // silently suppressing it.
        self.last_text = None;
    }

    fn suggested_interval_ms(&self) -> u64 {
        1000
    }

    fn poll(&mut self) -> Vec<CaptureEvent> {
        // --- FR-NA-03 / FR-NA-06 gate, deliberately before any FFI ----------
        // Empty allowlist => observation is off. Return before touching an OS
        // API, so a disabled channel is not even a permission probe.
        if self.allowlist.is_empty() {
            return Vec::new();
        }
        if !self.enabled {
            return Vec::new();
        }

        // From here on the allowlist is non-empty and the channel is started,
        // so we may ask the platform which application is frontmost.
        let Some((name, app_id, title)) = self.frontmost() else {
            return Vec::new();
        };

        // Match by application *name*: this is the whole reason the macOS path
        // can use the system-wide focused element and never needs a PID.
        if !is_allowlisted(&name, &self.allowlist) {
            return Vec::new();
        }

        // Read the focused editable element's current value — one discrete
        // read, never a keystroke stream (FR-NA-05).
        let Some(raw) = self.read_focused_value() else {
            return Vec::new();
        };
        // Reject empty/whitespace-only values here rather than emitting noise.
        let Some(text) = normalize_value(&raw) else {
            return Vec::new();
        };

        self.emit(name, app_id, title, text)
    }
}

// ---------------------------------------------------------------------------
// macOS — Accessibility (AX) API via ApplicationServices
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_void};

    /// Opaque CoreFoundation object reference.
    pub type CFTypeRef = *const c_void;
    /// Opaque CoreFoundation string reference.
    pub type CFStringRef = *const c_void;
    /// Opaque Accessibility element reference.
    pub type AXUIElementRef = *const c_void;

    /// `CFStringCreateWithCString` rejects a buffer that would not fit; 4 bytes
    /// per character cannot overflow `isize` for any real attribute name.
    const CFSTRING_ENCODING_UTF8: u32 = 0x0800_0100;

    /// `kAXErrorSuccess`
    #[allow(dead_code)]
    const AX_SUCCESS: c_int = 0;
    /// `kAXErrorAPIDisabled` — the Accessibility permission is not granted.
    #[allow(dead_code)]
    const AX_ERROR_API_DISABLED: c_int = -25211;

    #[link(name = "ApplicationServices", kind = "framework")]
    extern "C" {
        fn AXUIElementCreateSystemWide() -> AXUIElementRef;
        fn AXUIElementCopyAttributeValue(
            element: AXUIElementRef,
            attribute: CFStringRef,
            value: *mut CFTypeRef,
        ) -> c_int;
        /// Declared for completeness / future PID-scoped lookups.
        /// NOT USED by the current flow: the channel matches on application
        /// name, so no PID lookup — and therefore no window enumeration — is
        /// needed.
        #[allow(dead_code)]
        fn AXUIElementCreateApplication(pid: i32) -> AXUIElementRef;
        /// `Boolean` in C99 is `u8` (stdbool.h); Rust's `bool` is ABI-compatible.
        fn AXIsProcessTrusted() -> bool;

        // NOTE on attribute names: the modern SDK does not export
        // `kAXFocusedUIElementAttribute` or `"AXValue"` as linked symbols
        // (verified: the linker rejects `_kAXFocusedUIElementAttribute`), so
        // both names are built from string literals with
        // `CFStringCreateWithCString` below and released like any other +1
        // reference. This is the documented CFString-constant convention.
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFRelease(cf: CFTypeRef);
        fn CFStringCreateWithCString(
            allocator: *const c_void,
            c_str: *const c_char,
            encoding: u32,
        ) -> CFStringRef;
        fn CFStringGetCString(
            the_string: CFStringRef,
            buffer: *mut c_char,
            buffer_size: isize,
            encoding: u32,
        ) -> bool;
        fn CFStringGetLength(the_string: CFStringRef) -> isize;
        fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
        fn CFGetTypeID(cf: CFTypeRef) -> usize;
        fn CFStringGetTypeID() -> usize;
    }

    /// Owns a +1 CoreFoundation reference and releases it on drop.
    ///
    /// Ownership reasoning: only "Create" and "Copy" functions transfer a +1
    /// reference to the caller, and they are the only things ever placed in a
    /// guard. "Get" functions return a borrowed reference that must NOT be
    /// released, so their results are never wrapped. Without this guard a 1 Hz
    /// poll would leak one CF object per tick, forever.
    struct CfOwned(CFTypeRef);

    impl CfOwned {
        /// # Safety
        /// `ptr` must be a +1 reference returned by a Create/Copy function, or
        /// null (in which case the guard is inert).
        unsafe fn new(ptr: CFTypeRef) -> Self {
            Self(ptr)
        }

        fn as_ref(&self) -> CFTypeRef {
            self.0
        }
    }

    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the pointer came from a Create/Copy call and has not
                // been released: `CfOwned` is neither `Copy` nor `Clone`, and
                // every accessor above only borrows it.
                unsafe { CFRelease(self.0) };
            }
        }
    }

    /// Build a `CFString` from a Rust string. Caller owns the result.
    unsafe fn cfstring(s: &str) -> Option<CfOwned> {
        let c = CString::new(s).ok()?;
        let ptr = CFStringCreateWithCString(std::ptr::null(), c.as_ptr(), CFSTRING_ENCODING_UTF8);
        if ptr.is_null() {
            None
        } else {
            Some(CfOwned::new(ptr))
        }
    }

    /// Copy a `CFString` into a Rust `String`.
    ///
    /// # Safety
    /// `s` must be a valid `CFStringRef` for the duration of the call, or null.
    unsafe fn cfstring_to_string(s: CFStringRef) -> Option<String> {
        if s.is_null() {
            return None;
        }
        let len = CFStringGetLength(s);
        if len <= 0 {
            return None;
        }
        let max = CFStringGetMaximumSizeForEncoding(len, CFSTRING_ENCODING_UTF8);
        if max <= 0 {
            return None;
        }
        // One extra byte for the NUL that CFStringGetCString writes.
        let mut buf = vec![0u8; max as usize + 1];
        let ok = CFStringGetCString(
            s,
            buf.as_mut_ptr() as *mut c_char,
            buf.len() as isize,
            CFSTRING_ENCODING_UTF8,
        );
        if !ok {
            return None;
        }
        // SAFETY: `ok` means CFStringGetCString wrote a NUL-terminated UTF-8
        // string into `buf`.
        let cstr = std::ffi::CStr::from_ptr(buf.as_ptr() as *const c_char);
        Some(cstr.to_string_lossy().into_owned())
    }

    /// True when the process holds the Accessibility permission.
    pub fn ax_is_trusted() -> bool {
        // SAFETY: no arguments, no pointer lifetime concerns.
        unsafe { AXIsProcessTrusted() }
    }

    /// Read the focused element's `AXValue` as a string.
    ///
    /// Flow (FR-NA-02):
    /// 1. `AXUIElementCreateSystemWide()` then `AXFocusedUIElement` — this
    ///    deliberately avoids needing a PID, so the channel never has to
    ///    enumerate or attach to another process's windows.
    /// 2. Read `AXValue`. `AXValue` is a `CFString` for text fields/areas and
    ///    several other types (numbers, ranges, `AXValueRef` geometry) for
    ///    other controls; anything that is not a `CFString` yields `None`
    ///    rather than a coercion we would have to guess at.
    ///
    /// Ownership: the system-wide element, the focused element and the value
    /// returned by the second call are borrowed (`Get` rule) and are never
    /// released. The two attribute-name `CFString`s we create *are* +1 and are
    /// released by their guards.
    ///
    /// Returns `None` on any error, including `kAXErrorAPIDisabled`.
    pub fn read_focused_value() -> Option<String> {
        // SAFETY: all pointers are either borrowed Get-rule references or +1
        // references held by a guard for as long as they are used.
        unsafe {
            let system_wide = AXUIElementCreateSystemWide();
            if system_wide.is_null() {
                return None;
            }

            // The attribute-name constants are not exported symbols, so build
            // them. Owned: released when this guard drops at end of function.
            let focused_attr = cfstring("AXFocusedUIElement")?;

            let mut focused: CFTypeRef = std::ptr::null();
            let err = AXUIElementCopyAttributeValue(
                system_wide,
                focused_attr.as_ref(),
                &mut focused as *mut CFTypeRef,
            );
            if err != AX_SUCCESS || focused.is_null() {
                // Most commonly kAXErrorAPIDisabled: the caller has already
                // checked AXIsProcessTrusted, but the grant can be revoked
                // while the agent runs. Fail closed.
                return None;
            }
            // Focused element arrives under the Copy rule: +1, owned.
            let focused = CfOwned::new(focused);

            let value_name = cfstring("AXValue")?;
            let mut value: CFTypeRef = std::ptr::null();
            let err = AXUIElementCopyAttributeValue(
                focused.as_ref(),
                value_name.as_ref(),
                &mut value as *mut CFTypeRef,
            );
            if err != AX_SUCCESS || value.is_null() {
                // kAXErrorNoValue means the control is not a text control, and
                // kAXErrorIllegalArgument means this attribute is unsupported.
                return None;
            }
            let value = CfOwned::new(value);

            // Only accept a CFString. A CFNumber, CFBoolean, CFArray or
            // AXValueRef here means "this element's value is not text", so
            // there is nothing for the channel to read.
            if CFGetTypeID(value.as_ref()) != CFStringGetTypeID() {
                return None;
            }
            cfstring_to_string(value.as_ref())
        }
    }
}

#[cfg(target_os = "macos")]
impl NativeAppChannel {
    /// Frontmost application, via the AppKit bridge that already exists in this
    /// crate (reused rather than reimplemented).
    ///
    /// The tuple is `(app name, bundle id, window title)`. `MacPasteboard`
    /// cannot read a window title through `NSWorkspace`, so the title is empty;
    /// the event's `window_title` is then empty rather than invented.
    fn frontmost(&mut self) -> Option<(String, String, String)> {
        // The permission check comes first so that an untrusted process is
        // reported once, at warn, and never appears to "work" by silence
        // (FR-NA-02: no silent degradation).
        if !imp::ax_is_trusted() {
            if !AX_PERMISSION_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                crate::log_warn!(
                    "capture.native",
                    "Accessibility permission not granted; native application capture is inactive. \
                     Grant it in System Settings > Privacy & Security > Accessibility."
                );
            }
            return None;
        }
        // Re-arm the warning if the grant is later present, so a future
        // revocation is reported again instead of being swallowed.
        AX_PERMISSION_WARNED.store(false, std::sync::atomic::Ordering::Relaxed);

        let (name, app_id, title) =
            <crate::capture::backend_macos::MacPasteboard as crate::capture::ClipBackend>::foreground(
                &mut self.foreground,
            );
        if name.trim().is_empty() {
            return None;
        }
        Some((name, app_id, title))
    }

    fn read_focused_value(&mut self) -> Option<String> {
        imp::read_focused_value()
    }
}

// ---------------------------------------------------------------------------
// Windows — allowlist + foreground identity implemented; UI Automation text
// read deliberately left as a documented gap.
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
mod imp_win {
    use std::os::raw::{c_int, c_void};

    pub type HWND = *mut c_void;
    pub type Handle = *mut c_void;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    #[link(name = "user32")]
    extern "system" {
        fn GetForegroundWindow() -> HWND;
        fn GetWindowTextLengthW(hwnd: HWND) -> c_int;
        fn GetWindowTextW(hwnd: HWND, buf: *mut u16, max: c_int) -> c_int;
        fn GetWindowThreadProcessId(hwnd: HWND, pid: *mut u32) -> u32;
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

    /// Foreground window identity: `(exe name, full exe path, window title)`.
    ///
    /// Mirrors the established pattern in `backend_windows.rs`. Returns empty
    /// strings (never panics) when anything is unavailable — for example a
    /// higher-integrity process refuses `OpenProcess`; the next poll retries.
    pub unsafe fn foreground_info() -> (String, String, String) {
        let hwnd = GetForegroundWindow();
        if hwnd.is_null() {
            return (String::new(), String::new(), String::new());
        }

        let len = GetWindowTextLengthW(hwnd).max(0) as usize;
        let mut buf = vec![0u16; len + 1];
        GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as c_int);
        let title = String::from_utf16_lossy(&buf[..len]);

        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 {
            return (String::new(), String::new(), title);
        }

        let mut full_path = String::new();
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if !handle.is_null() {
            let mut size: u32 = 1024;
            let mut path = vec![0u16; 1024];
            if QueryFullProcessImageNameW(handle, 0, path.as_mut_ptr(), &mut size) != 0 {
                full_path = String::from_utf16_lossy(&path[..size as usize]);
            }
            CloseHandle(handle);
        }

        // `source_app` must be the human-readable application name for the
        // allowlist to be meaningful. The file stem is the best honest
        // approximation available without loading version resources
        // ("OUTLOOK.EXE" -> "OUTLOOK"), with the full path carried separately
        // as `source_app_id`.
        let exe = full_path.rsplit(['\\', '/']).next().unwrap_or_default();
        let app_name = exe
            .rsplit_once('.')
            .map(|(stem, _)| stem)
            .unwrap_or(exe)
            .to_string();
        (app_name, full_path, title)
    }

    // -----------------------------------------------------------------------
    // DELIBERATE GAP: the focused element's text is not read on Windows.
    //
    // What is missing, concretely, to implement FR-NA-02 on Windows:
    //
    //   CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)
    //   CoCreateInstance(&CLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER,
    //                    &IID_IUIAutomation, &p_automation)
    //   p_automation->GetFocusedElement(&p_element)
    //   p_element->GetCurrentPatternAs(UIA_ValuePatternId,
    //                                  &IID_IUIAutomationValuePattern,
    //                                  &p_pattern)
    //   p_pattern->get_CurrentValue(&bstr)
    //   SysFreeString(bstr); release every interface; CoUninitialize()
    //
    // Why it is not implemented here: doing this by hand in Rust means
    // declaring the COM vtables — `IUIAutomation` (44 methods),
    // `IUIAutomationElement` (87), `IUIAutomationValuePattern` (7) — in exact
    // declaration order, every vtable slot a raw `extern "system"` fn pointer
    // at the right index. A single off-by-one slot does not fail to compile; it
    // calls an unrelated method with a mismatched argument list, which is
    // undefined behaviour in the WARDEN process. That cannot be validated on
    // this machine (no Windows host, no COM runtime), and shipping unverified
    // vtable offsets in a privacy-sensitive capture channel is worse than a
    // documented gap.
    //
    // The correct fix (still not implementable or testable here) is the `windows`
    // crate, whose generated bindings make the same calls type-safe:
    //     windows = { version = "0.5x", features = ["Win32_UI_Accessibility",
    //                 "Win32_System_Com"] }
    // but Cargo.toml may not be modified by this change.
    //
    // Until then this function returns `None`: Windows native capture emits the
    // foreground identity and allowlist decision correctly and then declines to
    // report text. It never fabricates a value.
    // -----------------------------------------------------------------------
    /// Not implemented — see the block comment above for exactly what is
    /// missing and why.
    pub fn read_focused_value() -> Option<String> {
        None
    }
}

#[cfg(target_os = "windows")]
impl NativeAppChannel {
    fn frontmost(&mut self) -> Option<(String, String, String)> {
        // SAFETY: `foreground_info` uses only null-checked Win32 handles and
        // bounded buffers; it is safe against any foreground window, including
        // a window owned by a higher-integrity process.
        let (name, app_id, title) = unsafe { imp_win::foreground_info() };
        if name.trim().is_empty() {
            return None;
        }
        Some((name, app_id, title))
    }

    fn read_focused_value(&mut self) -> Option<String> {
        // Documented gap: see `imp_win::read_focused_value`.
        imp_win::read_focused_value()
    }
}

// ---------------------------------------------------------------------------
// Every other platform: the channel exists, is allowlist-gated, and emits
// nothing. `allowlist_check_probe` keeps the gate honest and testable.
// ---------------------------------------------------------------------------

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
impl NativeAppChannel {
    fn frontmost(&mut self) -> Option<(String, String, String)> {
        None
    }

    fn read_focused_value(&mut self) -> Option<String> {
        None
    }
}

// ---------------------------------------------------------------------------
// FR-NA-01 (Outlook Object Model) — described, not implemented.
// ---------------------------------------------------------------------------
//
// SRS FR-NA-01 is `Should`, not `Must`, and is not satisfied by anything in
// this file. The correct mechanism, for a future module that can carry COM on
// Windows:
//
//   1. `CoCreateInstance(CLSID_Outlook.Application)` via the Outlook Object
//      Model, or attach to a running instance with
//      `GetActiveObject(CLSID_Outlook_Application)`.
//   2. Subscribe to `Application.ItemSend`. It fires *before* the item leaves
//      the outbox, which is exactly what FR-NA-01 asks for, and it is the only
//      supported way to see outbound mail before transmission.
//   3. In the handler, read the outgoing `MailItem`'s `HTMLBody` and `Body`,
//      extract URLs from both (FR-NM-01..), and either inspect or cancel the
//      send (`Cancel = true`) per policy.
//   4. Handle the classic COM add-in failure mode explicitly: Outlook's "Object
//      Model Guard" may block property access, and an antivirus add-in that
//      holds the same event sink can suppress ours. Neither is detectable from
//      outside, so the handler must time out and fail closed.
//
// Why the ClipboardChannel is the honest fallback today: FR-NA-04. Slack,
// Teams, WhatsApp Desktop, Discord and Signal publish no API for reading
// outbound messages, and Outlook's ItemSend is Outlook-only. Nothing in this
// module should be read as promising coverage for those applications.

// ---------------------------------------------------------------------------
// Tests — all pure; none requires Accessibility permission, a TTY, or a window.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    // -- is_allowlisted ----------------------------------------------------

    #[test]
    fn exact_match_is_allowlisted() {
        assert!(is_allowlisted(
            "Microsoft Outlook",
            &v(&["Microsoft Outlook"])
        ));
    }

    #[test]
    fn match_is_case_insensitive() {
        assert!(is_allowlisted(
            "microsoft OUTLOOK",
            &v(&["Microsoft Outlook"])
        ));
        assert!(is_allowlisted(
            "Microsoft Outlook",
            &v(&["MICROSOFT OUTLOOK"])
        ));
        assert!(is_allowlisted("  Mail  ", &v(&["mail"])));
    }

    #[test]
    fn non_match_is_rejected() {
        assert!(!is_allowlisted(
            "Safari",
            &v(&["Microsoft Outlook", "Mail"])
        ));
        assert!(!is_allowlisted("", &v(&["Mail"])));
        assert!(!is_allowlisted("Mailbox", &v(&["Mail"])));
    }

    #[test]
    fn empty_allowlist_allows_nothing() {
        assert!(!is_allowlisted("Microsoft Outlook", &[]));
        assert!(!is_allowlisted("anything", &Vec::new()));
    }

    #[test]
    fn wildcard_suffix_and_infix() {
        assert!(is_allowlisted("Microsoft Outlook", &v(&["*Outlook*"])));
        assert!(is_allowlisted("Outlook", &v(&["*outlook*"])));
        assert!(is_allowlisted("Outlook Express", &v(&["outlook*"])));
        assert!(is_allowlisted("Microsoft Teams", &v(&["Microsoft *"])));
        assert!(!is_allowlisted("Apple Mail", &v(&["*Outlook*"])));
    }

    #[test]
    fn wildcard_does_not_match_across_missing_fragments() {
        assert!(!is_allowlisted("Out", &v(&["*Outlook*"])));
        assert!(!is_allowlisted("Micro Outlook", &v(&["Microsoft*Outlook"])));
        assert!(!is_allowlisted("Microsoft", &v(&["*Outlook"])));
    }

    #[test]
    fn anchored_wildcard_requires_prefix_and_suffix() {
        assert!(is_allowlisted("Mail (Work)", &v(&["Mail*"])));
        assert!(is_allowlisted("Re: Mail", &v(&["*Mail"])));
        assert!(!is_allowlisted("Voicemail", &v(&["Mail*"])));
        assert!(!is_allowlisted("Mailbox", &v(&["*Mail"])));
    }

    #[test]
    fn degenerate_patterns_never_match() {
        // A bare wildcard is a typo, not "observe everything" (FR-NA-03).
        assert!(!is_allowlisted("Anything", &v(&["*"])));
        assert!(!is_allowlisted("Anything", &v(&["**"])));
        assert!(!is_allowlisted("a", &v(&["a"])));
        assert!(!is_allowlisted("Anything", &v(&["  ", ""])));
    }

    // -- normalize_value ---------------------------------------------------

    #[test]
    fn normalize_trims_and_keeps_content() {
        assert_eq!(
            normalize_value("  https://a.com  ").as_deref(),
            Some("https://a.com")
        );
        assert_eq!(
            normalize_value("multi\nline").as_deref(),
            Some("multi\nline")
        );
    }

    #[test]
    fn normalize_rejects_empty_and_whitespace_only() {
        assert_eq!(normalize_value(""), None);
        assert_eq!(normalize_value("   "), None);
        assert_eq!(normalize_value("\n\t\r "), None);
        assert_eq!(normalize_value("\u{200b}\u{feff}"), None);
    }

    #[test]
    fn normalize_truncates_and_drops_nul() {
        let long = "x".repeat(MAX_TEXT_CHARS + 500);
        let out = normalize_value(&long).unwrap();
        assert_eq!(out.chars().count(), MAX_TEXT_CHARS);

        let with_nul = normalize_value("a\0b").unwrap();
        assert!(!with_nul.contains('\0'));
        assert_eq!(with_nul, "ab");
    }

    #[test]
    fn title_truncation_is_char_safe() {
        let long = "é".repeat(500);
        let out = truncate_title(&long, MAX_TITLE_CHARS);
        assert_eq!(out.chars().count(), MAX_TITLE_CHARS);
        assert_eq!(truncate_title("short", MAX_TITLE_CHARS), "short");
    }

    // -- channel gating ----------------------------------------------------

    #[test]
    fn disabled_channel_emits_nothing() {
        let mut ch = NativeAppChannel::new(v(&["Microsoft Outlook"]));
        assert!(
            !ch.is_inert(),
            "one allowlisted app means the channel is not inert"
        );
        assert!(ch.poll().is_empty(), "stopped channel must not emit");
    }

    #[test]
    fn start_then_stop_gates_poll() {
        let mut ch = NativeAppChannel::new(v(&["Microsoft Outlook"]));
        ch.start();
        // Started, but on a test host no allowlisted app is frontmost, so the
        // only contract we can assert without permission is "no panic".
        let _ = ch.poll();
        ch.stop();
        assert!(ch.poll().is_empty(), "stopped channel must not emit");
        assert_eq!(ch.name(), "native");
        assert_eq!(ch.suggested_interval_ms(), 1000);
    }

    #[test]
    fn empty_allowlist_poll_returns_nothing_without_ffi() {
        // This is the FR-NA-03/06 guarantee: the gate is evaluated before any
        // OS call, so this test passes in CI with no Accessibility grant, no
        // foreground window and no TTY. If the gate were ever moved below the
        // platform call, this test would become flaky or fail outright on a
        // headless runner instead of silently passing.
        let mut ch = NativeAppChannel::new(Vec::new());
        assert!(ch.is_inert());
        assert_eq!(ch.allowlist_len(), 0);
        assert!(ch.poll().is_empty());
        ch.start();
        assert!(
            ch.poll().is_empty(),
            "empty allowlist must stay inert even when started"
        );
        ch.stop();
        assert!(ch.poll().is_empty());
    }

    #[test]
    fn poll_never_panics_on_an_allowlisted_channel() {
        // Even with a granted permission and a real frontmost app this must
        // return cleanly; without permission it must return empty.
        let mut ch = NativeAppChannel::new(v(&["*"]));
        ch.start();
        // "*" is degenerate and matches nothing, so this is inert by design.
        assert!(ch.poll().is_empty());
        let mut ch2 = NativeAppChannel::new(v(&["Safari", "Mail", "Microsoft Outlook"]));
        ch2.start();
        let _ = ch2.poll();
    }

    #[test]
    fn dedup_repeats_only_when_value_changes() {
        let mut ch = NativeAppChannel::new(v(&["Mail"]));
        ch.start();
        // Drive `emit` directly: this asserts the change-detection contract
        // without depending on what happens to be on screen.
        let a = ch.emit(
            "Mail".into(),
            "com.apple.mail".into(),
            "Draft".into(),
            "https://a.com".into(),
        );
        assert_eq!(a.len(), 1);
        let b = ch.emit(
            "Mail".into(),
            "com.apple.mail".into(),
            "Draft".into(),
            "https://a.com".into(),
        );
        assert!(
            b.is_empty(),
            "unchanged composed value must not be re-emitted"
        );
        let c = ch.emit(
            "Mail".into(),
            "com.apple.mail".into(),
            "Draft".into(),
            "https://b.com".into(),
        );
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn emitted_event_fields_match_the_contract() {
        let mut ch = NativeAppChannel::new(v(&["Mail"]));
        ch.start();
        let title = "T".repeat(500);
        let ev = ch.emit(
            "Mail".into(),
            "com.apple.mail".into(),
            title,
            "https://a.com".into(),
        );
        let e = &ev[0];
        assert_eq!(e.text, "https://a.com");
        assert_eq!(e.source, "native");
        assert_eq!(e.source_app, "Mail");
        assert_eq!(e.source_app_id, "com.apple.mail");
        assert_eq!(e.window_title.chars().count(), MAX_TITLE_CHARS);
        assert_eq!(e.attribution, "high");
        assert!(!e.host_only);
        assert_eq!(e.meta, vec![("channel".to_string(), "ax".to_string())]);
    }
}
