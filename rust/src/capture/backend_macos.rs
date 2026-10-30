//! macOS pasteboard backend via direct Objective-C runtime FFI.
//!
//! Why not shell out to `pbpaste`: it costs ~37 ms per invocation because dyld
//! reloads AppKit every time. At a 400 ms poll that is ~7 % of a core and it
//! blocks the caller. Calling `NSPasteboard` in-process reduces a poll to
//! ~10 µs, because `changeCount` is a cheap integer and we only read the
//! string when it changes.
//!
//! Why Rust is safer here than the Python `ctypes` equivalent: `objc_msgSend`
//! is variadic, so every call site transmutes it to a concrete signature. In
//! Rust that signature is declared and type-checked; in Python a wrong
//! `argtypes` raises an Objective-C exception that `ctypes` cannot catch and
//! aborts the process. The compiler eliminates that failure class.
//!
//! SRS refs: FR-CB-02, FR-CB-03, FR-CB-05, NFR-P-12, PC-02, PC-03.

#![cfg(target_os = "macos")]

use super::ClipBackend;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_long, c_void};
use std::sync::{Mutex, OnceLock};

type Id = *mut c_void;
type Sel = *mut c_void;

#[link(name = "AppKit", kind = "framework")]
extern "C" {}

extern "C" {
    fn objc_getClass(name: *const c_char) -> Id;
    fn sel_registerName(name: *const c_char) -> Sel;
    /// Variadic in C; always transmuted to a concrete signature before use.
    fn objc_msgSend();
}

#[inline]
fn sel(name: &'static [u8]) -> Sel {
    unsafe { sel_registerName(name.as_ptr() as *const c_char) }
}

#[inline]
fn class(name: &'static [u8]) -> Id {
    unsafe { objc_getClass(name.as_ptr() as *const c_char) }
}

/// Transmute `objc_msgSend` to a concrete signature.
///
/// `$(, $arg:ty)*` (rather than `, $($arg:ty),*`) so zero-argument selectors
/// like `changeCount` match too. The result is typed `unsafe extern "C" fn`
/// deliberately: every call site must acknowledge the FFI boundary.
macro_rules! msg {
    ($ret:ty $(, $arg:ty)*) => {{
        type F = unsafe extern "C" fn(Id, Sel $(, $arg)*) -> $ret;
        let f: F = unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        f
    }};
}

/// Cached class handles and the `NSPasteboardTypeString` constant.
///
/// The type string is built once and reused: creating an `NSString` on every
/// read would leak one object per clipboard change.
struct Bridge {
    pasteboard_class: Id,
    workspace_class: Id,
    pasteboard_type: Id,
    sel_general_pasteboard: Sel,
    sel_change_count: Sel,
    sel_string_for_type: Sel,
    sel_shared_workspace: Sel,
    sel_frontmost_application: Sel,
    sel_localized_name: Sel,
    sel_bundle_identifier: Sel,
    sel_utf8_string: Sel,
}

impl Bridge {
    fn new() -> Option<Self> {
        let pasteboard_class = class(b"NSPasteboard\0");
        let workspace_class = class(b"NSWorkspace\0");
        let nsstring_class = class(b"NSString\0");
        if pasteboard_class.is_null() || nsstring_class.is_null() {
            return None;
        }

        // + [NSString stringWithUTF8String:] is autoreleased; fine for a
        // constant that lives as long as the process.
        let cstr = CString::new("public.utf8-plain-text").ok()?;
        let make: unsafe extern "C" fn(Id, Sel, *const c_char) -> Id = msg!(Id, *const c_char);
        let pasteboard_type = unsafe {
            make(
                nsstring_class,
                sel(b"stringWithUTF8String:\0"),
                cstr.as_ptr(),
            )
        };

        Some(Self {
            pasteboard_class,
            workspace_class,
            pasteboard_type,
            sel_general_pasteboard: sel(b"generalPasteboard\0"),
            sel_change_count: sel(b"changeCount\0"),
            sel_string_for_type: sel(b"stringForType:\0"),
            sel_shared_workspace: sel(b"sharedWorkspace\0"),
            sel_frontmost_application: sel(b"frontmostApplication\0"),
            sel_localized_name: sel(b"localizedName\0"),
            sel_bundle_identifier: sel(b"bundleIdentifier\0"),
            sel_utf8_string: sel(b"UTF8String\0"),
        })
    }

    fn pasteboard(&self) -> Id {
        let f: unsafe extern "C" fn(Id, Sel) -> Id = msg!(Id);
        unsafe { f(self.pasteboard_class, self.sel_general_pasteboard) }
    }

    fn change_count(&self) -> i64 {
        let f: unsafe extern "C" fn(Id, Sel) -> c_long = msg!(c_long);
        unsafe { f(self.pasteboard(), self.sel_change_count) as i64 }
    }

    fn string(&self) -> String {
        let f: unsafe extern "C" fn(Id, Sel, Id) -> Id = msg!(Id, Id);
        let ns = unsafe {
            f(
                self.pasteboard(),
                self.sel_string_for_type,
                self.pasteboard_type,
            )
        };
        if ns.is_null() {
            return String::new();
        }
        let g: unsafe extern "C" fn(Id, Sel) -> *const c_char = msg!(*const c_char);
        let ptr = unsafe { g(ns, self.sel_utf8_string) };
        if ptr.is_null() {
            return String::new();
        }
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }

    fn nsstring_to_rust(&self, ns: Id) -> String {
        if ns.is_null() {
            return String::new();
        }
        let f: unsafe extern "C" fn(Id, Sel) -> *const c_char = msg!(*const c_char);
        let ptr = unsafe { f(ns, self.sel_utf8_string) };
        if ptr.is_null() {
            return String::new();
        }
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }

    fn frontmost(&self) -> (String, String) {
        if self.workspace_class.is_null() {
            return (String::new(), String::new());
        }
        let f: unsafe extern "C" fn(Id, Sel) -> Id = msg!(Id);
        let workspace = unsafe { f(self.workspace_class, self.sel_shared_workspace) };
        if workspace.is_null() {
            return (String::new(), String::new());
        }
        let app = unsafe { f(workspace, self.sel_frontmost_application) };
        if app.is_null() {
            return (String::new(), String::new());
        }
        let name = self.nsstring_to_rust(unsafe { f(app, self.sel_localized_name) });
        let bundle = if self.sel_bundle_identifier.is_null() {
            String::new()
        } else {
            self.nsstring_to_rust(unsafe { f(app, self.sel_bundle_identifier) })
        };
        (name, bundle)
    }
}

// SAFETY: every cached field is a pointer to a process-global Objective-C
// object (a class object, a selector, or one constant NSString) that lives for
// the lifetime of the process. We never mutate through them, and all access is
// serialised by the `Mutex` in `with_bridge`. The agent only polls from its
// single main loop.
unsafe impl Send for Bridge {}

static BRIDGE: OnceLock<Mutex<Option<Bridge>>> = OnceLock::new();

/// Serialised access to the Objective-C bridge.
///
/// Returns `None` when AppKit's classes could not be reached, so callers
/// degrade instead of panicking.
fn with_bridge<R>(f: impl FnOnce(&Bridge) -> R) -> Option<R> {
    let cell = BRIDGE.get_or_init(|| Mutex::new(Bridge::new()));
    let guard = cell.lock().ok()?;
    guard.as_ref().map(f)
}

pub struct MacPasteboard;

impl MacPasteboard {
    pub fn new() -> Self {
        Self
    }

    pub fn available() -> bool {
        with_bridge(|_| ()).is_some()
    }
}

impl Default for MacPasteboard {
    fn default() -> Self {
        Self::new()
    }
}

impl ClipBackend for MacPasteboard {
    fn name(&self) -> &'static str {
        "macos-nspasteboard"
    }

    fn token(&mut self) -> i64 {
        with_bridge(|b| b.change_count()).unwrap_or(0)
    }

    fn read(&mut self, limit: usize) -> String {
        with_bridge(|b| {
            let text = b.string();
            if text.chars().count() > limit {
                text.chars().take(limit).collect()
            } else {
                text
            }
        })
        .unwrap_or_default()
    }

    fn foreground(&mut self) -> (String, String, String) {
        with_bridge(|b| {
            let (name, bundle) = b.frontmost();
            (name, bundle, String::new())
        })
        .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_initialises() {
        assert!(MacPasteboard::available(), "AppKit classes not reachable");
    }

    #[test]
    fn change_count_is_stable_between_calls() {
        let mut b = MacPasteboard::new();
        assert_eq!(b.token(), b.token());
    }

    #[test]
    fn poll_is_microseconds_not_milliseconds() {
        // Guards the whole reason this module exists: if someone reintroduces a
        // subprocess-based read, this fails loudly.
        let mut b = MacPasteboard::new();
        let start = std::time::Instant::now();
        for _ in 0..1000 {
            b.token();
        }
        let per_poll = start.elapsed().as_micros() as f64 / 1000.0;
        assert!(
            per_poll < 200.0,
            "clipboard poll too slow: {per_poll:.1} µs"
        );
    }

    #[test]
    fn read_never_panics() {
        let mut b = MacPasteboard::new();
        let _ = b.read(1024);
        let _ = b.foreground();
    }
}
