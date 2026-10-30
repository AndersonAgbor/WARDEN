//! Windows clipboard backend via direct Win32 FFI.
//!
//! `GetClipboardSequenceNumber` is the cheap poll target — it needs no lock, so
//! a poll costs nanoseconds and the clipboard is only opened when the sequence
//! actually changes.
//!
//! Windows has no global *paste* event (SRS PC-01), so destination attribution
//! is best-effort and reported with a confidence value rather than as fact.
//!
//! SRS refs: FR-CB-01, FR-CB-05, FR-CB-07, FR-CB-11, PC-01.

#![cfg(target_os = "windows")]

use super::ClipBackend;
use std::os::raw::{c_int, c_uint, c_void};

type HWND = *mut c_void;
type Handle = *mut c_void;

const CF_UNICODETEXT: c_uint = 13;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

#[link(name = "user32")]
extern "system" {
    fn GetClipboardSequenceNumber() -> u32;
    fn OpenClipboard(hwnd: HWND) -> c_int;
    fn CloseClipboard() -> c_int;
    fn GetClipboardData(format: c_uint) -> Handle;
    fn GetForegroundWindow() -> HWND;
    fn GetWindowTextLengthW(hwnd: HWND) -> c_int;
    fn GetWindowTextW(hwnd: HWND, buf: *mut u16, max: c_int) -> c_int;
    fn GetWindowThreadProcessId(hwnd: HWND, pid: *mut u32) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GlobalLock(handle: Handle) -> *mut c_void;
    fn GlobalUnlock(handle: Handle) -> c_int;
    fn OpenProcess(access: u32, inherit: c_int, pid: u32) -> Handle;
    fn QueryFullProcessImageNameW(
        handle: Handle,
        flags: u32,
        buf: *mut u16,
        size: *mut u32,
    ) -> c_int;
    fn CloseHandle(handle: Handle) -> c_int;
}

pub struct WindowsClipboard {
    last_sequence: u32,
}

impl WindowsClipboard {
    pub fn new() -> Self {
        Self { last_sequence: 0 }
    }
}

impl Default for WindowsClipboard {
    fn default() -> Self {
        Self::new()
    }
}

/// Read `CF_UNICODETEXT`, retrying nothing: a failed open just means another
/// process holds the clipboard, and the next poll tries again (FR-CB-11).
unsafe fn read_clipboard_text(limit: usize) -> String {
    if OpenClipboard(std::ptr::null_mut()) == 0 {
        return String::new();
    }
    let text = read_locked(limit);
    CloseClipboard();
    text
}

unsafe fn read_locked(limit: usize) -> String {
    let handle = GetClipboardData(CF_UNICODETEXT);
    if handle.is_null() {
        return String::new();
    }
    let ptr = GlobalLock(handle);
    if ptr.is_null() {
        return String::new();
    }
    let base = ptr as *const u16;
    let mut len = 0usize;
    // Bounded scan: never trust the OS length, and never read past `limit`.
    while len < limit {
        if *base.add(len) == 0 {
            break;
        }
        len += 1;
    }
    let slice = std::slice::from_raw_parts(base, len);
    let out = String::from_utf16_lossy(slice);
    GlobalUnlock(handle);
    out
}

unsafe fn foreground_info() -> (String, String, String) {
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

    let mut exe = String::new();
    let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
    if !handle.is_null() {
        let mut size: u32 = 1024;
        let mut path = vec![0u16; 1024];
        if QueryFullProcessImageNameW(handle, 0, path.as_mut_ptr(), &mut size) != 0 {
            let full = String::from_utf16_lossy(&path[..size as usize]);
            exe = full.rsplit('\\').next().unwrap_or_default().to_string();
        }
        CloseHandle(handle);
    }
    (exe.clone(), exe, title)
}

impl ClipBackend for WindowsClipboard {
    fn name(&self) -> &'static str {
        "windows-clipboard"
    }

    fn token(&mut self) -> i64 {
        let seq = unsafe { GetClipboardSequenceNumber() };
        self.last_sequence = seq;
        seq as i64
    }

    fn read(&mut self, limit: usize) -> String {
        unsafe { read_clipboard_text(limit) }
    }

    fn foreground(&mut self) -> (String, String, String) {
        unsafe { foreground_info() }
    }
}

// Runtime tests cannot run on a non-Windows host; this module is verified by
// cross-compiling for x86_64-pc-windows-gnu and by manual testing on Windows.
#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;

    #[test]
    fn sequence_number_is_readable() {
        let mut c = WindowsClipboard::new();
        let _ = c.token();
    }

    #[test]
    fn read_never_panics() {
        let mut c = WindowsClipboard::new();
        let _ = c.read(4096);
        let _ = c.foreground();
    }
}
