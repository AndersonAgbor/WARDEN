//! Minimal levelled logging to stderr.
//!
//! Deliberately dependency-free: a background agent ships a smaller trust
//! boundary without a logging framework, and this is ~40 lines.

use std::sync::atomic::{AtomicU8, Ordering};

pub const ERROR: u8 = 0;
pub const WARN: u8 = 1;
pub const INFO: u8 = 2;
pub const DEBUG: u8 = 3;
pub const TRACE: u8 = 4;

static LEVEL: AtomicU8 = AtomicU8::new(INFO);

pub fn set_level(name: &str) {
    let level = match name.to_ascii_lowercase().as_str() {
        "error" => ERROR,
        "warn" => WARN,
        "info" => INFO,
        "debug" => DEBUG,
        "trace" => TRACE,
        _ => INFO,
    };
    LEVEL.store(level, Ordering::Relaxed);
}

pub fn enabled(level: u8) -> bool {
    level <= LEVEL.load(Ordering::Relaxed)
}

pub fn emit(level: u8, tag: &str, message: &str) {
    if !enabled(level) {
        return;
    }
    let name = match level {
        ERROR => "ERROR",
        WARN => "WARN ",
        INFO => "INFO ",
        DEBUG => "DEBUG",
        _ => "TRACE",
    };
    eprintln!("{name} {tag}: {message}");
}

#[macro_export]
macro_rules! log_error {
    ($tag:expr, $($arg:tt)*) => { $crate::logging::emit($crate::logging::ERROR, $tag, &format!($($arg)*)) };
}
#[macro_export]
macro_rules! log_warn {
    ($tag:expr, $($arg:tt)*) => { $crate::logging::emit($crate::logging::WARN, $tag, &format!($($arg)*)) };
}
#[macro_export]
macro_rules! log_info {
    ($tag:expr, $($arg:tt)*) => { $crate::logging::emit($crate::logging::INFO, $tag, &format!($($arg)*)) };
}
#[macro_export]
macro_rules! log_debug {
    ($tag:expr, $($arg:tt)*) => { $crate::logging::emit($crate::logging::DEBUG, $tag, &format!($($arg)*)) };
}
