//! Compile-only harness for the real Windows clipboard backend.
//! Verifies the Win32 FFI declarations and calling conventions type-check for
//! the windows-gnu target, with no C toolchain required.
mod capture {
    pub trait ClipBackend {
        fn name(&self) -> &'static str;
        fn token(&mut self) -> i64;
        fn read(&mut self, limit: usize) -> String;
        fn foreground(&mut self) -> (String, String, String);
    }
    pub mod backend_windows;
}

use capture::ClipBackend;

fn main() {
    let mut b = capture::backend_windows::WindowsClipboard::new();
    println!("{} {} {:?}", b.name(), b.token(), b.foreground());
    let _ = b.read(4096);
}
