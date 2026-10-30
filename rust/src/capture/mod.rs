//! Capture channels: a common trait plus the clipboard and spool channels.
//!
//! Channels are poll-driven so the agent loop stays single-threaded and
//! deterministic, which also makes them unit-testable (SRS NFR-M-01).
//!
//! SRS refs: FR-CB-01..FR-CB-12, NFR-M-01.

pub mod backend_macos;
pub mod backend_windows;
pub mod native_apps;
pub mod netstat;
pub mod spool;

pub use spool::SpoolChannel;

use std::path::PathBuf;

/// One raw observation from a capture channel, before normalization.
#[derive(Debug, Clone, Default)]
pub struct CaptureEvent {
    pub text: String,
    pub source: String,
    pub source_app: String,
    pub source_app_id: String,
    pub window_title: String,
    /// high | medium | low — never "high" from the clipboard alone (FR-CB-08).
    pub attribution: String,
    /// When true, `text` is a bare **host**, not a URL.
    ///
    /// The network channel can only ever see a hostname or IP (TLS hides the
    /// path and query — SRS PC-07). Marking the observation keeps the UI
    /// honest: it reports a host-level finding instead of implying a full URL
    /// was observed.
    pub host_only: bool,
    pub meta: Vec<(String, String)>,
}

impl CaptureEvent {
    pub fn new(text: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            source: source.into(),
            attribution: "low".into(),
            ..Default::default()
        }
    }
}

/// Platform clipboard backend.
pub trait ClipBackend {
    fn name(&self) -> &'static str;
    /// Cheap change token: polled every tick, must cost microseconds.
    fn token(&mut self) -> i64;
    /// Read the plain-text representation (only called when the token changes).
    fn read(&mut self, limit: usize) -> String;
    /// (app name, app id, window title)
    fn foreground(&mut self) -> (String, String, String);
}

pub trait Channel {
    fn name(&self) -> &'static str;
    fn start(&mut self);
    fn stop(&mut self);
    fn poll(&mut self) -> Vec<CaptureEvent>;
    /// Suggested main-loop tick for this channel, in milliseconds.
    fn suggested_interval_ms(&self) -> u64 {
        250
    }
}

/// Build the platform clipboard backend, if the platform has one.
pub fn platform_backend() -> Option<Box<dyn ClipBackend>> {
    #[cfg(target_os = "macos")]
    {
        Some(Box::new(backend_macos::MacPasteboard::new()))
    }
    #[cfg(target_os = "windows")]
    {
        Some(Box::new(backend_windows::WindowsClipboard::new()))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

// --------------------------------------------------------------------------- //
// Clipboard channel
// --------------------------------------------------------------------------- //
pub struct ClipboardChannel {
    backend: Box<dyn ClipBackend>,
    enabled: bool,
    max_bytes: usize,
    pub poll_interval_ms: u64,
    excluded_apps: Vec<String>,
    last_token: Option<i64>,
    last_text: String,
    pub suppressed: u64,
    pub events: u64,
}

impl ClipboardChannel {
    pub fn new(
        backend: Box<dyn ClipBackend>,
        max_bytes: usize,
        poll_interval_ms: u64,
        excluded_apps: Vec<String>,
    ) -> Self {
        Self {
            backend,
            enabled: false,
            max_bytes,
            poll_interval_ms,
            excluded_apps: excluded_apps.iter().map(|a| a.to_lowercase()).collect(),
            last_token: None,
            last_text: String::new(),
            suppressed: 0,
            events: 0,
        }
    }

    fn is_excluded(&self, app: &str, app_id: &str) -> bool {
        let a = app.to_lowercase();
        let b = app_id.to_lowercase();
        self.excluded_apps
            .iter()
            .any(|x| (!a.is_empty() && *x == a) || (!b.is_empty() && *x == b))
    }
}

impl Channel for ClipboardChannel {
    fn name(&self) -> &'static str {
        "clipboard"
    }

    fn start(&mut self) {
        self.enabled = true;
    }

    fn stop(&mut self) {
        self.enabled = false;
    }

    fn suggested_interval_ms(&self) -> u64 {
        self.poll_interval_ms
    }

    fn poll(&mut self) -> Vec<CaptureEvent> {
        if !self.enabled {
            return Vec::new();
        }
        let token = self.backend.token();
        if Some(token) == self.last_token {
            return Vec::new();
        }
        self.last_token = Some(token);

        let text = self.backend.read(self.max_bytes);
        if text.is_empty() || text == self.last_text {
            return Vec::new();
        }
        self.last_text = text.clone();

        let (app, app_id, title) = self.backend.foreground();

        // FR-CB-12 / PR-07: never observe copies originating in excluded apps.
        if self.is_excluded(&app, &app_id) {
            self.suppressed += 1;
            return Vec::new();
        }

        self.events += 1;
        vec![CaptureEvent {
            text,
            source: "clipboard".into(),
            source_app: app,
            source_app_id: app_id,
            window_title: title.chars().take(200).collect(),
            // We know which app was frontmost at copy time, not that a paste
            // occurred (SRS PC-01), so never claim "high" here.
            attribution: if self.excluded_apps.is_empty() {
                "low".into()
            } else {
                "medium".into()
            },
            host_only: false,
            meta: vec![
                ("backend".into(), self.backend.name().to_string()),
                ("sequence".into(), token.to_string()),
            ],
        }]
    }
}

/// Spool path in the per-user data dir.
pub fn default_spool_path() -> PathBuf {
    crate::config::data_dir().join("spool.jsonl")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeBackend {
        token: i64,
        text: String,
        app: String,
    }

    impl ClipBackend for FakeBackend {
        fn name(&self) -> &'static str {
            "fake"
        }
        fn token(&mut self) -> i64 {
            self.token
        }
        fn read(&mut self, limit: usize) -> String {
            self.text.chars().take(limit).collect()
        }
        fn foreground(&mut self) -> (String, String, String) {
            (self.app.clone(), self.app.clone(), String::new())
        }
    }

    fn channel(app: &str, excluded: Vec<String>) -> ClipboardChannel {
        let b = FakeBackend {
            token: 1,
            text: "https://a.com".into(),
            app: app.into(),
        };
        ClipboardChannel::new(Box::new(b), 1024, 400, excluded)
    }

    #[test]
    fn emits_on_token_change_only() {
        let mut ch = channel("Safari", vec![]);
        ch.start();
        assert_eq!(ch.poll().len(), 1);
        // same token -> no new event
        assert_eq!(ch.poll().len(), 0);
    }

    #[test]
    fn suppressed_when_disabled() {
        let mut ch = channel("Safari", vec![]);
        assert!(ch.poll().is_empty());
    }

    #[test]
    fn excluded_app_is_never_observed() {
        let mut ch = channel("1Password", vec!["1Password".into()]);
        ch.start();
        assert!(ch.poll().is_empty());
        assert_eq!(ch.suppressed, 1);
    }

    #[test]
    fn identical_text_not_re_emitted() {
        let mut ch = channel("Safari", vec![]);
        ch.start();
        assert_eq!(ch.poll().len(), 1);
        // force a token change but keep the same text
        ch.last_token = Some(999);
        assert!(ch.poll().is_empty());
    }

    #[test]
    fn attribution_is_never_high_from_clipboard() {
        let mut ch = channel("Safari", vec!["X".into()]);
        ch.start();
        let ev = ch.poll();
        assert_ne!(ev[0].attribution, "high");
    }
}
