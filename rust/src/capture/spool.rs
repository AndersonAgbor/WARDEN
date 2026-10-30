//! Spool capture channel — a file-based ingest point.
//!
//! Reads JSON Lines appended to `<data_dir>/spool.jsonl`. Serves three ends:
//!
//! 1. **Testing without touching the clipboard** — `tools/simulate.py` and the
//!    test suite push observations here.
//! 2. **Browser-extension hook** — a native-messaging host can write here
//!    instead of the agent embedding a browser bridge (SRS FR-BX-01).
//! 3. **Manual ingest** — `echo '{"url":"..."}' >> spool.jsonl`.
//!
//! Each line: `{"url"|"text": str, "source"?: str, "app"?: str}`
//!
//! SRS refs: FR-BX-01 (interface shape), NFR-M-01.

use super::{CaptureEvent, Channel};
use serde_json::Value;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::PathBuf;

pub struct SpoolChannel {
    path: PathBuf,
    enabled: bool,
    offset: u64,
    pub events: u64,
}

impl SpoolChannel {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            enabled: false,
            offset: 0,
            events: 0,
        }
    }

    fn parse_line(line: &str) -> Option<CaptureEvent> {
        let rec: Value = serde_json::from_str(line).ok()?;
        let text = rec
            .get("text")
            .or_else(|| rec.get("url"))
            .or_else(|| rec.get("host"))
            .and_then(|v| v.as_str())?
            .to_string();
        if text.is_empty() {
            return None;
        }
        let get = |k: &str| {
            rec.get(k)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .chars()
                .take(200)
                .collect::<String>()
        };
        let source = {
            let s: String = get("source");
            if s.is_empty() {
                "browser".to_string()
            } else {
                s
            }
        };
        let attribution = {
            let a: String = get("attribution");
            if a.is_empty() {
                "high".to_string()
            } else {
                a
            }
        };
        Some(CaptureEvent {
            text,
            source,
            source_app: get("app"),
            source_app_id: get("app_id"),
            window_title: get("title"),
            attribution,
            // Lets a test (or a future producer) simulate a host-only network
            // observation through the spool: {"host": "...", "host_only": true}
            host_only: rec
                .get("host_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            meta: vec![("spool".into(), "true".into())],
        })
    }
}

impl Channel for SpoolChannel {
    fn name(&self) -> &'static str {
        "spool"
    }

    fn start(&mut self) {
        self.enabled = true;
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if !self.path.exists() {
            let _ = std::fs::write(&self.path, b"");
        }
        // Start at end-of-file so pre-existing lines are not replayed.
        self.offset = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
    }

    fn stop(&mut self) {
        self.enabled = false;
    }

    fn poll(&mut self) -> Vec<CaptureEvent> {
        if !self.enabled {
            return Vec::new();
        }
        let Ok(meta) = std::fs::metadata(&self.path) else {
            return Vec::new();
        };
        let len = meta.len();
        if len < self.offset {
            self.offset = 0; // truncated or rotated
        }
        if len == self.offset {
            return Vec::new();
        }

        let Ok(file) = std::fs::File::open(&self.path) else {
            return Vec::new();
        };
        let mut reader = BufReader::new(file);
        if reader.seek(SeekFrom::Start(self.offset)).is_err() {
            return Vec::new();
        }

        let mut events = Vec::new();
        let mut consumed = self.offset;
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(n) => {
                    // Only consume complete lines; a partial write is retried
                    // on the next poll.
                    if !line.ends_with('\n') {
                        break;
                    }
                    consumed += n as u64;
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Some(event) = Self::parse_line(trimmed) {
                        events.push(event);
                    }
                }
                Err(_) => break,
            }
        }
        self.offset = consumed;
        self.events += events.len() as u64;
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_path(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "warden-spool-test-{tag}-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn ignores_pre_existing_lines() {
        let path = temp_path("history");
        std::fs::write(&path, "{\"url\":\"https://old.com\"}\n").unwrap();
        let mut ch = SpoolChannel::new(path.clone());
        ch.start();
        assert!(ch.poll().is_empty(), "must not replay history");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reads_appended_lines() {
        let path = temp_path("append");
        let mut ch = SpoolChannel::new(path.clone());
        ch.start();
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            writeln!(f, "{{\"url\":\"https://a.com/x\",\"app\":\"Slack\"}}").unwrap();
        }
        let events = ch.poll();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].text, "https://a.com/x");
        assert_eq!(events[0].source_app, "Slack");
        // second poll yields nothing new
        assert!(ch.poll().is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn partial_line_waits_for_completion() {
        let path = temp_path("partial");
        let mut ch = SpoolChannel::new(path.clone());
        ch.start();
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            write!(f, "{{\"url\":\"https://partial.com\"}}").unwrap(); // no newline
        }
        assert!(ch.poll().is_empty(), "must not consume a partial line");
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            writeln!(f).unwrap(); // finish the line
        }
        assert_eq!(ch.poll().len(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn malformed_lines_are_skipped() {
        let path = temp_path("malformed");
        let mut ch = SpoolChannel::new(path.clone());
        ch.start();
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            writeln!(f, "not json at all").unwrap();
            writeln!(f, "{{\"url\":\"https://good.com\"}}").unwrap();
        }
        let events = ch.poll();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].text, "https://good.com");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn disabled_channel_is_inert() {
        let path = temp_path("disabled");
        let mut ch = SpoolChannel::new(path.clone());
        assert!(ch.poll().is_empty());
    }
}
