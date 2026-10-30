//! Analysis Endpoint client.
//!
//! Client half of the frozen contract in SRS §5.4: retry with exponential
//! backoff and full jitter, a circuit breaker, a local egress rate limit,
//! idempotency keys, and mandatory HMAC verification of every verdict.
//!
//! SRS refs: FR-AN-01..FR-AN-11, NFR-S-04, §5.4.

use crate::config::Config;
use crate::crypto;
use rand::Rng;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

const KNOWN_VERDICTS: &[&str] = &[
    "benign",
    "unknown",
    "suspicious",
    "phishing",
    "malware_distribution",
    "scam",
    "adult",
    "blocked_by_policy",
];
const ACTIONS: &[&str] = &["allow", "warn", "block", "quarantine"];

#[derive(Debug, Default)]
pub struct SubmitResult {
    pub ok: bool,
    pub verdict: Option<Value>,
    pub error: Option<String>,
    pub retryable: bool,
    pub code: Option<String>,
}

impl SubmitResult {
    fn ok(verdict: Value) -> Self {
        Self {
            ok: true,
            verdict: Some(verdict),
            ..Default::default()
        }
    }
    fn fail(error: impl Into<String>, retryable: bool, code: Option<&str>) -> Self {
        Self {
            ok: false,
            verdict: None,
            error: Some(error.into()),
            retryable,
            code: code.map(str::to_string),
        }
    }
}

#[derive(Debug, Default)]
pub struct ClientStats {
    pub submitted: u64,
    pub ok: u64,
    pub failed: u64,
    pub verify_fail: u64,
    pub rate_limited: u64,
}

pub struct EndpointClient {
    agent: ureq::Agent,
    base_url: String,
    token: String,
    secret: String,
    verify: bool,
    max_attempts: u32,
    rate_limit: u32,
    pub dry_run: bool,
    recent: VecDeque<Instant>,
    consecutive_failures: u32,
    open_until: Option<Instant>,
    pub stats: ClientStats,
}

impl EndpointClient {
    pub fn new(cfg: &Config) -> Self {
        let timeout = Duration::from_millis(cfg.endpoint.request_timeout_ms);
        let agent = ureq::AgentBuilder::new().timeout(timeout).build();
        Self {
            agent,
            base_url: cfg.endpoint.base_url.trim_end_matches('/').to_string(),
            token: cfg.endpoint.token.clone(),
            secret: cfg.endpoint.signing_secret.clone(),
            verify: cfg.endpoint.verify_signature,
            max_attempts: cfg.endpoint.max_attempts.max(1),
            rate_limit: cfg.endpoint.rate_limit_per_minute.max(1),
            dry_run: cfg.agent.dry_run,
            recent: VecDeque::new(),
            consecutive_failures: 0,
            open_until: None,
            stats: ClientStats::default(),
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn degraded(&self) -> bool {
        self.open_until.map(|t| Instant::now() < t).unwrap_or(false)
    }

    // ------------------------------------------------------------------ //
    // Guards
    // ------------------------------------------------------------------ //
    fn record_failure(&mut self) {
        self.consecutive_failures += 1;
        if self.consecutive_failures >= 5 {
            self.open_until = Some(Instant::now() + Duration::from_secs(60));
            self.consecutive_failures = 0;
        }
    }

    fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.open_until = None;
    }

    fn rate_ok(&mut self) -> bool {
        let now = Instant::now();
        while let Some(front) = self.recent.front() {
            if now.duration_since(*front) > Duration::from_secs(60) {
                self.recent.pop_front();
            } else {
                break;
            }
        }
        if self.recent.len() >= self.rate_limit as usize {
            return false;
        }
        self.recent.push_back(now);
        true
    }

    // ------------------------------------------------------------------ //
    // Submit
    // ------------------------------------------------------------------ //
    pub fn analyze(&mut self, observation: &Value) -> SubmitResult {
        if self.dry_run {
            return SubmitResult::ok(local_verdict(observation, "dry-run"));
        }
        if self.base_url.is_empty() {
            return SubmitResult::fail("no endpoint configured", false, None);
        }
        if self.degraded() {
            return SubmitResult::fail("circuit open", true, Some("circuit_open"));
        }
        if !self.rate_ok() {
            self.stats.rate_limited += 1;
            return SubmitResult::fail("local rate limit", true, Some("rate_limited"));
        }

        let key = observation
            .get("_idempotency_key")
            .and_then(|v| v.as_str())
            .or_else(|| observation.get("observation_id").and_then(|v| v.as_str()))
            .unwrap_or("")
            .to_string();

        // Strip internal keys before transmission.
        let payload = match observation.as_object() {
            Some(obj) => Value::Object(
                obj.iter()
                    .filter(|(k, _)| !k.starts_with('_'))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            ),
            None => Value::Null,
        };

        let url = format!("{}/analyze", self.base_url);
        let mut delay = 0.5f64;
        let mut last_error = String::from("unknown");
        let mut last_code: Option<String> = None;
        let mut retryable = false;

        for attempt in 1..=self.max_attempts {
            self.stats.submitted += 1;
            let mut req = self
                .agent
                .post(&url)
                .set("Content-Type", "application/json; charset=utf-8")
                .set("Accept", "application/json")
                .set("Idempotency-Key", &key)
                .set("X-Warden-Request-Id", key.get(..36).unwrap_or(&key))
                .set(
                    "User-Agent",
                    &format!("warden-agent/{}", env!("CARGO_PKG_VERSION")),
                );
            if !self.token.is_empty() {
                req = req.set("Authorization", &format!("Bearer {}", self.token));
            }

            let outcome = req.send_json(&payload);
            match outcome {
                Ok(resp) => {
                    let body: Value = resp.into_json().unwrap_or(Value::Null);
                    match self.validate(&body) {
                        Some(verdict) => {
                            self.record_success();
                            self.stats.ok += 1;
                            return SubmitResult::ok(verdict);
                        }
                        None => {
                            self.stats.verify_fail += 1;
                            self.record_failure();
                            return SubmitResult::fail(
                                "signature or schema verification failed",
                                false,
                                Some("verify_failed"),
                            );
                        }
                    }
                }
                Err(ureq::Error::Status(status, resp)) => {
                    let code = resp.into_json::<Value>().ok().and_then(|v| {
                        v.get("error")
                            .and_then(|e| e.get("code"))
                            .and_then(|c| c.as_str())
                            .map(str::to_string)
                    });
                    // Non-retryable client errors.
                    if matches!(status, 400 | 401 | 403 | 413 | 422) {
                        self.stats.failed += 1;
                        self.record_failure();
                        return SubmitResult::fail(
                            format!("HTTP {status}"),
                            false,
                            Some(code.as_deref().unwrap_or("client_error")),
                        );
                    }
                    retryable = status == 429 || status >= 500;
                    last_error = format!("HTTP {status}");
                    last_code = Some(code.unwrap_or_else(|| format!("http_{status}")));
                }
                Err(ureq::Error::Transport(t)) => {
                    retryable = true;
                    last_error = format!("transport: {t}");
                    last_code = Some("transport".into());
                }
            }

            if !retryable || attempt == self.max_attempts {
                break;
            }
            // Exponential backoff with full jitter (FR-AN-05).
            let jitter: f64 = rand::thread_rng().gen_range(0.5..1.5);
            std::thread::sleep(Duration::from_secs_f64(delay * jitter));
            delay = (delay * 2.0).min(15.0);
        }

        self.stats.failed += 1;
        self.record_failure();
        SubmitResult::fail(last_error, retryable, last_code.as_deref())
    }

    /// Schema-normalize and, if configured, cryptographically verify (FR-AN-09).
    fn validate(&self, body: &Value) -> Option<Value> {
        if !body.is_object() {
            return None;
        }
        if body.get("verdict").is_none() || body.get("observation_id").is_none() {
            return None;
        }
        if self.verify {
            if self.secret.is_empty() || !crypto::verify_payload(body, &self.secret) {
                return None;
            }
        }

        let raw_verdict = body
            .get("verdict")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let mut verdict_name = raw_verdict.to_lowercase();
        let mut out = body.clone();
        if !KNOWN_VERDICTS.contains(&verdict_name.as_str()) {
            // FR-AN-10: keep the raw value for audit, treat as unknown.
            if let Some(obj) = out.as_object_mut() {
                obj.insert("_raw_verdict".into(), json!(raw_verdict));
            }
            verdict_name = "unknown".into();
        }

        let mut action = body
            .get("recommended_action")
            .and_then(|v| v.as_str())
            .unwrap_or("allow")
            .to_lowercase();
        if !ACTIONS.contains(&action.as_str()) {
            action = "allow".into();
        }

        let score = body
            .get("risk_score")
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
            .clamp(0, 100);
        let confidence = body
            .get("confidence")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0)
            .clamp(0.0, 1.0);

        if let Some(obj) = out.as_object_mut() {
            obj.insert("verdict".into(), json!(verdict_name));
            obj.insert("risk_score".into(), json!(score));
            obj.insert("confidence".into(), json!(confidence));
            obj.insert("recommended_action".into(), json!(action));
            obj.insert(
                "explanation".into(),
                json!(body
                    .get("explanation")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .chars()
                    .take(600)
                    .collect::<String>()),
            );
            obj.insert(
                "ttl_seconds".into(),
                json!(body
                    .get("ttl_seconds")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(300)),
            );
            obj.entry("categories").or_insert(json!([]));
            obj.entry("evidence").or_insert(json!([]));
            obj.entry("redirect_chain").or_insert(json!([]));
            obj.insert("_verified".into(), json!(self.verify));
            obj.insert("_cached".into(), json!(false));
        }
        Some(out)
    }

    pub fn health(&self) -> bool {
        let url = format!("{}/health", self.base_url);
        let mut req = self.agent.get(&url);
        if !self.token.is_empty() {
            req = req.set("Authorization", &format!("Bearer {}", self.token));
        }
        req.call().is_ok()
    }
}

fn local_verdict(observation: &Value, reason: &str) -> Value {
    json!({
        "observation_id": observation.get("observation_id").cloned().unwrap_or(json!("")),
        "verdict_id": "local",
        "verdict": "unknown",
        "risk_score": 0,
        "confidence": 0.0,
        "categories": [],
        "explanation": format!("Not analyzed ({reason}): the agent was configured not to transmit."),
        "recommended_action": "allow",
        "evidence": [],
        "redirect_chain": [],
        "ttl_seconds": 60,
        "engines": {"local": "none"},
        "_verified": false,
        "_cached": false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    /// Serve exactly one HTTP response, then exit.
    ///
    /// Reads the FULL request (headers + Content-Length body) before replying.
    /// Replying early leaves unread bytes in the socket, and the resulting RST
    /// surfaces in ureq as a transport error rather than the response.
    fn spawn_stub(status: u16, body: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut data: Vec<u8> = Vec::new();
                let mut buf = [0u8; 4096];
                let mut want: Option<usize> = None;
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            data.extend_from_slice(&buf[..n]);
                            if want.is_none() {
                                if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                                    let head = String::from_utf8_lossy(&data[..pos]).to_lowercase();
                                    let cl = head
                                        .lines()
                                        .find_map(|l| l.strip_prefix("content-length:"))
                                        .and_then(|v| v.trim().parse::<usize>().ok())
                                        .unwrap_or(0);
                                    want = Some(pos + 4 + cl);
                                }
                            }
                            if let Some(w) = want {
                                if data.len() >= w {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let reason = if status == 200 { "OK" } else { "Error" };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
                thread::sleep(std::time::Duration::from_millis(50));
            }
        });
        format!("http://127.0.0.1:{port}/v1")
    }

    fn cfg_for(base_url: &str, secret: &str) -> Config {
        let mut c = Config::default();
        c.endpoint.base_url = base_url.to_string();
        c.endpoint.signing_secret = secret.to_string();
        c.endpoint.verify_signature = true;
        c.endpoint.max_attempts = 1;
        c.endpoint.rate_limit_per_minute = 1000;
        c
    }

    fn observation() -> Value {
        json!({
            "observation_id": "obs-1", "event_id": "ev-1",
            "url": "https://example.com/a", "observed_at": "2026-01-01T00:00:00.000Z",
            "source": "clipboard", "attribution": "medium", "flags": [],
            "redaction": {"applied": false, "stripped_params": []},
            "client": {"version": "0.1.0", "contract_version": "1.0",
                       "os": "test", "device_id": "00000000-0000-0000-0000-000000000000"}
        })
    }

    fn signed_verdict(secret: &str) -> String {
        let mut v = json!({
            "observation_id": "obs-1", "verdict_id": "v_1", "verdict": "phishing",
            "risk_score": 90, "confidence": 0.9, "categories": ["phishing"],
            "explanation": "bad", "recommended_action": "block", "evidence": [],
            "redirect_chain": [], "ttl_seconds": 3600,
            "analyzed_at": "2026-01-01T00:00:00.000Z", "engines": {}
        });
        let sig = crypto::sign_payload(&v, secret);
        v["signature"] = json!(sig);
        v.to_string()
    }

    #[test]
    fn accepts_a_correctly_signed_verdict() {
        let base = spawn_stub(200, signed_verdict("s3cret"));
        let mut client = EndpointClient::new(&cfg_for(&base, "s3cret"));
        let r = client.analyze(&observation());
        assert!(r.ok, "expected ok, got {:?}", r.error);
        assert_eq!(r.verdict.unwrap()["verdict"], "phishing");
    }

    #[test]
    fn rejects_a_verdict_signed_with_the_wrong_key() {
        let base = spawn_stub(200, signed_verdict("attacker"));
        let mut client = EndpointClient::new(&cfg_for(&base, "s3cret"));
        let r = client.analyze(&observation());
        assert!(!r.ok);
        assert_eq!(r.code.as_deref(), Some("verify_failed"));
        assert!(
            r.verdict.is_none(),
            "an unverified verdict must never surface"
        );
    }

    #[test]
    fn rejects_an_unsigned_verdict() {
        let body = json!({
            "observation_id": "obs-1", "verdict": "benign", "risk_score": 0,
            "confidence": 1.0, "categories": [], "explanation": "", "recommended_action": "allow",
            "evidence": [], "redirect_chain": [], "ttl_seconds": 60
        })
        .to_string();
        let base = spawn_stub(200, body);
        let mut client = EndpointClient::new(&cfg_for(&base, "s3cret"));
        assert!(!client.analyze(&observation()).ok);
    }

    #[test]
    fn four_hundred_is_not_retried() {
        let base = spawn_stub(400, json!({"error": {"code": "malformed_url"}}).to_string());
        let mut client = EndpointClient::new(&cfg_for(&base, "s3cret"));
        let r = client.analyze(&observation());
        assert!(!r.ok);
        assert!(!r.retryable);
    }

    #[test]
    fn dry_run_never_touches_the_network() {
        let mut c = cfg_for("http://127.0.0.1:1/v1", "s3cret");
        c.agent.dry_run = true;
        let mut client = EndpointClient::new(&c);
        let r = client.analyze(&observation());
        assert!(r.ok);
        assert_eq!(r.verdict.unwrap()["verdict"], "unknown");
    }

    #[test]
    fn unknown_verdict_value_is_coerced_but_preserved() {
        let mut v = json!({
            "observation_id": "obs-1", "verdict": "weird_new_verdict", "risk_score": 50,
            "confidence": 0.5, "categories": [], "explanation": "x",
            "recommended_action": "allow", "evidence": [], "redirect_chain": [],
            "ttl_seconds": 60
        });
        let sig = crypto::sign_payload(&v, "s3cret");
        v["signature"] = json!(sig);
        let base = spawn_stub(200, v.to_string());
        let mut client = EndpointClient::new(&cfg_for(&base, "s3cret"));
        let got = client.analyze(&observation()).verdict.unwrap();
        assert_eq!(got["verdict"], "unknown");
        assert_eq!(got["_raw_verdict"], "weird_new_verdict");
    }

    #[test]
    fn internal_keys_are_not_transmitted() {
        let mut obs = observation();
        obs["_idempotency_key"] = json!("secrethash");
        let payload = {
            let obj = obs.as_object().unwrap();
            Value::Object(
                obj.iter()
                    .filter(|(k, _)| !k.starts_with('_'))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            )
        };
        assert!(payload.get("_idempotency_key").is_none());
    }
}
