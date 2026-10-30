//! Rust implementation of the WARDEN analysis HTTP endpoint.
//!
//! Loads the versioned Python-trained logistic model artifact, reproduces its
//! feature order, and serves the `/v1` contract without a Python runtime.

use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MODEL_VERSION: &str = "logreg-charngram-v4";
const FEATURE_COUNT: usize = 155;
const NGRAM_BUCKETS: usize = 64;
const MAX_BODY_BYTES: usize = 1 << 20;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_VERDICTS: usize = 5_000;
const CONTRACT_VERSION: &str = "1.0";

#[derive(Debug, Deserialize)]
struct ModelArtifact {
    format_version: u32,
    model: String,
    feature_schema: String,
    n_features: usize,
    weights: Vec<f64>,
    mean: Vec<f64>,
    std: Vec<f64>,
    bias: f64,
    feature_names: Vec<String>,
}

#[derive(Debug)]
pub struct Model {
    mean: Vec<f64>,
    scaled_weights: Vec<f64>,
    bias: f64,
}

impl Model {
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes =
            fs::read(path).map_err(|e| format!("cannot read model {}: {e}", path.display()))?;
        let artifact: ModelArtifact =
            serde_json::from_slice(&bytes).map_err(|e| format!("invalid model artifact: {e}"))?;
        if artifact.format_version != 2 || artifact.feature_schema != MODEL_VERSION {
            return Err("unsupported model artifact format or feature schema".into());
        }
        if artifact.model != MODEL_VERSION {
            return Err(format!(
                "model version must be {MODEL_VERSION}, found {}",
                artifact.model
            ));
        }
        if artifact.n_features != FEATURE_COUNT
            || artifact.weights.len() != FEATURE_COUNT
            || artifact.mean.len() != FEATURE_COUNT
            || artifact.std.len() != FEATURE_COUNT
            || artifact.feature_names.len() != FEATURE_COUNT
        {
            return Err(format!(
                "model must contain exactly {FEATURE_COUNT} compatible features"
            ));
        }
        if artifact.feature_names != expected_feature_names() {
            return Err(
                "model feature order does not match the Rust inference implementation".into(),
            );
        }
        if !artifact.bias.is_finite()
            || artifact.weights.iter().any(|v| !v.is_finite())
            || artifact.mean.iter().any(|v| !v.is_finite())
            || artifact.std.iter().any(|v| !v.is_finite() || *v <= 0.0)
        {
            return Err("model parameters must be finite with positive standard deviations".into());
        }
        let scaled_weights = artifact
            .weights
            .iter()
            .zip(&artifact.std)
            .map(|(w, s)| w / s)
            .collect();
        Ok(Self {
            mean: artifact.mean,
            scaled_weights,
            bias: artifact.bias,
        })
    }

    pub fn predict(&self, url: &str) -> (f64, Vec<f64>) {
        let features = extract_features(url);
        let z = self.bias
            + self
                .scaled_weights
                .iter()
                .zip(&features)
                .zip(&self.mean)
                .map(|((weight, value), mean)| weight * (value - mean))
                .sum::<f64>();
        let probability = if z >= 0.0 {
            1.0 / (1.0 + (-z).exp())
        } else {
            let e = z.exp();
            e / (1.0 + e)
        };
        (probability.clamp(0.0, 1.0), features)
    }
}

#[derive(Default)]
struct Counters {
    analyze: AtomicU64,
    batch: AtomicU64,
    errors: AtomicU64,
    feedback: AtomicU64,
}

struct ServiceState {
    model: Model,
    secret: String,
    token: String,
    started: Instant,
    counters: Counters,
    verdicts: Mutex<HashMap<String, Value>>,
    verdict_order: Mutex<VecDeque<String>>,
    verdict_counts: Mutex<HashMap<String, u64>>,
}

impl ServiceState {
    fn new(model: Model, secret: String, token: String) -> Self {
        Self {
            model,
            secret,
            token,
            started: Instant::now(),
            counters: Counters::default(),
            verdicts: Mutex::new(HashMap::new()),
            verdict_order: Mutex::new(VecDeque::new()),
            verdict_counts: Mutex::new(HashMap::new()),
        }
    }

    fn remember(&self, verdict: &Value) {
        let Some(id) = verdict.get("verdict_id").and_then(Value::as_str) else {
            return;
        };
        let Some(name) = verdict.get("verdict").and_then(Value::as_str) else {
            return;
        };
        if let Ok(mut index) = self.verdicts.lock() {
            if !index.contains_key(id) {
                if let Ok(mut order) = self.verdict_order.lock() {
                    order.push_back(id.to_string());
                    while order.len() > MAX_VERDICTS {
                        if let Some(expired) = order.pop_front() {
                            index.remove(&expired);
                        }
                    }
                }
            }
            index.insert(id.to_string(), verdict.clone());
        }
        if let Ok(mut counts) = self.verdict_counts.lock() {
            *counts.entry(name.to_string()).or_default() += 1;
        }
    }

    fn counts_json(&self) -> Value {
        json!({
            "analyze": self.counters.analyze.load(Ordering::Relaxed),
            "batch": self.counters.batch.load(Ordering::Relaxed),
            "errors": self.counters.errors.load(Ordering::Relaxed),
            "feedback": self.counters.feedback.load(Ordering::Relaxed),
        })
    }
}

pub struct ServerOptions {
    pub host: String,
    pub port: u16,
    pub secret: String,
    pub token: String,
    pub workers: usize,
    pub model_path: PathBuf,
}

pub fn default_model_path() -> PathBuf {
    crate::config::data_dir().join("ml_weights.json")
}

pub fn serve(options: ServerOptions) -> Result<(), String> {
    if options.workers == 0 {
        return Err("--workers must be at least 1".into());
    }
    let model = Model::load(&options.model_path)?;
    let address = format!("{}:{}", options.host, options.port);
    let listener =
        TcpListener::bind(&address).map_err(|e| format!("cannot bind {address}: {e}"))?;
    let local = listener.local_addr().map_err(|e| e.to_string())?;
    eprintln!("WARDEN Rust analysis endpoint listening on http://{local}/v1 ({MODEL_VERSION}, {FEATURE_COUNT} features)");
    if !matches!(options.host.as_str(), "127.0.0.1" | "localhost" | "::1") {
        if options.secret == "devsecret" {
            eprintln!("warning: development signing secret is in use on a non-loopback interface");
        }
        if options.token.is_empty() {
            eprintln!(
                "warning: bearer-token authentication is disabled on a non-loopback interface"
            );
        }
        eprintln!(
            "warning: the endpoint speaks plain HTTP; put it behind a TLS proxy for remote access"
        );
    }
    let state = Arc::new(ServiceState::new(model, options.secret, options.token));
    let active = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                if !reserve_worker(&active, options.workers) {
                    let _ = send_overloaded(stream);
                    continue;
                }
                let state = Arc::clone(&state);
                let worker_active = Arc::clone(&active);
                if let Err(error) =
                    thread::Builder::new()
                        .name("warden-http".into())
                        .spawn(move || {
                            let _slot = WorkerSlot(worker_active);
                            let _ = handle_connection(stream, &state);
                        })
                {
                    active.fetch_sub(1, Ordering::Release);
                    eprintln!("failed to start request worker: {error}");
                }
            }
            Err(error) => eprintln!("accept failed: {error}"),
        }
    }
    Ok(())
}

fn reserve_worker(active: &AtomicUsize, limit: usize) -> bool {
    let mut current = active.load(Ordering::Relaxed);
    loop {
        if current >= limit {
            return false;
        }
        match active.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => return true,
            Err(next) => current = next,
        }
    }
}

struct WorkerSlot(Arc<AtomicUsize>);
impl Drop for WorkerSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

#[derive(Default)]
struct Request {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_request(stream: TcpStream) -> Result<(TcpStream, Request), (TcpStream, u16, &'static str)> {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(10)));
    let mut reader = BufReader::new(stream);
    let mut first = String::new();
    let first_bytes = match reader.read_line(&mut first) {
        Ok(bytes) => bytes,
        Err(_) => return Err((reader.into_inner(), 400, "bad_request")),
    };
    if first_bytes == 0 {
        return Err((reader.into_inner(), 400, "bad_request"));
    }
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("")
        .to_string();
    if parts.next().unwrap_or("").is_empty() {
        return Err((reader.into_inner(), 400, "bad_request"));
    }
    let mut request = Request {
        method,
        path,
        ..Default::default()
    };
    let mut consumed = first.len();
    loop {
        let mut line = String::new();
        let bytes = match reader.read_line(&mut line) {
            Ok(bytes) => bytes,
            Err(_) => return Err((reader.into_inner(), 400, "bad_request")),
        };
        consumed += bytes;
        if consumed > MAX_HEADER_BYTES {
            return Err((reader.into_inner(), 431, "headers_too_large"));
        }
        if bytes == 0 {
            return Err((reader.into_inner(), 400, "bad_request"));
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err((reader.into_inner(), 400, "bad_request"));
        };
        let key = name.trim().to_ascii_lowercase();
        if request.headers.contains_key(&key) && key == "content-length" {
            return Err((reader.into_inner(), 400, "bad_request"));
        }
        request.headers.insert(key, value.trim().to_string());
    }
    if request.headers.get("transfer-encoding").is_some() {
        return Err((reader.into_inner(), 400, "unsupported_transfer_encoding"));
    }
    if let Some(length) = request.headers.get("content-length") {
        let Ok(length) = length.parse::<usize>() else {
            return Err((reader.into_inner(), 400, "bad_content_length"));
        };
        if length > MAX_BODY_BYTES {
            return Err((reader.into_inner(), 413, "payload_too_large"));
        }
        request.body.resize(length, 0);
        if reader.read_exact(&mut request.body).is_err() {
            return Err((reader.into_inner(), 400, "malformed_body"));
        }
    }
    Ok((reader.into_inner(), request))
}

fn handle_connection(stream: TcpStream, state: &ServiceState) -> std::io::Result<()> {
    let (mut stream, request) = match read_request(stream) {
        Ok(result) => result,
        Err((mut stream, status, code)) => {
            state.counters.errors.fetch_add(1, Ordering::Relaxed);
            return write_response(
                &mut stream,
                status,
                &json!({"error":{"code":code,"message":"invalid HTTP request"}}),
                None,
            );
        }
    };
    let request_id = request
        .headers
        .get("x-warden-request-id")
        .map(|v| {
            v.chars()
                .filter(|c| c.is_ascii_graphic() || *c == ' ')
                .take(128)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty());
    let result = route(&request, state);
    if result.0 >= 400 {
        state.counters.errors.fetch_add(1, Ordering::Relaxed);
    }
    write_response(&mut stream, result.0, &result.1, request_id.as_deref())
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    body: &Value,
    request_id: Option<&str>,
) -> std::io::Result<()> {
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let mut headers = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nX-Warden-Contract: {CONTRACT_VERSION}\r\nX-Content-Type-Options: nosniff\r\n", payload.len());
    if let Some(id) = request_id {
        headers.push_str(&format!("X-Warden-Request-Id: {id}\r\n"));
    }
    headers.push_str("\r\n");
    stream.write_all(headers.as_bytes())?;
    stream.write_all(&payload)?;
    stream.flush()
}

fn send_overloaded(mut stream: TcpStream) -> std::io::Result<()> {
    let body = json!({"error":{"code":"overloaded","message":"server busy"}});
    write_response(&mut stream, 503, &body, None)
}

fn route(request: &Request, state: &ServiceState) -> (u16, Value) {
    if request.method == "GET" && matches!(request.path.as_str(), "/" | "/v1" | "/v1/") {
        let counts = state.counts_json();
        let by_verdict = state
            .verdict_counts
            .lock()
            .map(|v| v.clone())
            .unwrap_or_default();
        return (
            200,
            json!({"service":"WARDEN Rust Analysis Endpoint","contract_version":CONTRACT_VERSION,"analyzer":MODEL_VERSION,"uptime_s":state.started.elapsed().as_secs_f64().round(),"counts":counts,"by_verdict":by_verdict}),
        );
    }
    if request.method == "GET" && matches!(request.path.as_str(), "/health" | "/v1/health") {
        return (
            200,
            json!({"status":"ok","contract_version":CONTRACT_VERSION}),
        );
    }
    if request.method == "GET" && request.path.starts_with("/v1/verdicts/") {
        if !authorized(request, state) {
            return error(401, "invalid_token", "missing or invalid bearer token");
        }
        let id = request.path.rsplit('/').next().unwrap_or("");
        return state
            .verdicts
            .lock()
            .ok()
            .and_then(|v| v.get(id).cloned())
            .map(|v| (200, v))
            .unwrap_or_else(|| error(404, "not_found", "unknown verdict_id"));
    }
    if request.method != "POST" {
        return error(404, "not_found", "no route for request");
    }
    if !authorized(request, state) {
        return error(401, "invalid_token", "missing or invalid bearer token");
    }
    let body: Value = match serde_json::from_slice::<Value>(&request.body) {
        Ok(value) if value.is_object() => value,
        _ => {
            return error(
                400,
                "malformed_body",
                "body must be a JSON object and under 1 MiB",
            )
        }
    };
    match request.path.as_str() {
        "/v1/analyze" => {
            let Some(url) = body
                .get("url")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return error(400, "malformed_url", "missing required field 'url'");
            };
            state.counters.analyze.fetch_add(1, Ordering::Relaxed);
            (200, make_verdict(&body, url, state))
        }
        "/v1/analyze:batch" => {
            let Some(items) = body.get("observations").and_then(Value::as_array) else {
                return error(
                    400,
                    "malformed_body",
                    "'observations' must be a non-empty array",
                );
            };
            if items.is_empty() {
                return error(
                    400,
                    "malformed_body",
                    "'observations' must be a non-empty array",
                );
            }
            if items.len() > 50 {
                return error(413, "payload_too_large", "max 50 observations per batch");
            }
            state.counters.batch.fetch_add(1, Ordering::Relaxed);
            let verdicts: Vec<Value> = items
                .iter()
                .map(|item| {
                    let Some(url) = item
                        .get("url")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                    else {
                        return failed_verdict(item);
                    };
                    make_verdict(item, url, state)
                })
                .collect();
            (200, json!({"verdicts":verdicts}))
        }
        "/v1/feedback" => {
            if body
                .get("verdict_id")
                .and_then(Value::as_str)
                .map_or(true, |v| v.trim().is_empty())
            {
                return error(400, "malformed_body", "missing 'verdict_id'");
            }
            if !matches!(
                body.get("feedback").and_then(Value::as_str),
                Some("correct" | "false_positive" | "false_negative")
            ) {
                return error(400, "malformed_body", "invalid feedback value");
            }
            state.counters.feedback.fetch_add(1, Ordering::Relaxed);
            (202, json!({"accepted":true}))
        }
        _ => error(404, "not_found", "no route for request"),
    }
}

fn authorized(request: &Request, state: &ServiceState) -> bool {
    if state.token.is_empty() {
        return true;
    }
    let expected = format!("Bearer {}", state.token);
    let Some(actual) = request.headers.get("authorization") else {
        return false;
    };
    if actual.len() != expected.len() {
        return false;
    }
    actual
        .bytes()
        .zip(expected.bytes())
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

fn error(status: u16, code: &str, message: &str) -> (u16, Value) {
    (
        status,
        json!({"error":{"code":code,"message":message,"request_id":uuid::Uuid::new_v4().simple().to_string()[..12].to_string()}}),
    )
}

fn make_verdict(observation: &Value, url: &str, state: &ServiceState) -> Value {
    let (probability, features) = state.model.predict(url);
    let host = parse_url(url).host;
    let impersonated_brand = brand_impersonation(&host);
    let mut score = 0i32;
    let mut categories: Vec<&str> = Vec::new();
    let mut evidence = Vec::new();
    let mut add = |weight: i32,
                   category: &'static str,
                   kind: &'static str,
                   summary: &'static str,
                   severity: &'static str| {
        score += weight;
        if !categories.contains(&category) {
            categories.push(category);
        }
        evidence.push(json!({"kind":kind,"summary":summary,"severity":severity,"detail":{}}));
    };
    if features[11] == 1.0 {
        add(
            60,
            "phishing",
            "obfuscation",
            "URL authority contains user information",
            "critical",
        );
    }
    if features[10] == 1.0 && features[18] == 1.0 {
        add(
            55,
            "phishing",
            "ip_literal",
            "IP address requests credential-related information",
            "critical",
        );
    }
    if features[12] == 1.0 {
        add(
            30,
            "homoglyph",
            "homoglyph",
            "Host uses a punycode label",
            "high",
        );
    }
    if features[17] == 1.0 {
        add(
            12,
            "suspicious_tld",
            "tld",
            "Top-level domain is frequently abused",
            "medium",
        );
    }
    if features[18] == 1.0 {
        add(
            16,
            "credential_harvesting",
            "lexical",
            "Address contains account or sign-in wording",
            "medium",
        );
    }
    if features[19] == 1.0 {
        add(
            24,
            "adult",
            "lexical",
            "Address contains adult-content wording",
            "medium",
        );
    }
    if features[20] == 1.0 {
        add(
            10,
            "shortener",
            "shortener",
            "Address uses a URL-shortening service",
            "medium",
        );
    }
    if features[21] == 1.0 {
        add(
            35,
            "malware_distribution",
            "download",
            "Address ends in a potentially executable file type",
            "high",
        );
    }
    if features[24] == 1.0 {
        add(
            12,
            "phishing",
            "certificate",
            "Credential wording is sent over plain HTTP",
            "medium",
        );
    }
    if let Some(brand) = impersonated_brand {
        score += 62;
        if !categories.contains(&"phishing") {
            categories.push("phishing");
        }
        evidence.push(json!({"kind":"brand_impersonation","summary":"Host resembles a known brand but uses a different domain","severity":"critical","detail":{"brand":brand}}));
    }
    if probability >= 0.85 {
        let severity = if probability >= 0.95 {
            "high"
        } else {
            "medium"
        };
        if !categories.contains(&"ml") {
            categories.push("ml");
        }
        evidence.push(json!({"kind":"reputation","summary":"Statistical URL model detected a suspicious pattern","severity":severity,"detail":{"probability":(probability*10000.0).round()/10000.0,"model":MODEL_VERSION}}));
    }
    let allowlisted = is_allowlisted(&host);
    let critical = features[11] == 1.0
        || (features[10] == 1.0 && features[18] == 1.0)
        || impersonated_brand.is_some();
    if allowlisted && !critical {
        score = score.min(10);
    }
    score = score.clamp(0, 100);
    let adult = features[19] == 1.0 && score < 45;
    let verdict = if critical || score >= 75 {
        "phishing"
    } else if adult {
        "adult"
    } else if score >= 45 {
        "suspicious"
    } else {
        "benign"
    };
    let action = if allowlisted && !critical {
        "allow"
    } else if score >= 75 {
        "block"
    } else if score >= 45 {
        "warn"
    } else {
        "allow"
    };
    let confidence = (0.55 + (probability - 0.5).abs() * 0.8).clamp(0.0, 0.99);
    let explanation = match verdict {
        "phishing" => "This address has patterns associated with credential theft or URL obfuscation. Avoid entering sensitive information.",
        "adult" => "This address appears to lead to adult content.",
        "suspicious" => "This address has unusual URL patterns. Check the destination before opening it.",
        _ => "No strong threat indicators were detected in this address.",
    };
    let vid = format!(
        "v_{}",
        uuid::Uuid::new_v4().simple().to_string()[..16].to_string()
    );
    let obs_id = observation
        .get("observation_id")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let mut verdict = json!({
        "observation_id":obs_id,"verdict_id":vid,"verdict":verdict,"risk_score":score,
        "confidence":confidence,"categories":if categories.is_empty(){vec!["clean"]}else{categories},
        "explanation":explanation,"recommended_action":action,"evidence":evidence,
        "redirect_chain":if url.is_empty(){vec![]}else{vec![url]},
        "ttl_seconds":if verdict=="benign" {86400} else {3600},
        "analyzed_at":now_iso(),
        "engines":{"heuristics":"rust-1.0","ml":MODEL_VERSION}
    });
    let signature = crate::crypto::sign_payload(&verdict, &state.secret);
    verdict["signature"] = json!(signature);
    state.remember(&verdict);
    verdict
}

fn failed_verdict(observation: &Value) -> Value {
    json!({"observation_id":observation.get("observation_id").and_then(Value::as_str).unwrap_or(""),
        "verdict_id":format!("v_err{}",uuid::Uuid::new_v4().simple().to_string()[..10].to_string()),
        "verdict":"unknown","risk_score":0,"confidence":0.0,"categories":[],
        "explanation":"Analysis failed for this entry.","recommended_action":"allow","evidence":[],
        "redirect_chain":[],"ttl_seconds":300,"analyzed_at":now_iso(),
        "engines":{"heuristics":"rust-1.0","ml":MODEL_VERSION},"error":"malformed_url"})
}

fn now_iso() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let seconds = millis / 1000;
    let remainder = millis % 1000;
    let days = (seconds / 86400) as i64;
    let day_seconds = (seconds % 86400) as u32;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{remainder:03}Z",
        day_seconds / 3600,
        (day_seconds / 60) % 60,
        day_seconds % 60
    )
}

fn expected_feature_names() -> Vec<String> {
    let mut names: Vec<String> = [
        "url_length",
        "host_length",
        "path_length",
        "query_length",
        "dot_count",
        "hyphen_count",
        "digit_count",
        "host_digit_ratio",
        "subdomain_depth",
        "path_segment_count",
        "host_is_ip_literal",
        "at_in_authority",
        "punycode_host",
        "non_ascii_host",
        "registrable_hyphen_count",
        "longest_label_length",
        "host_entropy",
        "suspicious_tld",
        "credential_token",
        "adult_label_token",
        "url_shortener_host",
        "download_extension",
        "long_hex_token",
        "base64ish_token",
        "insecure_http_with_credentials",
        "education_token",
        "query_digit_ratio",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for part in ["host", "path_query"] {
        for index in 0..NGRAM_BUCKETS {
            names.push(format!("{part}_chargram_{index:02}"));
        }
    }
    names
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    y += if m <= 2 { 1 } else { 0 };
    (y, m, d)
}

#[derive(Default)]
struct ParsedUrl {
    raw: String,
    host: String,
    scheme: String,
    path: String,
    query: String,
    authority: String,
}

fn parse_url(input: &str) -> ParsedUrl {
    let raw: String = input
        .chars()
        .filter(|c| *c >= ' ' || *c == '\t')
        .take(4096)
        .collect::<String>()
        .trim()
        .to_string();
    let mut result = ParsedUrl {
        raw: raw.clone(),
        ..Default::default()
    };
    if raw.is_empty() {
        return result;
    }
    let mut rest = raw.as_str();
    if let Some((head, tail)) = raw.split_once("://") {
        let probe = head.trim().to_ascii_lowercase();
        if !probe.is_empty() && !probe.contains(' ') && !probe.contains('/') && probe.len() <= 12 {
            result.scheme = probe;
            rest = tail;
        } else {
            rest = tail;
        }
    }
    let (before_fragment, fragment) = rest
        .split_once('#')
        .map(|(a, b)| (a, Some(b)))
        .unwrap_or((rest, None));
    let (before_query, query_part) = before_fragment
        .split_once('?')
        .map(|(a, b)| (a, Some(b)))
        .unwrap_or((before_fragment, None));
    let (authority, path_part) = before_query
        .split_once('/')
        .map(|(a, b)| (a, Some(b)))
        .unwrap_or((before_query, None));
    result.authority = authority.to_string();
    let hostpart = authority.rsplit('@').next().unwrap_or("");
    let mut host = if hostpart.starts_with('[') {
        hostpart
            .find(']')
            .map(|end| &hostpart[..=end])
            .unwrap_or(hostpart)
    } else if hostpart.matches(':').count() == 1 {
        hostpart
            .rsplit_once(':')
            .filter(|(_, port)| port.chars().all(|c| c.is_ascii_digit()))
            .map(|(name, _)| name)
            .unwrap_or(hostpart)
    } else {
        hostpart
    };
    host = host.trim().trim_end_matches('.');
    let mut host = host.to_lowercase();
    if !host.starts_with('[') && host.matches(':').count() >= 1 {
        if let Some((candidate, port)) = host.rsplit_once(':') {
            if port.chars().all(|c| c.is_ascii_digit()) && candidate.contains('.') {
                host = candidate.to_string();
            }
        }
    }
    if host.is_empty() || !host.contains('.') {
        let probe = raw.split_once("://").map(|(_, tail)| tail).unwrap_or(&raw);
        let candidate = probe
            .split(|c| matches!(c, '/' | '?' | '#'))
            .next()
            .unwrap_or("")
            .trim()
            .trim_end_matches('.')
            .to_lowercase();
        if candidate.contains('.') {
            host = candidate.clone();
            if result.authority.is_empty() {
                result.authority = candidate;
            }
        }
    }
    result.host = host;
    let mut tail = String::new();
    if let Some(path) = path_part {
        tail.push('/');
        tail.push_str(path);
    }
    if let Some(query) = query_part {
        tail.push('?');
        tail.push_str(query);
    }
    if let Some(fragment) = fragment {
        tail.push('#');
        tail.push_str(fragment);
    }
    let (path, query) = tail
        .split_once('?')
        .map(|(a, b)| (a, b.split('#').next().unwrap_or("")))
        .unwrap_or((tail.as_str(), ""));
    result.path = take_chars(path, 2048);
    result.query = take_chars(query, 2048);
    result
}

fn take_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}
fn registrable(host: &str) -> String {
    let labels: Vec<&str> = host
        .trim_matches('.')
        .split('.')
        .filter(|s| !s.is_empty())
        .collect();
    if labels.len() < 2 {
        return host.to_string();
    }
    let suffix = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if is_multipart_suffix(&suffix) && labels.len() >= 3 {
        labels[labels.len() - 3..].join(".")
    } else {
        labels[labels.len() - 2..].join(".")
    }
}
fn is_multipart_suffix(s: &str) -> bool {
    matches!(
        s,
        "co.uk"
            | "org.uk"
            | "ac.uk"
            | "gov.uk"
            | "co.jp"
            | "ne.jp"
            | "or.jp"
            | "com.au"
            | "net.au"
            | "org.au"
            | "co.nz"
            | "com.br"
            | "com.cn"
            | "com.mx"
            | "com.ar"
            | "co.in"
            | "co.za"
            | "com.sg"
            | "com.hk"
            | "com.tw"
            | "co.kr"
            | "com.tr"
            | "com.my"
            | "co.id"
            | "com.ph"
            | "com.vn"
            | "co.th"
            | "com.sa"
            | "com.eg"
            | "com.ng"
            | "co.il"
            | "com.co"
            | "com.pe"
            | "com.ve"
            | "com.uy"
            | "com.ec"
            | "co.cr"
            | "com.do"
            | "com.gt"
            | "com.py"
    )
}
fn suspicious_tld(s: &str) -> bool {
    matches!(
        s,
        "top"
            | "xyz"
            | "tk"
            | "ml"
            | "ga"
            | "cf"
            | "gq"
            | "zip"
            | "mov"
            | "country"
            | "kim"
            | "work"
            | "click"
            | "link"
            | "rest"
            | "loan"
            | "download"
            | "review"
            | "stream"
            | "gdn"
            | "racing"
            | "win"
            | "bid"
            | "date"
            | "faith"
            | "party"
            | "science"
            | "cricket"
            | "accountant"
            | "men"
            | "trade"
            | "webcam"
    )
}
fn credential_token(t: &str) -> bool {
    matches!(
        t,
        "login"
            | "signin"
            | "sign-in"
            | "verify"
            | "verification"
            | "account"
            | "secure"
            | "security"
            | "update"
            | "confirm"
            | "banking"
            | "wallet"
            | "recovery"
            | "unlock"
            | "suspended"
            | "billing"
            | "invoice"
            | "payment"
            | "2fa"
            | "otp"
            | "password"
            | "credential"
            | "bank"
    )
}
fn education_token(t: &str) -> bool {
    matches!(
        t,
        "education"
            | "educational"
            | "learning"
            | "learn"
            | "course"
            | "courses"
            | "training"
            | "school"
            | "schools"
            | "college"
            | "university"
            | "academic"
            | "literacy"
            | "library"
            | "curriculum"
            | "students"
            | "student"
            | "study"
            | "tutorial"
            | "tutorials"
            | "lesson"
            | "lessons"
            | "class"
            | "classes"
    )
}
fn adult_token(t: &str) -> bool {
    matches!(
        t,
        "porn"
            | "porno"
            | "xxx"
            | "sex"
            | "sexy"
            | "hentai"
            | "nsfw"
            | "nude"
            | "nudes"
            | "naked"
            | "escort"
            | "escorts"
            | "milf"
            | "bdsm"
            | "fetish"
            | "orgy"
            | "anal"
            | "creampie"
            | "gangbang"
            | "blowjob"
            | "handjob"
            | "cumshot"
            | "bukkake"
            | "dildo"
            | "squirting"
            | "stripper"
            | "strippers"
            | "camgirl"
            | "camgirls"
            | "webcam"
            | "adult"
            | "adults"
            | "xxxvideo"
            | "xxxvideos"
            | "pornstar"
    )
}
fn has_adult_label(host: &str) -> bool {
    const COMPOUNDS: &[&str] = &[
        "pornhub",
        "xvideos",
        "xhamster",
        "redtube",
        "youporn",
        "brazzers",
        "chaturbate",
        "livejasmin",
        "bongacams",
        "stripchat",
        "spankbang",
        "thumbzilla",
        "porntrex",
        "motherless",
        "youjizz",
        "tube8",
        "onlyfans",
    ];
    host.split('.').any(|label| {
        label
            .split('-')
            .any(|part| adult_token(part) || COMPOUNDS.iter().any(|c| part.starts_with(c)))
    })
}
fn is_ip(host: &str) -> bool {
    let candidate = host.trim_start_matches('[').trim_end_matches(']');
    if candidate.parse::<IpAddr>().is_ok() {
        return true;
    }
    if candidate.is_empty()
        || !candidate
            .chars()
            .all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | 'x' | 'X' | ':'))
    {
        return false;
    }
    let parts: Vec<&str> = candidate.split('.').collect();
    if parts.len() > 4 {
        return false;
    }
    parts.iter().all(|p| {
        if p.is_empty() {
            return false;
        }
        let (digits, radix) = if p.starts_with("0x") || p.starts_with("0X") {
            (&p[2..], 16)
        } else if p.len() > 1 && p.starts_with('0') {
            (&p[1..], 8)
        } else {
            (*p, 10)
        };
        !digits.is_empty() && u64::from_str_radix(digits, radix).is_ok()
    })
}
fn entropy(text: &str) -> f64 {
    let mut counts = HashMap::<char, usize>::new();
    for c in text.chars() {
        *counts.entry(c).or_default() += 1;
    }
    let n = text.chars().count() as f64;
    if n == 0.0 {
        return 0.0;
    }
    counts
        .values()
        .map(|count| {
            let p = *count as f64 / n;
            -p * p.log2()
        })
        .sum()
}
fn tokens(text: &str) -> HashSet<String> {
    text.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty() && s.len() <= 20)
        .map(str::to_string)
        .collect()
}
fn hex_token_length(text: &str) -> usize {
    let mut best = 0;
    let mut run = String::new();
    let finish = |run: &mut String, best: &mut usize| {
        if run.len() >= 16
            && run.chars().any(|c| c.is_ascii_digit())
            && run
                .chars()
                .any(|c| ('a'..='f').contains(&c.to_ascii_lowercase()))
        {
            *best = (*best).max(run.len());
        }
        run.clear();
    };
    for c in text.chars() {
        if c.is_ascii_hexdigit() {
            run.push(c)
        } else {
            finish(&mut run, &mut best)
        }
    }
    finish(&mut run, &mut best);
    best
}
fn base64ish(text: &str) -> bool {
    text.split(|c| matches!(c, '/' | '?' | '&' | '=' | '#' | '.'))
        .any(|segment| {
            segment.len() >= 20
                && segment
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
                    .count() as f64
                    / segment.len() as f64
                    >= 0.95
        })
}
fn path_extension(path: &str) -> String {
    let last = path
        .split('/')
        .filter(|s| !s.is_empty())
        .last()
        .unwrap_or("");
    let Some((stem, ext)) = last.rsplit_once('.') else {
        return String::new();
    };
    if stem.is_empty()
        || ext.is_empty()
        || ext.len() > 8
        || !ext.chars().all(|c| c.is_ascii_alphanumeric())
    {
        String::new()
    } else {
        ext.to_ascii_lowercase()
    }
}
fn shortener(domain: &str) -> bool {
    matches!(
        domain,
        "bit.ly"
            | "t.co"
            | "tinyurl.com"
            | "goo.gl"
            | "ow.ly"
            | "is.gd"
            | "buff.ly"
            | "rebrand.ly"
            | "cutt.ly"
            | "shorturl.at"
            | "rb.gy"
            | "tiny.cc"
            | "lnkd.in"
            | "s.id"
            | "trib.al"
            | "bl.ink"
    )
}

fn edit_distance_at_most_one(a: &str, b: &str) -> bool {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    let (short, long) = if a.len() <= b.len() {
        (&a, &b)
    } else {
        (&b, &a)
    };
    let (mut i, mut j, mut edits) = (0, 0, 0);
    while i < short.len() && j < long.len() {
        if short[i] == long[j] {
            i += 1;
            j += 1;
        } else {
            edits += 1;
            if edits > 1 {
                return false;
            }
            if short.len() == long.len() {
                i += 1;
            }
            j += 1;
        }
    }
    edits + usize::from(j < long.len()) <= 1
}

fn brand_impersonation(host: &str) -> Option<&'static str> {
    const BRANDS: &[(&str, &str)] = &[
        ("paypal", "paypal.com"),
        ("apple", "apple.com"),
        ("appleid", "apple.com"),
        ("icloud", "icloud.com"),
        ("microsoft", "microsoft.com"),
        ("microsoftonline", "microsoft.com"),
        ("outlook", "outlook.com"),
        ("office365", "office.com"),
        ("google", "google.com"),
        ("googlemail", "google.com"),
        ("gmail", "gmail.com"),
        ("amazon", "amazon.com"),
        ("amazonaws", "amazon.com"),
        ("aws", "amazon.com"),
        ("netflix", "netflix.com"),
        ("facebook", "facebook.com"),
        ("instagram", "instagram.com"),
        ("whatsapp", "whatsapp.com"),
        ("dhl", "dhl.com"),
        ("fedex", "fedex.com"),
        ("ups", "ups.com"),
        ("usps", "usps.com"),
        ("hsbc", "hsbc.com"),
        ("chase", "chase.com"),
        ("wellsfargo", "wellsfargo.com"),
        ("bankofamerica", "bankofamerica.com"),
        ("citibank", "citibank.com"),
        ("santander", "santander.com"),
        ("barclays", "barclays.com"),
        ("coinbase", "coinbase.com"),
        ("binance", "binance.com"),
        ("metamask", "metamask.io"),
        ("kraken", "kraken.com"),
        ("steam", "steampowered.com"),
        ("roblox", "roblox.com"),
        ("linkedin", "linkedin.com"),
        ("adobe", "adobe.com"),
        ("dropbox", "dropbox.com"),
    ];
    let domain = registrable(host);
    let labels: Vec<&str> = host.split('.').collect();
    for (brand, official_domain) in BRANDS {
        if domain == *official_domain {
            continue;
        }
        for part in labels.iter().flat_map(|label| label.split('-')) {
            if part == *brand || (brand.len() >= 5 && edit_distance_at_most_one(part, brand)) {
                return Some(brand);
            }
        }
    }
    None
}

fn ngrams(text: &str) -> Vec<f64> {
    let normalized = format!("^{}$", text.to_lowercase());
    let chars: Vec<char> = normalized.chars().collect();
    let mut buckets = vec![0.0; NGRAM_BUCKETS];
    for size in [3usize, 4, 5] {
        if chars.len() < size {
            continue;
        }
        for start in 0..=chars.len() - size {
            let mut value = 2166136261u32;
            for c in &chars[start..start + size] {
                value = (value ^ (*c as u32)).wrapping_mul(16777619);
            }
            buckets[value as usize % NGRAM_BUCKETS] = 1.0;
        }
    }
    buckets
}

fn extract_features(url: &str) -> Vec<f64> {
    let p = parse_url(url);
    let reg = registrable(&p.host);
    let tld = reg.rsplit('.').next().unwrap_or("");
    let labels: Vec<&str> = p.host.split('.').filter(|s| !s.is_empty()).collect();
    let longest = labels.iter().map(|s| s.chars().count()).max().unwrap_or(0);
    let host_digits = p.host.chars().filter(|c| c.is_ascii_digit()).count();
    let query_digits = p.query.chars().filter(|c| c.is_ascii_digit()).count();
    let reg_label = reg.split('.').next().unwrap_or("");
    let broad = tokens(&format!("{}{}{}", p.host, p.path, p.query));
    let subdomains = if labels.len() <= 2 {
        0
    } else {
        labels.len().saturating_sub(
            if is_multipart_suffix(&labels[labels.len() - 2..].join(".")) {
                3
            } else {
                2
            },
        )
    };
    let mut f = vec![0.0; 27];
    f[0] = (p.raw.chars().count() as f64 / 200.0).clamp(0.0, 1.0);
    f[1] = (p.host.chars().count() as f64 / 60.0).clamp(0.0, 1.0);
    f[2] = (p.path.chars().count() as f64 / 120.0).clamp(0.0, 1.0);
    f[3] = (p.query.chars().count() as f64 / 120.0).clamp(0.0, 1.0);
    f[4] = (p.raw.matches('.').count() as f64 / 8.0).min(1.0);
    f[5] = (p.raw.matches('-').count() as f64 / 8.0).min(1.0);
    f[6] = (p.raw.chars().filter(|c| c.is_ascii_digit()).count() as f64 / 24.0).min(1.0);
    f[7] = host_digits as f64 / p.host.chars().count().max(1) as f64;
    f[8] = (subdomains as f64 / 6.0).min(1.0);
    f[9] = (p.path.split('/').filter(|s| !s.is_empty()).count() as f64 / 12.0).min(1.0);
    f[10] = if is_ip(&p.host) { 1.0 } else { 0.0 };
    f[11] = if p.authority.contains('@') { 1.0 } else { 0.0 };
    f[12] = if labels.iter().any(|s| s.starts_with("xn--")) {
        1.0
    } else {
        0.0
    };
    f[13] = if p.host.chars().any(|c| !c.is_ascii()) {
        1.0
    } else {
        0.0
    };
    f[14] = (reg_label.matches('-').count() as f64 / 5.0).min(1.0);
    f[15] = (longest as f64 / 40.0).min(1.0);
    f[16] = (entropy(&p.host) / 4.0).min(1.0);
    f[17] = if suspicious_tld(tld) { 1.0 } else { 0.0 };
    f[18] = if broad.iter().any(|t| credential_token(t)) {
        1.0
    } else {
        0.0
    };
    f[19] = if has_adult_label(&p.host) { 1.0 } else { 0.0 };
    f[20] = if shortener(&reg) { 1.0 } else { 0.0 };
    f[21] = if matches!(
        path_extension(&p.path).as_str(),
        "exe"
            | "scr"
            | "msi"
            | "bat"
            | "cmd"
            | "ps1"
            | "vbs"
            | "jar"
            | "apk"
            | "dmg"
            | "zip"
            | "rar"
            | "7z"
            | "iso"
            | "lnk"
    ) {
        1.0
    } else {
        0.0
    };
    f[22] = if hex_token_length(&p.raw) >= 16 {
        1.0
    } else {
        0.0
    };
    f[23] = if base64ish(&p.raw) { 1.0 } else { 0.0 };
    f[24] = if p.scheme == "http" && broad.iter().any(|t| credential_token(t)) {
        1.0
    } else {
        0.0
    };
    f[25] = if broad.iter().any(|t| education_token(t)) {
        1.0
    } else {
        0.0
    };
    f[26] = query_digits as f64 / p.query.chars().count().max(1) as f64;
    f.extend(ngrams(&p.host.chars().take(253).collect::<String>()));
    f.extend(ngrams(
        &format!("{}?{}", p.path, p.query)
            .chars()
            .take(256)
            .collect::<String>(),
    ));
    f
}

fn is_allowlisted(host: &str) -> bool {
    let domain = registrable(host);
    [
        "github.com",
        "githubusercontent.com",
        "wikipedia.org",
        "stackoverflow.com",
        "mozilla.org",
        "python.org",
        "cloudflare.com",
        "npmjs.com",
        "crates.io",
        "pypi.org",
        "archive.org",
        "paypal.com",
        "apple.com",
        "icloud.com",
        "microsoft.com",
        "office.com",
        "outlook.com",
        "google.com",
        "gmail.com",
        "amazon.com",
        "netflix.com",
        "facebook.com",
        "instagram.com",
        "whatsapp.com",
        "dhl.com",
        "fedex.com",
        "ups.com",
        "usps.com",
        "hsbc.com",
        "chase.com",
        "wellsfargo.com",
        "bankofamerica.com",
        "citibank.com",
        "santander.com",
        "barclays.com",
        "coinbase.com",
        "binance.com",
        "metamask.io",
        "kraken.com",
        "steampowered.com",
        "roblox.com",
        "linkedin.com",
        "adobe.com",
        "dropbox.com",
    ]
    .contains(&domain.as_str())
}
