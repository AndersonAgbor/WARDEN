//! Local store: verdict cache, tamper-evident audit trail, durable queue.
//!
//! Port of `warden/store.py` using bundled SQLite. WAL journaling gives
//! crash-safety (FR-ST-07); the audit trail is hash-chained (FR-ST-04).
//!
//! SRS refs: FR-ST-01..FR-ST-07, FR-DC-03..FR-DC-06, FR-EH-01/02, DR-01..DR-05.

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

const SCHEMA: &str = "
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS verdicts (
    url_hash           TEXT PRIMARY KEY,
    verdict_id         TEXT,
    verdict            TEXT NOT NULL,
    risk_score         INTEGER NOT NULL,
    confidence         REAL NOT NULL,
    categories         TEXT NOT NULL DEFAULT '[]',
    explanation        TEXT NOT NULL DEFAULT '',
    recommended_action TEXT NOT NULL DEFAULT 'allow',
    evidence           TEXT NOT NULL DEFAULT '[]',
    redirect_chain     TEXT NOT NULL DEFAULT '[]',
    engines            TEXT NOT NULL DEFAULT '{}',
    analyzed_at        TEXT,
    expires_at         REAL NOT NULL,
    signature_verified INTEGER NOT NULL DEFAULT 0,
    engine             TEXT NOT NULL DEFAULT 'endpoint'
);

CREATE TABLE IF NOT EXISTS observations (
    observation_id TEXT PRIMARY KEY,
    event_id       TEXT,
    observed_at    REAL NOT NULL,
    source         TEXT NOT NULL,
    attribution    TEXT NOT NULL DEFAULT 'low',
    source_app     TEXT,
    host           TEXT,
    url_redacted   TEXT,
    url_hash       TEXT,
    disposition    TEXT NOT NULL,
    verdict        TEXT,
    risk_score     INTEGER,
    prev_hash      TEXT,
    record_hash    TEXT
);
CREATE INDEX IF NOT EXISTS idx_obs_time ON observations(observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_obs_host ON observations(host);

CREATE TABLE IF NOT EXISTS queue (
    observation_id TEXT PRIMARY KEY,
    payload        TEXT NOT NULL,
    attempts       INTEGER NOT NULL DEFAULT 0,
    next_attempt   REAL NOT NULL DEFAULT 0,
    created_at     REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
";

/// One row of the audit trail.
#[derive(Debug, Clone, Default)]
pub struct ObservationRecord {
    pub observation_id: String,
    pub event_id: Option<String>,
    pub observed_at: f64,
    pub source: String,
    pub attribution: String,
    pub source_app: Option<String>,
    pub host: Option<String>,
    pub url_redacted: Option<String>,
    pub url_hash: Option<String>,
    pub disposition: String,
    pub verdict: Option<String>,
    pub risk_score: Option<i64>,
}

impl ObservationRecord {
    /// The exact bytes covered by the record hash.
    ///
    /// `observed_at` is stored as SQLite REAL, so it must be hashed as f64 —
    /// hashing an integer here and re-deriving a float on verify would break
    /// the chain on every single row.
    fn chain_body(&self) -> Vec<u8> {
        let body = json!({
            "observation_id": self.observation_id,
            "event_id": self.event_id,
            "observed_at": self.observed_at,
            "source": self.source,
            "host": self.host,
            "url_hash": self.url_hash,
            "disposition": self.disposition,
            "verdict": self.verdict,
            "risk_score": self.risk_score,
        });
        crate::crypto::canonical_json(&body)
    }
}

pub fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub struct Store {
    conn: Connection,
    hash_chain: bool,
}

impl Store {
    pub fn open(path: &std::path::Path, hash_chain: bool) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
        }
        let conn = Connection::open(path).map_err(|e| format!("open store: {e}"))?;
        conn.execute_batch(SCHEMA)
            .map_err(|e| format!("schema: {e}"))?;
        restrict_permissions(path);
        Ok(Self { conn, hash_chain })
    }

    /// Test helper: an ephemeral store with the same schema.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_in_memory(hash_chain: bool) -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| format!("open: {e}"))?;
        conn.execute_batch(SCHEMA)
            .map_err(|e| format!("schema: {e}"))?;
        Ok(Self { conn, hash_chain })
    }

    // ------------------------------------------------------------------ //
    // Meta
    // ------------------------------------------------------------------ //
    pub fn get_meta(&self, key: &str) -> Option<String> {
        self.conn
            .query_row("SELECT v FROM meta WHERE k = ?1", params![key], |r| {
                r.get::<_, String>(0)
            })
            .optional()
            .ok()
            .flatten()
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO meta (k, v) VALUES (?1, ?2)
                 ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                params![key, value],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Random per-install UUID — never hardware-derived (NFR-PR-05).
    pub fn device_id(&self) -> String {
        if let Some(existing) = self.get_meta("device_id") {
            return existing;
        }
        let fresh = uuid::Uuid::new_v4().to_string();
        let _ = self.set_meta("device_id", &fresh);
        fresh
    }

    // ------------------------------------------------------------------ //
    // Verdict cache
    // ------------------------------------------------------------------ //
    pub fn put_verdict(&self, url_hash: &str, verdict: &Value, verified: bool, engine: &str) {
        let name = verdict
            .get("verdict")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let mut ttl = verdict
            .get("ttl_seconds")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        if name == "unknown" {
            ttl = ttl.min(300);
        }
        let expires = now_secs() + ttl.max(0) as f64;
        let arr = |k: &str| {
            serde_json::to_string(verdict.get(k).unwrap_or(&json!([])))
                .unwrap_or_else(|_| "[]".into())
        };
        let _ = self.conn.execute(
            "INSERT INTO verdicts (url_hash, verdict_id, verdict, risk_score, confidence,
                 categories, explanation, recommended_action, evidence, redirect_chain,
                 engines, analyzed_at, expires_at, signature_verified, engine)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)
             ON CONFLICT(url_hash) DO UPDATE SET
                 verdict_id=excluded.verdict_id, verdict=excluded.verdict,
                 risk_score=excluded.risk_score, confidence=excluded.confidence,
                 categories=excluded.categories, explanation=excluded.explanation,
                 recommended_action=excluded.recommended_action,
                 evidence=excluded.evidence, redirect_chain=excluded.redirect_chain,
                 engines=excluded.engines, analyzed_at=excluded.analyzed_at,
                 expires_at=excluded.expires_at,
                 signature_verified=excluded.signature_verified, engine=excluded.engine",
            params![
                url_hash,
                verdict.get("verdict_id").and_then(|v| v.as_str()),
                name,
                verdict
                    .get("risk_score")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0),
                verdict
                    .get("confidence")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0),
                arr("categories"),
                verdict
                    .get("explanation")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
                verdict
                    .get("recommended_action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("allow"),
                arr("evidence"),
                arr("redirect_chain"),
                arr("engines"),
                verdict.get("analyzed_at").and_then(|v| v.as_str()),
                expires,
                if verified { 1 } else { 0 },
                engine,
            ],
        );
    }

    /// Return an unexpired cached verdict (FR-DC-03/04).
    pub fn get_verdict(&self, url_hash: &str) -> Option<Value> {
        type Row = (
            Option<String>,
            String,
            i64,
            f64,
            String,
            String,
            String,
            String,
            String,
            String,
            Option<String>,
            f64,
            i64,
            String,
        );
        let row: Option<Row> = self
            .conn
            .query_row(
                "SELECT verdict_id, verdict, risk_score, confidence, categories, explanation,
                        recommended_action, evidence, redirect_chain, engines, analyzed_at,
                        expires_at, signature_verified, engine
                 FROM verdicts WHERE url_hash = ?1",
                params![url_hash],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                        r.get(10)?,
                        r.get(11)?,
                        r.get(12)?,
                        r.get(13)?,
                    ))
                },
            )
            .optional()
            .ok()
            .flatten();

        let (
            verdict_id,
            verdict,
            risk,
            confidence,
            categories,
            explanation,
            action,
            evidence,
            chain,
            engines,
            analyzed_at,
            expires_at,
            verified,
            engine,
        ) = row?;

        if expires_at < now_secs() {
            return None;
        }
        let parse = |s: &str| serde_json::from_str::<Value>(s).unwrap_or(json!([]));
        Some(json!({
            "verdict_id": verdict_id,
            "verdict": verdict,
            "risk_score": risk,
            "confidence": confidence,
            "categories": parse(&categories),
            "explanation": explanation,
            "recommended_action": action,
            "evidence": parse(&evidence),
            "redirect_chain": parse(&chain),
            "engines": parse(&engines),
            "analyzed_at": analyzed_at,
            "ttl_seconds": (expires_at - now_secs()).max(0.0) as i64,
            "_cached": true,
            "_verified": verified == 1,
            "_engine": engine,
        }))
    }

    // ------------------------------------------------------------------ //
    // Audit trail
    // ------------------------------------------------------------------ //
    fn last_record_hash(&self) -> String {
        self.conn
            .query_row(
                "SELECT record_hash FROM observations ORDER BY rowid DESC LIMIT 1",
                [],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .ok()
            .flatten()
            .flatten()
            .unwrap_or_default()
    }

    /// Append a tamper-evident audit row; returns the new record hash.
    pub fn record_observation(&self, obs: &ObservationRecord) -> Result<String, String> {
        let prev = if self.hash_chain {
            self.last_record_hash()
        } else {
            String::new()
        };
        let body = obs.chain_body();
        let record_hash = crate::crypto::sha256_hex(
            format!("{prev}{}", String::from_utf8_lossy(&body)).as_bytes(),
        );
        self.conn
            .execute(
                "INSERT OR REPLACE INTO observations
                 (observation_id, event_id, observed_at, source, attribution, source_app,
                  host, url_redacted, url_hash, disposition, verdict, risk_score,
                  prev_hash, record_hash)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                params![
                    obs.observation_id,
                    obs.event_id,
                    obs.observed_at,
                    obs.source,
                    obs.attribution,
                    obs.source_app,
                    obs.host,
                    obs.url_redacted,
                    obs.url_hash,
                    obs.disposition,
                    obs.verdict,
                    obs.risk_score,
                    prev,
                    record_hash,
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(record_hash)
    }

    /// Recompute the hash chain. Returns `(intact, rows_checked)`.
    pub fn verify_chain(&self) -> (bool, usize) {
        let mut stmt = match self.conn.prepare(
            "SELECT observation_id, event_id, observed_at, source, host, url_hash,
                    disposition, verdict, risk_score, prev_hash, record_hash
             FROM observations ORDER BY rowid ASC",
        ) {
            Ok(s) => s,
            Err(_) => return (false, 0),
        };
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, f64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, Option<i64>>(8)?,
                r.get::<_, Option<String>>(9)?,
                r.get::<_, Option<String>>(10)?,
            ))
        });
        let Ok(rows) = rows else { return (false, 0) };

        let mut prev = String::new();
        let mut checked = 0usize;
        for (i, row) in rows.enumerate() {
            let Ok((oid, eid, at, source, host, uhash, disp, verdict, risk, ph, rh)) = row else {
                return (false, i);
            };
            let rec = ObservationRecord {
                observation_id: oid,
                event_id: eid,
                observed_at: at,
                source,
                attribution: String::new(),
                source_app: None,
                host,
                url_redacted: None,
                url_hash: uhash,
                disposition: disp,
                verdict,
                risk_score: risk,
            };
            let expect = crate::crypto::sha256_hex(
                format!("{prev}{}", String::from_utf8_lossy(&rec.chain_body())).as_bytes(),
            );
            if rh.as_deref() != Some(expect.as_str()) || ph.unwrap_or_default() != prev {
                return (false, i);
            }
            prev = expect;
            checked = i + 1;
        }
        (true, checked)
    }

    pub fn recent(&self, limit: i64) -> Vec<Value> {
        let mut stmt = match self.conn.prepare(
            "SELECT o.observation_id, o.observed_at, o.source, o.attribution, o.source_app,
                    o.host, o.url_redacted, o.disposition, o.verdict, o.risk_score,
                    v.explanation, v.categories, v.confidence, v.recommended_action
             FROM observations o
             LEFT JOIN verdicts v ON v.url_hash = o.url_hash
             ORDER BY o.observed_at DESC LIMIT ?1",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = stmt.query_map(params![limit], |r| {
            Ok(json!({
                "observation_id": r.get::<_, String>(0)?,
                "observed_at": r.get::<_, f64>(1)?,
                "source": r.get::<_, String>(2)?,
                "attribution": r.get::<_, String>(3)?,
                "source_app": r.get::<_, Option<String>>(4)?,
                "host": r.get::<_, Option<String>>(5)?,
                "url_redacted": r.get::<_, Option<String>>(6)?,
                "disposition": r.get::<_, String>(7)?,
                "verdict": r.get::<_, Option<String>>(8)?,
                "risk_score": r.get::<_, Option<i64>>(9)?,
                "explanation": r.get::<_, Option<String>>(10)?,
                "categories": r.get::<_, Option<String>>(11)?
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    .unwrap_or(json!([])),
                "confidence": r.get::<_, Option<f64>>(12)?,
                "recommended_action": r.get::<_, Option<String>>(13)?,
            }))
        });
        rows.map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default()
    }

    // ------------------------------------------------------------------ //
    // Durable queue
    // ------------------------------------------------------------------ //
    pub fn enqueue(&self, observation_id: &str, payload: &Value) {
        let _ = self.conn.execute(
            "INSERT OR REPLACE INTO queue (observation_id, payload, attempts, next_attempt, created_at)
             VALUES (?1, ?2, 0, 0, ?3)",
            params![
                observation_id,
                serde_json::to_string(payload).unwrap_or_default(),
                now_secs()
            ],
        );
    }

    pub fn dequeue(&self, limit: i64) -> Vec<(String, Value, i64)> {
        let mut stmt = match self.conn.prepare(
            "SELECT observation_id, payload, attempts FROM queue
             WHERE next_attempt <= ?1 ORDER BY created_at ASC LIMIT ?2",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = stmt.query_map(params![now_secs(), limit], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        });
        rows.map(|it| {
            it.filter_map(Result::ok)
                .filter_map(|(id, payload, attempts)| {
                    serde_json::from_str::<Value>(&payload)
                        .ok()
                        .map(|v| (id, v, attempts))
                })
                .collect()
        })
        .unwrap_or_default()
    }

    pub fn mark_attempt(&self, observation_id: &str, attempts: i64, delay: f64) {
        let _ = self.conn.execute(
            "UPDATE queue SET attempts = ?1, next_attempt = ?2 WHERE observation_id = ?3",
            params![attempts, now_secs() + delay, observation_id],
        );
    }

    pub fn drop_queued(&self, observation_id: &str) {
        let _ = self.conn.execute(
            "DELETE FROM queue WHERE observation_id = ?1",
            params![observation_id],
        );
    }

    pub fn queue_len(&self) -> i64 {
        self.conn
            .query_row("SELECT COUNT(*) FROM queue", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0)
    }

    pub fn drop_stale(&self, max_age_secs: f64) -> usize {
        self.conn
            .execute(
                "DELETE FROM queue WHERE created_at < ?1",
                params![now_secs() - max_age_secs],
            )
            .unwrap_or(0)
    }

    /// Drop oldest-first on overflow (FR-EH-02).
    pub fn trim_queue(&self, max_entries: i64) -> usize {
        let n = self.queue_len();
        if n <= max_entries {
            return 0;
        }
        self.conn
            .execute(
                "DELETE FROM queue WHERE observation_id IN (
                     SELECT observation_id FROM queue ORDER BY created_at ASC LIMIT ?1)",
                params![n - max_entries],
            )
            .unwrap_or(0)
    }

    // ------------------------------------------------------------------ //
    // Retention
    // ------------------------------------------------------------------ //
    pub fn purge_older_than(&self, days: i64) -> usize {
        let cutoff = now_secs() - (days as f64) * 86_400.0;
        let removed = self
            .conn
            .execute(
                "DELETE FROM observations WHERE observed_at < ?1",
                params![cutoff],
            )
            .unwrap_or(0);
        let _ = self.conn.execute(
            "DELETE FROM verdicts WHERE expires_at < ?1",
            params![now_secs()],
        );
        removed
    }

    pub fn purge_all(&self) {
        for table in ["observations", "verdicts", "queue"] {
            let _ = self.conn.execute(&format!("DELETE FROM {table}"), []);
        }
        let _ = self.conn.execute("VACUUM", []);
    }

    pub fn counters(&self) -> Value {
        let count = |sql: &str| -> i64 {
            self.conn
                .query_row(sql, [], |r| r.get::<_, i64>(0))
                .unwrap_or(0)
        };
        let mut by_verdict = serde_json::Map::new();
        if let Ok(mut stmt) = self.conn.prepare(
            "SELECT verdict, COUNT(*) FROM observations
             WHERE verdict IS NOT NULL GROUP BY verdict ORDER BY COUNT(*) DESC",
        ) {
            if let Ok(rows) =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            {
                for row in rows.flatten() {
                    by_verdict.insert(row.0, json!(row.1));
                }
            }
        }
        json!({
            "observations": count("SELECT COUNT(*) FROM observations"),
            "cached_verdicts": count("SELECT COUNT(*) FROM verdicts"),
            "queued": count("SELECT COUNT(*) FROM queue"),
            "by_verdict": Value::Object(by_verdict),
        })
    }
}

/// Best-effort 0600 on Unix; a no-op elsewhere.
fn restrict_permissions(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(i: usize) -> ObservationRecord {
        ObservationRecord {
            observation_id: format!("o{i}"),
            event_id: Some("e".into()),
            observed_at: 1000.0 + i as f64,
            source: "clipboard".into(),
            attribution: "medium".into(),
            source_app: Some("TestApp".into()),
            host: Some("a.com".into()),
            url_redacted: None,
            url_hash: Some(format!("h{i}")),
            disposition: "submitted".into(),
            verdict: Some("benign".into()),
            risk_score: Some(0),
        }
    }

    fn sample_verdict(ttl: i64, name: &str) -> Value {
        json!({
            "verdict": name, "risk_score": 90, "confidence": 0.9,
            "categories": ["phishing"], "explanation": "x",
            "recommended_action": "block", "evidence": [], "redirect_chain": [],
            "engines": {}, "ttl_seconds": ttl, "analyzed_at": "2026-01-01T00:00:00Z",
            "verdict_id": "v1"
        })
    }

    #[test]
    fn verdict_cache_roundtrip() {
        let s = Store::open_in_memory(true).unwrap();
        s.put_verdict("h1", &sample_verdict(3600, "phishing"), true, "endpoint");
        let got = s.get_verdict("h1").expect("cached");
        assert_eq!(got["verdict"], "phishing");
        assert_eq!(got["risk_score"], 90);
        assert_eq!(got["_cached"], true);
    }

    #[test]
    fn expired_verdict_is_not_returned() {
        let s = Store::open_in_memory(true).unwrap();
        s.put_verdict("h2", &sample_verdict(-1, "benign"), true, "endpoint");
        assert!(s.get_verdict("h2").is_none());
    }

    #[test]
    fn unknown_verdict_ttl_is_capped() {
        let s = Store::open_in_memory(true).unwrap();
        s.put_verdict("h3", &sample_verdict(99_999, "unknown"), true, "endpoint");
        let got = s.get_verdict("h3").unwrap();
        assert!(got["ttl_seconds"].as_i64().unwrap() <= 300);
    }

    #[test]
    fn hash_chain_stays_intact() {
        let s = Store::open_in_memory(true).unwrap();
        for i in 0..5 {
            s.record_observation(&rec(i)).unwrap();
        }
        let (intact, checked) = s.verify_chain();
        assert!(intact, "chain broken after {checked} rows");
        assert_eq!(checked, 5);
    }

    #[test]
    fn hash_chain_detects_tampering() {
        let s = Store::open_in_memory(true).unwrap();
        for i in 0..3 {
            s.record_observation(&rec(i)).unwrap();
        }
        s.conn
            .execute(
                "UPDATE observations SET verdict='phishing' WHERE observation_id='o1'",
                [],
            )
            .unwrap();
        let (intact, _) = s.verify_chain();
        assert!(!intact);
    }

    #[test]
    fn queue_roundtrip_and_drop() {
        let s = Store::open_in_memory(true).unwrap();
        s.enqueue("q1", &json!({"url": "https://a.com"}));
        assert_eq!(s.queue_len(), 1);
        let items = s.dequeue(10);
        assert_eq!(items[0].0, "q1");
        s.drop_queued("q1");
        assert_eq!(s.queue_len(), 0);
    }

    #[test]
    fn queue_trim_drops_oldest() {
        let s = Store::open_in_memory(true).unwrap();
        for i in 0..5 {
            s.enqueue(
                &format!("q{i}"),
                &json!({"url": format!("https://a.com/{i}")}),
            );
        }
        s.trim_queue(2);
        assert_eq!(s.queue_len(), 2);
    }

    #[test]
    fn device_id_is_stable() {
        let s = Store::open_in_memory(true).unwrap();
        assert_eq!(s.device_id(), s.device_id());
        assert_eq!(s.device_id().len(), 36);
    }

    #[test]
    fn counters_report_activity() {
        let s = Store::open_in_memory(true).unwrap();
        s.record_observation(&rec(0)).unwrap();
        let c = s.counters();
        assert_eq!(c["observations"], 1);
    }
}
