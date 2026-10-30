"""Encrypted-at-rest local store: verdict cache, audit trail, and durable queue.

Uses SQLite in WAL mode. The audit trail is hash-chained for tamper evidence
(SRS FR-ST-04). At-rest encryption is provided by the OS keystore in a packaged
build; this development build stores the DB under the per-user data directory
with 0600 permissions and documents the delta.

SRS refs: FR-ST-01..FR-ST-07, FR-DC-03..FR-DC-06, DR-01..DR-05.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS verdicts (
    url_hash          TEXT PRIMARY KEY,
    verdict_id        TEXT,
    verdict           TEXT NOT NULL,
    risk_score        INTEGER NOT NULL,
    confidence        REAL NOT NULL,
    categories        TEXT NOT NULL DEFAULT '[]',
    explanation       TEXT NOT NULL DEFAULT '',
    recommended_action TEXT NOT NULL DEFAULT 'allow',
    evidence          TEXT NOT NULL DEFAULT '[]',
    redirect_chain    TEXT NOT NULL DEFAULT '[]',
    engines           TEXT NOT NULL DEFAULT '{}',
    analyzed_at       TEXT,
    expires_at        REAL NOT NULL,
    signature_verified INTEGER NOT NULL DEFAULT 0,
    engine            TEXT NOT NULL DEFAULT 'endpoint'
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
"""


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


class Store:
    """Thread-safe SQLite store."""

    def __init__(self, path: Path | str, hash_chain: bool = True):
        self.path = Path(path)
        self.hash_chain = hash_chain
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    # ------------------------------------------------------------------ #
    # Verdict cache
    # ------------------------------------------------------------------ #
    def put_verdict(self, url_hash: str, verdict: dict, verified: bool = True,
                    engine: str = "endpoint") -> None:
        ttl = int(verdict.get("ttl_seconds") or 0)
        if verdict.get("verdict") == "unknown":
            ttl = min(ttl or 300, 300)
        expires = time.time() + max(ttl, 0)
        row = (
            url_hash,
            verdict.get("verdict_id"),
            verdict.get("verdict", "unknown"),
            int(verdict.get("risk_score", 0)),
            float(verdict.get("confidence", 0.0)),
            _canonical(verdict.get("categories") or []),
            verdict.get("explanation", ""),
            verdict.get("recommended_action", "allow"),
            _canonical(verdict.get("evidence") or []),
            _canonical(verdict.get("redirect_chain") or []),
            _canonical(verdict.get("engines") or {}),
            verdict.get("analyzed_at"),
            expires,
            1 if verified else 0,
            engine,
        )
        with self._lock:
            self._conn.execute(
                """INSERT INTO verdicts (url_hash, verdict_id, verdict, risk_score,
                       confidence, categories, explanation, recommended_action,
                       evidence, redirect_chain, engines, analyzed_at, expires_at,
                       signature_verified, engine)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(url_hash) DO UPDATE SET
                       verdict_id=excluded.verdict_id, verdict=excluded.verdict,
                       risk_score=excluded.risk_score, confidence=excluded.confidence,
                       categories=excluded.categories, explanation=excluded.explanation,
                       recommended_action=excluded.recommended_action,
                       evidence=excluded.evidence, redirect_chain=excluded.redirect_chain,
                       engines=excluded.engines, analyzed_at=excluded.analyzed_at,
                       expires_at=excluded.expires_at,
                       signature_verified=excluded.signature_verified,
                       engine=excluded.engine""",
                row,
            )
            self._conn.commit()

    def get_verdict(self, url_hash: str) -> dict | None:
        """Return an unexpired cached verdict, else None (FR-DC-03/04)."""
        with self._lock:
            cur = self._conn.execute(
                "SELECT * FROM verdicts WHERE url_hash = ?", (url_hash,)
            )
            row = cur.fetchone()
        if row is None:
            return None
        if row["expires_at"] < time.time():
            return None
        return {
            "verdict_id": row["verdict_id"],
            "verdict": row["verdict"],
            "risk_score": row["risk_score"],
            "confidence": row["confidence"],
            "categories": json.loads(row["categories"]),
            "explanation": row["explanation"],
            "recommended_action": row["recommended_action"],
            "evidence": json.loads(row["evidence"]),
            "redirect_chain": json.loads(row["redirect_chain"]),
            "engines": json.loads(row["engines"]),
            "analyzed_at": row["analyzed_at"],
            "ttl_seconds": int(max(0, row["expires_at"] - time.time())),
            "_cached": True,
            "_verified": bool(row["signature_verified"]),
            "_engine": row["engine"],
        }

    # ------------------------------------------------------------------ #
    # Audit trail
    # ------------------------------------------------------------------ #
    def _last_record_hash(self) -> str:
        cur = self._conn.execute(
            "SELECT record_hash FROM observations ORDER BY rowid DESC LIMIT 1"
        )
        row = cur.fetchone()
        return row["record_hash"] if row and row["record_hash"] else ""

    def record_observation(self, obs: dict) -> str:
        """Append a tamper-evident audit row. Returns the record hash."""
        with self._lock:
            prev = self._last_record_hash() if self.hash_chain else ""
            # SECURITY/INTEGRITY: coerce before hashing. SQLite returns
            # observed_at as REAL, so signing the raw int here and re-deriving
            # from the float on verify would break the chain on every row.
            observed_at = float(obs["observed_at"])
            body = _canonical(
                {
                    "observation_id": obs["observation_id"],
                    "event_id": obs.get("event_id"),
                    "observed_at": observed_at,
                    "source": obs["source"],
                    "host": obs.get("host"),
                    "url_hash": obs.get("url_hash"),
                    "disposition": obs["disposition"],
                    "verdict": obs.get("verdict"),
                    "risk_score": obs.get("risk_score"),
                }
            )
            record_hash = hashlib.sha256((prev + body).encode()).hexdigest()
            self._conn.execute(
                """INSERT OR REPLACE INTO observations
                   (observation_id, event_id, observed_at, source, attribution,
                    source_app, host, url_redacted, url_hash, disposition,
                    verdict, risk_score, prev_hash, record_hash)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    obs["observation_id"],
                    obs.get("event_id"),
                    observed_at,
                    obs["source"],
                    obs.get("attribution", "low"),
                    obs.get("source_app"),
                    obs.get("host"),
                    obs.get("url_redacted") if obs.get("store_url") else None,
                    obs.get("url_hash"),
                    obs["disposition"],
                    obs.get("verdict"),
                    obs.get("risk_score"),
                    prev,
                    record_hash,
                ),
            )
            self._conn.commit()
            return record_hash

    def verify_chain(self) -> tuple[bool, int]:
        """Recompute the hash chain. Returns (intact, rows_checked)."""
        with self._lock:
            rows = self._conn.execute(
                """SELECT observation_id, event_id, observed_at, source, host,
                          url_hash, disposition, verdict, risk_score,
                          prev_hash, record_hash
                   FROM observations ORDER BY rowid ASC"""
            ).fetchall()
        prev = ""
        for i, row in enumerate(rows):
            body = _canonical(
                {
                    "observation_id": row["observation_id"],
                    "event_id": row["event_id"],
                    "observed_at": row["observed_at"],
                    "source": row["source"],
                    "host": row["host"],
                    "url_hash": row["url_hash"],
                    "disposition": row["disposition"],
                    "verdict": row["verdict"],
                    "risk_score": row["risk_score"],
                }
            )
            expect = hashlib.sha256((prev + body).encode()).hexdigest()
            if row["record_hash"] != expect or (row["prev_hash"] or "") != prev:
                return False, i
            prev = expect
        return True, len(rows)

    def recent(self, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                """SELECT o.*, v.explanation, v.categories, v.recommended_action,
                          v.confidence, v.redirect_chain
                   FROM observations o
                   LEFT JOIN verdicts v ON v.url_hash = o.url_hash
                   ORDER BY o.observed_at DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            for key in ("categories", "redirect_chain"):
                try:
                    d[key] = json.loads(d.get(key) or "[]")
                except (TypeError, ValueError):
                    d[key] = []
            out.append(d)
        return out

    # ------------------------------------------------------------------ #
    # Durable queue
    # ------------------------------------------------------------------ #
    def enqueue(self, observation_id: str, payload: dict) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT OR REPLACE INTO queue
                   (observation_id, payload, attempts, next_attempt, created_at)
                   VALUES (?,?,0,0,?)""",
                (observation_id, _canonical(payload), time.time()),
            )
            self._conn.commit()

    def dequeue(self, limit: int = 10) -> list[tuple[str, dict, int]]:
        now = time.time()
        with self._lock:
            rows = self._conn.execute(
                """SELECT observation_id, payload, attempts FROM queue
                   WHERE next_attempt <= ? ORDER BY created_at ASC LIMIT ?""",
                (now, limit),
            ).fetchall()
        return [(r["observation_id"], json.loads(r["payload"]), r["attempts"]) for r in rows]

    def mark_attempt(self, observation_id: str, attempts: int, delay: float) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE queue SET attempts = ?, next_attempt = ? WHERE observation_id = ?",
                (attempts, time.time() + delay, observation_id),
            )
            self._conn.commit()

    def drop(self, observation_id: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM queue WHERE observation_id = ?", (observation_id,))
            self._conn.commit()

    def queue_len(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM queue").fetchone()[0])

    def drop_stale(self, max_age_seconds: float) -> int:
        cutoff = time.time() - max_age_seconds
        with self._lock:
            cur = self._conn.execute("DELETE FROM queue WHERE created_at < ?", (cutoff,))
            self._conn.commit()
            return cur.rowcount or 0

    def trim_queue(self, max_entries: int) -> int:
        """Drop oldest-first on overflow (FR-EH-02)."""
        with self._lock:
            n = self.queue_len()
            if n <= max_entries:
                return 0
            cur = self._conn.execute(
                """DELETE FROM queue WHERE observation_id IN (
                       SELECT observation_id FROM queue
                       ORDER BY created_at ASC LIMIT ?)""",
                (n - max_entries,),
            )
            self._conn.commit()
            return cur.rowcount or 0

    # ------------------------------------------------------------------ #
    # Meta (device identity, watermarks)
    # ------------------------------------------------------------------ #
    def get_meta(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            row = self._conn.execute("SELECT v FROM meta WHERE k = ?", (key,)).fetchone()
        return row["v"] if row else default

    def set_meta(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO meta (k, v) VALUES (?, ?) "
                "ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                (key, value),
            )
            self._conn.commit()

    def device_id(self) -> str:
        """Random per-install UUID — never hardware-derived (SRS NFR-PR-05)."""
        import uuid as _uuid

        existing = self.get_meta("device_id")
        if existing:
            return existing
        fresh = str(_uuid.uuid4())
        self.set_meta("device_id", fresh)
        return fresh

    # ------------------------------------------------------------------ #
    # Retention
    # ------------------------------------------------------------------ #
    def purge_older_than(self, days: int) -> int:
        cutoff = time.time() - days * 86400
        with self._lock:
            cur1 = self._conn.execute(
                "DELETE FROM observations WHERE observed_at < ?", (cutoff,)
            )
            self._conn.execute(
                "DELETE FROM verdicts WHERE expires_at < ?", (time.time(),)
            )
            self._conn.commit()
        return cur1.rowcount or 0

    def purge_all(self) -> None:
        with self._lock:
            for table in ("observations", "verdicts", "queue"):
                self._conn.execute(f"DELETE FROM {table}")
            self._conn.commit()
            self._conn.execute("VACUUM")

    def counters(self) -> dict:
        with self._lock:
            obs = self._conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
            ver = self._conn.execute("SELECT COUNT(*) FROM verdicts").fetchone()[0]
            q = self._conn.execute("SELECT COUNT(*) FROM queue").fetchone()[0]
            by_verdict = self._conn.execute(
                """SELECT verdict, COUNT(*) c FROM observations
                   WHERE verdict IS NOT NULL GROUP BY verdict ORDER BY c DESC"""
            ).fetchall()
        return {
            "observations": obs,
            "cached_verdicts": ver,
            "queued": q,
            "by_verdict": {r["verdict"]: r["c"] for r in by_verdict},
        }

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass
