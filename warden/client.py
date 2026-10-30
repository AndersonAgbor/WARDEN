"""Analysis Endpoint client.

Implements the client half of the frozen contract in SRS §5.4: retry with
exponential backoff and full jitter, a circuit breaker, a local egress rate
limit, idempotency keys, and mandatory HMAC verification of every verdict.

SRS refs: FR-AN-01..FR-AN-11, NFR-S-03/04, §5.4.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import random
import time
import urllib.error
import urllib.request
from collections import deque
from typing import Any

from . import CONTRACT_VERSION, __version__

#: Verdicts the endpoint may return (SRS Appendix A).
KNOWN_VERDICTS = frozenset(
    {
        "benign", "unknown", "suspicious", "phishing",
        "malware_distribution", "scam", "adult", "blocked_by_policy",
    }
)

ACTIONS = frozenset({"allow", "warn", "block", "quarantine"})


def canonical_json(obj: Any) -> bytes:
    """Byte-stable JSON used for both signing and verification."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


def sign_payload(payload: dict, secret: str) -> str:
    """HMAC-SHA256 over the payload excluding its ``signature`` field."""
    body = {k: v for k, v in payload.items() if k != "signature"}
    digest = hmac.new(secret.encode(), canonical_json(body), hashlib.sha256).digest()
    return base64.b64encode(digest).decode()


def verify_payload(payload: dict, secret: str) -> bool:
    """Constant-time verification of a signed verdict (NFR-S-04)."""
    sig = payload.get("signature")
    if not sig or not secret:
        return False
    try:
        expected = sign_payload(payload, secret)
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(sig, expected)


class SubmitResult:
    __slots__ = ("ok", "verdict", "error", "retryable", "code")

    def __init__(self, ok: bool, verdict: dict | None = None, error: str | None = None,
                 retryable: bool = False, code: str | None = None):
        self.ok = ok
        self.verdict = verdict
        self.error = error
        self.retryable = retryable
        self.code = code

    def __repr__(self) -> str:  # pragma: no cover
        return f"SubmitResult(ok={self.ok}, error={self.error}, code={self.code})"


class CircuitOpen(Exception):
    pass


class EndpointClient:
    def __init__(self, config):
        self.cfg = config
        self.base_url = str(config.get("endpoint.base_url", "")).rstrip("/")
        self.token = config.get("endpoint.token", "") or ""
        self.secret = config.get("endpoint.signing_secret", "") or ""
        self.verify = bool(config.get("endpoint.verify_signature", True))
        self.timeout = float(config.get("endpoint.request_timeout_ms", 8000)) / 1000.0
        self.max_attempts = int(config.get("endpoint.max_attempts", 4))
        self.rate_limit = int(config.get("endpoint.rate_limit_per_minute", 60))
        self.dry_run = bool(config.dry_run)

        self._recent: deque[float] = deque()
        self._consecutive_failures = 0
        self._open_until = 0.0
        self.stats = {"submitted": 0, "ok": 0, "failed": 0, "verified_fail": 0, "rate_limited": 0}

    # ------------------------------------------------------------------ #
    # Guards
    # ------------------------------------------------------------------ #
    def _breaker_open(self) -> bool:
        return time.time() < self._open_until

    def _record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._consecutive_failures >= 5:
            self._open_until = time.time() + 60.0
            self._consecutive_failures = 0

    def _record_success(self) -> None:
        self._consecutive_failures = 0
        self._open_until = 0.0

    def _rate_ok(self) -> bool:
        now = time.time()
        while self._recent and now - self._recent[0] > 60:
            self._recent.popleft()
        if len(self._recent) >= self.rate_limit:
            return False
        self._recent.append(now)
        return True

    # ------------------------------------------------------------------ #
    # HTTP
    # ------------------------------------------------------------------ #
    def _post(self, path: str, payload: dict, idempotency_key: str) -> tuple[int, dict | None, str | None]:
        url = f"{self.base_url}{path}"
        data = canonical_json(payload)
        req = urllib.request.Request(url, data=data, method="POST")
        req.add_header("Content-Type", "application/json; charset=utf-8")
        req.add_header("Accept", "application/json")
        req.add_header("Idempotency-Key", idempotency_key)
        req.add_header("X-Warden-Request-Id", idempotency_key[:36])
        req.add_header("User-Agent", f"warden-agent/{__version__}")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read()
                return resp.status, json.loads(body.decode("utf-8")), None
        except urllib.error.HTTPError as exc:
            detail = None
            try:
                detail = json.loads(exc.read().decode("utf-8"))
            except (ValueError, OSError):
                pass
            code = None
            if isinstance(detail, dict):
                code = (detail.get("error") or {}).get("code")
            return exc.code, detail, code
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return 0, None, str(exc)

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def analyze(self, observation: dict) -> SubmitResult:
        """Submit one observation and return a verified verdict."""
        key = observation.get("_idempotency_key") or observation.get("observation_id", "")

        if self.dry_run:
            return SubmitResult(True, self._local_verdict(observation, "dry-run"))

        if not self.base_url:
            return SubmitResult(False, error="no endpoint configured", retryable=False)

        if self._breaker_open():
            return SubmitResult(False, error="circuit open", retryable=True, code="circuit_open")

        if not self._rate_ok():
            self.stats["rate_limited"] += 1
            return SubmitResult(False, error="local rate limit", retryable=True, code="rate_limited")

        payload = {k: v for k, v in observation.items() if not k.startswith("_")}
        delay = 0.5
        last_error = "unknown"
        last_code = None
        retryable = False

        for attempt in range(1, self.max_attempts + 1):
            self.stats["submitted"] += 1
            status, body, code = self._post("/analyze", payload, key)

            if status == 200 and isinstance(body, dict):
                verdict = self._validate(body)
                if verdict is None:
                    self.stats["verified_fail"] += 1
                    self._record_failure()
                    return SubmitResult(False, error="signature or schema verification failed",
                                        retryable=False, code="verify_failed")
                self._record_success()
                self.stats["ok"] += 1
                return SubmitResult(True, verdict)

            # Non-retryable client errors.
            if status in (400, 401, 403, 413, 422):
                self.stats["failed"] += 1
                self._record_failure()
                return SubmitResult(False, error=f"HTTP {status}", retryable=False,
                                    code=code or f"http_{status}")

            retryable = status == 0 or status == 429 or status >= 500
            last_error = f"HTTP {status}" if status else f"transport: {code}"
            last_code = code or (f"http_{status}" if status else "transport")

            if not retryable or attempt == self.max_attempts:
                break
            # Exponential backoff with full jitter (FR-AN-05).
            time.sleep(delay * (0.5 + random.random()))
            delay = min(delay * 2, 15.0)

        self.stats["failed"] += 1
        self._record_failure()
        return SubmitResult(False, error=last_error, retryable=retryable, code=last_code)

    def _validate(self, body: dict) -> dict | None:
        """Schema-normalize and, if configured, cryptographically verify (FR-AN-09)."""
        if not isinstance(body, dict):
            return None
        if "verdict" not in body or "observation_id" not in body:
            return None

        if self.verify:
            if not self.secret:
                # Refusing to accept unverified verdicts is the safe default.
                return None
            if not verify_payload(body, self.secret):
                return None
        verified = bool(self.verify)

        verdict = str(body.get("verdict", "unknown")).lower()
        if verdict not in KNOWN_VERDICTS:
            # FR-AN-10: preserve the unknown value for audit, treat as unknown.
            body.setdefault("_raw_verdict", body.get("verdict"))
            verdict = "unknown"

        action = str(body.get("recommended_action", "allow")).lower()
        if action not in ACTIONS:
            action = "allow"

        try:
            score = max(0, min(100, int(body.get("risk_score", 0))))
        except (TypeError, ValueError):
            score = 0
        try:
            confidence = max(0.0, min(1.0, float(body.get("confidence", 0.0))))
        except (TypeError, ValueError):
            confidence = 0.0

        out = dict(body)
        out.update(
            {
                "verdict": verdict,
                "risk_score": score,
                "confidence": confidence,
                "recommended_action": action,
                "categories": list(body.get("categories") or []),
                "evidence": list(body.get("evidence") or []),
                "redirect_chain": list(body.get("redirect_chain") or []),
                "explanation": str(body.get("explanation") or "")[:600],
                "ttl_seconds": int(body.get("ttl_seconds") or 300),
                "_verified": verified,
                "_cached": False,
            }
        )
        return out

    def _local_verdict(self, observation: dict, reason: str) -> dict:
        return {
            "observation_id": observation.get("observation_id", ""),
            "verdict_id": "local-" + str(observation.get("observation_id", ""))[:8],
            "verdict": "unknown",
            "risk_score": 0,
            "confidence": 0.0,
            "categories": [],
            "explanation": f"Not analyzed ({reason}): the agent was configured not to transmit.",
            "recommended_action": "allow",
            "evidence": [],
            "redirect_chain": [],
            "ttl_seconds": 60,
            "engines": {"local": "none"},
            "_verified": False,
            "_cached": False,
        }

    def health(self) -> tuple[bool, dict | None]:
        url = f"{self.base_url}/health"
        req = urllib.request.Request(url, method="GET")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                return True, json.loads(resp.read().decode("utf-8"))
        except Exception:
            return False, None

    @property
    def degraded(self) -> bool:
        return self._breaker_open()
