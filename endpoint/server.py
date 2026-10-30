"""WARDEN Analysis Endpoint — stdlib-only HTTP/JSON service.

Implements the server half of the frozen contract in SRS §5.4. Deliberately
dependency-free (``http.server`` + ``json``) so it runs anywhere Python 3.11+
exists, with no install step.

    python3 -m endpoint.server --port 8787 --secret devsecret

Endpoints
---------
GET  /v1/health
POST /v1/analyze           -> verdict
POST /v1/analyze:batch     -> [verdict]
GET  /v1/verdicts/{id}
POST /v1/feedback
GET  /                     -> service info

SRS refs: §5.4.1-§5.4.7.
"""

from __future__ import annotations

import argparse
import hmac
import json
import logging
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .analyzer import ANALYZER_VERSION, analyze

log = logging.getLogger("warden.endpoint")

CONTRACT_VERSION = "1.0"
DEFAULT_SECRET = "devsecret"
MAX_BODY = 1 << 20  # 1 MiB
DEFAULT_WORKERS = 32
REQUEST_TIMEOUT_S = 10


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _sign(payload: dict, secret: str) -> str:
    import base64
    import hashlib

    body = {k: v for k, v in payload.items() if k != "signature"}
    blob = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode()
    return base64.b64encode(hmac.new(secret.encode(), blob, hashlib.sha256).digest()).decode()


class State:
    """In-memory verdict index + counters. Ephemeral by design."""

    def __init__(self) -> None:
        self.verdicts: dict[str, dict] = {}
        self.lock = threading.Lock()
        self.started = time.monotonic()
        self.counts = {"analyze": 0, "batch": 0, "errors": 0, "feedback": 0}
        self.by_verdict: dict[str, int] = {}

    def remember(self, verdict: dict) -> None:
        with self.lock:
            self.verdicts[verdict["verdict_id"]] = verdict
            name = verdict.get("verdict", "unknown")
            self.by_verdict[name] = self.by_verdict.get(name, 0) + 1
            if len(self.verdicts) > 5000:
                for _ in range(1000):
                    self.verdicts.pop(next(iter(self.verdicts)), None)

    def increment(self, counter: str) -> None:
        with self.lock:
            self.counts[counter] += 1

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "counts": dict(self.counts),
                "by_verdict": dict(self.by_verdict),
            }


def build_verdict(observation: dict, *, secret: str = DEFAULT_SECRET,
                  state: State | None = None) -> dict:
    """Run the analyzer and assemble a signed, contract-complete response."""
    url = str(observation.get("url") or "")
    observation_context = observation.get("context")
    if not isinstance(observation_context, dict):
        observation_context = {}
    context = {
        "host": observation.get("host"),
        "flags": observation.get("flags") if isinstance(observation.get("flags"), list) else [],
        "outer_url": observation_context.get("outer_url"),
        "source": observation.get("source"),
    }
    result = analyze(url, context)

    verdict = dict(result)
    observation_id = observation.get("observation_id")
    verdict["observation_id"] = (
        observation_id if isinstance(observation_id, str) and observation_id else str(uuid.uuid4())
    )
    verdict["verdict_id"] = "v_" + uuid.uuid4().hex[:16]
    verdict["analyzed_at"] = now_iso()
    verdict.setdefault("engines", {"heuristics": ANALYZER_VERSION})
    verdict.setdefault("evidence", [])
    verdict.setdefault("redirect_chain", [url] if url else [])
    verdict["signature"] = _sign(verdict, secret)
    if state is not None:
        state.remember(verdict)
    return verdict


class WardenHTTPServer(ThreadingHTTPServer):
    """Threaded server with a hard connection limit and per-connection timeout."""

    daemon_threads = True
    request_queue_size = 128

    def __init__(self, address, handler, *, secret: str, token: str, workers: int) -> None:
        if workers < 1:
            raise ValueError("workers must be at least 1")
        self.secret = secret
        self.required_token = token
        self.state = State()
        self._worker_slots = threading.BoundedSemaphore(workers)
        super().__init__(address, handler)

    def get_request(self):
        request, address = super().get_request()
        request.settimeout(REQUEST_TIMEOUT_S)
        return request, address

    def process_request(self, request, client_address) -> None:
        if not self._worker_slots.acquire(blocking=False):
            try:
                body = b'{"error":{"code":"overloaded","message":"server busy"}}'
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode("ascii")
                    + b"X-Warden-Contract: " + CONTRACT_VERSION.encode("ascii") + b"\r\n"
                    b"Connection: close\r\n\r\n"
                    + body
                )
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._worker_slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._worker_slots.release()


class Handler(BaseHTTPRequestHandler):
    server_version = f"WardenEndpoint/{CONTRACT_VERSION}"
    protocol_version = "HTTP/1.1"

    # -- helpers ----------------------------------------------------------- #
    def log_message(self, fmt, *args):  # quieter default logging
        log.debug("%s - %s", self.address_string(), fmt % args)

    def _send(self, status: int, payload: dict | list) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Warden-Contract", CONTRACT_VERSION)
        request_id = self.headers.get("X-Warden-Request-Id", "")
        if request_id and all(0x20 <= ord(char) <= 0x7e for char in request_id[:128]):
            self.send_header("X-Warden-Request-Id", request_id[:128])
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _error(self, status: int, code: str, message: str) -> None:
        self.server.state.increment("errors")
        self._send(status, {"error": {"code": code, "message": message,
                                      "request_id": uuid.uuid4().hex[:12]}})

    def _read_json(self) -> dict | None:
        try:
            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                return None
            length = int(raw_length)
        except ValueError:
            return None
        if length <= 0 or length > MAX_BODY:
            return None
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            return payload if isinstance(payload, dict) else None
        except (ValueError, UnicodeDecodeError):
            return None

    def _authorized(self) -> bool:
        if not self.server.required_token:
            return True
        header = self.headers.get("Authorization") or ""
        return hmac.compare_digest(header, f"Bearer {self.server.required_token}")

    # -- routes ------------------------------------------------------------ #
    def do_GET(self) -> None:  # noqa: N802
        path = self.path.partition("?")[0]
        if path in ("/", "/v1", "/v1/"):
            self._send(200, {
                "service": "WARDEN Analysis Endpoint",
                "contract_version": CONTRACT_VERSION,
                "analyzer": ANALYZER_VERSION,
                "uptime_s": round(time.monotonic() - self.server.state.started, 1),
                **self.server.state.snapshot(),
            })
            return
        if path in ("/health", "/v1/health"):
            self._send(200, {"status": "ok", "contract_version": CONTRACT_VERSION})
            return
        if path.startswith("/v1/verdicts/"):
            if not self._authorized():
                self._error(401, "invalid_token", "missing or invalid bearer token")
                return
            vid = path.rsplit("/", 1)[-1]
            with self.server.state.lock:
                found = self.server.state.verdicts.get(vid)
            if found:
                self._send(200, found)
            else:
                self._error(404, "not_found", "unknown verdict_id")
            return
        self._error(404, "not_found", f"no route for {path}")

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.partition("?")[0]
        if not self._authorized():
            self._error(401, "invalid_token", "missing or invalid bearer token")
            return

        body = self._read_json()
        if body is None:
            self._error(400, "malformed_body", "body must be JSON and under 1 MiB")
            return

        if path == "/v1/analyze":
            observation = body
            url = observation.get("url")
            if not isinstance(url, str) or not url.strip():
                self._error(400, "malformed_url", "missing required field 'url'")
                return
            try:
                verdict = build_verdict(observation, secret=self.server.secret,
                                        state=self.server.state)
            except Exception as exc:  # noqa: BLE001 - never 500 without a code
                log.exception("analyze failed")
                self._error(500, "server_error", f"analysis failed: {type(exc).__name__}")
                return
            self.server.state.increment("analyze")
            self._send(200, verdict)
            return

        if path == "/v1/analyze:batch":
            observations = body.get("observations")
            if not isinstance(observations, list) or not observations:
                self._error(400, "malformed_body", "'observations' must be a non-empty array")
                return
            if len(observations) > 50:
                self._error(413, "payload_too_large", "max 50 observations per batch")
                return
            verdicts = []
            for observation in observations:
                if (
                    not isinstance(observation, dict)
                    or not isinstance(observation.get("url"), str)
                    or not observation["url"].strip()
                ):
                    verdicts.append(self._failed_verdict(observation))
                    continue
                try:
                    verdicts.append(build_verdict(observation, secret=self.server.secret,
                                                  state=self.server.state))
                except Exception:  # noqa: BLE001 - one bad entry must not fail the batch
                    log.exception("batch analysis failed")
                    verdicts.append(self._failed_verdict(observation))
            self.server.state.increment("batch")
            self._send(200, {"verdicts": verdicts})
            return

        if path == "/v1/feedback":
            verdict_id = body.get("verdict_id")
            if not isinstance(verdict_id, str) or not verdict_id.strip():
                self._error(400, "malformed_body", "missing 'verdict_id'")
                return
            feedback = body.get("feedback")
            if not isinstance(feedback, str) or feedback not in {"correct", "false_positive", "false_negative"}:
                self._error(400, "malformed_body", "'feedback' must be correct, false_positive, or false_negative")
                return
            self.server.state.increment("feedback")
            log.info("feedback: %s -> %s", body.get("verdict_id"), body.get("feedback"))
            self._send(202, {"accepted": True})
            return

        self._error(404, "not_found", f"no route for {path}")

    @staticmethod
    def _failed_verdict(observation: object) -> dict:
        observation_id = (
            observation.get("observation_id", "")
            if isinstance(observation, dict)
            else ""
        )
        if not isinstance(observation_id, str):
            observation_id = ""
        return {
            "observation_id": observation_id,
            "verdict": "unknown", "risk_score": 0, "confidence": 0.0,
            "categories": [], "explanation": "Analysis failed for this entry.",
            "recommended_action": "allow", "evidence": [],
            "redirect_chain": [], "ttl_seconds": 300,
            "engines": {"heuristics": ANALYZER_VERSION},
            "analyzed_at": now_iso(), "verdict_id": "v_err" + uuid.uuid4().hex[:10],
            "error": "server_error",
        }


def serve(host: str = "127.0.0.1", port: int = 8787, secret: str = DEFAULT_SECRET,
          token: str = "", workers: int = DEFAULT_WORKERS) -> WardenHTTPServer:
    return WardenHTTPServer((host, port), Handler, secret=secret, token=token,
                            workers=workers)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="endpoint.server",
                                     description="WARDEN analysis endpoint")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--secret", default=DEFAULT_SECRET,
                        help="HMAC secret used to sign verdicts (must match the agent)")
    parser.add_argument("--token", default="", help="require this bearer token")
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS,
                        help="maximum simultaneous request connections")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )
    if args.secret == DEFAULT_SECRET and args.host not in {"127.0.0.1", "localhost", "::1"}:
        log.warning("using the development signing secret on a non-loopback interface")
    if not args.token and args.host not in {"127.0.0.1", "localhost", "::1"}:
        log.warning("API bearer authentication is disabled on a non-loopback interface")
    httpd = serve(args.host, args.port, args.secret, args.token, args.workers)
    log.info("analysis endpoint listening on http://%s:%d/v1 (analyzer %s)",
             args.host, args.port, ANALYZER_VERSION)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        log.info("shutting down")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
