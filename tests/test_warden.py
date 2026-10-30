"""Tests for the WARDEN agent: URL handling, signing, store, and end-to-end flow.

The end-to-end tests run the real pipeline against a stub endpoint that records
exactly what was transmitted, so the privacy guarantees (SRS PR-01/PR-02) are
asserted rather than assumed.

    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from warden import urlutil  # noqa: E402
from warden.agent import Agent  # noqa: E402
from warden.capture import CaptureEvent  # noqa: E402
from warden.client import EndpointClient, sign_payload, verify_payload  # noqa: E402
from warden.config import Config  # noqa: E402
from warden.store import Store  # noqa: E402

SECRET = "unit-test-secret"


# --------------------------------------------------------------------------- #
# Stub endpoint
# --------------------------------------------------------------------------- #
class StubEndpoint:
    """Minimal signed-verdict endpoint that records request bodies."""

    def __init__(self, secret: str = SECRET, verdict: str = "suspicious",
                 risk: int = 70, action: str = "warn", ttl: int = 3600):
        self.secret = secret
        self.verdict_name = verdict
        self.risk = risk
        self.action = action
        self.ttl = ttl
        self.received: list[dict] = []
        self.requests = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _json(self, status, payload):
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):  # noqa: N802
                self._json(200, {"status": "ok", "contract_version": "1.0"})

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode())
                outer.received.append(body)
                outer.requests += 1
                verdict = {
                    "observation_id": body.get("observation_id", ""),
                    "verdict_id": "v_" + uuid.uuid4().hex[:8],
                    "verdict": outer.verdict_name,
                    "risk_score": outer.risk,
                    "confidence": 0.8,
                    "categories": ["test"],
                    "explanation": "Stub verdict for testing.",
                    "recommended_action": outer.action,
                    "evidence": [{"kind": "lexical", "summary": "stub", "severity": "medium",
                                  "detail": {}}],
                    "redirect_chain": [body.get("url", "")],
                    "ttl_seconds": outer.ttl,
                    "analyzed_at": datetime.now(timezone.utc).isoformat(),
                    "engines": {"stub": "1.0"},
                }
                verdict["signature"] = sign_payload(verdict, outer.secret)
                self._json(200, verdict)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._httpd.daemon_threads = True
        self.port = self._httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}/v1"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self):
        self._httpd.shutdown()
        self._httpd.server_close()


class RecordingPopups:
    """Stand-in for PopupService that records instead of rendering."""

    def __init__(self):
        self.shown: list[dict] = []

    def start(self):
        pass

    def stop(self):
        pass

    def submit(self, verdict, observation=None):
        self.shown.append({"verdict": verdict, "observation": observation or {}})

    def show_now(self, verdict, observation=None):
        self.submit(verdict, observation)
        return "dismiss"


def make_config(endpoint_url: str, **overrides) -> Config:
    data = {
        "endpoint": {
            "base_url": endpoint_url,
            "signing_secret": SECRET,
            "verify_signature": True,
            "max_attempts": 1,
            "rate_limit_per_minute": 600,
        },
        "presentation": {"popup_style": "none", "quiet_mode": True, "threshold": "suspicious"},
        "dedup": {"window_seconds": 30},
    }
    for key, value in overrides.items():
        data.setdefault(key, {}).update(value) if isinstance(value, dict) else data.update({key: value})
    return Config(data)


class AgentFixture:
    """Context helper: temp store + stub endpoint + agent."""

    def __init__(self, **cfg_overrides):
        self.tmp = tempfile.TemporaryDirectory()
        self.endpoint = StubEndpoint()
        self.store = Store(Path(self.tmp.name) / "test.db")
        self.popups = RecordingPopups()
        self.cfg = make_config(self.endpoint.base_url, **cfg_overrides)
        self.agent = Agent(self.cfg, store=self.store, popups=self.popups, channels=[])

    def close(self):
        self.endpoint.stop()
        self.store.close()
        self.tmp.cleanup()


# --------------------------------------------------------------------------- #
# URL utilities
# --------------------------------------------------------------------------- #
class TestExtraction(unittest.TestCase):
    def test_scheme_url(self):
        self.assertEqual(urlutil.extract_urls("go to https://example.com/x now"),
                         ["https://example.com/x"])

    def test_bare_domain(self):
        self.assertEqual(urlutil.extract_urls("see example.com/path"), ["example.com/path"])

    def test_trailing_punctuation_trimmed(self):
        self.assertEqual(urlutil.extract_urls("visit https://example.com."), ["https://example.com"])

    def test_parenthesis_balancing(self):
        got = urlutil.extract_urls("(see https://en.wikipedia.org/wiki/Foo_(bar))")
        self.assertEqual(got, ["https://en.wikipedia.org/wiki/Foo_(bar)"])

    def test_non_tld_word_ignored(self):
        self.assertEqual(urlutil.extract_urls("edit config.toml and setup.py"), [])

    def test_multiple_distinct(self):
        got = urlutil.extract_urls("https://a.com/1 and https://b.com/2")
        self.assertEqual(got, ["https://a.com/1", "https://b.com/2"])

    def test_duplicate_collapsed(self):
        self.assertEqual(len(urlutil.extract_urls("https://a.com/x https://a.com/x")), 1)

    def test_empty_and_none(self):
        self.assertEqual(urlutil.extract_urls(""), [])
        self.assertEqual(urlutil.extract_urls(None), [])

    def test_control_chars_stripped(self):
        got = urlutil.extract_urls("https://exa\x00mple.com/\u202eabc")
        self.assertTrue(all("\x00" not in u and "\u202e" not in u for u in got))


class TestCanonicalize(unittest.TestCase):
    def test_lowercases_scheme_and_host(self):
        self.assertEqual(urlutil.canonicalize("HTTPS://Example.COM/Path"),
                         "https://example.com/Path")

    def test_drops_fragment(self):
        self.assertEqual(urlutil.canonicalize("https://a.com/x#frag"), "https://a.com/x")

    def test_strips_default_port(self):
        self.assertEqual(urlutil.canonicalize("https://a.com:443/x"), "https://a.com/x")

    def test_keeps_non_default_port(self):
        self.assertEqual(urlutil.canonicalize("https://a.com:8443/x"), "https://a.com:8443/x")

    def test_adds_scheme_when_missing(self):
        self.assertEqual(urlutil.canonicalize("example.com/x"), "http://example.com/x")

    def test_idempotent(self):
        once = urlutil.canonicalize("HTTPS://Example.COM:443/a?b=1#c")
        self.assertEqual(urlutil.canonicalize(once), once)

    def test_garbage_returns_empty(self):
        for bad in ("", "   ", "http://", "::::"):
            self.assertEqual(urlutil.canonicalize(bad), "")

    def test_preserves_userinfo_for_obfuscation_detection(self):
        self.assertIn("@", urlutil.canonicalize("http://user@evil.tld/x"))


class TestRedaction(unittest.TestCase):
    def test_sensitive_value_replaced(self):
        out, stripped, applied = urlutil.redact("https://a.com/?token=SUPERSECRET")
        self.assertNotIn("SUPERSECRET", out)
        self.assertIn("token", stripped)
        self.assertTrue(applied)

    def test_tracking_removed_entirely(self):
        out, stripped, _ = urlutil.redact("https://a.com/?utm_source=x&id=7")
        self.assertNotIn("utm_source", out)
        self.assertIn("id=7", out)

    def test_hipaa_style_path_segment(self):
        out, stripped, applied = urlutil.redact(
            "https://a.com/reset/AbCdEf0123456789XyZ0123456789")
        self.assertNotIn("AbCdEf0123456789XyZ0123456789", out)
        self.assertTrue(applied)

    def test_jwt_like_value_redacted_even_with_unknown_name(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        out, _, applied = urlutil.redact(f"https://a.com/?weird={jwt}")
        self.assertNotIn(jwt, out)
        self.assertTrue(applied)

    def test_clean_url_untouched(self):
        url = "https://example.com/page?id=42"
        out, stripped, applied = urlutil.redact(url)
        self.assertEqual(out, url)
        self.assertFalse(applied)

    def test_never_returns_secret_in_stripped_names(self):
        _, stripped, _ = urlutil.redact("https://a.com/?token=LEAKME")
        self.assertNotIn("LEAKME", " ".join(stripped))

    def test_extra_sensitive_param(self):
        out, _, applied = urlutil.redact("https://a.com/?corp=xyz",
                                         extra_sensitive=["corp"])
        self.assertNotIn("xyz", out)
        self.assertTrue(applied)


class TestRedirectAndFlags(unittest.TestCase):
    def test_unwrap_redirector(self):
        inner = urlutil.unwrap_redirector("https://bit.ly/abc?url=https://evil.tld/x")
        self.assertEqual(inner, "https://evil.tld/x")

    def test_unwrap_returns_none_when_absent(self):
        self.assertIsNone(urlutil.unwrap_redirector("https://a.com/?x=1"))

    def test_registrable_domain_multi_part(self):
        self.assertEqual(urlutil.registrable_domain("www.bbc.co.uk"), "bbc.co.uk")

    def test_registrable_domain_simple(self):
        self.assertEqual(urlutil.registrable_domain("a.b.example.com"), "example.com")

    def test_punycode_flag(self):
        self.assertIn("punycode_host", urlutil.flags_for("https://xn--80ak6aa92e.com/"))

    def test_mixed_script_flag(self):
        host = "https://\u0430pple.com/"  # Cyrillic а
        self.assertIn("mixed_script_host", urlutil.flags_for(host))

    def test_host_of_strips_userinfo(self):
        self.assertEqual(urlutil.host_of("http://user@evil.tld/x"), "evil.tld")


# --------------------------------------------------------------------------- #
# Signing
# --------------------------------------------------------------------------- #
class TestSigning(unittest.TestCase):
    def test_roundtrip(self):
        payload = {"verdict": "benign", "risk_score": 0}
        payload["signature"] = sign_payload(payload, SECRET)
        self.assertTrue(verify_payload(payload, SECRET))

    def test_tamper_detected(self):
        payload = {"verdict": "benign", "risk_score": 0}
        payload["signature"] = sign_payload(payload, SECRET)
        payload["verdict"] = "malicious"
        self.assertFalse(verify_payload(payload, SECRET))

    def test_wrong_secret_rejected(self):
        payload = {"verdict": "benign"}
        payload["signature"] = sign_payload(payload, SECRET)
        self.assertFalse(verify_payload(payload, "other"))

    def test_missing_signature_rejected(self):
        self.assertFalse(verify_payload({"verdict": "benign"}, SECRET))


# --------------------------------------------------------------------------- #
# Store
# --------------------------------------------------------------------------- #
class TestStore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "s.db")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_verdict_cache_roundtrip(self):
        v = {"verdict": "phishing", "risk_score": 90, "confidence": 0.9,
             "categories": ["phishing"], "explanation": "x", "recommended_action": "block",
             "evidence": [], "redirect_chain": [], "engines": {}, "ttl_seconds": 3600,
             "analyzed_at": "2026-01-01T00:00:00Z", "verdict_id": "v1"}
        self.store.put_verdict("h1", v)
        got = self.store.get_verdict("h1")
        self.assertIsNotNone(got)
        self.assertEqual(got["verdict"], "phishing")

    def test_expired_verdict_not_returned(self):
        v = {"verdict": "benign", "risk_score": 0, "confidence": 1.0, "categories": [],
             "explanation": "", "recommended_action": "allow", "evidence": [],
             "redirect_chain": [], "engines": {}, "ttl_seconds": -1,
             "analyzed_at": "2026-01-01T00:00:00Z"}
        self.store.put_verdict("h2", v)
        self.assertIsNone(self.store.get_verdict("h2"))

    def test_unknown_verdict_ttl_capped(self):
        v = {"verdict": "unknown", "risk_score": 10, "confidence": 0.2, "categories": [],
             "explanation": "", "recommended_action": "allow", "evidence": [],
             "redirect_chain": [], "engines": {}, "ttl_seconds": 99999,
             "analyzed_at": "2026-01-01T00:00:00Z"}
        self.store.put_verdict("h3", v)
        got = self.store.get_verdict("h3")
        self.assertLessEqual(got["ttl_seconds"], 300)

    def test_hash_chain_intact(self):
        for i in range(5):
            self.store.record_observation({
                "observation_id": f"o{i}", "event_id": "e", "observed_at": 1000 + i,
                "source": "clipboard", "host": "a.com", "url_hash": f"h{i}",
                "disposition": "submitted", "verdict": "benign", "risk_score": 0,
            })
        intact, checked = self.store.verify_chain()
        self.assertTrue(intact)
        self.assertEqual(checked, 5)

    def test_hash_chain_detects_tampering(self):
        for i in range(3):
            self.store.record_observation({
                "observation_id": f"o{i}", "event_id": "e", "observed_at": 1000 + i,
                "source": "clipboard", "host": "a.com", "url_hash": f"h{i}",
                "disposition": "submitted", "verdict": "benign", "risk_score": 0,
            })
        self.store._conn.execute(
            "UPDATE observations SET verdict='phishing' WHERE observation_id='o1'")
        self.store._conn.commit()
        intact, _ = self.store.verify_chain()
        self.assertFalse(intact)

    def test_queue_roundtrip_and_drop(self):
        self.store.enqueue("q1", {"url": "https://a.com"})
        self.assertEqual(self.store.queue_len(), 1)
        items = self.store.dequeue()
        self.assertEqual(items[0][0], "q1")
        self.store.drop("q1")
        self.assertEqual(self.store.queue_len(), 0)

    def test_queue_trim_drops_oldest(self):
        for i in range(5):
            self.store.enqueue(f"q{i}", {"url": f"https://a.com/{i}"})
        self.store.trim_queue(2)
        self.assertEqual(self.store.queue_len(), 2)

    def test_device_id_stable(self):
        first = self.store.device_id()
        self.assertEqual(first, self.store.device_id())


# --------------------------------------------------------------------------- #
# End-to-end
# --------------------------------------------------------------------------- #
class TestEndToEnd(unittest.TestCase):
    def setUp(self):
        self.fx = AgentFixture()

    def tearDown(self):
        self.fx.close()

    def _event(self, text, **kw):
        return CaptureEvent(text=text, source="clipboard", source_app="TestApp",
                            attribution="medium", **kw)

    def test_url_produces_verdict(self):
        results = self.fx.agent.handle_event(self._event("https://example.com/a"))
        self.assertEqual(len(results), 1)
        self.assertIsNotNone(results[0]["verdict"])
        self.assertEqual(results[0]["disposition"], "submitted")

    def test_popup_shown_for_suspicious(self):
        self.fx.agent.handle_event(self._event("https://example.com/a"))
        self.assertEqual(len(self.fx.popups.shown), 1)

    def test_no_popup_for_benign_in_quiet_mode(self):
        fx = AgentFixture()
        fx.endpoint.verdict_name = "benign"
        fx.endpoint.risk = 0
        fx.endpoint.action = "allow"
        try:
            fx.agent.handle_event(self._event("https://example.com/a"))
            self.assertEqual(len(fx.popups.shown), 0)
        finally:
            fx.close()

    def test_dedup_suppresses_repeat(self):
        self.fx.agent.handle_event(self._event("https://example.com/a"))
        before = self.fx.endpoint.requests
        results = self.fx.agent.handle_event(self._event("https://example.com/a"))
        self.assertEqual(results[0]["disposition"], "deduplicated")
        self.assertEqual(self.fx.endpoint.requests, before)

    def test_cache_prevents_second_request_after_dedup_window(self):
        self.fx.agent.handle_event(self._event("https://example.com/a"))
        self.fx.agent.dedup_window = 0  # disable dedup, force cache path
        self.fx.agent._seen.clear()
        before = self.fx.endpoint.requests
        results = self.fx.agent.handle_event(self._event("https://example.com/a"))
        self.assertEqual(results[0]["disposition"], "cache_hit")
        self.assertEqual(self.fx.endpoint.requests, before)

    def test_secret_never_transmitted(self):
        """The single most important privacy property (SRS PR-01/PR-02)."""
        self.fx.agent.handle_event(
            self._event("https://example.com/reset?token=TOPSECRET123&utm_source=nl"))
        self.assertTrue(self.fx.endpoint.received)
        wire = json.dumps(self.fx.endpoint.received[0])
        # Values must never leave the machine.
        self.assertNotIn("TOPSECRET123", wire)
        self.assertNotIn("utm_source=nl", wire)
        self.assertNotIn("token=TOPSECRET", wire)
        # Parameter NAMES are intentionally retained (PR-02) so the endpoint can
        # reason about the shape of the URL without receiving the secret.
        self.assertIn("token", wire)
        self.assertIn("utm_source", wire)
        # And the display field must be built from the redacted form.
        self.assertEqual(self.fx.endpoint.received[0]["url_display"],
                         self.fx.endpoint.received[0]["url"])

    def test_free_text_not_transmitted(self):
        self.fx.agent.handle_event(
            self._event("Hey Bob, here is the link https://example.com/a — keep it quiet"))
        wire = json.dumps(self.fx.endpoint.received[0])
        self.assertNotIn("keep it quiet", wire)
        self.assertNotIn("Hey Bob", wire)

    def test_observation_matches_contract(self):
        self.fx.agent.handle_event(self._event("https://example.com/a"))
        payload = self.fx.endpoint.received[0]
        for field in ("event_id", "observation_id", "url", "observed_at", "source",
                      "attribution", "flags", "redaction", "client"):
            self.assertIn(field, payload)
        self.assertEqual(payload["client"]["contract_version"], "1.0")
        self.assertIn("redaction", payload)

    def test_invalid_url_not_submitted(self):
        results = self.fx.agent.handle_event(self._event("just some prose, no links"))
        self.assertEqual(results, [])
        self.assertEqual(self.fx.endpoint.received, [])

    def test_unsigned_verdict_rejected(self):
        """A forged verdict must never reach the user (SRS NFR-S-04)."""
        self.fx.endpoint.secret = "attacker-secret"  # signs with the wrong key
        results = self.fx.agent.handle_event(self._event("https://example.com/a"))
        self.assertIsNone(results[0]["verdict"])
        self.assertEqual(results[0]["disposition"], "queued")
        self.assertEqual(self.fx.popups.shown, [])

    def test_queue_used_when_endpoint_down(self):
        self.fx.endpoint.stop()
        results = self.fx.agent.handle_event(self._event("https://example.com/down"))
        self.assertIsNone(results[0]["verdict"])
        self.assertEqual(self.fx.store.queue_len(), 1)

    def test_redirector_inner_target_is_subject(self):
        self.fx.agent.handle_event(
            self._event("https://bit.ly/x?url=https://evil-tld.top/login"))
        payload = self.fx.endpoint.received[0]
        self.assertIn("evil-tld.top", payload["url"])
        self.assertIn("bit.ly", json.dumps(payload.get("context", {})))

    def test_dry_run_never_transmits(self):
        fx = AgentFixture(agent={"dry_run": True})
        try:
            fx.agent.handle_event(CaptureEvent(text="https://example.com/a", source="clipboard"))
            self.assertEqual(fx.endpoint.received, [])
        finally:
            fx.close()

    def test_threshold_none_suppresses_all_popups(self):
        fx = AgentFixture(presentation={"quiet_mode": True, "threshold": "none"})
        try:
            fx.endpoint.verdict_name = "benign"
            fx.agent.handle_event(CaptureEvent(text="https://example.com/a", source="clipboard"))
            self.assertEqual(fx.popups.shown, [])
        finally:
            fx.close()

    def test_always_alert_verdict_bypasses_quiet_mode(self):
        fx = AgentFixture()
        fx.endpoint.verdict_name = "phishing"
        fx.endpoint.risk = 95
        try:
            self.assertTrue(fx.agent.should_popup({"verdict": "phishing", "risk_score": 95}))
        finally:
            fx.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
