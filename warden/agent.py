"""The agent: capture -> normalize -> dedup -> analyze -> audit -> popup.

This is the orchestrator that ties the channels, the normalizer, the store, and
the endpoint client together. It is deliberately importable and testable without
starting a network service or a UI.

SRS refs: §3.2 data flow, FR-AN-*, FR-DC-*, FR-UI-*, FR-EH-*, FR-CF-*.
"""

from __future__ import annotations

import logging
import os
import platform
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import CONTRACT_VERSION, __version__
from .capture import make_channels
from .client import EndpointClient
from .config import Config, data_dir
from .notify import ALWAYS_ALERT, PopupService
from .store import Store
from .urlutil import (
    canonicalize,
    extract_urls,
    flags_for,
    host_of,
    is_http_url,
    redact,
    short_display,
    unwrap_redirector,
    url_hash,
)

log = logging.getLogger("warden.agent")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def os_tag() -> str:
    if sys.platform == "darwin":
        return f"macos/{platform.mac_ver()[0] or platform.release()}"
    if sys.platform == "win32":
        return f"windows/{platform.version()}"
    return f"{sys.platform}/{platform.release()}"


class Agent:
    def __init__(self, config: Config, store: Store | None = None,
                 client: EndpointClient | None = None,
                 popups: PopupService | None = None, channels=None):
        self.config = config
        self.store = store or Store(data_dir() / "warden.db",
                                    hash_chain=bool(config.get("storage.audit_hash_chain", True)))
        self.client = client or EndpointClient(config)
        self.popups = popups if popups is not None else PopupService(config)
        self.channels = channels if channels is not None else make_channels(config)

        self.device_id = self.store.device_id()
        self.quiet_mode = bool(config.get("presentation.quiet_mode", True))
        self.threshold = str(config.get("presentation.threshold", "suspicious"))
        self.dedup_window = float(config.get("dedup.window_seconds", 30))
        self.store_full_urls = bool(config.get("privacy.store_full_urls_locally", False))
        self.strip_tracking = bool(config.get("privacy.strip_tracking_params", True))
        self.extra_sensitive = tuple(config.get("privacy.extra_sensitive_params") or [])
        self.extra_tracking = tuple(config.get("privacy.extra_tracking_params") or [])
        self.retention_days = int(config.get("storage.retention_days", 30))
        self.max_entries = int(config.get("storage.max_entries", 50000))

        self._seen: dict[str, float] = {}
        self._last_maintenance = time.time()
        self.started_at = time.time()
        self.stats = {
            "events": 0, "urls_extracted": 0, "analyzed": 0, "cache_hits": 0,
            "deduplicated": 0, "invalid": 0, "queued": 0, "popups": 0, "suppressed": 0,
        }

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #
    def start(self) -> None:
        for channel in self.channels:
            channel.start()
        self.popups.start()
        log.info("agent started (device %s, endpoint %s%s)",
                 self.device_id[:8], self.client.base_url or "<none>",
                 ", DRY RUN" if self.config.dry_run else "")

    def stop(self) -> None:
        for channel in self.channels:
            channel.stop()
        self.popups.stop()
        log.info("agent stopped")

    # ------------------------------------------------------------------ #
    # Dedup
    # ------------------------------------------------------------------ #
    def _is_duplicate(self, key: str) -> bool:
        now = time.time()
        if len(self._seen) > 8192:
            cutoff = now - self.dedup_window
            self._seen = {k: v for k, v in self._seen.items() if v >= cutoff}
        last = self._seen.get(key)
        if last is not None and now - last < self.dedup_window:
            return True
        self._seen[key] = now
        return False

    # ------------------------------------------------------------------ #
    # Observation construction
    # ------------------------------------------------------------------ #
    def _build_observation(self, event, effective_url: str,
                           target_url: str, raw_observed: str) -> tuple[dict, dict]:
        """Return (contract payload, local view)."""
        redacted, stripped, applied = redact(
            target_url,
            extra_sensitive=self.extra_sensitive,
            extra_tracking=self.extra_tracking,
            strip_tracking=self.strip_tracking,
        )
        # Flags are computed from the URL *as observed*, not the canonical form:
        # canonicalize() punycodes the host, which would erase the very
        # mixed-script evidence `mixed_script_host` exists to report.
        scheme_omitted = not raw_observed.lower().startswith(("http://", "https://"))
        context = {
            "source_app": event.source_app or None,
            "source_app_id": event.source_app_id or None,
            "window_title": event.window_title or None,
            "outer_url": effective_url if target_url != effective_url else None,
        }
        payload = {
            "event_id": getattr(event, "event_id", None) or str(uuid.uuid4()),
            "observation_id": str(uuid.uuid4()),
            "url": redacted,
            # SECURITY: this must be derived from the REDACTED url. Using the
            # raw observed text here re-introduces every secret that
            # `redact()` just stripped (PR-01/PR-02).
            "url_display": short_display(redacted, 200),
            "observed_at": now_iso(),
            "source": event.source,
            "attribution": event.attribution,
            "context": {k: v for k, v in context.items() if v},
            "flags": flags_for(raw_observed, scheme_omitted),
            "redaction": {"applied": applied, "stripped_params": stripped},
            "client": {
                "version": __version__,
                "contract_version": CONTRACT_VERSION,
                "os": os_tag(),
                "device_id": self.device_id,
            },
        }
        view = {
            "observation_id": payload["observation_id"],
            "event_id": payload["event_id"],
            "url": redacted,
            "url_display": payload["url_display"],
            "host": host_of(target_url),
            "source": event.source,
            "source_app": event.source_app,
            "attribution": event.attribution,
            "observed_at": time.time(),
            "url_hash": url_hash(redacted),
            "stripped_params": stripped,
        }
        payload["_idempotency_key"] = view["url_hash"]
        return payload, view

    # ------------------------------------------------------------------ #
    # Core pipeline
    # ------------------------------------------------------------------ #
    def process_text(self, text: str, source: str = "clipboard", **kwargs) -> list[dict]:
        """Convenience entry point: normalize and analyze free text."""
        from .capture import CaptureEvent

        event = CaptureEvent(text=text, source=source, **kwargs)
        return self.handle_event(event)

    def handle_event(self, event) -> list[dict]:
        self.stats["events"] += 1
        results: list[dict] = []
        urls = extract_urls(event.text)
        if not urls:
            self.stats["invalid"] += 1
            return results

        seen_in_event: set[str] = set()
        for raw in urls:
            canonical = canonicalize(raw)
            if not canonical or not is_http_url(canonical):
                self.stats["invalid"] += 1
                continue
            if canonical in seen_in_event:
                continue
            seen_in_event.add(canonical)
            self.stats["urls_extracted"] += 1
            results.append(self._analyze_one(canonical, raw, event))
        return results

    def _analyze_one(self, canonical: str, raw: str, event) -> dict:
        # FR-NM-06: if a redirector parameter holds a nested URL, the inner
        # target is what the user will actually land on, so it is the subject.
        inner = unwrap_redirector(canonical)
        target = inner or canonical
        payload, view = self._build_observation(event, canonical, target, raw)
        key = view["url_hash"]

        if self._is_duplicate(key):
            self.stats["deduplicated"] += 1
            self.store.record_observation({**view, "disposition": "deduplicated",
                                           "store_url": self.store_full_urls})
            return {"observation": view, "verdict": None, "disposition": "deduplicated"}

        cached = self.store.get_verdict(key)
        if cached is not None:
            self.stats["cache_hits"] += 1
            verdict, disposition = cached, "cache_hit"
        elif self.config.dry_run:
            result = self.client.analyze(payload)
            verdict, disposition = result.verdict, "dry_run"
        else:
            result = self.client.analyze(payload)
            if result.ok and result.verdict is not None:
                verdict, disposition = result.verdict, "submitted"
                self.store.put_verdict(key, verdict, verified=True)
            else:
                # FR-EH-01: capture continues; the observation is queued durably.
                self.store.enqueue(view["observation_id"], payload)
                self.stats["queued"] += 1
                self.store.record_observation({**view, "disposition": "queued",
                                               "store_url": self.store_full_urls})
                log.debug("queued observation (%s)", result.error)
                return {"observation": view, "verdict": None, "disposition": "queued",
                        "error": result.error}

        self.stats["analyzed"] += 1
        self.store.record_observation({
            **view,
            "disposition": disposition,
            "verdict": verdict.get("verdict"),
            "risk_score": verdict.get("risk_score"),
            "store_url": self.store_full_urls,
        })

        if self.should_popup(verdict):
            self.stats["popups"] += 1
            self.popups.submit(verdict, view)

        return {"observation": view, "verdict": verdict, "disposition": disposition}

    # ------------------------------------------------------------------ #
    # Popup policy
    # ------------------------------------------------------------------ #
    def should_popup(self, verdict: dict) -> bool:
        """Quiet mode + named threshold, never a raw number (FR-UI-09, FR-CF-03)."""
        name = str(verdict.get("verdict", "unknown"))
        if name in ALWAYS_ALERT:
            return True
        if self.threshold == "none":
            return False
        score = int(verdict.get("risk_score") or 0)
        if self.threshold == "all":
            return True
        if self.threshold == "malicious":
            return score >= 70
        # "suspicious" (default)
        return name in ("suspicious", "scam") or score >= 45

    # ------------------------------------------------------------------ #
    # Queue drain + maintenance
    # ------------------------------------------------------------------ #
    def drain_queue(self, limit: int = 20) -> int:
        """Retry queued observations, newest-first on recovery (FR-EH-04)."""
        pending = self.store.dequeue(limit)
        sent = 0
        for observation_id, payload, attempts in pending:
            result = self.client.analyze(payload)
            if result.ok and result.verdict is not None:
                key = url_hash(payload.get("url", ""))
                self.store.put_verdict(key, result.verdict, verified=True)
                self.store.drop(observation_id)
                sent += 1
            else:
                if attempts + 1 >= int(self.config.get("endpoint.max_attempts", 4)):
                    self.store.drop(observation_id)
                else:
                    self.store.mark_attempt(observation_id, attempts + 1, min(2 ** attempts, 60))
        return sent

    def maintain(self) -> None:
        self.store.trim_queue(self.max_entries)
        self.store.drop_stale(24 * 3600)
        self.store.purge_older_than(self.retention_days)

    # ------------------------------------------------------------------ #
    # Main loop
    # ------------------------------------------------------------------ #
    def tick(self) -> int:
        processed = 0
        for channel in self.channels:
            try:
                events = channel.poll()
            except Exception as exc:  # noqa: BLE001 - a channel must not kill the agent
                log.warning("channel %s poll failed: %s", channel.name, exc)
                continue
            for event in events:
                try:
                    processed += len(self.handle_event(event))
                except Exception as exc:  # noqa: BLE001
                    log.warning("event handling failed: %s", exc)

        if not self.client.degraded and self.store.queue_len():
            processed += self.drain_queue()

        if time.time() - self._last_maintenance > 3600:
            self._last_maintenance = time.time()
            try:
                self.maintain()
            except Exception as exc:  # noqa: BLE001
                log.warning("maintenance failed: %s", exc)
        return processed

    def run(self, duration: float | None = None, poll_interval: float = 0.25) -> None:
        """Blocking loop. ``duration`` in seconds; None means until interrupted."""
        self.start()
        deadline = time.time() + duration if duration else None
        log.info("watching for outbound links%s", f" for {duration:g}s" if duration else "")
        try:
            while True:
                if deadline and time.time() >= deadline:
                    break
                self.tick()
                time.sleep(poll_interval)
        except KeyboardInterrupt:
            log.info("interrupted")
        finally:
            self.stop()

    # ------------------------------------------------------------------ #
    def status(self) -> dict:
        return {
            "version": __version__,
            "uptime_s": round(time.time() - self.started_at, 1),
            "device_id": self.device_id,
            "endpoint": self.client.base_url,
            "dry_run": self.config.dry_run,
            "degraded": self.client.degraded,
            "channels": {c.name: c.status for c in self.channels},
            "stats": dict(self.stats),
            "store": self.store.counters(),
            "queue": self.store.queue_len(),
        }
