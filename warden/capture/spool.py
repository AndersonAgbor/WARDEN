"""Spool capture channel — a file-based ingest point.

Reads JSON Lines appended to ``<data_dir>/spool.jsonl``. This serves three
purposes:

1. **Testing without touching the clipboard** — ``tools/simulate.py`` and the
   test suite push observations here.
2. **Browser-extension hook** — a future native-messaging host can write here
   instead of the agent embedding a browser bridge (SRS FR-BX-01).
3. **Manual ingest** — ``echo '{"url": "..."}' >> spool.jsonl``.

Each line: ``{"url"|"text": str, "source"?: str, "app"?: str, "attribution"?: str}``

SRS refs: FR-BX-01 (interface shape), NFR-M-01.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from .base import CaptureEvent, Channel

log = logging.getLogger("warden.capture.spool")


class SpoolChannel(Channel):
    name = "spool"

    def __init__(self, config, path: Path | str | None = None):
        super().__init__(config)
        if path is None:
            from ..config import data_dir

            path = data_dir() / "spool.jsonl"
        self.path = Path(path)
        self._offset = 0
        self._inode = None

    def start(self) -> None:
        super().start()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)
        # Start at end-of-file so pre-existing lines are not replayed.
        try:
            self._offset = self.path.stat().st_size
            self._inode = self.path.stat().st_ino
        except OSError:
            self._offset = 0

    def poll(self) -> list[CaptureEvent]:
        if not self.enabled:
            return []
        try:
            st = self.path.stat()
        except OSError:
            return []
        if self._inode is not None and st.st_ino != self._inode:
            self._offset = 0  # rotated
        self._inode = st.st_ino
        if st.st_size < self._offset:
            self._offset = 0  # truncated
        if st.st_size == self._offset:
            return []

        events: list[CaptureEvent] = []
        try:
            with self.path.open("r", encoding="utf-8", errors="replace") as fh:
                fh.seek(self._offset)
                for line in fh:
                    if not line.endswith("\n"):
                        break  # partial write; retry next poll
                    self._offset += len(line.encode("utf-8", "replace"))
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        log.debug("spool: skipping malformed line")
                        continue
                    text = rec.get("text") or rec.get("url") or ""
                    if not text:
                        continue
                    events.append(
                        CaptureEvent(
                            text=str(text),
                            source=str(rec.get("source") or "browser"),
                            source_app=str(rec.get("app") or ""),
                            source_app_id=str(rec.get("app_id") or ""),
                            window_title=str(rec.get("title") or "")[:200],
                            attribution=str(rec.get("attribution") or "high"),
                            meta={"spool": True},
                        )
                    )
        except OSError as exc:
            log.debug("spool read failed: %s", exc)
            return []
        self.stats["events"] += len(events)
        return events
