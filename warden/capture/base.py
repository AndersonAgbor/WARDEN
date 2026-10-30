"""Capture-channel abstractions.

Every channel produces :class:`CaptureEvent` objects. Channels are poll-driven
so the agent loop stays single-threaded and deterministic, which also makes the
channels trivially unit-testable (SRS NFR-M-01).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field


@dataclass
class CaptureEvent:
    """One raw observation from a capture channel, before normalization."""

    text: str
    source: str                      # clipboard | browser | network | native
    source_app: str = ""
    source_app_id: str = ""
    window_title: str = ""
    attribution: str = "low"         # high | medium | low  (SRS FR-CB-08)
    timestamp: float = field(default_factory=time.time)
    meta: dict = field(default_factory=dict)

    def __repr__(self) -> str:  # pragma: no cover
        preview = self.text[:48].replace("\n", " ")
        return f"CaptureEvent(source={self.source!r}, app={self.source_app!r}, text={preview!r})"


class Channel:
    """Base class for capture channels."""

    name = "base"

    def __init__(self, config):
        self.config = config
        self.enabled = False
        self.stats = {"events": 0, "suppressed": 0, "skipped": 0}

    def start(self) -> None:
        self.enabled = True

    def stop(self) -> None:
        self.enabled = False

    def poll(self) -> list[CaptureEvent]:
        """Return zero or more new events. Must never raise or block for long."""
        raise NotImplementedError

    @property
    def status(self) -> str:
        return "active" if self.enabled else "disabled"
