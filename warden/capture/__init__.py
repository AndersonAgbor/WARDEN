"""Capture channels."""

from .base import CaptureEvent, Channel
from .clipboard import ClipboardChannel, make_backend
from .spool import SpoolChannel

__all__ = [
    "CaptureEvent",
    "Channel",
    "ClipboardChannel",
    "SpoolChannel",
    "make_backend",
    "make_channels",
]


def make_channels(config) -> list[Channel]:
    """Instantiate every enabled channel (FR-CF-02: channels toggle independently)."""
    channels: list[Channel] = []
    if config.get("channels.clipboard.enabled", True):
        try:
            channels.append(ClipboardChannel(config))
        except Exception as exc:  # noqa: BLE001
            import logging

            logging.getLogger("warden.capture").warning(
                "clipboard channel unavailable: %s", exc
            )
    # The spool channel is always present: it is the test/manual ingest path.
    channels.append(SpoolChannel(config))
    return channels
