"""Clipboard capture channel (macOS and Windows).

Poll strategy
-------------
Poll a *cheap change token* at the configured interval, and only read the
pasteboard contents when that token changes:

* macOS  — ``NSPasteboard.changeCount`` read in-process via :mod:`warden.macobjc`.
           Falls back to hashing ``pbpaste`` output when the bridge is
           unavailable (~37 ms/poll, so the interval is automatically relaxed).
* Windows — ``GetClipboardSequenceNumber()``, then ``CF_UNICODETEXT``.

Windows has no global *paste* event (SRS PC-01), so destination attribution is
best-effort and reported with a confidence value rather than as fact
(FR-CB-07/08/09).

SRS refs: FR-CB-01..FR-CB-12, PC-01, PC-02.
"""

from __future__ import annotations

import hashlib
import logging
import subprocess
import sys
import time

from .base import CaptureEvent, Channel
from .. import macobjc

log = logging.getLogger("warden.capture.clipboard")

CF_UNICODETEXT = 13
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


# --------------------------------------------------------------------------- #
# Backends
# --------------------------------------------------------------------------- #
class BridgeBackend:
    """macOS, in-process AppKit via ctypes. Cheap polling, ~0% CPU."""

    name = "macos-nspasteboard"
    fast = True

    def __init__(self) -> None:
        self._b = macobjc.bridge()

    @property
    def ok(self) -> bool:
        return self._b.ok

    def token(self):
        return self._b.change_count()

    def read(self, limit: int) -> str:
        return self._b.string(limit)

    def foreground(self) -> tuple[str, str, str]:
        return self._b.frontmost_app(), self._b.frontmost_bundle_id(), ""


class PbpasteBackend:
    """macOS fallback. Correct but expensive; used only if the bridge fails."""

    name = "macos-pbpaste"
    fast = False

    def __init__(self) -> None:
        self._cached: str | None = None
        self._cached_token: str | None = None

    @property
    def ok(self) -> bool:
        return True

    def _pbpaste(self) -> str:
        try:
            out = subprocess.run(
                ["pbpaste"], capture_output=True, timeout=2, check=False
            )
            return out.stdout.decode("utf-8", "replace")
        except (OSError, subprocess.SubprocessError):
            return ""

    def token(self):
        text = self._pbpaste()
        self._cached = text
        self._cached_token = hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()
        return self._cached_token

    def read(self, limit: int) -> str:
        text = self._cached if self._cached is not None else self._pbpaste()
        return text[:limit]

    def foreground(self) -> tuple[str, str, str]:
        # Avoid osascript here: it costs ~50 ms and may trip Automation consent.
        return "", "", ""


class WindowsBackend:
    """Windows, ctypes against user32/kernel32."""

    name = "windows-clipboard"
    fast = True

    def __init__(self) -> None:
        import ctypes

        self._c = ctypes
        self._u32 = ctypes.windll.user32
        self._k32 = ctypes.windll.kernel32
        self._u32.GetClipboardSequenceNumber.restype = ctypes.c_uint
        self._u32.OpenClipboard.argtypes = [ctypes.c_void_p]
        self._u32.OpenClipboard.restype = ctypes.c_int
        self._u32.GetClipboardData.restype = ctypes.c_void_p
        self._u32.GetClipboardData.argtypes = [ctypes.c_uint]
        self._u32.CloseClipboard.restype = ctypes.c_int
        self._k32.GlobalLock.restype = ctypes.c_void_p
        self._k32.GlobalLock.argtypes = [ctypes.c_void_p]
        self._k32.GlobalUnlock.argtypes = [ctypes.c_void_p]
        self._u32.GetForegroundWindow.restype = ctypes.c_void_p
        self._u32.GetWindowTextLengthW.argtypes = [ctypes.c_void_p]
        self._u32.GetWindowTextW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int]
        self._k32.OpenProcess.restype = ctypes.c_void_p
        self._k32.QueryFullProcessImageNameW.argtypes = [
            ctypes.c_void_p, ctypes.c_ulong, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_ulong)
        ]
        self._k32.CloseHandle.argtypes = [ctypes.c_void_p]

    @property
    def ok(self) -> bool:
        return True

    def token(self):
        return int(self._u32.GetClipboardSequenceNumber())

    def read(self, limit: int) -> str:
        c = self._c
        if not self._u32.OpenClipboard(None):
            return ""  # FR-CB-11: another process holds it; retried next poll
        try:
            handle = self._u32.GetClipboardData(CF_UNICODETEXT)
            if not handle:
                return ""
            ptr = self._k32.GlobalLock(handle)
            if not ptr:
                return ""
            try:
                return c.wstring_at(ptr)[:limit]
            finally:
                self._k32.GlobalUnlock(handle)
        except OSError:
            return ""
        finally:
            self._u32.CloseClipboard()

    def foreground(self) -> tuple[str, str, str]:
        c = self._c
        hwnd = self._u32.GetForegroundWindow()
        if not hwnd:
            return "", "", ""
        length = self._u32.GetWindowTextLengthW(hwnd)
        buf = c.create_unicode_buffer(length + 1)
        self._u32.GetWindowTextW(hwnd, buf, length + 1)
        title = buf.value

        pid = c.c_ulong()
        self._u32.GetWindowThreadProcessId(hwnd, c.byref(pid))
        exe = ""
        handle = self._k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
        if handle:
            try:
                size = c.c_ulong(1024)
                path = c.create_unicode_buffer(1024)
                if self._k32.QueryFullProcessImageNameW(handle, 0, path, c.byref(size)):
                    exe = path.value.rsplit("\\", 1)[-1]
            finally:
                self._k32.CloseHandle(handle)
        return exe, exe, title


def make_backend(prefer: str = "auto"):
    """Pick the best available backend, with automatic fallback."""
    if sys.platform == "darwin":
        if prefer in ("auto", "native"):
            b = BridgeBackend()
            if b.ok:
                return b
            log.warning("NSPasteboard bridge unavailable (%s); using pbpaste",
                        macobjc.bridge().reason)
        return PbpasteBackend()
    if sys.platform == "win32":
        return WindowsBackend()
    raise RuntimeError(f"clipboard capture unsupported on {sys.platform}")


# --------------------------------------------------------------------------- #
# Channel
# --------------------------------------------------------------------------- #
class ClipboardChannel(Channel):
    name = "clipboard"

    def __init__(self, config, backend=None):
        super().__init__(config)
        self.max_bytes = int(config.get("channels.clipboard.max_content_bytes", 1048576))
        configured_ms = int(config.get("channels.clipboard.poll_interval_ms", 400))
        self._backend = backend or make_backend(config.get("channels.clipboard.backend", "auto"))
        # A slow backend must not be polled at a fast interval (NFR-P-12).
        self.interval = (max(configured_ms, 1200) if not self._backend.fast
                         else max(configured_ms, 100)) / 1000.0
        self.excluded_apps = {
            a.strip().lower()
            for a in (config.get("channels.clipboard.excluded_apps") or [])
            if a and a.strip()
        }
        self._last_token = None
        self._last_text = ""
        self.backend_name = self._backend.name
        log.info("clipboard backend=%s interval=%.0fms", self.backend_name, self.interval * 1000)

    def poll(self) -> list[CaptureEvent]:
        if not self.enabled:
            return []
        try:
            token = self._backend.token()
        except Exception as exc:  # noqa: BLE001
            log.debug("clipboard token failed: %s", exc)
            return []
        if token == self._last_token:
            return []
        self._last_token = token

        try:
            text = self._backend.read(self.max_bytes)
        except Exception as exc:  # noqa: BLE001
            log.debug("clipboard read failed: %s", exc)
            return []
        if not text or text == self._last_text:
            self.stats["skipped"] += 1
            return []
        self._last_text = text

        try:
            app, app_id, title = self._backend.foreground()
        except Exception:  # noqa: BLE001
            app, app_id, title = "", "", ""

        # FR-CB-12 / PR-07: never observe copies originating in excluded apps.
        if app and app.lower() in self.excluded_apps:
            self.stats["suppressed"] += 1
            log.debug("suppressed clipboard event from excluded app %s", app)
            return []
        if app_id and app_id.lower() in self.excluded_apps:
            self.stats["suppressed"] += 1
            return []

        self.stats["events"] += 1
        return [
            CaptureEvent(
                text=text,
                source=self.name,
                source_app=app,
                source_app_id=app_id,
                window_title=title[:200],
                # We know which app was frontmost at copy time, not that a paste
                # occurred (SRS PC-01) -> never "high" from the clipboard alone.
                attribution="medium" if app else "low",
                meta={"backend": self.backend_name, "sequence": str(token)},
            )
        ]
