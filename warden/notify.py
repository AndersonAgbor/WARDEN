"""Verdict presentation: the popup.

Backends
--------
``dialog``        native modal alert with a real action button (macOS ``osascript``,
                  Windows ``MessageBoxW``).
``notification``  non-blocking OS notification.
``console``       formatted terminal output — used in tests and headless runs.
``none``          audit only.

Popups are dispatched from a worker thread so a blocking native dialog can never
stall capture (NFR-P-01). Nothing here ever opens a URL unless the *user* chose
that action (FR-UI-07), and the scheme is re-validated before opening (AB-03).

SRS refs: FR-UI-01..FR-UI-14, NFR-U-03/04, AB-01, AB-05, §8.5.
"""

from __future__ import annotations

import logging
import queue
import subprocess
import sys
import threading
from typing import Any

from .urlutil import host_of, short_display

log = logging.getLogger("warden.notify")

#: Verdict -> (icon, severity word, is_alerting)
SEVERITY = {
    "benign": ("pass", "No known risk", False),
    "unknown": ("info", "Not enough information", False),
    "suspicious": ("caution", "Suspicious", True),
    "phishing": ("stop", "Phishing", True),
    "malware_distribution": ("stop", "Malicious software", True),
    "scam": ("caution", "Scam", True),
    "adult": ("info", "Adult content", False),
    "blocked_by_policy": ("stop", "Blocked", True),
}

#: Verdicts that always alert regardless of quiet mode / threshold (FR-UI-*).
ALWAYS_ALERT = {"phishing", "malware_distribution", "blocked_by_policy"}

#: Ordered severity thresholds for the `threshold` config (FR-CF-03).
THRESHOLD_ORDER = ["none", "malicious", "suspicious", "all"]

_OPEN_APPLESCRIPT = """
on run argv
    set theMsg to item 1 of argv
    set theTitle to item 2 of argv
    set theSub to item 3 of argv
    try
        display dialog theMsg with title theTitle buttons {"Dismiss", "Open anyway"} default button "Dismiss" with icon caution giving up after 25
        set theResult to result
        if gave up of theResult then return "timeout"
        return button returned of theResult
    on error number -128
        return "dismiss"
    end try
end run
"""

_NOTIFY_APPLESCRIPT = """
on run argv
    set theMsg to item 1 of argv
    set theTitle to item 2 of argv
    set theSub to item 3 of argv
    if (count of argv) > 3 then
        display notification theMsg with title theTitle subtitle theSub sound name "Basso"
    else
        display notification theMsg with title theTitle subtitle theSub
    end if
end run
"""


# --------------------------------------------------------------------------- #
# Formatting
# --------------------------------------------------------------------------- #
def confidence_word(value: float) -> str:
    if value >= 0.8:
        return "High"
    if value >= 0.5:
        return "Medium"
    if value > 0:
        return "Low"
    return "Unknown"


def format_title(verdict: dict) -> str:
    name = str(verdict.get("verdict", "unknown"))
    _, label, alerting = SEVERITY.get(name, ("info", "Analyzed", False))
    if name == "benign":
        return "Link looks safe"
    return f"{label} link detected" if alerting else f"Link analyzed: {label}"


def format_body(verdict: dict, observation: dict | None = None) -> str:
    """Plain-language popup body. Never leads with a raw score (FR-UI-05)."""
    observation = observation or {}
    lines: list[str] = []

    explanation = (verdict.get("explanation") or "").strip()
    if explanation:
        lines.append(explanation)

    host = observation.get("host") or host_of(observation.get("url", ""))
    if host:
        lines.append("")
        lines.append(f"Destination: {host}")

    name = str(verdict.get("verdict", "unknown"))
    _, label, _ = SEVERITY.get(name, ("info", "Analyzed", False))
    lines.append(
        f"Assessment: {label} · confidence {confidence_word(float(verdict.get('confidence') or 0))}"
    )

    source = observation.get("source")
    app = observation.get("source_app")
    if source:
        origin = f"{source}" + (f" ({app})" if app else "")
        lines.append(f"Observed via: {origin}")

    evidence = verdict.get("evidence") or []
    if evidence:
        lines.append("")
        for item in evidence[:3]:
            summary = str(item.get("summary", "")).strip()
            if summary:
                lines.append(f"• {summary}")

    chain = verdict.get("redirect_chain") or []
    if len(chain) > 1:
        lines.append("")
        lines.append("Redirects: " + " → ".join(short_display(u, 40) for u in chain[:4]))

    return "\n".join(lines).strip()


def format_console(verdict: dict, observation: dict | None = None) -> str:
    name = str(verdict.get("verdict", "unknown"))
    icon, label, alerting = SEVERITY.get(name, ("info", "Analyzed", False))
    marker = "!!" if alerting else "--"
    host = (observation or {}).get("host") or host_of((observation or {}).get("url", ""))
    width = 74
    bar = "=" * width
    out = [bar, f"{marker} {format_title(verdict)}", bar]
    if host:
        out.append(f"  {short_display(host, 68)}")
        out.append("")
    for line in format_body(verdict, observation).splitlines():
        out.append(f"  {line}" if line else "")
    out.append(bar)
    return "\n".join(out)


# --------------------------------------------------------------------------- #
# Backends
# --------------------------------------------------------------------------- #
def _osascript(script: str, args: list[str], timeout: float = 40.0) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["osascript", "-e", script, *args],
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.decode("utf-8", "replace").strip()
    except (OSError, subprocess.SubprocessError) as exc:
        log.debug("osascript failed: %s", exc)
        return 1, ""


def _open_url(url: str) -> bool:
    """Open a URL only after an explicit user action; scheme re-validated."""
    from .urlutil import is_http_url

    if not is_http_url(url):
        log.warning("refusing to open non-http(s) url")
        return False
    try:
        if sys.platform == "darwin":
            subprocess.Popen(["open", url])
        elif sys.platform == "win32":
            import os

            os.startfile(url)  # noqa: S606 - validated scheme above
        else:
            subprocess.Popen(["xdg-open", url])
        return True
    except OSError as exc:
        log.warning("could not open url: %s", exc)
        return False


class Notifier:
    """Renders one verdict through the configured backend."""

    def __init__(self, config):
        self.config = config
        self.style = str(config.get("presentation.popup_style", "auto"))
        self.sound = bool(config.get("presentation.sound", True))

    def resolve_style(self, verdict: dict) -> str:
        if self.style != "auto":
            return self.style
        if sys.platform == "darwin":
            return "dialog" if verdict.get("verdict") in ALWAYS_ALERT else "notification"
        if sys.platform == "win32":
            return "dialog"
        return "console"

    def show(self, verdict: dict, observation: dict | None = None) -> str:
        """Display the popup. Returns 'dismiss' | 'open' | 'timeout'."""
        observation = observation or {}
        style = self.resolve_style(verdict)
        if style == "none":
            return "dismiss"
        if style == "console":
            print(format_console(verdict, observation), flush=True)
            return "dismiss"
        if style == "notification":
            return self._notification(verdict, observation)
        if style == "dialog":
            return self._dialog(verdict, observation)
        log.warning("unknown popup_style %r; using console", style)
        print(format_console(verdict, observation), flush=True)
        return "dismiss"

    # -- backends ---------------------------------------------------------- #
    def _dialog(self, verdict: dict, observation: dict) -> str:
        title = format_title(verdict)
        body = format_body(verdict, observation)
        if sys.platform == "darwin":
            rc, out = _osascript(_OPEN_APPLESCRIPT, [body, title, "WARDEN"])
            action = "dismiss"
            if rc == 0 and out == "Open anyway":
                action = "open"
            elif out == "timeout":
                action = "timeout"
        elif sys.platform == "win32":
            import ctypes

            MB_YESNO = 0x4
            MB_ICONWARNING = 0x30
            MB_DEFBUTTON2 = 0x100
            MB_TOPMOST = 0x40000
            MB_SETFOREGROUND = 0x10000
            text = f"{body}\n\nOpen this link anyway?"
            res = ctypes.windll.user32.MessageBoxW(
                None, text, f"WARDEN — {title}",
                MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_TOPMOST | MB_SETFOREGROUND,
            )
            action = "open" if res == 6 else "dismiss"
        else:
            print(format_console(verdict, observation), flush=True)
            return "dismiss"

        if action == "open":
            _open_url(observation.get("url", ""))
        return action

    def _notification(self, verdict: dict, observation: dict) -> str:
        title = format_title(verdict)
        body = format_body(verdict, observation)
        if sys.platform == "darwin":
            args = [body[:400], "WARDEN", short_display(title, 60)]
            if self.sound:
                args.append("sound")
            _osascript(_NOTIFY_APPLESCRIPT, args)
        else:
            print(format_console(verdict, observation), flush=True)
        return "timeout"


# --------------------------------------------------------------------------- #
# Dispatch
# --------------------------------------------------------------------------- #
class PopupService:
    """Serializes popups onto a worker thread so capture is never blocked."""

    def __init__(self, config, notifier: Notifier | None = None):
        self.config = config
        self.notifier = notifier or Notifier(config)
        self._queue: queue.Queue[Any] = queue.Queue(maxsize=64)
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.actions: list[dict] = []
        self._lock = threading.Lock()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="warden-popup", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        if self._thread:
            self._thread.join(timeout=timeout)

    def submit(self, verdict: dict, observation: dict | None = None) -> None:
        try:
            self._queue.put_nowait((verdict, observation or {}))
        except queue.Full:
            log.warning("popup queue full; dropping verdict %s", verdict.get("verdict_id"))

    def show_now(self, verdict: dict, observation: dict | None = None) -> str:
        action = self.notifier.show(verdict, observation)
        with self._lock:
            self.actions.append(
                {
                    "verdict_id": verdict.get("verdict_id"),
                    "verdict": verdict.get("verdict"),
                    "action": action,
                }
            )
        return action

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                item = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if item is None:
                break
            verdict, observation = item
            try:
                self.show_now(verdict, observation)
            except Exception as exc:  # noqa: BLE001 - a popup must never kill the agent
                log.warning("popup failed: %s", exc)
