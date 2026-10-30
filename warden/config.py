"""Configuration for the WARDEN agent.

Config is TOML (stdlib ``tomllib`` for reading). On first run a commented
default file is written so the user has something to edit.

SRS refs: FR-CF-01..FR-CF-11, Appendix C.
"""

from __future__ import annotations

import os
import sys
import tomllib
from pathlib import Path
from typing import Any

APP_NAME = "warden"


# --------------------------------------------------------------------------- #
# Locations
# --------------------------------------------------------------------------- #
def config_dir() -> Path:
    """Per-user config directory (FR-LC-01: no elevation required)."""
    # Test/CI override. Without this, tests write into the real user profile.
    override = os.environ.get("WARDEN_CONFIG_DIR")
    if override:
        return Path(override)
    if sys.platform == "win32":
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / "Warden"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Warden"
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "warden"


def data_dir() -> Path:
    """Per-user data directory (store, logs, queue)."""
    # Test/CI override. Without this, tests write into the real user profile.
    override = os.environ.get("WARDEN_DATA_DIR")
    if override:
        return Path(override)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "Warden"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Warden"
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "warden"


def default_config_path() -> Path:
    return config_dir() / "config.toml"


# --------------------------------------------------------------------------- #
# Defaults
# --------------------------------------------------------------------------- #
DEFAULTS: dict[str, Any] = {
    "agent": {
        "launch_at_login": False,
        "log_level": "info",
        "dry_run": False,
    },
    "endpoint": {
        # Local analysis endpoint started by `run.sh` / `python -m endpoint.server`.
        "base_url": "http://127.0.0.1:8787/v1",
        "token": "",              # empty => no Authorization header (local dev)
        "signing_secret": "",     # must match the server's secret to verify verdicts
        "verify_signature": True,
        "request_timeout_ms": 8000,
        "max_attempts": 4,
        "rate_limit_per_minute": 60,
        "batch_threshold": 5,
    },
    "channels": {
        "clipboard": {
            "enabled": True,
            "poll_interval_ms": 400,
            "attribution_window_ms": 1500,
            "max_content_bytes": 1048576,
            "excluded_apps": [],
        },
        "browser": {"enabled": False},
        "network": {"enabled": False},
        "native": {"enabled": False},
    },
    "presentation": {
        # auto | dialog | notification | console | none
        "popup_style": "auto",
        "quiet_mode": True,
        "threshold": "suspicious",   # all | suspicious | malicious | none
        "auto_dismiss_benign_ms": 8000,
        "auto_dismiss_alert_ms": 20000,
        "sound": True,
    },
    "privacy": {
        "redact_sensitive_params": True,
        "strip_tracking_params": True,
        "store_full_urls_locally": False,
        "extra_sensitive_params": [],
        "extra_tracking_params": [],
    },
    "storage": {
        "retention_days": 30,
        "max_entries": 50000,
        "audit_hash_chain": True,
    },
    "dedup": {
        "window_seconds": 30,
    },
}


DEFAULT_TOML = '''\
# WARDEN agent configuration
# Reference: SRS-WARDEN-001 Appendix C

[agent]
launch_at_login = false
log_level = "info"          # trace | debug | info | warn | error
dry_run = false              # capture and log, never transmit

[endpoint]
base_url = "http://127.0.0.1:8787/v1"
token = ""                   # bearer token; empty for local dev
signing_secret = ""          # must match the endpoint's signing secret
verify_signature = true
request_timeout_ms = 8000
max_attempts = 4
rate_limit_per_minute = 60

[channels.clipboard]
enabled = true
poll_interval_ms = 400
attribution_window_ms = 1500
max_content_bytes = 1048576
# Never observe URLs copied from these applications.
excluded_apps = ["1Password", "Bitwarden", "KeePassXC", "Terminal", "iTerm2"]

[presentation]
popup_style = "auto"         # auto | dialog | notification | console | none
quiet_mode = true            # benign verdicts do not pop up
threshold = "suspicious"     # all | suspicious | malicious | none
sound = true

[privacy]
redact_sensitive_params = true
strip_tracking_params = true
store_full_urls_locally = false
extra_sensitive_params = []
extra_tracking_params = []

[storage]
retention_days = 30
max_entries = 50000
audit_hash_chain = true

[dedup]
window_seconds = 30
'''


# --------------------------------------------------------------------------- #
# Config object
# --------------------------------------------------------------------------- #
def _deep_merge(base: dict, overlay: dict) -> dict:
    out = dict(base)
    for key, val in overlay.items():
        if isinstance(val, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], val)
        else:
            out[key] = val
    return out


class Config:
    """Immutable-by-convention nested config with dotted lookup."""

    def __init__(self, data: dict | None = None, path: Path | None = None):
        self.path = path
        self.data = _deep_merge(DEFAULTS, data or {})

    # -- lookup ------------------------------------------------------------ #
    def get(self, dotted: str, default: Any = None) -> Any:
        node: Any = self.data
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def set(self, dotted: str, value: Any) -> None:
        parts = dotted.split(".")
        node = self.data
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = value

    @property
    def dry_run(self) -> bool:
        return bool(self.get("agent.dry_run", False))

    def __repr__(self) -> str:  # pragma: no cover - debug aid
        return f"Config(path={self.path}, keys={list(self.data)})"


def load(path: Path | str | None = None) -> Config:
    """Load config, writing a default file if none exists."""
    p = Path(path) if path else default_config_path()
    if not p.exists():
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(DEFAULT_TOML, encoding="utf-8")
        except OSError:
            # Config directory may be unwritable (containers, CI). Fall back
            # to pure defaults rather than failing to start.
            return Config({}, p)
    try:
        raw = tomllib.loads(p.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise SystemExit(f"warden: cannot read config {p}: {exc}") from exc
    return Config(raw, p)
