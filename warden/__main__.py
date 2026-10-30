"""WARDEN command-line interface.

    python3 -m warden run                     # watch the clipboard
    python3 -m warden once https://example.com  # analyze one URL now
    python3 -m warden dashboard               # browse full analysis output
    python3 -m warden selftest                # verify the install
    python3 -m warden stats | verify
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time

from . import __version__
from .agent import Agent
from .config import Config, data_dir, load as load_config
from .notify import Notifier, PopupService, format_console
from .store import Store


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)-22s %(message)s",
        datefmt="%H:%M:%S",
    )


def _apply_overrides(cfg: Config, args) -> Config:
    if getattr(args, "endpoint", None):
        cfg.set("endpoint.base_url", args.endpoint)
    if getattr(args, "secret", None):
        cfg.set("endpoint.signing_secret", args.secret)
    if getattr(args, "token", None):
        cfg.set("endpoint.token", args.token)
    if getattr(args, "style", None):
        cfg.set("presentation.popup_style", args.style)
    if getattr(args, "threshold", None):
        cfg.set("presentation.threshold", args.threshold)
    if getattr(args, "dry_run", False):
        cfg.set("agent.dry_run", True)
    if getattr(args, "no_verify", False):
        cfg.set("endpoint.verify_signature", False)
    return cfg


def _build(args):
    cfg = load_config(getattr(args, "config", None))
    return _apply_overrides(cfg, args)


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
def cmd_run(args) -> int:
    cfg = _build(args)
    if not cfg.get("endpoint.signing_secret") and cfg.get("endpoint.verify_signature"):
        logging.getLogger("warden").warning(
            "no endpoint.signing_secret configured — verdicts will fail verification. "
            "Start the endpoint with --secret and set the same value, or pass --secret."
        )
    store = Store(data_dir() / "warden.db",
                  hash_chain=bool(cfg.get("storage.audit_hash_chain", True)))
    agent = Agent(cfg, store=store)

    if getattr(args, "dashboard", False):
        from .dashboard import serve_background

        serve_background(store, port=args.dashboard_port, agent=agent)

    print(f"WARDEN {__version__} — watching for outbound links", flush=True)
    print(f"  endpoint : {agent.client.base_url or '(none)'}", flush=True)
    print(f"  channels : {', '.join(c.name for c in agent.channels)}", flush=True)
    print(f"  style    : {cfg.get('presentation.popup_style')}  "
          f"threshold={cfg.get('presentation.threshold')}", flush=True)
    if getattr(args, "dashboard", False):
        print(f"  dashboard: http://127.0.0.1:{args.dashboard_port}", flush=True)
    print("  Ctrl-C to stop.\n", flush=True)

    try:
        agent.run(duration=args.duration)
    except KeyboardInterrupt:
        pass
    _print_summary(agent)
    return 0


def _print_summary(agent: Agent) -> None:
    print("\n--- session summary ---", flush=True)
    for key, value in agent.status()["stats"].items():
        print(f"  {key:16s} {value}", flush=True)
    print(f"  {'queue':16s} {agent.store.queue_len()}", flush=True)


def cmd_once(args) -> int:
    cfg = _build(args)
    store = Store(data_dir() / "warden.db",
                  hash_chain=bool(cfg.get("storage.audit_hash_chain", True)))
    popups = None if args.no_popup else PopupService(cfg)
    agent = Agent(cfg, store=store, popups=popups, channels=[])

    results = agent.process_text(args.url, source=args.source)
    if not results:
        print(f"No usable http(s) URL found in: {args.url!r}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(
            [{k: v for k, v in r.items() if k != "observation"} | {"observation": r["observation"]}
             for r in results], indent=2, default=str))
        return 0

    exit_code = 0
    for result in results:
        verdict = result.get("verdict")
        if verdict is None:
            print(f"Not analyzed ({result.get('disposition')}): "
                  f"{result.get('error') or 'queued'}", file=sys.stderr)
            exit_code = 3
            continue
        print(format_console(verdict, result["observation"]), flush=True)
        if result.get("disposition") == "cache_hit":
            print("  (served from local cache — no network request)\n", flush=True)
        if popups is not None and agent.should_popup(verdict):
            action = popups.show_now(verdict, result["observation"])
            print(f"  popup action: {action}\n", flush=True)
    return exit_code


def cmd_dashboard(args) -> int:
    from .dashboard import serve

    cfg = _build(args)
    store = Store(data_dir() / "warden.db",
                  hash_chain=bool(cfg.get("storage.audit_hash_chain", True)))
    httpd = serve(store, args.host, args.port)
    print(f"WARDEN dashboard on http://{args.host}:{args.port}  (Ctrl-C to stop)", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


def cmd_stats(args) -> int:
    store = Store(data_dir() / "warden.db")
    print(json.dumps(store.counters(), indent=2, default=str))
    intact, checked = store.verify_chain()
    print(f"audit chain: {'intact' if intact else 'BROKEN'} ({checked} records)")
    return 0


def cmd_verify(args) -> int:
    store = Store(data_dir() / "warden.db")
    intact, checked = store.verify_chain()
    print(f"{'OK' if intact else 'FAILED'}: audit hash chain over {checked} records")
    return 0 if intact else 1


def cmd_selftest(args) -> int:
    from .urlutil import canonicalize, extract_urls, redact

    failures: list[str] = []
    print(f"WARDEN self-test (version {__version__})\n")

    # 1. URL extraction + redaction
    found = extract_urls("see https://Example.COM/a?token=SECRET123&utm_source=x now")
    print(f"  extract       : {found}")
    if not found:
        failures.append("extract_urls found nothing")
    if found:
        redacted, stripped, applied = redact(found[0])
        print(f"  redact        : {redacted}  stripped={stripped}")
        if "SECRET123" in redacted:
            failures.append("redaction leaked a secret value")
        if not applied or "utm_source" not in stripped:
            failures.append("tracking parameter not stripped")
        if canonicalize(found[0]).split("//")[1].split("/")[0] != "example.com":
            failures.append("canonicalize did not lowercase the host")

    # 2. macOS clipboard bridge
    if sys.platform == "darwin":
        from . import macobjc

        bridge = macobjc.bridge()
        if bridge.ok:
            t0 = time.perf_counter()
            for _ in range(500):
                bridge.change_count()
            per = (time.perf_counter() - t0) / 500 * 1e6
            print(f"  clipboard     : NSPasteboard bridge ok ({per:.0f} µs/poll), "
                  f"frontmost={bridge.frontmost_app()!r}")
            if per > 200:
                failures.append(f"clipboard poll too slow ({per:.0f} µs)")
        else:
            print(f"  clipboard     : bridge unavailable ({bridge.reason}) — pbpaste fallback")
    else:
        print(f"  clipboard     : platform {sys.platform}")

    # 3. Endpoint reachability
    cfg = _build(args)
    from .client import EndpointClient

    client = EndpointClient(cfg)
    ok, health = client.health()
    print(f"  endpoint      : {'reachable ' + str(health) if ok else 'NOT reachable at ' + client.base_url}")
    if not ok:
        failures.append("endpoint not reachable")

    # 4. Analyzer contract (offline)
    try:
        from endpoint.analyzer import ANALYZER_VERSION, analyze

        sample = analyze("http://paypa1.com/login")
        required = {"verdict", "risk_score", "confidence", "categories", "explanation",
                    "recommended_action", "evidence", "redirect_chain", "ttl_seconds", "engines"}
        missing = required - set(sample)
        print(f"  analyzer      : v{ANALYZER_VERSION} paypa1.com/login -> "
              f"{sample['verdict']} ({sample['risk_score']})")
        if missing:
            failures.append(f"analyzer missing keys: {missing}")
    except Exception as exc:  # noqa: BLE001
        failures.append(f"analyzer import failed: {exc}")

    # 5. End-to-end round trip
    if ok:
        verdict = agent_roundtrip(cfg)
        if verdict is None:
            failures.append("end-to-end round trip failed (signature mismatch?)")
        else:
            print(f"  round trip    : verified verdict received ({verdict.get('verdict')})")

    print()
    if failures:
        print("FAILED:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("All checks passed.")
    return 0


def agent_roundtrip(cfg: Config):
    """Submit one URL end-to-end and confirm the signature verifies."""
    from .client import EndpointClient

    client = EndpointClient(cfg)
    client.dry_run = False
    result = client.analyze({
        "observation_id": "selftest-0001",
        "event_id": "selftest-event",
        "url": "https://example.com/selftest",
        "observed_at": "2026-01-01T00:00:00.000Z",
        "source": "clipboard",
        "attribution": "high",
        "context": {},
        "flags": [],
        "redaction": {"applied": False, "stripped_params": []},
        "client": {"version": __version__, "contract_version": "1.0",
                   "os": sys.platform, "device_id": "00000000-0000-0000-0000-000000000000"},
    })
    return result.verdict if result.ok else None


# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="warden",
        description="WARDEN — outbound link interception, analysis, and verdict popups",
        epilog="examples:\n"
               "  warden --secret devsecret run\n"
               "  warden --secret devsecret once http://paypa1.com/login\n"
               "  warden dashboard\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"warden {__version__}")
    parser.add_argument("--config", help="path to config.toml")
    parser.add_argument("-v", "--verbose", action="store_true")

    # Connection/presentation options are GLOBAL so they read naturally before
    # the subcommand: `warden --secret devsecret run`.
    parser.add_argument("--endpoint", help="analysis endpoint base URL")
    parser.add_argument("--secret", help="HMAC secret shared with the endpoint")
    parser.add_argument("--token", help="bearer token for the endpoint")
    parser.add_argument("--style", choices=["auto", "dialog", "notification", "console", "none"],
                        help="popup backend")
    parser.add_argument("--threshold", choices=["all", "suspicious", "malicious", "none"],
                        help="minimum severity that produces a popup")
    parser.add_argument("--dry-run", action="store_true",
                        help="capture and log but never transmit")
    parser.add_argument("--no-verify", action="store_true",
                        help="skip verdict signature verification (unsafe)")

    sub = parser.add_subparsers(dest="command")

    p_run = sub.add_parser("run", help="watch for outbound links (blocking)")
    p_run.add_argument("--duration", type=float, default=None,
                       help="stop after N seconds (default: run until interrupted)")
    p_run.add_argument("--dashboard", action="store_true", help="also serve the dashboard")
    p_run.add_argument("--dashboard-port", type=int, default=8788)
    p_run.set_defaults(func=cmd_run)

    p_once = sub.add_parser("once", help="analyze a single URL or text blob now")
    p_once.add_argument("url", help="URL or text containing URLs")
    p_once.add_argument("--source", default="clipboard")
    p_once.add_argument("--json", action="store_true")
    p_once.add_argument("--no-popup", action="store_true")
    p_once.set_defaults(func=cmd_once)

    p_dash = sub.add_parser("dashboard", help="serve the local analysis dashboard")
    p_dash.add_argument("--host", default="127.0.0.1")
    p_dash.add_argument("--port", type=int, default=8788)
    p_dash.set_defaults(func=cmd_dashboard)

    p_st = sub.add_parser("stats", help="show store counters")
    p_st.set_defaults(func=cmd_stats)

    p_vf = sub.add_parser("verify", help="verify the audit hash chain")
    p_vf.set_defaults(func=cmd_verify)

    p_selftest = sub.add_parser("selftest", help="verify the installation end to end")
    p_selftest.set_defaults(func=cmd_selftest)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    _setup_logging(getattr(args, "verbose", False))
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
