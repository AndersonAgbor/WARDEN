#!/usr/bin/env python3
"""Inject URLs into WARDEN's spool channel.

This exercises the *full* pipeline (channel -> normalize -> analyze -> popup)
without touching the system clipboard, so it is the fastest way to test.

    python3 tools/simulate.py https://github.com/psf/requests
    python3 tools/simulate.py http://paypa1.com/login --app Slack
    python3 tools/simulate.py --demo          # a spread of interesting cases
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from warden.config import data_dir  # noqa: E402

DEMO_URLS = [
    "https://github.com/python/cpython",
    "http://paypa1.com/login/verify",
    "http://accounts.google.com@evil-tld.top/session",
    "https://bit.ly/3xK9pQr",
    "http://192.168.1.1/router-admin",
    "https://example.com/ordinary/page",
    "http://apple.com.verify-account.top/confirm",
    "http://evil.example/payload.exe",
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="simulate", description="spool URLs for WARDEN")
    parser.add_argument("url", nargs="*", help="URL(s) to inject")
    parser.add_argument("--app", default="Simulator", help="simulated source application")
    parser.add_argument("--source", default="browser",
                        choices=["clipboard", "browser", "network", "native", "spool"])
    parser.add_argument("--spool", help="path to spool.jsonl (default: per-user data dir)")
    parser.add_argument("--demo", action="store_true", help="inject a spread of demo cases")
    args = parser.parse_args(argv)

    urls = list(args.url)
    if args.demo:
        urls = DEMO_URLS + urls
    if not urls:
        parser.error("provide at least one URL, or --demo")

    path = Path(args.spool) if args.spool else data_dir() / "spool.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        for url in urls:
            fh.write(json.dumps({
                "url": url,
                "source": args.source,
                "app": args.app,
                "attribution": "high",
            }, ensure_ascii=False) + "\n")

    print(f"spooled {len(urls)} URL(s) -> {path}")
    for url in urls:
        print(f"  {url}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
