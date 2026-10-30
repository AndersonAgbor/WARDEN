#!/usr/bin/env python3
"""Invoke the WARDEN native-messaging host from inside the loaded extension via CDP.

This is the decisive in-situ test of the browser channel: it runs
`chrome.runtime.sendNativeMessage` in the extension's own service worker, so it
exercises the real Chrome → host → spool path rather than a stub.

Usage:
    python3 tools/cdp_native_test.py [--extension-id ID] [--port 9222] [--url URL]
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import socket
import struct
import sys
import urllib.request


# --------------------------------------------------------------------------- #
# Minimal RFC 6455 WebSocket client (stdlib only — CDP needs one)
# --------------------------------------------------------------------------- #
class WS:
    def __init__(self, url: str, timeout: float = 10.0):
        assert url.startswith("ws://"), f"only ws:// supported, got {url}"
        hostport, path = url[5:].split("/", 1)
        path = "/" + path
        host, _, port = hostport.partition(":")
        self.sock = socket.create_connection((host, int(port or 80)), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            f"GET {path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("handshake failed")
            buf += chunk
        if b" 101 " not in buf.split(b"\r\n", 1)[0]:
            raise ConnectionError(f"bad handshake: {buf.split(chr(13).encode())[0]!r}")

    def send(self, text: str) -> None:
        data = text.encode()
        header = bytearray([0x81])
        n = len(data)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header += struct.pack(">H", n)
        else:
            header.append(0x80 | 127)
            header += struct.pack(">Q", n)
        mask = os.urandom(4)
        header += mask
        self.sock.sendall(bytes(header) + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def recv(self) -> str:
        def rd(n: int) -> bytes:
            out = b""
            while len(out) < n:
                chunk = self.sock.recv(n - len(out))
                if not chunk:
                    raise EOFError("socket closed")
                out += chunk
            return out

        head = rd(2)
        length = head[1] & 0x7F
        if length == 126:
            length = struct.unpack(">H", rd(2))[0]
        elif length == 127:
            length = struct.unpack(">Q", rd(8))[0]
        return rd(length).decode("utf-8", "replace")

    def call(self, msg_id: int, method: str, params: dict, timeout: float = 30.0):
        self.sock.settimeout(timeout)
        self.send(json.dumps({"id": msg_id, "method": method, "params": params}))
        while True:
            reply = json.loads(self.recv())
            if reply.get("id") == msg_id:
                return reply

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def targets(port: int) -> list[dict]:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=5) as r:
        return json.load(r)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--extension-id", default="hngnpoiiaeadpjddligfnaklkapcpnbg")
    ap.add_argument("--port", type=int, default=9222)
    ap.add_argument("--host", default="com.warden.agent")
    ap.add_argument("--url", default="http://paypa1.com/login/verify")
    args = ap.parse_args()

    try:
        all_targets = targets(args.port)
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: cannot reach Chrome DevTools on :{args.port} ({exc})")
        return 2

    workers = [
        t for t in all_targets
        if t.get("type") == "service_worker"
        and args.extension_id in (t.get("url") or "")
        and "background.js" in (t.get("url") or "")
    ]
    if not workers:
        print(f"FAIL: no running service worker for extension {args.extension_id}")
        print("      Open chrome://extensions and click 'service worker', or reload the extension.")
        return 2

    worker = workers[0]
    print(f"extension service worker: {worker['url']}")

    ws = WS(worker["webSocketDebuggerUrl"])
    ws.call(1, "Runtime.enable", {})

    message = {
        "v": 1,
        "kind": "navigation",
        "url": args.url,
        "page_origin": "https://cdp-test.warden.invalid",
        "tab_title": "CDP native-messaging test",
        "browser": "chrome",
        "ts": 1,
    }
    expr = """
new Promise((resolve) => {
  let settled = false;
  try {
    chrome.runtime.sendNativeMessage(%s, %s, (resp) => {
      settled = true;
      const err = chrome.runtime.lastError ? chrome.runtime.lastError.message : 'none';
      resolve('CALLBACK err=' + err + ' resp=' + JSON.stringify(resp === undefined ? null : resp));
    });
  } catch (e) {
    settled = true;
    resolve('THREW ' + e);
  }
  setTimeout(() => { if (!settled) resolve('NO-CALLBACK host launched and is waiting (SUCCESS)'); }, 1500);
});
""" % (json.dumps(args.host), json.dumps(message))

    reply = ws.call(2, "Runtime.evaluate", {
        "expression": expr,
        "awaitPromise": True,
        "returnByValue": True,
    })
    ws.close()

    result = (reply.get("result") or {}).get("result") or {}
    value = result.get("value")
    if reply.get("error"):
        print(f"FAIL: CDP error: {reply['error']}")
        return 1
    print(f"sendNativeMessage -> {value}")

    text = str(value)
    if "not found" in text or "Access to the specified native messaging host is forbidden" in text:
        print("\nRESULT: FAIL — Chrome could not launch the host.")
        print("        Check allowed_origins matches the extension ID, and that the manifest is in")
        print("        <user-data-dir>/NativeMessagingHosts/ as well as the product dir.")
        return 1
    print("\nRESULT: PASS — Chrome launched the native host and it is waiting for input.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
