"""Local dashboard — the full analysis output in a browser.

The native popup is transient by design; this is where the complete evidence
trail lives (SRS FR-UI-05, NFR-U-05). Stdlib only.

    python3 -m warden dashboard --port 8788
"""

from __future__ import annotations

import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

log = logging.getLogger("warden.dashboard")

COLORS = {
    "benign": ("#0f5132", "#d1e7dd"),
    "unknown": ("#41464b", "#e2e3e5"),
    "suspicious": ("#664d03", "#fff3cd"),
    "phishing": ("#842029", "#f8d7da"),
    "malware_distribution": ("#842029", "#f8d7da"),
    "scam": ("#664d03", "#fff3cd"),
    "adult": ("#41464b", "#e2e3e5"),
    "blocked_by_policy": ("#842029", "#f8d7da"),
}

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>WARDEN — activity</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
 :root { color-scheme: light dark; }
 body { font: 14px/1.5 ui-sans-serif,-apple-system,Segoe UI,Roboto,sans-serif;
        margin: 0; padding: 24px; background:#fafafa; color:#111; }
 @media (prefers-color-scheme: dark){ body{background:#16181d;color:#e8eaed} .card{background:#21242b!important;border-color:#32363f!important} }
 h1 { font-size: 18px; margin: 0 0 4px; letter-spacing:-.01em }
 .sub { color:#6b7280; margin-bottom: 20px; font-size:13px }
 .stats { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:20px }
 .stat { background:#fff; border:1px solid #e5e7eb; border-radius:8px; padding:8px 12px; }
 .stat b { display:block; font-size:18px } .stat span { color:#6b7280; font-size:11px; text-transform:uppercase; letter-spacing:.04em }
 .card { background:#fff; border:1px solid #e5e7eb; border-left-width:4px; border-radius:8px; padding:12px 14px; margin-bottom:10px }
 .row { display:flex; justify-content:space-between; gap:12px; align-items:baseline }
 .pill { font-size:11px; font-weight:600; padding:2px 8px; border-radius:999px; white-space:nowrap }
 .host { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:13px; font-weight:600; word-break:break-all }
 .exp { margin-top:6px; color:#374151 } @media (prefers-color-scheme: dark){ .exp{color:#c3c7cf} }
 .meta { margin-top:8px; font-size:12px; color:#6b7280; display:flex; gap:14px; flex-wrap:wrap }
 .ev { margin-top:8px; font-size:12px }
 .ev div { padding-left:14px; position:relative; color:#4b5563 } .ev div:before{content:"•";position:absolute;left:2px}
 .empty { color:#6b7280; padding:40px; text-align:center; border:1px dashed #d1d5db; border-radius:8px }
 code { background:#f3f4f6; padding:1px 5px; border-radius:4px; font-size:12px }
</style></head><body>
<h1>WARDEN — observed links</h1>
<div class="sub">Auto-refreshes every 3s · <span id="conn">connecting…</span></div>
<div class="stats" id="stats"></div>
<div id="list"><div class="empty">No observations yet. Copy a link, or run <code>python3 tools/simulate.py &lt;url&gt;</code>.</div></div>
<script>
const COLORS = __COLORS__;
function esc(s){const d=document.createElement('div');d.textContent=s==null?'':String(s);return d.innerHTML;}
async function tick(){
  try{
    const [st, rc] = await Promise.all([
      fetch('/api/stats').then(r=>r.json()),
      fetch('/api/recent?limit=60').then(r=>r.json())
    ]);
    document.getElementById('conn').textContent = 'live';
    const s = st.store || {};
    document.getElementById('stats').innerHTML = [
      ['observations', s.observations], ['cached verdicts', s.cached_verdicts],
      ['queued', s.queued], ['uptime s', st.uptime_s]
    ].map(([k,v])=>`<div class="stat"><b>${esc(v??0)}</b><span>${esc(k)}</span></div>`).join('');

    const rows = rc.items || [];
    if(!rows.length){ return; }
    document.getElementById('list').innerHTML = rows.map(r=>{
      const v = r.verdict || 'pending';
      const c = COLORS[v] || COLORS.unknown;
      const ev = (r.evidence||[]).slice(0,3).map(e=>`<div>${esc(e.summary)}</div>`).join('');
      return `<div class="card" style="border-left-color:${c[0]}">
        <div class="row">
          <span class="host">${esc(r.host || r.url_display || r.url_redacted || '(unknown)')}</span>
          <span class="pill" style="background:${c[1]};color:${c[0]}">${esc(v)}${r.risk_score!=null?' · '+esc(r.risk_score):''}</span>
        </div>
        ${r.explanation?`<div class="exp">${esc(r.explanation)}</div>`:''}
        ${ev?`<div class="ev">${ev}</div>`:''}
        <div class="meta">
          <span>${esc(r.source||'')}</span>
          ${r.source_app?`<span>${esc(r.source_app)}</span>`:''}
          <span>${esc(r.disposition||'')}</span>
          <span>${r.observed_at?new Date(r.observed_at*1000).toLocaleTimeString():''}</span>
        </div>
      </div>`;
    }).join('');
  }catch(e){ document.getElementById('conn').textContent = 'disconnected'; }
}
tick(); setInterval(tick, 3000);
</script></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    store = None
    agent = None

    def log_message(self, fmt, *args):
        log.debug("%s - %s", self.address_string(), fmt % args)

    def _send(self, status, body: bytes, ctype="application/json; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/":
            html = PAGE.replace("__COLORS__", json.dumps(COLORS))
            self._send(200, html.encode(), "text/html; charset=utf-8")
            return
        if path == "/api/stats":
            payload = {"store": self.store.counters() if self.store else {}}
            if self.agent is not None:
                payload.update(self.agent.status())
            self._send(200, json.dumps(payload, default=str).encode())
            return
        if path == "/api/recent":
            limit = 60
            if "limit=" in self.path:
                try:
                    limit = max(1, min(500, int(self.path.split("limit=")[1].split("&")[0])))
                except ValueError:
                    pass
            items = self.store.recent(limit) if self.store else []
            self._send(200, json.dumps({"items": items}, default=str).encode())
            return
        self._send(404, b'{"error":"not found"}')


def serve(store, host: str = "127.0.0.1", port: int = 8788, agent=None):
    Handler.store = store
    Handler.agent = agent
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    return httpd


def serve_background(store, host: str = "127.0.0.1", port: int = 8788, agent=None):
    httpd = serve(store, host, port, agent)
    thread = threading.Thread(target=httpd.serve_forever, name="warden-dashboard", daemon=True)
    thread.start()
    log.info("dashboard on http://%s:%d", host, port)
    return httpd, thread
