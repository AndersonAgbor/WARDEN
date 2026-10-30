#!/usr/bin/env bash
#
# WARDEN — start the entire app.
#
#   ./start.sh              start everything (foreground; Ctrl-C stops it)
#   ./start.sh stop         stop the running instance
#   ./start.sh status       show what is up, and where
#   ./start.sh restart      stop, then start
#
# Starts two things and keeps them together:
#   1. endpoint — the Rust model-backed analysis service that produces verdicts
#   2. agent    — capture + enforcement + dashboard + proxy + DNS
#
# The agent runs unprivileged. Two features want root, and this script does NOT
# silently escalate: it uses an unprivileged port instead and tells you the one
# command that would change that.
#
# Overrides (all optional):
#   WARDEN_ENDPOINT_PORT   8787
#   WARDEN_DASH_PORT       8788
#   WARDEN_PROXY_PORT      8899
#   WARDEN_DNS_PORT        53 when root, else 5353
#   WARDEN_HOSTS_SYNC      1 to also install the root hosts service (needs root)
#   WARDEN_SECRET          otherwise generated once and kept in the config
#   WARDEN_DATA_DIR / WARDEN_CONFIG_DIR / WARDEN_CONFIG
#   NO_COLOR=1             disable colour
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN_DIR="$ROOT/.run"
LOG_DIR="$RUN_DIR/logs"
PID_FILE="$RUN_DIR/pids"

BIN="$ROOT/rust/target/release/warden"
BIN_DEBUG="$ROOT/rust/target/debug/warden"
ENDPOINT_BIN="$ROOT/rust/target/release/warden-endpoint"
ENDPOINT_BIN_DEBUG="$ROOT/rust/target/debug/warden-endpoint"

ENDPOINT_PORT="${WARDEN_ENDPOINT_PORT:-8787}"
DASH_PORT="${WARDEN_DASH_PORT:-8788}"
PROXY_PORT="${WARDEN_PROXY_PORT:-8899}"
IS_ROOT=0
[ "$(id -u)" -eq 0 ] && IS_ROOT=1

if [ -n "${WARDEN_DNS_PORT:-}" ]; then
  DNS_PORT="$WARDEN_DNS_PORT"
elif [ "$IS_ROOT" -eq 1 ]; then
  DNS_PORT=53
else
  # Port 53 needs root. Rather than fail, run the resolver where we can and say
  # plainly that it is not system-wide yet.
  # NOT 5353: macOS's mDNSResponder owns that (Bonjour), so it is permanently
  # occupied by a system daemon and is not ours to touch.
  DNS_PORT=5354
fi

DATA_DIR="${WARDEN_DATA_DIR:-$HOME/Library/Application Support/Warden}"
[ "$(uname -s)" = "Linux" ] && DATA_DIR="${WARDEN_DATA_DIR:-$HOME/.local/share/warden}"
CONFIG_DIR="${WARDEN_CONFIG_DIR:-$ROOT/.run/cfg}"
CONFIG="${WARDEN_CONFIG:-$CONFIG_DIR/config.toml}"

# --------------------------------------------------------------------------- #
# output
# --------------------------------------------------------------------------- #
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  B=$'\033[1m'; DIM=$'\033[2m'; R=$'\033[0m'
  G=$'\033[32m'; Y=$'\033[33m'; RED=$'\033[31m'; C=$'\033[36m'
else
  B=""; DIM=""; R=""; G=""; Y=""; RED=""; C=""
fi
say()  { printf '%s\n' "$*"; }
ok()   { printf '  %s✓%s %s\n' "$G" "$R" "$*"; }
warn() { printf '  %s!%s %s\n' "$Y" "$R" "$*"; }
bad()  { printf '  %s✗%s %s\n' "$RED" "$R" "$*"; }
step() { printf '\n%s%s%s\n' "$B" "$*" "$R"; }

die() { bad "$*"; exit 1; }

# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
port_pid() { lsof -nP -tiTCP:"$1" -sTCP:LISTEN 2>/dev/null | head -1 || true; }

port_free() { [ -z "$(port_pid "$1")" ]; }

# Is one of OUR processes listening here? Checking the process name matters:
# udp/5353 is held by mDNSResponder on every Mac, and a bare port check would
# both report the resolver as "up" when it is not, and -- far worse -- lead
# do_stop to kill a system daemon.
is_ours() { # pid
  local cmd
  # comm gives only the executable ("Python"); args carries "-m endpoint.server".
  cmd="$(ps -p "$1" -o comm= -o args= 2>/dev/null || true)"
  case "$cmd" in
    *warden*|*endpoint.server*|*"endpoint/server"*) return 0 ;;
  esac
  return 1
}

our_pid_on() { # port, lsof selector suffix (TCP|UDP)
  local pids pid
  if [ "$2" = "TCP" ]; then
    pids="$(lsof -nP -tiTCP:"$1" -sTCP:LISTEN 2>/dev/null || true)"
  else
    pids="$(lsof -nP -tiUDP:"$1" 2>/dev/null || true)"
  fi
  for pid in $pids; do
    if is_ours "$pid"; then echo "$pid"; return 0; fi
  done
  return 1
}

foreign_holder() { # port, selector -> prints "pid name" if held by something else
  local pids pid cmd
  if [ "$2" = "TCP" ]; then
    pids="$(lsof -nP -tiTCP:"$1" -sTCP:LISTEN 2>/dev/null || true)"
  else
    pids="$(lsof -nP -tiUDP:"$1" 2>/dev/null || true)"
  fi
  for pid in $pids; do
    if ! is_ours "$pid"; then
      cmd="$(ps -p "$pid" -o comm= 2>/dev/null || true)"
      echo "$pid ${cmd##*/}"
      return 0
    fi
  done
  return 1
}

wait_for_http() { # url, seconds
  local url="$1" secs="$2" i=0
  while [ "$i" -lt $((secs * 4)) ]; do
    if curl -fsS --max-time 2 "$url" >/dev/null 2>&1; then return 0; fi
    i=$((i + 1)); sleep 0.25
  done
  return 1
}

read_pids() {
  [ -f "$PID_FILE" ] || return 0
  # shellcheck disable=SC1090
  . "$PID_FILE"
}

alive() { [ -n "${1:-}" ] && kill -0 "$1" 2>/dev/null; }

# Is the binary older than the code it claims to be? Shipping a stale release
# build silently is how ./start.sh ran an agent that predated the proxy, the DNS
# resolver and DoH support by three hours, and the only symptom was
# "unknown option --dashboard-port".
is_stale() {
  local bin="$1"
  [ -x "$bin" ] || return 0
  [ -n "$(find "$ROOT/rust/src" "$ROOT/rust/Cargo.toml" -type f -newer "$bin" 2>/dev/null | head -1)" ]
}

pick_binary() {
  if [ -x "$BIN" ]; then
    echo "$BIN"; return 0
  fi
  if [ -x "$BIN_DEBUG" ]; then
    echo "$BIN_DEBUG"; return 0
  fi
  return 1
}

pick_endpoint_binary() {
  if [ -x "$ENDPOINT_BIN" ]; then
    echo "$ENDPOINT_BIN"; return 0
  fi
  if [ -x "$ENDPOINT_BIN_DEBUG" ]; then
    echo "$ENDPOINT_BIN_DEBUG"; return 0
  fi
  return 1
}

# --------------------------------------------------------------------------- #
# stop
# --------------------------------------------------------------------------- #
do_stop() {
  local stopped=0
  step "Stopping WARDEN"
  read_pids
  for name in agent endpoint; do
    eval "pid=\${${name}_pid:-}"
    if alive "$pid"; then
      kill "$pid" 2>/dev/null || true
      for _ in $(seq 1 20); do alive "$pid" || break; sleep 0.25; done
      if alive "$pid"; then kill -9 "$pid" 2>/dev/null || true; fi
      ok "stopped $name (pid $pid)"
      stopped=1
    fi
  done
  # Orphans from a previous run, matched by process name. This deliberately does
  # NOT kill whatever happens to hold the port: udp/5353 belongs to
  # mDNSResponder, and a bare port-based kill would take down a system daemon.
  for pair in "$ENDPOINT_PORT:TCP" "$DASH_PORT:TCP" "$PROXY_PORT:TCP" "$DNS_PORT:UDP"; do
    local p="${pair%%:*}" proto="${pair##*:}" pid
    if pid="$(our_pid_on "$p" "$proto")"; then
      kill "$pid" 2>/dev/null || true
      sleep 0.3
      alive "$pid" && kill -9 "$pid" 2>/dev/null || true
      ok "freed $proto/$p (pid $pid)"
      stopped=1
    fi
  done
  rm -f "$PID_FILE"
  [ "$stopped" -eq 0 ] && say "  nothing was running"
  say ""
}

# --------------------------------------------------------------------------- #
# status
# --------------------------------------------------------------------------- #
do_status() {
  step "WARDEN status"
  read_pids
  local bin; bin="$(pick_binary || echo 'not built')"
  say "  binary    : $bin"
  say "  endpoint  : $(pick_endpoint_binary || echo 'not built')"
  say "  config    : $CONFIG"
  say "  data      : $DATA_DIR"
  say "  logs      : $LOG_DIR"
  say ""
  local any=0
  for pair in "endpoint:$ENDPOINT_PORT:TCP" "dashboard:$DASH_PORT:TCP" "proxy:$PROXY_PORT:TCP"; do
    # Split across statements on purpose: in bash, chained `local a=.. b=$a`
    # evaluates every right-hand side BEFORE the declarations take effect, so
    # the later ones silently expand to empty. That shipped a status line
    # reading "endpoint tcp/" with the ports shifted by one.
    local name rest p proto pid
    name="${pair%%:*}"
    rest="${pair#*:}"
    p="${rest%%:*}"
    proto="${rest##*:}"
    if pid="$(our_pid_on "$p" "$proto")"; then
      ok "$(printf '%-10s tcp/%-6s pid %s' "$name" "$p" "$pid")"
      any=1
    else
      local fh=""
      fh="$(foreign_holder "$p" "$proto" || true)"
      if [ -n "$fh" ]; then
        printf '  %s·%s %-10s tcp/%-6s %s(taken by %s)%s\n' "$DIM" "$R" "$name" "$p" "$Y" "${fh#* }" "$R"
      else
        printf '  %s·%s %-10s tcp/%-6s %sdown%s\n' "$DIM" "$R" "$name" "$p" "$DIM" "$R"
      fi
    fi
  done
  local dpid
  if dpid="$(our_pid_on "$DNS_PORT" UDP)"; then
    ok "$(printf '%-10s udp/%-6s pid %s' "dns" "$DNS_PORT" "$dpid")"
    any=1
  else
    local fh=""
    fh="$(foreign_holder "$DNS_PORT" UDP || true)"
    if [ -n "$fh" ]; then
      printf '  %s·%s %-10s udp/%-6s %s(taken by %s)%s\n' "$DIM" "$R" "dns" "$DNS_PORT" "$Y" "${fh#* }" "$R"
    else
      printf '  %s·%s %-10s udp/%-6s %sdown%s\n' "$DIM" "$R" "dns" "$DNS_PORT" "$DIM" "$R"
    fi
  fi
  say ""
  if [ "$any" -eq 1 ]; then
    say "  dashboard : ${C}http://127.0.0.1:${DASH_PORT}${R}"
    say "  settings  : ${C}http://127.0.0.1:${DASH_PORT}/settings${R}"
  else
    say "  not running — start it with ${B}./start.sh${R}"
  fi
  say ""
}

# --------------------------------------------------------------------------- #
# start
# --------------------------------------------------------------------------- #
do_start() {
  step "WARDEN — starting the entire app"

  # ---- 1. binary
  local bin
  local endpoint_bin
  if ! bin="$(pick_binary)" || ! endpoint_bin="$(pick_endpoint_binary)"; then
    warn "no warden binary yet; building it (this takes ~1 minute)"
    ( cd "$ROOT/rust" && cargo build --release ) || die "cargo build failed"
    bin="$BIN"
    endpoint_bin="$ENDPOINT_BIN"
  elif is_stale "$bin" || is_stale "$endpoint_bin"; then
    warn "the binary is older than the sources; rebuilding (this takes ~1 minute)"
    ( cd "$ROOT/rust" && cargo build --release ) || die "cargo build failed"
    [ -x "$BIN" ] && bin="$BIN"
    [ -x "$ENDPOINT_BIN" ] && endpoint_bin="$ENDPOINT_BIN"
  fi
  ok "binary    : ${bin#$ROOT/}"

  # ---- 2. refuse to double-start
  read_pids
  if alive "${agent_pid:-}" || alive "${endpoint_pid:-}"; then
    bad "already running (agent=${agent_pid:-none} endpoint=${endpoint_pid:-none})"
    say "    stop it first:  ./start.sh stop"
    exit 1
  fi
  for p in "$ENDPOINT_PORT" "$DASH_PORT" "$PROXY_PORT"; do
    local holder
    if holder="$(foreign_holder "$p" TCP)"; then
      die "port $p is held by another program (${holder#* }) — set WARDEN_*_PORT, or stop it"
    fi
    if our_pid_on "$p" TCP >/dev/null; then
      die "port $p is already served by a warden process — run ./start.sh stop first"
    fi
  done
  # UDP: only complain if a THIRD PARTY holds it. Our own resolver is fine.
  local udp_holder
  if udp_holder="$(foreign_holder "$DNS_PORT" UDP)"; then
    die "udp/$DNS_PORT is held by another program (${udp_holder#* }) — set WARDEN_DNS_PORT"
  fi
  mkdir -p "$RUN_DIR" "$LOG_DIR" "$CONFIG_DIR"

  # ---- 3. config (generated once; secret persists so old verdicts still verify)
  if [ ! -f "$CONFIG" ]; then
    local secret="${WARDEN_SECRET:-}"
    if [ -z "$secret" ]; then
      secret="$(python3 -c 'import secrets;print(secrets.token_hex(32))' 2>/dev/null || openssl rand -hex 32)"
    fi
    cat > "$CONFIG" <<TOML
# Generated by start.sh — safe to edit. Only these sections are written;
# everything else uses the agent's built-in defaults.

[endpoint]
base_url = "http://127.0.0.1:${ENDPOINT_PORT}/v1"
signing_secret = "${secret}"

[enforcement]
enabled = true
sink_doh_providers = true

[proxy]
enabled = true
port = ${PROXY_PORT}

[dns]
enabled = true
port = ${DNS_PORT}
wildcard_subdomains = true
log_queries = true
TOML
    chmod 600 "$CONFIG"
    ok "config    : ${CONFIG#$ROOT/} ${DIM}(new, secret generated)${R}"
  else
    ok "config    : ${CONFIG#$ROOT/} ${DIM}(existing)${R}"
    # Keep the generated ports in step with the requested ones.
    python3 - "$CONFIG" "$ENDPOINT_PORT" "$PROXY_PORT" "$DNS_PORT" <<'PY' || warn "could not sync ports into the config; using its existing values"
import re, sys
path, ep, px, dns = sys.argv[1:5]
txt = open(path).read()
def setkey(txt, section, key, val):
    m = re.search(r'(?m)^\[' + re.escape(section) + r'\]\s*$', txt)
    if not m:
        return txt.rstrip() + f"\n\n[{section}]\n{key} = {val}\n"
    start = m.end()
    nxt = re.search(r'(?m)^\[', txt[start:])
    end = start + (nxt.start() if nxt else len(txt) - start)
    block = txt[start:end]
    if re.search(r'(?m)^' + re.escape(key) + r'\s*=', block):
        block = re.sub(r'(?m)^' + re.escape(key) + r'\s*=.*$', f'{key} = {val}', block)
    else:
        block = block.rstrip() + f"\n{key} = {val}\n"
    return txt[:start] + block + txt[end:]
txt = setkey(txt, 'endpoint', 'base_url', f'"http://127.0.0.1:{ep}/v1"')
txt = setkey(txt, 'proxy', 'port', px)
txt = setkey(txt, 'dns', 'port', dns)
open(path, 'w').write(txt)
PY
  fi
  local secret
  secret="$(python3 - "$CONFIG" <<'PY'
import re, sys
try:
    txt = open(sys.argv[1]).read()
    m = re.search(r'(?m)^\s*signing_secret\s*=\s*"([^"]*)"', txt)
    print(m.group(1) if m else "devsecret")
except Exception:
    print("devsecret")
PY
)"

  # ---- 4. endpoint
  step "1/2  endpoint (analysis service)"
  if [ ! -f "$DATA_DIR/ml_weights.json" ]; then
    die "trained model not found at $DATA_DIR/ml_weights.json — train or copy the model artifact there"
  fi
  ( exec "$endpoint_bin" --host 127.0.0.1 --port "$ENDPOINT_PORT" \
      --secret "$secret" --model "$DATA_DIR/ml_weights.json" ) \
      > "$LOG_DIR/endpoint.log" 2>&1 &
  local ep_pid=$!
  if wait_for_http "http://127.0.0.1:${ENDPOINT_PORT}/v1/health" 10; then
    ok "listening on ${C}http://127.0.0.1:${ENDPOINT_PORT}${R}  (pid $ep_pid)"
  else
    bad "endpoint did not become healthy in 10s"
    say "    last lines of $LOG_DIR/endpoint.log:"
    tail -12 "$LOG_DIR/endpoint.log" 2>/dev/null | sed 's/^/      /' || true
    kill "$ep_pid" 2>/dev/null || true
    exit 1
  fi

  # ---- 5. agent (everything else)
  step "2/2  agent (capture · enforcement · dashboard · proxy · dns)"
  ( cd "$ROOT" && exec "$bin" --config "$CONFIG" run --dashboard \
      --dashboard-port "$DASH_PORT" ) \
      > "$LOG_DIR/agent.log" 2>&1 &
  local ag_pid=$!

  printf 'endpoint_pid=%s\nagent_pid=%s\n' "$ep_pid" "$ag_pid" > "$PID_FILE"

  # Give it a moment, then report what actually came up rather than what we asked for.
  sleep 2.5
  if ! alive "$ag_pid"; then
    bad "the agent exited immediately"
    tail -15 "$LOG_DIR/agent.log" 2>/dev/null | sed 's/^/      /' || true
    kill "$ep_pid" 2>/dev/null || true
    rm -f "$PID_FILE"
    exit 1
  fi

  print_summary "$ag_pid" "$ep_pid"

  # ---- 6. wait, and clean up on the way out
  cleanup() {
    say ""
    step "Shutting down"
    for pid in "$ag_pid" "$ep_pid"; do
      if alive "$pid"; then
        kill "$pid" 2>/dev/null || true
        for _ in $(seq 1 20); do alive "$pid" || break; sleep 0.2; done
        alive "$pid" && kill -9 "$pid" 2>/dev/null || true
      fi
    done
    rm -f "$PID_FILE"
    ok "stopped — logs kept in ${LOG_DIR#$ROOT/}"
    say ""
  }
  trap cleanup INT TERM EXIT
  say "  ${DIM}Ctrl-C to stop.${R}"
  say ""
  wait "$ag_pid" 2>/dev/null || true
}

print_summary() {
  local ag_pid="$1" ep_pid="$2"
  step "Running"
  ok "$(printf '%-10s %s' "agent" "pid $ag_pid")"
  ok "$(printf '%-10s %s' "endpoint" "pid $ep_pid")"
  say ""
  say "  dashboard  ${C}http://127.0.0.1:${DASH_PORT}${R}"
  say "  settings   ${C}http://127.0.0.1:${DASH_PORT}/settings${R}"
  say "  logs       ${LOG_DIR#$ROOT/}/{agent,endpoint}.log"
  say ""

  # Report each listener by checking it, not by assuming the config took effect.
  if our_pid_on "$PROXY_PORT" TCP >/dev/null; then
    ok "$(printf '%-10s %s' "proxy" "127.0.0.1:$PROXY_PORT")"
  else
    warn "proxy is NOT listening on $PROXY_PORT — see the agent log"
  fi
  if our_pid_on "$DNS_PORT" UDP >/dev/null; then
    ok "$(printf '%-10s %s' "dns" "127.0.0.1:$DNS_PORT")"
  else
    warn "dns is NOT listening on $DNS_PORT — see the agent log"
  fi

  if [ "$IS_ROOT" -eq 0 ] && [ "$DNS_PORT" != "53" ]; then
    say ""
    warn "the resolver is on :$DNS_PORT, so it is NOT system-wide yet."
    say "    ${DIM}To cover every app on this machine:${R}"
    say "      ${B}sudo $0${R}                      ${DIM}# re-run as root, binds :53${R}"
    say "      ${B}sudo ${BIN#$ROOT/} hosts --install-service${R}"
  fi

  if [ -n "${WARDEN_HOSTS_SYNC:-}" ]; then
    if [ "$IS_ROOT" -eq 1 ]; then
      say ""
      say "  syncing the hosts block…"
      "$BIN" hosts --sync >/dev/null 2>&1 && ok "hosts block synced" || warn "hosts sync failed"
    else
      warn "WARDEN_HOSTS_SYNC needs root; skipping"
    fi
  fi

  # Sinking DoH is a privacy tradeoff, not a free win. Say so at every start
  # rather than burying it in a config file the user never opened.
  if grep -qE '^\s*sink_doh_providers\s*=\s*true' "$CONFIG" 2>/dev/null; then
    say ""
    warn "DNS-over-HTTPS is being sunk (sink_doh_providers = true)."
    say "    ${DIM}That deliberately trades DNS privacy for local filtering: your DNS"
    say "    becomes visible to this machine instead of being hidden by DoH."
    say "    Turn it off with:  warden doh --unsink   (and set the flag false)${R}"
  fi

  if [ -d "$ROOT/browser-extension" ]; then
    say ""
    say "  ${DIM}browser extension: load browser-extension/ unpacked, and reload it"
    say "  after any manifest change (chrome://extensions).${R}"
  fi
  say ""
}

# --------------------------------------------------------------------------- #
case "${1:-start}" in
  start)   do_start ;;
  stop)    do_stop ;;
  status)  do_status ;;
  restart) do_stop; do_start ;;
  -h|--help|help)
    sed -n '2,30p' "$0" | sed 's/^#\{1,2\} \{0,1\}//'
    ;;
  *) die "unknown command '$1' — try: start | stop | status | restart" ;;
esac
