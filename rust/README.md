# WARDEN — Rust core

The shipping agent. SRS constraint **C-01** requires the agent core in Rust; this
crate is that implementation. The Python package in the repository root is kept
as an executable specification and test harness (see
[Relationship to the Python implementation](#relationship-to-the-python-implementation)).

```
capture ──▶ normalize ──▶ redact ──▶ dedup/cache ──▶ HMAC client ──▶ audit ──▶ popup
 (macOS/Win)                                                            (sqlite)
```

## Why Rust, concretely

Two reasons that are not spec-lawyering:

1. **Python is not on Windows.** The SRS targets Windows 10/11 as the primary
   platform, and a stock Windows machine has no `python3`. Shipping the Python
   agent there means bundling an interpreter — 15–40 MB, slow cold start, and
   routine AV false positives. This crate produces a single static binary.
2. **FFI mistakes become compile errors.** The macOS clipboard bridge calls
   `objc_msgSend`, which is variadic. In Python `ctypes`, a wrong `argtypes`
   raises an Objective-C exception that cannot be caught and aborts the process —
   that happened twice during development. In Rust each call site transmutes
   `objc_msgSend` to a declared `unsafe extern "C" fn` signature, so the compiler
   rejects a mismatch instead of the process dying at runtime.

## Build & run

Requires Rust 1.75+. No other system dependencies for macOS builds.

```bash
cd rust
cargo build --release

# terminal 1 — the native Rust analysis endpoint
./target/release/warden-endpoint --port 8787 --secret devsecret

# terminal 2 — the agent
./rust/target/release/warden --secret devsecret run
```

Then copy any link anywhere and a popup appears.

The Rust endpoint loads `ml_weights.json` from WARDEN's normal data directory
(`~/Library/Application Support/Warden` on macOS, `%LOCALAPPDATA%/Warden` on
Windows, or `$XDG_DATA_HOME/warden` on Linux). Pass `--model <path>` to use a
different artifact. It accepts the Python trainer's versioned v4 model and
serves the same `/v1/analyze`, batch, health, verdict lookup, and feedback
routes. The shared `--secret` must match the agent's signing secret; `--token`
can enable bearer authentication.

When `admin_password.hash` is present beside `config.toml`, the dashboard at
`/`, `/settings`, and its API require the WARDEN sign-in page (username
`Admin`). The password is stored as an Argon2 hash; successful sign-in creates
a 12-hour HttpOnly session cookie. The dashboard uses plain HTTP, so keep it
bound to loopback for password-protected local use.

```bash
cargo run --release --bin warden-endpoint -- --help
./target/release/warden-endpoint --model /path/to/ml_weights.json \
  --secret devsecret --token local-token --workers 32
```

The server uses bounded request concurrency and body/header limits. It serves
plain HTTP; use loopback for local use or put a TLS reverse proxy in front of
it for remote deployments. The v4 model was trained on 15,000 generated URLs,
so its reported probability is still advisory evidence, not a real-world
accuracy guarantee. The Rust endpoint reproduces the feature schema and HMAC
contract; its lightweight rule summary is not a byte-for-byte port of every
Python analyzer heuristic.

### Commands

```bash
warden run                       # watch for outbound links (blocking)
warden once <url>                # analyze one URL now
warden dashboard                 # browse full analysis output on :8788
warden stats                     # store counters + audit-chain status
warden verify                    # verify the audit hash chain
warden purge                     # delete ALL local data (FR-CF-09)
warden selftest                  # verify the installation end to end
warden-endpoint --help           # serve the Rust model-backed API
```

Global options: `--config`, `--endpoint`, `--secret`, `--token`, `--style`,
`--threshold`, `--dry-run`, `--no-verify`, `-v`.

```bash
# see it work without touching the clipboard
python3 tools/simulate.py --demo &
./rust/target/debug/warden --secret devsecret --style console run --duration 12
```

## Tests

```bash
cargo test                       # 170 tests (142 lib + 28 native-messaging host)
./rust/target/debug/warden --secret devsecret selftest
```

Coverage includes a stub endpoint that **records every transmitted byte**, so the
privacy properties are asserted rather than assumed:
`secret_is_never_transmitted`, `surrounding_text_is_never_transmitted`,
`unsigned_verdict_is_rejected`, `mixed_script_flag_survives_canonicalization`,
`hash_chain_detects_tampering`, `poll_is_microseconds_not_milliseconds`.

## Capture channels

All four SRS channels are implemented, each independently toggleable (FR-CF-02).
The two with the weakest signal are **off by default**.

| Channel | Mechanism | What it can see | Default |
|---|---|---|---|
| **Clipboard** | `NSPasteboard` / `GetClipboardSequenceNumber` | Full URL | **on** |
| **Browser** | MV3 extension → `warden-nmh` → spool | Full URL + page origin + tab title | **on** |
| **Network** | `lsof` (macOS) / `GetExtendedTcpTable` (Windows) | **Host or IP only** | off |
| **Native apps** | Accessibility API, allowlist-only | Focused field's current text | off |

### Browser channel

The extension makes **no network requests of its own** (FR-BX-07). It hands
observed URLs to `warden-nmh` over the native-messaging protocol, and the host
appends them to the agent's spool — a file the agent already watches.

```bash
warden-nmh --install       # register with Chrome/Chromium/Edge/Brave
warden-nmh --self-test     # verify the host without a browser
warden-nmh --print-token   # per-install token
```

Because the handoff is a plain spool file, the browser channel works with the
**Python agent too**.

`--install` writes `allowed_origins` with a `<PLACEHOLDER_EXTENSION_ID>`. Chrome
will not spawn the host until that is replaced with your real extension ID from
`chrome://extensions` — the command prints the instruction.

Verified end-to-end: a framed native message carrying `http://paypa1.com/login/verify`
produced a phishing popup reading *"Observed via: browser (Chrome)"*, 3/3 runs.

### Network channel — host-only by construction

**This channel cannot see URLs.** TLS hides the path, query and body, so a passive
observer sees only a hostname or IP (SRS PC-07). Every event is therefore emitted
with `host_only: true`, and the UI reports it as host-level instead of implying a
URL was seen. No code path synthesises a URL — that is asserted in tests.

It is off by default because it is the noisiest channel with the weakest signal,
exactly as the SRS rated it. Two deliberate, documented deviations:

- **FR-NW-07**: uses unprivileged `lsof` rather than a Network Extension or
  `pcap` — no root, no entitlement, and it cannot touch a packet.
- **FR-NW-06**: uses `GetExtendedTcpTable` rather than ETW/WFP. DNS/SNI
  enrichment is a stated gap, which is *why* the channel reports raw IPs.

`tls_interception` exists in the config but is **not implemented** — enabling it
would mean installing a local root CA and MITM-ing this machine's own TLS.

**A measured result worth keeping.** Running the channel for 16 seconds against
ordinary traffic first produced **7 "suspicious" popups for 7 CDN addresses** —
a 100 % false-positive rate, and precisely the alert fatigue SRS §8.5 warns
about. The cause was the analyzer scoring any public IP literal as a lure. A
`host_only` observation now retains the finding (`via: network_metadata`) but
scores it zero, without lowering the severity floor:

```
before: 7 popups, 7 × suspicious
after : 0 popups, 7 × benign
still caught: paypa1.com/login -> phishing 100
              203.0.113.9/verify-account -> suspicious 60 (IP + credential wording)
              evil.example -> blocked_by_policy 100
```

The lesson generalises: a signal that is suspicious in one context is *expected*
in another, and the fix belongs in the analyzer, not in silencing the channel.

### Native-app channel

Reads the **current value of one focused editable element**, and only for
applications you explicitly allowlist. It installs no hooks and never captures
keystrokes (FR-NA-05). On macOS it requires Accessibility permission and fails
closed without it; an empty allowlist makes it inert before any OS call.

Standing limitation (FR-NA-04): Slack, Teams, WhatsApp Desktop, Discord and
Signal expose **no supported public API** for reading outbound messages. For those
applications the clipboard and browser channels are the honest mechanisms.

### Testing with an isolated profile

Anything that persists state honours `WARDEN_DATA_DIR` and `WARDEN_CONFIG_DIR`:

```bash
WARDEN_DATA_DIR=/tmp/wd WARDEN_CONFIG_DIR=/tmp/wc ./target/debug/warden run
```

Without this, tests write into the real user profile — which is exactly what
happened during development and polluted the live spool.

## Cross-compiling to Windows

The Rust code compiles for `x86_64-pc-windows-gnu` today. Producing a **binary**
additionally needs a mingw-w64 linker, because two dependencies compile C:

- `rusqlite` (`bundled` feature) compiles SQLite from source
- `ring` (via `ureq`'s rustls) contains C/asm

```bash
# 1. the Windows target
rustup target add x86_64-pc-windows-gnu

# 2. a mingw-w64 linker (macOS via Homebrew)
brew install mingw-w64

# 3. build
cargo build --release --target x86_64-pc-windows-gnu
#    -> target/x86_64-pc-windows-gnu/release/warden.exe
```

Then copy `warden.exe` to a Windows machine and run it.

### Verifying the Windows code without a linker

`cargo check` type-checks the Windows backend but still runs build scripts, so it
needs the C toolchain too. To verify the Win32 FFI code in isolation, there is a
zero-dependency harness that type-checks the **real** backend file
(`src/capture/backend_windows.rs` is symlinked, not copied):

```bash
cd rust/wincheck
cargo check --target x86_64-pc-windows-gnu
```

This validates every `extern "system"` declaration, calling convention, and the
trait impl. It does not exercise the clipboard at runtime — that requires Windows.

## Layout

```
rust/
  Cargo.toml
  src/
    main.rs          CLI (hand-rolled arg parsing, no clap)
    agent.rs         orchestrator: capture → normalize → dedup → analyze → audit → popup
    urlutil.rs       extraction, canonicalization, secret redaction  ← security boundary
    crypto.rs        HMAC-SHA256 sign/verify, SHA-256 (RustCrypto, no OpenSSL)
    client.rs        ureq client: retry, circuit breaker, rate limit, verify
    store.rs         rusqlite: verdict cache, hash-chained audit, durable queue
    notify.rs        popups: osascript dialog/notification, MessageBoxW, console
    dashboard.rs     local HTTP dashboard over TcpListener
    logging.rs       levelled stderr logging
    capture/
      mod.rs             Channel trait, CaptureEvent, ClipboardChannel
      backend_macos.rs   NSPasteboard + NSWorkspace via objc_msgSend FFI
      backend_windows.rs Win32 clipboard + foreground window
      spool.rs           JSONL ingest (testing / browser-extension hook)
  wincheck/          compile-only harness for the Windows backend
```

## Measured behaviour

| Metric | Value |
|---|---|
| Clipboard poll (macOS, in-process `NSPasteboard`) | **~6 µs** |
| Clipboard poll via `pbpaste` subprocess (rejected alternative) | ~37 000 µs |
| Rust tests | 97 passing, 0 warnings |
| Binary size (release, stripped) | see `ls -l target/release/warden` |

## Relationship to the Python implementation

Both implementations read the same `config.toml`, use the same SQLite schema, and
write to the same store path. **The audit hash chains are byte-compatible and
cross-verified**: a chain written by the Python agent verifies under the Rust
agent and vice versa.

```bash
python3 -m warden verify        # OK: audit hash chain over N records
./rust/target/debug/warden verify   # OK: audit hash chain over N records
```

That is a real interoperability test, not a claim: it confirms the canonical-JSON
serialization (`sort_keys=True, separators=(",",":")` vs `serde_json::to_vec`),
the SHA-256 chaining, and f64 timestamp formatting all agree exactly.

### Known behavioural differences

- `canonicalize` follows the `url` crate's normalization, so a bare host with a
  query gains a `/` (`http://a.com/?x=1`) where the Python version emits
  `http://a.com?x=1`. Stores are per-implementation and never mixed mid-chain, so
  this does not affect the audit chain, but a cache written by one is not readable
  by the other for that shape.
- Ctrl-C terminates the process directly (no signal handler); WAL journaling
  means an unclean exit cannot corrupt the store.
- The Rust `selftest` does not call the Python analyzer directly — it proves the
  contract instead, via a signed round trip to the live endpoint.
