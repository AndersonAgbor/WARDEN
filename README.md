# WARDEN

A background agent that watches **URL links leaving your computer**, sends them to an
analysis endpoint, and shows the verdict as a popup.

Implements milestone **M0** of [`SRS-Warden.md`](SRS-Warden.md) (SRS-WARDEN-001):
the clipboard → endpoint → popup vertical slice, on macOS and Windows.

```
copy a link  ──▶  capture ──▶ redact ──▶ analyze ──▶ popup
                  (macOS/Win)  (local)   (endpoint)  (native)
```

## Two implementations, one contract

| | Language | Role |
|---|---|---|
| **[`rust/`](rust/README.md)** | Rust | **The shipping agent** — SRS constraint C-01. Single static binary, cross-compiles to Windows. |
| **[`warden/`](warden)** | Python | Executable specification and test harness. Fast to iterate, no build step. |
| **[`endpoint/`](endpoint)** | Python | The analysis service — SRS constraint C-02 puts this in Python. |

Both agents read the same `config.toml`, use the same SQLite schema, and write the same
store. Their audit hash chains are **byte-compatible and cross-verified** — a chain written
by one verifies under the other:

```bash
python3 -m warden verify            # OK: audit hash chain over 35 records
./rust/target/debug/warden verify   # OK: audit hash chain over 35 records
```

## Quick start

### The Rust agent (recommended)

Needs Rust 1.75+. No other system dependencies on macOS.

```bash
cd rust && cargo build --release && cd ..
python3 -m endpoint.server --port 8787 --secret devsecret &   # terminal 1
./rust/target/release/warden --secret devsecret run           # terminal 2
```

### The Python agent (zero build step)

Stdlib Python 3.11+ only — no `pip install`.

```bash
./run.sh demo        # endpoint + agent + demo URLs, ~15 seconds
```

Or run it for real:

```bash
python3 -m endpoint.server --port 8787 --secret devsecret   # terminal 1
python3 -m warden --secret devsecret run                     # terminal 2
```

Either way: **copy any link anywhere on your machine** (browser, Slack, email) and a popup
appears with the verdict. `Ctrl-C` stops the agent.

### Other entry points

```bash
./run.sh dashboard                 # agent + live web dashboard on :8788
python3 -m warden --secret devsecret once http://paypa1.com/login
python3 -m warden --secret devsecret selftest
python3 tools/simulate.py --demo   # inject URLs without touching the clipboard
```

Windows cross-compilation and the Rust CLI are documented in
[`rust/README.md`](rust/README.md).

## What actually works today

| Capability | Status |
|---|---|
| **Rust agent core (SRS C-01)** | ✅ 170 tests, 0 warnings, 3.6 MB release binary |
| Clipboard capture — macOS | ✅ in-process `NSPasteboard` bridge, **~6 µs/poll (Rust)** |
| Clipboard capture — Windows | ✅ `GetClipboardSequenceNumber` + `CF_UNICODETEXT` |
| Windows cross-compile | ✅ code type-checked for `x86_64-pc-windows-gnu`; linking needs mingw-w64 |
| Spool capture (test/browser ingest) | ✅ watches `spool.jsonl` |
| URL extraction, canonicalization, IDN/punycode | ✅ |
| Secret + tracking-parameter redaction | ✅ 30+ parameter names, JWT/entropy detection |
| Redirector unwrapping (`?url=…`) | ✅ inner target becomes the subject |
| Dedup + TTL cache + durable offline queue | ✅ |
| HMAC-signed verdicts, verified client-side | ✅ unsigned verdicts are discarded |
| Tamper-evident audit trail (hash-chained) | ✅ `warden verify` |
| Cross-implementation audit chain | ✅ Python- and Rust-written chains verify under both |
| Popups: native dialog, notification, console | ✅ macOS + Windows |
| Local dashboard with full evidence | ✅ both implementations |
| Data purge (FR-CF-09) | ✅ `warden purge` |
| Analysis engine (offline heuristics) | ✅ 20+ signals, ~0.3 ms/URL |
| **Browser channel** — MV3 extension + native host | ✅ 120 harness assertions; works with both agents |
| **Network channel** — host-only metadata | ✅ 22 tests; off by default (see caveats) |
| **Native-app channel** — allowlist + macOS Accessibility | ⚠️ macOS implemented; Windows UIA text read not implemented |
| TLS interception (FR-NW-02) | ⛔ documented, deliberately not implemented |
| At-rest DB encryption via OS keystore | ⛔ dev build: `0600` perms only |
| **Blocking** (opt-in, browser-only) | ✅ `declarativeNetRequest`; off by default |
| **Settings page** with toggles | ✅ `http://127.0.0.1:8788/settings` |

## Capture channels

All four channels from the SRS are implemented. They are independently
toggleable (FR-CF-02) and each is off or on according to how trustworthy its
signal actually is.

| Channel | Source | What it can see | Default |
|---|---|---|---|
| **Clipboard** | `NSPasteboard` / `GetClipboardSequenceNumber` | Full URL (text on the clipboard) | **on** |
| **Browser** | MV3 extension → native messaging | Full URL, with page origin and tab title | **on** |
| **Network** | `lsof` (macOS) / `GetExtendedTcpTable` (Windows) | **Host only** — never a path or query | **off** |
| **Native apps** | Accessibility API, allowlisted apps | Composed text from one focused field | **off** |

### Browser channel

The extension observes URLs sent from web applications and forwards them to the
local `warden-nmh` native-messaging host, which appends them to the agent's
spool. The extension makes **no network requests of its own** (FR-BX-07).

```bash
cd browser-extension && cat README.md      # load-unpacked + native host setup
warden-nmh --install                       # register the host with your browsers
```

Because the handoff is a plain spool file, the browser channel works with **both**
the Rust and Python agents.

### Network channel — what it can and cannot do

**It cannot see URLs.** TLS hides the path, query string, and body; a passive
observer sees only a hostname or IP (SRS PC-07). This channel therefore reports a
**host-only** observation, and the UI says so rather than implying a full URL was
seen. That is why it is off by default: it is the noisiest channel with the
weakest signal, exactly as the SRS rated it.

`tls_interception` appears in the config but is **not implemented** — enabling it
would mean installing a local root CA and MITM-ing this machine's own TLS. It
stays unimplemented rather than half-built.

### Native-app channel — honest scope

Reads the current value of the focused editable element, and **only** for
applications you explicitly allowlist. It never captures keystrokes and installs
no hooks (FR-NA-05). On macOS it requires Accessibility permission and fails
closed without it.

Standing limitation (FR-NA-04): Slack, Teams, WhatsApp Desktop, Discord and
Signal expose **no supported public API** for reading outbound messages. Native
capture for those apps is best-effort; the clipboard and browser channels are the
honest mechanisms there.

## Blocking unwanted sites

Enforcement is **opt-in and browser-only**. It is off by default (SRS C-06: the
agent must not change your data path unless you ask it to).

| | |
|---|---|
| Mechanism | `declarativeNetRequest` dynamic rules in the MV3 extension |
| Scope | **Chrome / Edge / Brave only** |
| Default | **off** |

**Why browser-only.** MV3 removed `webRequestBlocking` for normal extensions, so
`declarativeNetRequest` is the only blocking mechanism available. Nothing here can
block a native app, a `curl` command, or a different browser — that needs DNS
filtering or a local proxy, which requires elevated privileges and is a different
product. The settings page says this in plain language too.

### How it decides

Two complementary layers, because lexical rules alone are not good enough to
carry a blocker:

1. **Known adult domains**, matched on the registrable domain (`pornhub.com`)
2. **Exact DNS-label tokens** — matched per hyphen-separated label, so
   `sex.example.com` and `adult-site.example` are caught while `essex.gov.uk`,
   `sussex.ac.uk` and `sexed.example` stay **benign**

That last distinction is the whole point. A naive substring rule flags Essex
County Council; a per-label rule does not. Measured before and after:

```
before: sex.example.com -> benign    redtube.example -> benign    adult-site.example -> benign
after : sex.example.com -> adult     redtube.example -> adult     adult-site.example -> adult
        essex.gov.example -> benign  sussex.example  -> benign    sexed.example      -> benign
```

## System-wide blocking (works with no extension)

The extension only covers the browser. For blocking that survives **with no
plugin installed at all**, the agent also maintains a managed block in the
system hosts file, kept current by a small root service.

```
agent (unprivileged)                 root service (installed once)
────────────────────                 ────────────────────────────
observe → verdict → blocklist.json ──▶  warden hosts --sync  ──▶  /etc/hosts
```

The agent writes `blocklist.json` exactly as before and **never escalates** —
writing the hosts file needs root, so that is a separate one-time job.

```bash
warden hosts --status            # is the block installed, and how many domains?
warden hosts --dry-run           # print exactly what would be written
sudo warden hosts --sync         # write it now
sudo warden hosts --install-service   # keep it in sync every 60s, in the background
sudo warden hosts --uninstall-service # stop the background job
sudo warden hosts --uninstall    # remove the block from the hosts file
```

The managed block is wrapped in markers and **only those lines are ever touched** —
your own hosts entries survive byte-for-byte:

```
# >>> WARDEN system block - do not edit by hand >>>
0.0.0.0 pornhub.com
0.0.0.0 www.pornhub.com
:: pornhub.com
:: www.pornhub.com
# <<< WARDEN system block <<<
```

`--sync` is idempotent (a second run writes nothing), atomic (temp file +
rename, so an interrupted run cannot truncate your hosts file), and it preserves
the file's existing permissions.

### Wildcard blocking and query visibility

The hosts file can only enumerate exact names — it has no wildcards, so
`m.pornhub.com` sails past unless written down separately. A **local DNS
resolver** closes that gap: it matches a name against each of its parent domains,
so one entry covers the whole tree.

```bash
warden dns                       # :53, needs root
warden dns --port 15353          # unprivileged, for trying it safely
dig @127.0.0.1 -p 15353 m.pornhub.com +short    # -> 0.0.0.0
```

Verified live:

| Query | Result |
|---|---|
| `pornhub.com` | `0.0.0.0` |
| `m.pornhub.com` | `0.0.0.0` ← the wildcard |
| `a.b.pornhub.com` | `0.0.0.0` |
| `notpornhub.com` | **forwarded, not blocked** (label-boundary match) |
| `example.com` | forwarded, real answer |
| `pornhub.com` AAAA | **empty**, so clients fall back to IPv4 and hit the sinkhole |

It also **logs every query** — blocked *and* allowed — to
`<data_dir>/dns_queries.jsonl`, which the settings page reads:

```
BLOCK  A     a.b.pornhub.com
allow  A     github.com
allow  A     example.com
BLOCK  A     m.pornhub.com
BLOCK  A     pornhub.com
```

Blocking tells you what you stopped. **The query log tells you what you did
not** — which is the only way to find out what is actually escaping.

To use it system-wide (needs root), and to revert:

```bash
sudo networksetup -setdnsservers Wi-Fi 127.0.0.1
sudo networksetup -setdnsservers Wi-Fi Empty
```

### Defeating DNS-over-HTTPS (no root, no option B)

DoH looks unbeatable without packet interception. It isn't, because of a
chicken-and-egg problem: **a DoH client must resolve its own provider's hostname
before it can use that provider**, and that bootstrap lookup goes through the
system resolver — which we already control.

So the fix is not to intercept DoH. It is to sink the ~18 well-known provider
hostnames:

```bash
warden doh --status     # which of your browsers hide DNS, and how to fix each
warden doh --list       # the providers covered
warden doh --sink       # add them to the block list (no root needed)
warden doh --unsink     # revert
```

Measured, not assumed:

```
curl --doh-url https://cloudflare-dns.com/dns-query https://example.com
  provider reachable -> HTTP 200
  provider sunk      -> HTTP 000     (DoH could not bootstrap)
```

And through the resolver, after `--sink`:

| Query | Result |
|---|---|
| `cloudflare-dns.com` | `0.0.0.0` |
| `mozilla.cloudflare-dns.com` | `0.0.0.0` |
| `dns.google` | `0.0.0.0` |
| `example.com` | still resolves normally |

The mechanism is the **existing block list**, so the DNS resolver and the hosts
block both honour it with no new plumbing.

### What happens next, and why it matters

Sinking the provider leaves the client two options, and you should know which
one you get:

| Client mode | Behaviour | Result |
|---|---|---|
| Chrome **`automatic`** (the default, and your current setting) | falls back to the system resolver | ✅ blocking now applies |
| Chrome **`secure`**, `curl --doh-url` | **fails closed** | DNS stops working — nothing escapes, but the app looks broken |

`warden doh --status` reports which mode each of your profiles is in. On this
machine all four Chrome profiles are `automatic`, which is the good case.

**The tradeoff, stated plainly:** DoH protects your DNS from your network
operator; local filtering requires DNS to be visible locally. **You cannot have
both**, and `--sink` deliberately chooses filtering. If you want DoH back, run
`--unsink` — don't imagine the two coexist.

### What still escapes

- A client with the provider's **IP hard-coded**, or one that already
  bootstrapped and **cached the address**, keeps working until that cache
  expires. Only IP-level blocking closes that, which needs option B.
- An app that dials a hard-coded IP and never resolves anything.

### What this cannot do — read this before relying on it

A hosts-file block is real system-wide blocking, and it is **bypassed** by:

| Bypass | Effect | Covered by |
|---|---|---|
| **DNS-over-HTTPS / DoT** (Chrome "Secure DNS", Firefox DoH) | The browser resolves elsewhere; the hosts entry is never consulted | ✅ the extension |
| Apps with a hard-coded resolver or IP | Never asks the system resolver | ❌ nothing |
| Arbitrary subdomains | hosts files have **no wildcards** — we can only enumerate `domain` and `www.domain` | partly |

**So the two mechanisms are complementary, not redundant.** The hosts block
covers every ordinary app on the machine; the extension covers the browser even
when Secure DNS is on. If you want the browser covered system-wide too, turn
Secure DNS **off** in `chrome://settings/security` and let the hosts file do the
work.

### The AI classifier, and why it is evidence-only

There is a lightweight logistic-regression classifier in
[`endpoint/ml_classifier.py`](endpoint/ml_classifier.py): 27 interpretable URL
signals plus 128 deterministic hashed character n-gram features for host and
path text. It is trained on a balanced 15,000-example generated corpus.

| | |
|---|---|
| Training corpus | 15,000 URLs, balanced, **synthetic** |
| Feature representation | 27 structural signals + 128 hashed character n-grams |
| Artifact compatibility | Versioned; older feature schemas are rejected and retrained |
| Runtime role | Advisory evidence only; zero score weight by default |

**Its real-world accuracy is unproven.** The corpus is constructed, not
telemetry, so any held-out score only measures agreement with the generator
that built it. Character n-grams add typo and lexical-shape information, but
they do not solve the data limitation. Real-world accuracy remains unproven.

**So the model does not get a vote by default.** It contributes an `ml`
category and an evidence line, and **zero** weight. Measured reason:

URL shorteners are not inherently malicious. The synthetic corpus can still
teach misleading associations, so model confidence must not move
a score or choose a verdict on its own — and letting it do so silently broke
four existing invariants, including reclassifying adult sites as merely
`suspicious`, which would have quietly disabled a porn blocker.

If you want it to block anyway, opt in explicitly:

```toml
[enforcement]
enabled = true
block_categories = ["adult", "ml"]   # "ml" == block on the model's verdict
```

Or give it a score contribution with `WARDEN_ML_WEIGHT=15` — but retrain on real
labelled URLs and audit the false positives first.

### The chain

```
agent decides            writes                 host serves            extension blocks
─────────────            ──────                 ───────────            ────────────────
verdict == adult   ──▶   blocklist.json   ──▶   warden-nmh       ──▶   DNR dynamic rules
(+ configured cats)      (domains + cats)       get_blocklist          (||domain^)
```

Verified end to end: `https://www.pornhub.com/watch` produced
`blocking www.pornhub.com (adult); list now 1 domain(s)`, wrote
`blocklist.json`, and the host returned `{'v': 1, 'blocklist': ['pornhub.com']}`
to the extension. `github.com` was not added.

## Windows

`warden.exe` is cross-compiled from macOS with **no mingw-w64 needed**:

```bash
./tools/build-windows.sh          # -> dist/warden.exe, dist/warden-nmh.exe
```

Zig supplies both a C compiler (SQLite is compiled from source) and a COFF
linker, which sidesteps the mingw bottle that could not be installed here. The
script handles the three non-obvious parts:

* cc-rs invokes `x86_64-w64-mingw32-gcc` and passes `--target=x86_64-pc-windows-gnu`
  — a triple zig's clang **rejects** (`UnknownOperatingSystem`). A shim drops it.
* `getrandom` needs an import library, so a `dlltool` must exist — zig ships one.
* `cargo-zigbuild` wires up the sysroot that plain `cargo build` misses.

The result is self-contained: **PE32+ x86-64, console subsystem, importing only
`KERNEL32.dll` and `bcrypt.dll`** — both present on any Windows 7+, so no Visual
C++ redistributable is required.

Then, in PowerShell:

```powershell
.\start.ps1              # endpoint + agent + dashboard + proxy + DNS
.\start.ps1 status
.\start.ps1 stop
```

Without an elevated shell it binds DNS on `:5354` and tells you the one command
that makes it system-wide. It does not silently escalate.

### What is and is not verified on Windows

| | Status |
|---|---|
| Compiles and links to a valid PE32+, 0 warnings | ✅ verified |
| `start.ps1` parses and its logic runs | ✅ verified (PowerShell 7.6.6) |
| Browser DoH detection on Windows profile paths | ✅ unit-tested |
| Blocking stack (hosts, DNS, proxy, extension) | ✅ platform-neutral, tested |
| **Running the .exe on Windows** | ❌ **never executed — no Windows host** |
| Win32 clipboard / native-app / MessageBox backends | ❌ compile-checked only |

The Windows-specific backends are **type-checked, not run**. Treat the first
launch as a test, not a deployment.

## One process runs everything

Every layer above can run standalone, but the point is that you should not have
to start four things by hand. `warden run` starts whatever the config enables:

```
$ warden run --dashboard
WARDEN 0.1.0 — watching for outbound links
  endpoint : http://127.0.0.1:8787/v1
  channels : clipboard, network, native
  store    : ~/Library/Application Support/Warden/warden.db
  dashboard: http://127.0.0.1:8788
  proxy    : 127.0.0.1:8899 (block by destination)
  dns      : 127.0.0.1:53 (wildcards on); needs root for port 53
  doh      : 18 provider hostnames sunk
  Ctrl-C to stop.
```

Verified: a single PID owns both listeners, and both enforce the same block
list.

```bash
lsof -nP -iTCP:8899 -sTCP:LISTEN   # -> warden
lsof -nP -iUDP:53                 # -> warden   (same pid)
dig @127.0.0.1 m.pornhub.com +short       # -> 0.0.0.0   (wildcard)
dig @127.0.0.1 cloudflare-dns.com +short  # -> 0.0.0.0   (DoH bootstrap dead)
dig @127.0.0.1 example.com +short         # -> real answer
```

Enable each layer in `config.toml` or from the settings page — the toggles are in
section 02 alongside the blocking options:

```toml
[proxy]
enabled = true
port = 8899

[dns]
enabled = true
port = 53                    # needs root; 5353 works unprivileged
wildcard_subdomains = true
log_queries = true

[enforcement]
enabled = true
sink_doh_providers = true    # keep the DoH bypass closed across restarts
```

A subsystem that fails to bind reports and exits **without taking the agent
down** — capture and DNS keep working even if the proxy cannot start. That is
deliberate: a defence that dies as a unit is worse than one that degrades.

## Intercepting proxy — block by destination, without decrypting

The hosts block and the extension both work passively. The proxy is the active
layer: a forward proxy that **refuses a destination before any traffic flows**.

```bash
warden proxy                      # listens on 127.0.0.1:8899, loopback only
curl -x http://127.0.0.1:8899 https://example.com     # single client
sudo networksetup -setsecurewebproxy Wi-Fi 127.0.0.1 8899   # system-wide (macOS)
```

### What it can see

| | Visible | Not visible |
|---|---|---|
| **HTTP** | method, full URL, path, query, headers | — |
| **HTTPS** | the `CONNECT host:443` line — the **hostname** | everything else |

For HTTPS the hostname arrives *before* the TLS handshake, which is all a domain
blocker needs. **Nothing is decrypted.** No root CA, nothing added to your trust
store, and certificate-pinned apps keep working.

Verified, not asserted — the certificate a client sees *through* the proxy:

```
$ echo | openssl s_client -proxy 127.0.0.1:8899 -connect example.com:443 \
      | openssl x509 -noout -issuer -subject
issuer=C=US, O=SSL Corporation, CN=Cloudflare TLS Issuing ECC CA 3
subject=CN=example.com
```

That is a real public CA, not WARDEN. The TLS session is end-to-end between the
client and the site; the proxy only relays bytes.

### Fail-open, deliberately

Unknown destinations are **allowed**. Blocking happens when the host is on the
block list, or when the endpoint classifies it and says `block`/`quarantine` or
`adult`. Every internal error — timeout, transport failure, bad signature, a
poisoned lock — **allows** the connection. A bug in the proxy degrades to "no
blocking", never to "no network".

The cost of that choice: a brand-new bad host can be reached **once**. It is then
analysed, added to the block list, and refused from then on. If you want the
first attempt blocked too, set `analyze_on_first_sight = true` (the default) and
keep the endpoint local — the round trip is ~2 ms.

### Verified end to end

```
HTTP  to blocked host   -> 403 Forbidden, "never opened"
HTTPS CONNECT to blocked-> refused at CONNECT (proxy logs the block)
HTTPS to allowed host   -> 200, 577 bytes      (tunnel works)
HTTP  to allowed host   -> 200, 577 bytes      (forwarding works)
```

### What it does not cover

A proxy only sees traffic **routed to it**. Apps that ignore the system proxy,
and anything over **QUIC/HTTP3** (UDP 443), go straight out. Covering those needs
a `pf` transparent redirect, which requires root. That is the difference between
option A and option B in the design table, and it is why the hosts block still
matters — it catches apps that never speak to a proxy.

## Settings page

```
python3 -m endpoint.server --port 8787 --secret devsecret      # terminal 1
./rust/target/release/warden --secret devsecret run --dashboard  # terminal 2
```

Then open **<http://127.0.0.1:8788/settings>**. Toggles for:

- **Blocking** — enable, action (block/warn), categories, popup-on-block, and
  your own always-blocked domain list
- **Channels** — clipboard, network, native apps, and the native allowlist
- **Alerts** — quiet mode, popup threshold, popup style
- **Privacy & storage** — store full URLs locally, strip tracking, retention

Saving writes `config.toml`; a **running agent hot-applies it within a few
seconds** — no restart. The endpoint URL and channel exclude-lists are read at
startup and still need a restart.

```
INFO agent: settings reloaded from /tmp/hot/cfg/config.toml
INFO enforcement: blocking www.pornhub.com (adult); list now 1 domain(s)
```

Invalid input is rejected with a reason rather than silently misbehaving:

```
$ curl -X POST -d '{"presentation":{"threshold":"banana"}}' .../api/config
{"error":"invalid threshold "banana""}
```

## Detection signals

The analysis engine runs **offline** — no network calls, no API keys, deterministic, ~0.3 ms per URL.

Lexical: IP-literal hosts · `@` in authority · excessive subdomains · non-standard ports ·
`%XX` obfuscation · unicode bidi overrides · DGA-style entropy · credential keywords ·
downloadable executables.

Reputation: suspicious TLDs · URL shorteners · brand impersonation (30+ brands vs. their
real domains) · Levenshtein typosquatting · mixed-script/punycode homoglyphs · redirector
parameters · a curated allowlist and denylist.

Signals are individually weighted so every verdict is explainable — each popup lists the
specific findings behind it.

```
$ python3 -m warden --secret devsecret --style console once http://paypa1.com/login/verify
!! Phishing link detected
  paypa1.com
  The website name is a near copy of paypal.com, with a small change meant to fool you.
  ...
  • Address uses account/login/payment wording
  • Domain is a near-copy of a well-known domain
  • Plain http address that also asks for credentials
```

## Architecture

```
rust/                ← THE SHIPPING AGENT (SRS C-01)
  src/
    main.rs          CLI
    agent.rs         orchestrator: capture → normalize → dedup → analyze → audit → popup
    urlutil.rs       extraction, canonicalization, secret redaction ← security boundary
    crypto.rs        HMAC-SHA256 / SHA-256 (RustCrypto)
    client.rs        ureq client: retry, circuit breaker, rate limit, HMAC verification
    store.rs         rusqlite: verdict cache, hash-chained audit, durable queue
    notify.rs        popups: osascript dialog/notification, MessageBoxW, console
    dashboard.rs     local HTTP dashboard
    capture/
      backend_macos.rs   NSPasteboard + NSWorkspace via objc_msgSend FFI
      backend_windows.rs Win32 clipboard + foreground window
      spool.rs           JSONL ingest
  wincheck/          compile-only harness for the Windows backend

warden/              ← Python reference implementation + test harness
  __main__.py        CLI
  agent.py           same orchestrator, same semantics
  urlutil.py         same redaction rules
  client.py          same endpoint client contract
  store.py           same SQLite schema (interoperable)
  notify.py          popup backends
  macobjc.py         ctypes Objective-C bridge
  capture/           clipboard (macOS + Windows) and spool channels

endpoint/
  server.py          stdlib HTTP/JSON service implementing SRS §5.4
  analyzer.py        the detection engine (20+ weighted signals)
tools/simulate.py    inject URLs for testing
tests/               113 Python tests
```

**Why the macOS bridge matters.** Shelling out to `pbpaste` costs **~37 ms** per call
(dyld reloads AppKit each time); at a 400 ms poll that is ~7 % of a core and it blocks the
caller. Calling `NSPasteboard` in-process makes a poll cost **~6 µs (Rust)** / **~10 µs
(Python)** — roughly 3,600× cheaper. Both test suites assert this budget, so a regression
back to a subprocess is caught immediately.

**Why the Rust backend is safer here.** `objc_msgSend` is variadic. In Python `ctypes`, a
wrong `argtypes` raises an Objective-C exception that cannot be caught and aborts the
process — that happened twice while building this. In Rust each call site transmutes
`objc_msgSend` to a declared `unsafe extern "C" fn`, so the compiler rejects a signature
mismatch instead of the process dying at runtime.

## Configuration

Written on first run to `~/Library/Application Support/Warden/config.toml` (macOS) or
`%APPDATA%\Warden\config.toml` (Windows). Key options:

```toml
[endpoint]
base_url = "http://127.0.0.1:8787/v1"
signing_secret = "devsecret"     # MUST match the server's --secret

[presentation]
popup_style = "auto"             # auto | dialog | notification | console | none
quiet_mode = true                # benign verdicts never pop up
threshold = "suspicious"         # all | suspicious | malicious | none

[channels.clipboard]
excluded_apps = ["1Password", "Bitwarden", "Terminal"]   # never observed

[privacy]
redact_sensitive_params = true
store_full_urls_locally = false  # default: only a hash is persisted
```

CLI flags override the file: `--endpoint`, `--secret`, `--style`, `--threshold`,
`--dry-run`, `--no-verify`.

## Privacy properties

These are enforced in code and asserted by tests, not just documented:

- **Secrets are stripped before transmission.** 30+ sensitive parameter names
  (`token`, `X-Amz-Signature`, `SAMLResponse`, …) have their *values* replaced. JWT-shaped
  and high-entropy values are redacted even under unrecognised names. Parameter *names* are
  retained so the endpoint can reason about URL shape without receiving the secret.
- **Surrounding text never leaves the machine.** Only the URL and structured metadata are
  transmitted — never the sentence the link appeared in.
- **Full URLs are not persisted locally** by default; only a SHA-256 hash.
- **Excluded applications are never observed** (password managers, terminals).
- **Unsigned or mis-signed verdicts are discarded.** Forged "benign" responses cannot reach
  the user.
- **No covert mode.** The agent has no hidden state; `--dry-run` exercises everything
  without transmitting.

Verify the audit trail has not been altered:

```bash
python3 -m warden verify     # OK: audit hash chain over N records
```

## Testing

```bash
python3 -m unittest discover -s tests -v     # 113 tests
python3 -m warden --secret devsecret selftest
```

The suite includes an end-to-end harness that runs the real pipeline against a stub endpoint
which **records every transmitted byte**, so the privacy guarantees are verified rather than
assumed (e.g. `test_secret_never_transmitted`, `test_unsigned_verdict_rejected`).

## Known limitations

Stated plainly, because they shape what this build can and cannot do:

1. **Windows has no global paste event.** `WM_CLIPBOARDUPDATE` fires on copy/cut only, so
   destination attribution is probabilistic — reported as a confidence value, never as fact.
2. **The network channel cannot see URL links.** TLS hides path, query, and body; only the
   SNI hostname is visible without interception. This is why clipboard and browser capture
   carry the requirement. (SRS §4.3, PC-07)
3. **No domain age or live reputation.** The analyzer is offline and deterministic. It
   cannot know a domain was registered yesterday; that requires the endpoint to have network
   access and reputation feeds.
4. **Clipboard-read privacy prompts.** On macOS 15.4+ Apple previewed a pasteboard-privacy
   prompt for programmatic reads. It is not enforced by default today, and the bridge reads
   normally, but this is a moving target — see SRS PC-03/PC-04.
5. **Store encryption is not yet OS-keystore-backed.** This dev build relies on filesystem
   permissions; the packaged build must use DPAPI/Keychain (SRS NFR-S-03).
6. **The local endpoint is a reference implementation**, not a production service. It keeps
   verdicts in memory and is designed for `127.0.0.1`.

## Roadmap

Per SRS §11. **M0 (this build) is the whole product's risk** — if the clipboard → popup loop
is not useful day to day, more channels will not rescue it. Recommended: use M0 for two
weeks, then re-baseline.

- **M1** browser extension (`webRequest` + `fetch`/XHR wrapping)
- **M2** macOS parity beyond M0 + allowlisted native apps (Outlook)
- **M3** network metadata (ETW / Network Extension) + opt-in TLS interception
- **M4** accessibility, retention/export, OS-keystore encryption, uninstall hygiene

Full requirements, threat model, and endpoint contract: [`SRS-Warden.md`](SRS-Warden.md).
