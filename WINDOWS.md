# Running WARDEN on Windows

Everything below runs **unprivileged** except where marked. Nothing here needs a
compiler, and the analysis service needs no `pip install`.

---

## 1. What you need

| | Required? | Why |
|---|---|---|
| **Windows 10/11 x64** | yes | the binaries are PE32+ x86-64 |
| **Python 3.11+** | optional | only for *verdicts*: analysis, popups, the ML model |
| **Chrome / Edge / Brave** | optional | only for the browser extension |

**Blocking works without Python and without the extension.** The hosts block, the
DNS resolver, the proxy and DoH sinking all run from the block list alone. Python
adds the analysis that produces verdicts; the extension adds coverage inside the
browser when Secure DNS is on.

There is no Visual C++ redistributable requirement — the executables import only
`KERNEL32.dll` and `bcrypt.dll`.

---

## 2. Copy these onto the Windows machine

```
C:\warden\
  start.ps1              <- launcher
  dist\
    warden.exe           <- the agent (4.3 MB)
    warden-nmh.exe       <- browser extension host (0.6 MB)
  endpoint\              <- Python analysis service (whole folder)
  browser-extension\     <- unpacked Chrome extension (whole folder)
```

Copy the **folders**, not just the files — `endpoint\` is a Python package and
`start.ps1` runs it as `python -m endpoint.server` from the parent directory.

---

## 3. Unblock the files (do not skip)

Windows marks anything copied from another machine or the internet, and will
refuse to run it or silently block the script:

```powershell
cd C:\warden
Get-ChildItem -Recurse | Unblock-File
```

If you skip this you typically get *"cannot be loaded because running scripts is
disabled"* or a security prompt, neither of which names the real cause.

---

## 4. Allow the launcher to run

PowerShell blocks local scripts by default. Either allow them for your user
(recommended, once):

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

…or bypass it for one invocation:

```powershell
powershell -ExecutionPolicy Bypass -File .\start.ps1
```

---

## 5. Start everything

```powershell
cd C:\warden
.\start.ps1
```

This starts the analysis endpoint (if Python is present), waits until it is
**actually healthy**, then starts the agent with capture, enforcement, the
dashboard, the proxy and the DNS resolver — and registers the browser extension
host. On success you get:

```
WARDEN - starting the entire app
  [ok] binary    : C:\warden\dist\warden.exe
  [ok] config    : C:\warden\.run\cfg\config.toml (new, secret generated)

1/2  endpoint (analysis service)
  [ok] listening on http://127.0.0.1:8787  (pid 12345)

2/2  agent (capture, enforcement, dashboard, proxy, dns)

Running
  [ok] agent      pid 12346
  [ok] endpoint   pid 12345

  dashboard  http://127.0.0.1:8788
  settings   http://127.0.0.1:8788/settings
  [ok] proxy      127.0.0.1:8899
  [ok] dns        127.0.0.1:5354

  [!!] the resolver is on :5354, so it is NOT system-wide yet.
  [!!] DNS-over-HTTPS is being sunk (sink_doh_providers = true).
```

Then open the **settings page** and turn on what you want:

<http://127.0.0.1:8788/settings>

It writes `C:\warden\.run\cfg\config.toml` and the running agent applies the
change within a few seconds — no restart.

```powershell
.\start.ps1 status     # what is up, and where
.\start.ps1 stop       # clean shutdown
.\start.ps1 restart
```

---

## 6. Make it system-wide (one elevated step each)

`start.ps1` deliberately does **not** escalate. Run these in an **Administrator**
PowerShell only if you want them.

### DNS on port 53 (wildcards + query log for every app)

```powershell
cd C:\warden
.\start.ps1 -DnsPort 53
```

Then point the adapter at it:

```powershell
netsh interface ip set dns name="Wi-Fi" static 127.0.0.1 primary
# revert with:
netsh interface ip set dns name="Wi-Fi" dhcp
```

### The hosts block (survives with no agent running)

```powershell
cd C:\warden
.\dist\warden.exe hosts --sync              # write it once
.\dist\warden.exe hosts --install-service   # keep it synced via a SYSTEM task
```

`hosts --install-service` registers a `schtasks` job running as `SYSTEM`, which
re-syncs every 60 seconds. Remove it with `hosts --uninstall-service`.

---

## 7. Load the browser extension (optional)

1. `chrome://extensions` → enable **Developer mode**
2. **Load unpacked** → select `C:\warden\browser-extension`
3. **Reload the extension once** — the manifest requests
   `declarativeNetRequest`, and Chrome only applies new permissions on reload

`start.ps1` already registered the native-messaging host in
`HKCU\Software\Google\Chrome\NativeMessagingHosts\com.warden.agent`, so the
extension can fetch the block list. If you loaded the extension in a **custom**
`--user-data-dir`, register it there too:

```powershell
.\dist\warden-nmh.exe --install --user-data-dir="C:\path\to\profile"
```

---

## 8. Verify each layer

```powershell
# 1. Dashboard is up. (curl.exe ships with Windows 10 1803+; the second form
#    works everywhere PowerShell does.)
curl.exe -s -o NUL -w "%{http_code}`n" http://127.0.0.1:8788/
(Invoke-WebRequest http://127.0.0.1:8788/ -UseBasicParsing).StatusCode

# 2. Endpoint health (only if Python is installed)
curl.exe -s http://127.0.0.1:8787/v1/health

# 3. Proxy refuses a blocked destination — expect a failure, not a page
curl.exe -x http://127.0.0.1:8899 https://pornhub.com/

# 4. DNS. If you set the resolver to a non-standard port, name it:
nslookup -port=5354 pornhub.com 127.0.0.1
```

Then add a domain in the settings page and reload it. **The authoritative check
is the query log on the settings page** — every lookup you make shows up there,
blocked or allowed, which tells you both that the resolver is answering and what
it decided:

```
BLOCK  A     pornhub.com
BLOCK  A     m.pornhub.com          <- the wildcard working
allow  A     example.com
```

That check works regardless of `nslookup`'s port-flag syntax on your Windows
build, which varies. If `nslookup` reports `0.0.0.0` for a blocked domain and a
real address for `example.com`, you are done.

### Check whether your browser is hiding DNS from all of this

```powershell
.\dist\warden.exe doh --status
```

If a profile says `automatic` or `secure`, either turn **Secure DNS** off in
`chrome://settings/security`, or run `warden.exe doh --sink` to break the DoH
bootstrap instead. See the tradeoff note below.

---

## 9. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| *"running scripts is disabled"* | PowerShell execution policy | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| *"cannot be loaded"* / nothing happens | files still blocked | `Get-ChildItem -Recurse \| Unblock-File` |
| `endpoint did not become healthy` | no Python, or a stale `python` on PATH | install Python 3.11+, or ignore it — blocking still works |
| `dns is NOT listening` | UDP/5354 taken, or an old run holds it | `.\start.ps1 stop`, or `-DnsPort 5355` |
| `proxy is NOT listening` | TCP/8899 taken | `-ProxyPort 8900` |
| `already running` | a previous run is still alive | `.\start.ps1 stop` |
| Browser shows a cert error | **you should never see this** | WARDEN does no TLS interception; if you see one, something else is doing it |
| Sites stop resolving entirely | Secure DNS in `secure` mode + DoH sunk | turn Secure DNS off, or `warden.exe doh --unsink` |

Logs are in `C:\warden\.run\logs\` — `agent.out.log`, `agent.err.log`,
`endpoint.out.log`, `endpoint.err.log`.

---

## 10. What is verified, and what is not

Be honest with yourself about this before trusting it.

| | Status |
|---|---|
| Compiles and links to a valid PE32+ x86-64, 0 warnings | ✅ verified |
| `start.ps1` parses and its logic executes correctly | ✅ verified (PowerShell 7.6.6) |
| Blocking stack: hosts, DNS, proxy, DoH | ✅ platform-neutral, unit-tested |
| Browser DoH detection on Windows profile paths | ✅ unit-tested |
| **Running these .exe files on Windows** | ❌ **never executed — no Windows host was available** |
| Win32 clipboard, native-app capture, MessageBox popup | ❌ compile-checked only |

So: the cross-platform core is tested, and the **Windows-specific backends have
been type-checked but never run**. Treat your first launch as a test, and check
the logs. If something misbehaves, it will almost certainly be in the
Windows-only paths listed in the last row.

### The one tradeoff you should decide on deliberately

`start.ps1` generates a config with `sink_doh_providers = true`, which breaks
DNS-over-HTTPS so that local filtering can see your DNS. **DoH protects your DNS
from your network operator; local filtering requires DNS to be visible locally.
You cannot have both.**

Turn it off any time with:

```powershell
.\dist\warden.exe doh --unsink
# and set sink_doh_providers = false in .run\cfg\config.toml
```

---

## Minimal setup, if you only want the porn blocker

No Python, no extension, no admin — the DNS resolver on an unprivileged port
plus the hosts file covers most of it:

```powershell
cd C:\warden
Get-ChildItem -Recurse | Unblock-File
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
.\start.ps1
```

Then add domains in the settings page, and run
`.\dist\warden.exe hosts --sync` from an elevated prompt when you want the block
to apply to apps that never speak to a proxy.
