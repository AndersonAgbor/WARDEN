# WARDEN Link Observer — browser capture channel

A Chrome/Edge **Manifest V3** extension that observes URLs the user sends from web
applications and forwards them to the local WARDEN agent over **native messaging**.

It implements the browser capture channel of `SRS-Warden.md` §4.2
(FR-BX-01 … FR-BX-12).

> **The extension makes no network requests.** It has no server, no telemetry, and no
> remote code. Its only egress is
> `chrome.runtime.sendNativeMessage('com.warden.agent', …)`, which talks to a process on
> this machine (FR-BX-07).

---

## Layout

```
browser-extension/
  manifest.json                 MV3 manifest
  common.js                     shared URL extractor + constants (single implementation)
  blocklist.js                  shared blocking logic: domain normalisation + DNR rule building
  background.js                 service worker: webRequest, webNavigation, native messaging, DNR blocking
  content.js                    MAIN-world observer: wraps fetch/XHR/sendBeacon + form submit
  bridge.js                     ISOLATED-world bridge: postMessage -> service worker
  popup.html / popup.js         one-click per-site opt-out + block, live status
  options.html / options.js     exclusion list, blocking toggle + domain list, incognito, counters
  onboarding.html / .js         explains the extension and requests optional host access
  icons/icon16.png|48|128.png   generated PNGs (see icons/make_icons.py)
  native-messaging/
    com.warden.agent.json       native host manifest template
  dev/
    test-extractor.js           URL-extraction table (47 cases)
    test-blocklist.js           blocking logic, rule construction, list union (68 checks)
    test-background.js          service worker driven against a stub chrome API (70 checks)
    test-content.js             MAIN-world wrappers in a fake page realm (30 checks)
```

### Three script contexts

| Context | World | Runs at | Role |
|---|---|---|---|
| `content.js` | MAIN | `document_start` | Wraps page APIs, listens for `submit`, posts findings with `window.postMessage` |
| `bridge.js` | ISOLATED | `document_start` | Validates those messages and forwards them via `chrome.runtime.sendMessage` |
| `background.js` | service worker | — | Owns `webRequest`, `webNavigation`, native messaging, opt-out state, and the DNR blocking rules |

The MAIN world cannot reach `chrome.runtime`, so `bridge.js` is the only hop out of the
page. It accepts same-window messages only, requires the exact
`{ns:'warden', dir:'observe', kind, text}` shape, caps the text at 256 KiB, and rate-limits
to 40 messages/second so a hostile page cannot turn the page into an amplifier.

---

## Install (load unpacked)

1. Open `chrome://extensions` (or `edge://extensions`).
2. Turn on **Developer mode**.
3. Click **Load unpacked** and select this `browser-extension/` directory.
4. The onboarding page opens automatically. Click **Enable observation**.

Observation does **not** work until step 4: the extension requests `<all_urls>` as an
*optional* host permission (FR-BX-09) instead of forcing it at install time. Until it is
granted, every capture path short-circuits and the popup reports **“not enabled”**.

### Install the native host

The extension needs `warden-nmh` registered as the native messaging host
`com.warden.agent`:

```sh
warden-nmh --install
```

That command must, on each platform:

1. Write the host manifest to the browser's native-messaging directory
   (`native-messaging/com.warden.agent.json` in this repo is the template — fill in the
   absolute path to the `warden-nmh` binary and the extension ID):

   | Platform | Host manifest location |
   |---|---|
   | Windows | `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.warden.agent` → path to the JSON (registry key, not a file) |
   | macOS | `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.warden.agent.json` |
   | Linux | `~/.config/google-chrome/NativeMessagingHosts/com.warden.agent.json` |

2. Set `allowed_origins` to `chrome-extension://<your-extension-id>/`. The extension ID is
   shown on `chrome://extensions` once loaded unpacked.

After registering the host, reload the extension (and the onboarding page) so the new
registration is picked up.

### Verify the wiring

Open the service worker console (`chrome://extensions` → **service worker**), then in any
web app send a message containing a link. You should see the delivered counter in the
popup's footer climb, and the agent should log the observation. With the host missing you
see exactly one line per attempt:

```
[warden] native host unavailable: Specified native messaging host not found.
```

That line is the **only** error surface. The page never learns anything, and nothing is
retried.

For a quick sanity check of the extractor without any page involved, paste into the
service-worker console:

```js
wardenDebug.extract('see https://example.com/a?x=1 and setup.py and main.rs/ok')
// ["https://example.com/a?x=1", "main.rs/ok"]
wardenDebug.build('navigation', 'https://example.com/x')
// {v: 1, kind: "navigation", url: "…", page_origin: "", tab_title: "", browser: "chrome", ts: …}
```

---

## Native message format (frozen)

`chrome.runtime.sendNativeMessage('com.warden.agent', msg)` with `msg` exactly:

```json
{
  "v": 1,
  "kind": "navigation",
  "url": "https://the-observed-url",
  "page_origin": "https://app.slack.com",
  "tab_title": "the tab title or empty string",
  "browser": "chrome",
  "ts": 1712345678901
}
```

* `v`, `kind`, and `url` are required.
* `kind` ∈ `navigation | request_body | form_submit | fetch | xhr | beacon`.
* `url` is capped at 8192 characters.
* **No other fields exist.** The Rust host validates this shape strictly, so the extension
  never adds any. One message carries exactly one URL.

### Control messages

Blocking adds exactly one control exchange, and it is frozen too. The extension sends

```json
{ "v": 1, "kind": "get_blocklist" }
```

and the host answers with a single object:

```json
{ "v": 1, "blocklist": ["example.com", "ads.example.net"] }
```

Any other answer — missing host, `chrome.runtime.lastError`, an absent or malformed
`blocklist` — is swallowed in the service-worker console and the rules already installed
stay exactly as they are. The automatic exchange happens at service-worker start and every
five minutes, and **only while blocking is enabled**, so a default install never asks on its
own. The options page's *Refresh blocklist from agent now* button asks immediately whatever
the toggle says, so the list can be cached before enforcement is turned on.

---

## Site blocking (opt-in, browser-scoped)

MV3 does not let a non-policy extension block with `webRequest`, but
`declarativeNetRequest` still can, so enforcement is a set of **dynamic DNR rules**: one
`{type:"block"}` rule per domain with `condition.urlFilter = "||domain^"`, covering
`main_frame`, `sub_frame` and the other request types the DNR enum defines.

* **Browser-scoped only.** The rules are enforced by this browser profile. The extension
  cannot and does not filter, block, or observe the traffic of any other application.
* **Opt-in.** `blockingEnabled` defaults to **false** (SRS C-06). Turning the toggle off
  removes every dynamic rule the extension installed.
* **Three sources, merged as a union (later wins):**
  1. `hostBlocklist` — domains supplied by the agent over `get_blocklist`;
  2. `customBlocklist` — the user's own list from the options page;
  3. the ~15-entry built-in starting set in `blocklist.js`.
* **The per-site opt-out always wins.** A blocked domain that covers or is covered by an
  entry in `excludedHosts` is dropped, so a site the user exempted is never blocked.
  Because a DNR block cannot carve one subdomain out of a blocked parent, that
  under-blocks rather than blocking something the user exempted.
* **Rule ids** start at 1000 (the low range is reserved), never reach 5000, and the list is
  deduped and capped at `WARDEN_BLOCK.MAX_RULES`.
* `blocklist.js` holds the pure logic — `normalizeDomain`, `buildRules`, `isBlocked`,
  `parseList`, `mergeDomains`, `effectiveDomains`, `filterExempt` — with no `chrome` call
  and no DOM, so it is covered directly by `dev/test-blocklist.js`.

`declarativeNetRequest` alone is enough to block: unlike
`declarativeNetRequestWithHostAccess`, it does not require host permissions for block rules.
The extension still presents `<all_urls>` as an *optional* permission for observation
(FR-BX-09); blocking works whether or not it has been granted.

---

## What is observed, and how

| Requirement | Implementation |
|---|---|
| FR-BX-01 | `chrome.webRequest.onBeforeRequest` with `['requestBody']` in `extraInfoSpec`; bodies read from `formData` and `raw`, decoded with `TextDecoder`. |
| FR-BX-02 | The blocking `webRequest` permission is not requested anywhere — the listener is purely observational. |
| FR-BX-03 | `content.js` wraps `window.fetch`, `XMLHttpRequest.prototype.open`/`send`, and `navigator.sendBeacon`. |
| FR-BX-04 | `window.addEventListener('submit', …)` in the capture phase; URL-bearing field values are extracted before submission. Passwords, file inputs, and hidden fields are excluded. |
| FR-BX-05 | Only `frameId === 0` navigations are reported. Subresource and subframe traffic is never treated as an outbound link. |
| FR-BX-06 | Bodies above 256 KiB are abandoned; extraction runs against a ~1 ms deadline; XHR/fetch wrapping only inspects already-materialised values, never streams. |
| FR-BX-07 | The only egress is `sendNativeMessage`. No host permissions are used for network access. |
| FR-BX-08 | Exclusion list in `chrome.storage.local`, editable from both the popup (one click) and the options page. Subdomains of an entry are covered. |
| FR-BX-09 | `<all_urls>` lives in `optional_host_permissions`; the request happens on a button click in `onboarding.html`. Absent permission ⇒ “not enabled”. |
| FR-BX-12 | Exclusion list is checked in the service worker before anything is sent, and `tab.incognito` is refused unless the user opts in on the options page. |
| SRS C-06 | Opt-in site blocking with `declarativeNetRequest` dynamic rules (see *Site blocking* above); the master toggle defaults to off. |

URL extraction quality is the responsibility of the single implementation in `common.js`
(`WARDEN.extractUrls`), which mirrors the Rust rules in `rust/src/urlutil.rs`:

* finds `http(s)://…` and scheme-less `example.com/path` and `www.…` forms;
* **rejects bare filenames** — `.py`, `.rs`, `.sh`, `.pl`, `.md` are real ccTLDs, so a bare
  match with one of those needs a path, a port, or userinfo to count (`main.rs/ok` is a URL,
  `main.rs` is a file);
* drops credential-shaped tokens that would otherwise parse as hostnames;
* trims trailing prose punctuation and balances trailing parentheses/brackets;
* dedupes within one capture event, case-insensitively, ignoring a trailing slash;
* caps each URL at 8192 characters and each event at 8 URLs.

---

## Known MV3 limitations that change observable behaviour

These are platform constraints, not bugs. They are inherited from the SRS (PC-05, PC-06).

1. **Blocking `webRequest` does not exist for this extension.** The MV3 `webRequest` API is
   observational only for non-policy installs, so the listener is purely non-blocking
   (FR-BX-02). Blocking is implemented separately, on `declarativeNetRequest` dynamic rules,
   and is browser-scoped: nothing here can affect another application.
2. **Requests served from the in-memory cache are invisible to `webRequest`.** No event
   fires at all. FR-BX-03's `fetch`/XHR/`sendBeacon` wrappers exist to recover this case for
   bodies the page itself constructs.
3. **WebSocket frames are not observable.** `webRequest` sees the handshake, not the
   messages; links sent over an open socket after the handshake are missed. Not covered.
4. **A `Request` object's body is not readable without consuming it.** The fetch wrapper
   therefore scans the URL always, and the body only when it is a plain value
   (`string`, `URLSearchParams`, `FormData` of strings, `ArrayBuffer`/typed array, plain
   object). `Blob`, `ReadableStream`, and `Request` bodies are skipped rather than consumed —
   the alternative would corrupt the request the page is making.
5. **Streaming/multipart bodies may be unavailable.** When Chrome does not materialise the
   body (very large uploads, streaming fetch), `requestBody.raw` is absent and only the URL
   is observed.
6. **The service worker is evicted at will.** All state lives in `chrome.storage.local`
   (configuration) and `chrome.storage.session` (in-flight navigations), never in module
   globals. A navigation queued at `onCommitted` and flushed at `status: "complete"` can be
   lost if the worker dies in between; a 1-minute alarm sweep recovers the URL within 30 s
   with an empty title rather than losing it entirely.
7. **`tab_title` can be empty or stale.** The title is only meaningful once the destination
   document has loaded, so navigations are reported at `status: "complete"`; the late sweep
   reports no title. Message bodies are delivered asynchronously and use the title at flush
   time.
8. **MAIN-world content scripts require Chrome/Edge 111+.** `minimum_chrome_version` is set
   accordingly. On older Chromium the isolated-world bridge still runs, but the
   `fetch`/XHR/`sendBeacon` coverage is absent.
9. **Incognito requires two separate opt-ins.** The user must both allow the extension in
   incognito (a browser setting, `chrome://extensions` → Details) *and* enable it on the
   options page. Either one alone leaves private windows unobserved (FR-BX-12).
10. **Sites can defeat page-level observation.** A page that caches `fetch` before our
    `document_start` hook runs, or that uses a Worker/ServiceWorker to send requests,
    bypasses `content.js`. Service-worker-originated requests do reach `webRequest` when the
    extension has host access, but with `tabId === -1` they are not attributable to a tab and
    are deliberately dropped rather than mis-attributed.
11. **Dynamic rules are capped and live per profile.** Chrome guarantees a ceiling on
    dynamic plus session rules (5000), which `blocklist.js` treats as its own limit: ids are
    allocated from 1000 up to 4999; each domain uses two rules, so up to 2,000 domains
    can be active at once. Rules
    persist across service-worker and browser restarts, and are scoped to the profile that
    installed them.
12. **`||domain^` matches host boundaries, not lookalikes.** A rule for `example.com` covers
    `mail.example.com` but never `notexample.com`. It matches on the host only, so reaching
    the same content through an IP literal or a proxy on another domain is not covered.
13. **A rule applies to future requests, not to what is already on screen.** Enabling
    blocking (or adding a domain) does not tear down a page that is already loaded; the
    block takes effect on the next request, i.e. on reload or navigation. A blocked
    top-level navigation redirects to the bundled WARDEN interstitial. Embedded frames
    and blocked-site resources continue to be denied by the browser.
14. **Blocking needs no host permission, but it is enforced by the network stack.** With the
    `declarativeNetRequest` permission alone, block rules apply whether or not `<all_urls>`
    has been granted; the optional permission is only about observation.

---

## Regenerating the icons

```sh
python3 icons/make_icons.py     # standard library only; no Pillow required
```

---

## Development checks

Run from the repository root:

```sh
# every JSON manifest parses
python3 -c "import json,glob;[json.load(open(f)) for f in glob.glob('browser-extension/**/*.json',recursive=True)];print('json ok')"

# every JS file parses (background.js is a classic worker on purpose)
for f in browser-extension/*.js browser-extension/dev/*.js; do node --check "$f"; done

# the forbidden permission is absent. The token is deliberately never spelled
# in this directory, so this prints nothing and exits 1; the pattern is
# assembled at run time to keep the file itself clean.
grep -rnE "webRequest(Blocking)" browser-extension/ || echo "good: no blocking webRequest permission"

# the icons are real PNGs
python3 -c "import struct;d=open('browser-extension/icons/icon48.png','rb').read();print('PNG' if d[:8]==b'\x89PNG\r\n\x1a\n' else 'BAD')"
```

### Behavioural tests

These are plain Node scripts (no dependencies, no browser needed) that drive the
real extension sources against stubs:

```sh
node browser-extension/dev/test-blocklist.js   # 68 blocking-logic assertions
node browser-extension/dev/test-extractor.js   # 47 extraction cases
node browser-extension/dev/test-background.js  # 70 service-worker assertions
node browser-extension/dev/test-content.js     # 30 MAIN-world assertions
```

`test-blocklist.js` requires `common.js` and `blocklist.js` directly (no stub needed —
they are pure) and asserts domain normalisation, rule construction (`||domain^`, ids from
1000, the cap, dedupe), exact/subdomain/lookalike matching, and the union of the agent,
user and built-in lists.
`test-background.js` loads `background.js` into a `vm` context with a stub
`chrome` API and asserts the exact objects handed to
`sendNativeMessage` — the frozen key set, gating, dedupe, the 256 KiB cap,
incognito and exclusion rules, the late-navigation recovery path, and the
`declarativeNetRequest` rules installed for the blocking toggle and the
`{v:1, kind:"get_blocklist"}` control exchange.
`test-content.js` runs `content.js` in a fake page realm and asserts both that
the wrapped `fetch`/XHR/`sendBeacon` still behave exactly as the page expects
(same arguments, same return values, no expando properties) and that the right
URLs reach `window.postMessage`.
