# Software Requirements Specification

## WARDEN — Outbound Link Interception & Analysis Agent

| Field | Value |
|---|---|
| **Document ID** | SRS-WARDEN-001 |
| **Version** | 1.0 (Draft for Review) |
| **Status** | Baselined for review — not yet approved |
| **Date** | 2026-04-10 |
| **Author** | Systems Engineering |
| **Supersedes** | None (initial issue) |

### Revision History

| Version | Date | Author | Description |
|---|---|---|---|
| 0.1 | 2026-04-09 | SE | Initial skeleton, scope capture |
| 0.9 | 2026-04-10 | SE | Full requirements baseline; verified platform constraints |
| 1.0 | 2026-04-10 | SE | Added threat model, phasing, endpoint contract, traceability |

### Approval

| Role | Name | Signature | Date |
|---|---|---|---|
| Product Owner | _pending_ | | |
| Engineering Lead | _pending_ | | |
| Security Reviewer | _pending_ | | |
| Privacy Reviewer | _pending_ | | |

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Overall Description](#2-overall-description)
3. [System Architecture](#3-system-architecture)
4. [Functional Requirements](#4-functional-requirements)
5. [External Interface Requirements](#5-external-interface-requirements)
6. [Data Requirements](#6-data-requirements)
7. [Non-Functional Requirements](#7-non-functional-requirements)
8. [Threat Model & Adversarial Considerations](#8-threat-model--adversarial-considerations)
9. [Verification & Acceptance](#9-verification--acceptance)
10. [Risks, Constraints & Open Questions](#10-risks-constraints--open-questions)
11. [Phased Delivery Roadmap](#11-phased-delivery-roadmap)
12. [Appendices](#12-appendices)

---

## 1. Introduction

### 1.1 Purpose

This document specifies the functional and non-functional requirements for **WARDEN**, a
background endpoint agent that observes URL links leaving a user's computer, submits them to a
remote analysis service, and surfaces the resulting verdict to the user as a transient popup
notification.

The specification is intended to be sufficient to design, implement, test, and accept the system
without further clarification of intent. Where a requirement cannot be met by a stated platform, the
constraint is documented explicitly in [Section 10](#10-risks-constraints--open-questions) rather
than left implicit.

### 1.2 Scope

**In scope:**

- A resident background agent for **Windows 10/11 (x64, ARM64)** and **macOS 13+ (Apple silicon,
  Intel)**.
- Passive observation of outbound URL-bearing data across four capture channels: system clipboard,
  web browsers, network metadata, and native desktop messaging/email clients.
- A local analysis-orchestration layer: extraction, normalization, deduplication, local reputation
  pre-filtering, caching, and offline queueing.
- A client for a remote **Analysis Endpoint** (HTTP/JSON) that returns a structured verdict.
- A verdict popup UI, a menubar/system-tray control surface, and a settings surface.
- A local encrypted store for verdict cache, configuration, and an audit trail.

**Out of scope (v1):**

- Any **cloud-hosted** analysis engine implementation. WARDEN consumes the endpoint; it does not
  provide it. The endpoint contract is specified in
  [§5.4](#54-communication-interfaces--analysis-endpoint-api) so that the service can be built
  independently.
- **Blocking or quarantining** traffic as a default behavior. WARDEN is an *advisory* observer in
  v1. Enforcement (request cancellation, clipboard sanitization) is a v2 candidate requiring
  explicit opt-in; see [§10.4](#104-deferred-capabilities).
- Multi-user fleets, MDM/GPO deployment, central policy servers, and SIEM export. The system is
  scoped to a **single-user, single-machine personal deployment**. (The architecture must not
  *preclude* these, but they carry no acceptance criteria here.)
- Mobile platforms (iOS/Android) and Linux.
- Detection of non-URL data exfiltration (files, images, credentials not embedded in a URL).
- Content analysis of page bodies. WARDEN analyzes the *link*, not the destination page's rendered
  content, except insofar as the endpoint performs that itself.

### 1.3 Intended Audience

| Audience | Use of this document |
|---|---|
| Engineering | Authoritative source for implementation scope and interfaces |
| QA / Verification | Derives the test matrix in [§9](#9-verification--acceptance) |
| Security review | Validates [§8](#8-threat-model--adversarial-considerations) against the implementation |
| Endpoint service team | Consumes [§5.4](#54-communication-interfaces--analysis-endpoint-api) as a frozen contract |
| Product / stakeholder | Confirms scope in [§1.2](#12-scope) and phasing in [§11](#11-phased-delivery-roadmap) |

### 1.4 Definitions, Acronyms & Abbreviations

| Term | Definition |
|---|---|
| **Agent** | The WARDEN endpoint client installed on the user's machine |
| **Analysis Endpoint** | The remote HTTP/JSON service that returns a verdict for a submitted URL |
| **Capture channel** | A distinct mechanism by which URL-bearing data is observed (clipboard, browser, network, native) |
| **Capture event** | A single normalized observation produced by a capture channel |
| **Verdict** | The endpoint's structured assessment of one URL |
| **Observation** | A capture event enriched with provenance metadata, prior to analysis |
| **Popup** | The transient on-screen notification presenting a verdict |
| **Quiet mode** | Configuration where only verdicts at or above a risk threshold produce a popup |
| **Sensitive parameter** | A URL query parameter or path segment likely to carry a credential or capability token ([§6.4](#64-privacy-controls)) |
| **SNI** | TLS Server Name Indication — the hostname visible in a TLS ClientHello without decryption |
| **TLS interception** | Local decryption of TLS traffic via an installed trusted root CA |
| **ETW** | Windows Event Tracing for Windows |
| **UIA** | Windows UI Automation |
| **DPAPI** | Windows Data Protection API |
| **MV3** | Chrome Extensions Manifest V3 |
| **MoSCoW** | Must / Should / Could / Won't prioritization scheme |

### 1.5 References

| ID | Reference |
|---|---|
| [R1] | IEEE 830-1998, *Recommended Practice for Software Requirements Specifications* |
| [R2] | ISO/IEC/IEEE 29148:2018, *Systems and software engineering — Life cycle processes — Requirements engineering* |
| [R3] | RFC 2119 / RFC 8174, *Key words for use in RFCs to Indicate Requirement Levels* |
| [R4] | RFC 3986, *Uniform Resource Identifier (URI): Generic Syntax* |
| [R5] | [Chrome Extensions — `chrome.webRequest` API](https://developer.chrome.com/docs/extensions/reference/api/webRequest) |
| [R6] | [Chrome — Replacing blocking web request listeners (MV3 migration)](https://developer.chrome.com/docs/extensions/develop/migrate/blocking-web-requests) |
| [R7] | Apple, *NSPasteboard.AccessBehavior* — AppKit documentation |
| [R8] | Apple, *AppKit release notes: macOS Pasteboard Privacy* |
| [R9] | [Michael Tsai, "Pasteboard Privacy Preview in macOS 15.4"](https://mjtsai.com/blog/2025/05/12/pasteboard-privacy-preview-in-macos-15-4/) — field reports and deprecation timeline |
| [R10] | Microsoft, *AddClipboardFormatListener* / *WM_CLIPBOARDUPDATE* — Win32 API reference |
| [R11] | Microsoft, *Windows Filtering Platform* and *Event Tracing for Windows* documentation |
| [R12] | OWASP ASVS 4.0.3 — Application Security Verification Standard |

### 1.6 Document Conventions

**Requirement keywords.** The terms **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, **MAY**,
and **REQUIRED** are to be interpreted as described in RFC 2119 [R3].

**Requirement identifiers.** Every requirement has a stable identifier of the form
`FR-<AREA>-<nn>` or `NFR-<AREA>-<nn>`. Identifiers are never reused or renumbered; withdrawn
requirements are marked `WITHDRAWN` in place. Area codes:

| Code | Area | Code | Area |
|---|---|---|---|
| `CB` | Clipboard capture | `UI` | Presentation & popup |
| `BX` | Browser capture | `CF` | Configuration & policy |
| `NW` | Network capture | `ST` | Storage, audit & export |
| `NA` | Native app capture | `LC` | Lifecycle |
| `NM` | Normalization & extraction | `EH` | Error handling & resilience |
| `DC` | Dedup & cache | `P` | Performance |
| `AN` | Analysis orchestration | `S` | Security |
| `PR` | Privacy | `R` | Reliability |
| `U` | Usability | `M` | Maintainability |
| `PT` | Portability | | |

**Priority.** Each requirement carries a MoSCoW priority. Only **Must** requirements are in scope
for the milestone that owns them.

**Verification method.** Each requirement is verifiable by one or more of: **I** (Inspection),
**A** (Analysis), **D** (Demonstration), **T** (Test).

---

## 2. Overall Description

### 2.1 Product Perspective

WARDEN is a self-contained, standalone desktop product. It is not a component of a larger existing
system. It has exactly one external service dependency — the Analysis Endpoint — and a set of
platform API dependencies supplied by the host operating system and browser.

```
                         ┌─────────────────────── USER'S MACHINE ───────────────────────┐
                         │                                                              │
  ┌──────────────┐       │   ┌────────────────────────────────────────────────────┐     │
  │  Clipboard   │──────▶│   │                  WARDEN AGENT                      │     │
  └──────────────┘       │   │                                                    │     │
  ┌──────────────┐       │   │  ┌─────────────┐   ┌──────────────┐  ┌───────────┐  │     │
  │  Browsers    │──────▶│   │  │  CAPTURE    │──▶│ NORMALIZE /  │─▶│  LOCAL    │  │     │
  │ (ext. bridge)│       │   │  │  CHANNELS   │   │ EXTRACT /    │  │ PRE-FILTER│  │     │
  └──────────────┘       │   │  │             │   │ DEDUP        │  │ + CACHE   │  │     │
  ┌──────────────┐       │   │  └─────────────┘   └──────────────┘  └─────┬─────┘  │     │
  │  Network     │──────▶│   │                                            │        │     │
  │  (SNI/ETW)   │       │   │                                            ▼        │     │
  └──────────────┘       │   │                                     ┌─────────────┐ │     │
  ┌──────────────┐       │   │                                     │  ANALYSIS   │ │     │
  │ Native apps  │──────▶│   │                                     │  CLIENT     │ │     │
  │ (UIA / COM)  │       │   │                                     │ (queue,     │ │     │
  └──────────────┘       │   │                                     │  backoff)   │ │     │
                         │   │                                     └──────┬──────┘ │     │
                         │   │        ┌───────────────┐   ┌───────────────▼──────┐  │     │
                         │   │        │  POPUP UI     │◀──│  VERDICT ROUTER      │  │     │
                         │   │        │  + TRAY / MENUBAR                 │      │  │     │
                         │   │        └───────────────┘   └──────────────────────┘  │     │
                         │   │        ┌───────────────────────────────────────────┐ │     │
                         │   │        │  ENCRYPTED LOCAL STORE (cache/audit/cfg)  │ │     │
                         │   │        └───────────────────────────────────────────┘ │     │
                         │   └────────────────────────────────────────────────────┘     │
                         └──────────────────────────────┬───────────────────────────────┘
                                                        │  HTTPS / JSON
                                                        ▼
                                        ┌───────────────────────────────┐
                                        │    ANALYSIS ENDPOINT          │
                                        │  (external, out of scope to   │
                                        │   implement; contract in §5.4)│
                                        └───────────────────────────────┘
```

### 2.2 Product Functions (Summary)

| # | Function | Description |
|---|---|---|
| F1 | Multi-channel capture | Observe URLs from clipboard, browsers, network metadata, native apps |
| F2 | Extraction & normalization | Identify URL-like substrings, canonicalize, strip tracking, redact secrets |
| F3 | Deduplication & caching | Collapse repeats; serve known verdicts from local cache without network I/O |
| F4 | Local pre-filter | Apply allowlist/denylist and heuristics to avoid unnecessary transmission |
| F5 | Endpoint analysis | Submit observations to the Analysis Endpoint and validate the response |
| F6 | Verdict presentation | Render the verdict as a non-intrusive popup with detail-on-demand |
| F7 | Configuration | User control over channels, thresholds, redaction, retention, kill switch |
| F8 | Audit & export | Tamper-evident local record of every observation and verdict |
| F9 | Lifecycle | Install, launch-at-login, self-update, clean uninstall |
| F10 | Resilience | Offline queueing, circuit breaking, degraded operation, tamper detection |

### 2.3 User Characteristics

A single user, assumed to be the machine's owner and administrator. The user is technically
literate but is **not** assumed to be a security analyst. Consequences for the design:

- The agent must operate correctly with **zero configuration** after install
  ([NFR-U-01](#75-usability--accessibility)).
- Verdicts must be expressed in plain language, not raw scores
  ([FR-UI-05](#48-fr-ui--presentation--popup)).
- The user must be able to see, at any moment, that the agent is running and what it has observed
  ([FR-CF-06](#49-fr-cf--configuration--policy)) — the product must never feel covert.
- The user is expected to grant OS permissions during onboarding, and the agent must guide them.

### 2.4 Operating Environment

| Dimension | Requirement |
|---|---|
| **Windows** | Windows 10 21H2+ / Windows 11, x64 and ARM64. WebView2 runtime present (ships with Win11). |
| **macOS** | macOS 13 Ventura or later, Apple silicon and Intel. |
| **Browsers (extension)** | Chrome 120+, Edge 120+, Brave, and Firefox 121+ as a SHOULD. Safari is a **Could**. |
| **Runtime footprint** | ≤ 80 MB RSS steady-state, ≤ 150 MB peak during analysis |
| **Disk** | ≤ 200 MB installed, ≤ 500 MB store cap (configurable) |
| **Network** | Outbound HTTPS (443) only. No inbound listeners. |
| **Privileges** | Runs as the logged-in user. **No** elevation required for core function. |
| **Power** | Must respect battery-saver and suspend/resume transitions |

### 2.5 Design & Implementation Constraints

| ID | Constraint | Rationale |
|---|---|---|
| C-01 | Agent core **MUST** be implemented in Rust. | Single codebase across both OS targets, small signed binary, no GC pauses in the capture hot path. |
| C-02 | Analysis Endpoint **MUST** be implemented in Python 3.12+ with FastAPI. | Rapid iteration on detection heuristics and ML models. |
| C-03 | UI **MUST** use platform-native presentation (WinUI 3 / AppKit) or a thin native shell. | Popups must feel native and must not require a bundled browser engine for a 2-second interaction. |
| C-04 | All agent↔endpoint traffic **MUST** be HTTPS/TLS 1.2+ with certificate pinning. | See [NFR-S-04](#72-security). |
| C-05 | The agent **MUST NOT** require a kernel-mode driver in v1. | Driver signing, BSOD risk, and update friction are not justified by the v1 requirement set. |
| C-06 | The agent **MUST NOT** modify or intercept the user's data path by default. | v1 is advisory. See [§1.2](#12-scope). |
| C-07 | Secrets (API keys, device tokens) **MUST** be stored in DPAPI (Windows) or Keychain (macOS), never in a config file. | [NFR-S-05](#72-security). |
| C-08 | The agent **MUST NOT** implement a covert/hidden mode. | Ethical constraint; see [§8.6](#86-misuse-resistance). |

### 2.6 Assumptions & Dependencies

| ID | Assumption / Dependency | Impact if invalid |
|---|---|---|
| A-01 | The Analysis Endpoint is available and implements [§5.4](#54-communication-interfaces--analysis-endpoint-api). | Agent runs in degraded mode; no verdicts. [FR-EH-03](#412-fr-eh--error-handling--resilience) covers this. |
| A-02 | The user grants Accessibility/Input-Monitoring permissions on macOS where required by a channel. | Affected channel is disabled with an explanatory state, not silently dropped. |
| A-03 | The user is authorized to monitor activity on this machine. | Legal; see [§7.3](#73-privacy--compliance). |
| A-04 | Browsers permit the extension's host permissions. | Browser channel degrades to "no data". |
| A-05 | System clock is reasonably accurate (NTP within ±5 min). | Verdict TTL math degrades; agent uses monotonic clock for intervals. |
| A-06 | The URL is, by definition, the unit of analysis. WARDEN does not follow links. | Analysis of the destination is the endpoint's responsibility. |

### 2.7 Scope Tension & Resolution

The stakeholder request captured **all four** capture channels, **two** operating systems,
**and** enterprise-grade tamper resistance, while simultaneously scoping deployment to a **single
personal machine**.

These goals are individually reasonable but jointly they describe roughly 8–12 engineer-months of
work, and the *lowest-value* channels (native app hooks, TLS interception) carry the *highest*
engineering and security cost. Delivering them simultaneously would delay the core value loop
(copy a link → get a verdict) by months for no early benefit.

**Resolution:** the requirement set is specified in full, but partitioned into milestones in
[§11](#11-phased-delivery-roadmap). Milestone M0 delivers an end-to-end vertical slice through the
**clipboard** channel only. Every subsequent milestone adds exactly one capture channel behind the
same stable internal interface. No requirement in this document is deleted; each is assigned to a
milestone.

---

## 3. System Architecture

### 3.1 Component Overview

| Component | Responsibility | Language |
|---|---|---|
| **Capture Supervisor** | Owns channel lifecycle, health, and backpressure. Fan-in point for all capture events. | Rust |
| **Channel: Clipboard** | Observe pasteboard change events; extract URL-bearing content. | Rust |
| **Channel: Browser** | Native-messaging host bridging the browser extension to the supervisor. | Rust |
| **Channel: Network** | Consume SNI/flow metadata from platform tracing facilities. | Rust |
| **Channel: Native** | UI Automation / COM observers for desktop clients. | Rust |
| **Normalizer** | Extract candidate URLs, canonicalize, filter by scheme, redact secrets. | Rust |
| **Deduplicator** | Sliding-window and content-hash dedup. | Rust |
| **Local Pre-filter** | Allowlist/denylist, TLD heuristics, entropy checks, cache lookup. | Rust |
| **Analysis Client** | Queue, batch, retry, backoff, circuit-break, pin, validate response. | Rust |
| **Verdict Router** | Apply popup policy (threshold, quiet mode, suppression rules). | Rust |
| **Popup UI** | Transient native notification with detail expansion. | WinUI 3 / AppKit |
| **Tray / Menubar** | Status, pause, recent history, settings entry. | WinUI 3 / AppKit |
| **Settings** | Configuration editor; permission onboarding. | WinUI 3 / AppKit |
| **Store** | Encrypted SQLite: cache, audit, config, queue. | Rust |
| **Analysis Endpoint** | Stateless verdict service. | Python / FastAPI |

### 3.2 Primary Data Flow

```
[1] OBSERVE      Channel detects URL-bearing data
                     │  raw + provenance (source, app, pid, window, timestamp)
                     ▼
[2] EXTRACT      Scan for RFC 3986 URLs; reject non-http(s); unescape; punycode-normalize
                     │
                     ▼
[3] REDACT       Strip known sensitive params & tracking params; compute audit hash
                     │
                     ▼
[4] DEDUP        Content-hash within sliding window (default 30 s) → drop if seen
                     │
                     ▼
[5] PRE-FILTER   Cache hit? → skip to [8]
                 Allowlisted host? → emit benign locally, skip to [8]
                 Otherwise → continue
                     │
                     ▼
[6] SUBMIT       POST /v1/analyze  (idempotency-key = content hash)
                     │  on failure → durable queue, exponential backoff
                     ▼
[7] VALIDATE     Signature check, schema validation, TTL extraction → write to cache + audit
                     │
                     ▼
[8] ROUTE        risk_score ≥ popup_threshold OR verdict ∈ alerting set?
                 ├─ yes → [9]
                 └─ no  → audit-only, no UI
                     ▼
[9] PRESENT      Render popup; auto-dismiss; user may expand, copy, or dismiss
```

**Latency budget** is allocated across these stages in
[§7.1](#71-performance) and is a **Must** requirement, not an aspiration.

### 3.3 Deployment Topology

Single machine, three co-located processes:

1. **`warden-agent`** — Rust background process. Owns capture, normalization, queue, store.
2. **`warden-ui`** — UI process. Separate so that a UI crash cannot stop capture, and so the UI can
   be sandboxed/restricted independently. Communicates with the agent over a local, authenticated
   IPC channel (named pipe on Windows; XPC or a Unix domain socket with peer-credential check on
   macOS).
3. **Browser extension + native messaging host** — the extension is a thin observer; the native
   host (`warden-nmh`) is a short-lived Rust binary spawned by the browser.

### 3.4 Technology Stack Rationale

| Choice | Rationale | Rejected alternative |
|---|---|---|
| **Rust** for the agent | Memory safety in a process that parses untrusted input continuously; single codebase for both OSes; predictable latency; no runtime dependency to ship. | C# would ease WinUI integration but adds a runtime and splits the codebase for macOS. |
| **Python/FastAPI** for the endpoint | Detection logic and ML models live here and will churn far faster than the agent; Python's ecosystem for URL/ML analysis is unrivaled. | Rust endpoint: better latency, far slower iteration on heuristics. |
| **SQLite (SQLCipher)** for local store | Zero-admin embedded DB; established at-rest encryption. | Flat files: no query capability for the audit trail. |
| **Native UI** | A 2-second popup interaction does not justify a ~120 MB Electron footprint resident in memory all day. | Electron: faster UI dev, unacceptable idle cost for a background agent. |
| **HTTP/JSON** over the endpoint | Debuggable, universally tooled, trivially versioned. | gRPC/protobuf: better efficiency, worse debuggability, no benefit at the expected volume (≤ ~200 submissions/day). |

### 3.5 Concurrency Model

The agent **MUST** keep the capture hot path free of blocking I/O.

| Concern | Mechanism |
|---|---|
| Capture event ingestion | Bounded MPSC channel, capacity 4096. |
| Backpressure | If the channel is full, drop **oldest** events and increment a `dropped_events` counter surfaced in diagnostics ([FR-EH-08](#412-fr-eh--error-handling--resilience)). |
| Network I/O | Dedicated Tokio runtime, 2 worker threads. |
| Store writes | Batched, single writer thread, WAL mode. |
| UI updates | Async; the UI never blocks the agent. |

---

## 4. Functional Requirements

### 4.1 FR-CB — Clipboard Capture

The clipboard channel is the **primary and highest-value** capture vector: it is the lowest-cost to
implement, requires no network interception, and covers the dominant real-world flow of "copy a link
from somewhere, paste it into somewhere else".

| ID | Requirement | Priority | Verify |
|---|---|---|---|
| FR-CB-01 | The agent **MUST** detect pasteboard content changes on Windows via `AddClipboardFormatListener` and `WM_CLIPBOARDUPDATE`. | Must | T |
| FR-CB-02 | The agent **MUST** detect pasteboard content changes on macOS by polling `NSPasteboard.general.changeCount` at an interval of ≤ 500 ms, since no change notification API exists. | Must | T |
| FR-CB-03 | On macOS, the agent **MUST** call `NSPasteboard`'s `detect`-family methods to determine whether the pasteboard *contains* URL-typed content (`public.url`, or text matching a URL pattern) **before** performing a full read, so that non-URL clipboard changes never trigger a full pasteboard access. | Must | D |
| FR-CB-04 | On macOS, the agent **MUST** read `NSPasteboard.accessBehavior` at startup and when it changes. If the value indicates that programmatic access prompts or is denied, the agent **MUST** present an onboarding state explaining the requirement and offering a control that opens the relevant System Settings pane (`x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_Pasteboard`). The agent **MUST NOT** silently degrade. | Must | D |
| FR-CB-05 | The agent **MUST** read only the formats it needs (`CF_UNICODETEXT` / `NSPasteboardTypeString`, `CF_HTML` / `public.html`, and URL types). It **MUST NOT** enumerate or read image, file-list, or arbitrary custom formats. | Must | I |
| FR-CB-06 | Where the pasteboard advertises a "concealed", "transient", or password-manager origin type (e.g. `org.nspasteboard.ConcealedType`, `ExcludeClipboardContentFromMonitorProcessing`), the agent **MUST NOT** read or transmit the content, and **MUST** record a suppressed-event audit entry. | Must | T |
| FR-CB-07 | The agent **MUST** attribute a paste event to a destination application on a best-effort basis, using foreground-window identity correlated with the clipboard change within a configurable window (default 1500 ms) **plus** evidence of a paste keystroke or menu invocation where obtainable. | Should | T |
| FR-CB-08 | The agent **MUST** record, for every capture event, a `attribution_confidence` value in `{high, medium, low}`. A copy event with no observed paste **MUST** be reported at `low` attribution. | Must | T |
| FR-CB-09 | The agent **MUST NOT** report a destination application as fact when `attribution_confidence` is `low`; the UI **MUST** phrase such findings as "copied from / observed in". | Must | D |
| FR-CB-10 | The agent **MUST** ignore clipboard content exceeding a configurable maximum size (default 1 MiB) after a cheap length check, to bound parsing cost. | Should | T |
| FR-CB-11 | On Windows, clipboard reads **MUST** be performed on a thread with a message pump (STA-equivalent), and **MUST** retry on `CLIPBRD_E_CANT_OPEN` with bounded exponential backoff. | Must | T |
| FR-CB-12 | The agent **MUST** support a user-configurable clipboard exclusion list keyed by source application, so that a chosen password manager or terminal is never observed. | Should | T |

> **Constraint note.** Windows provides no global *paste* event. `WM_CLIPBOARDUPDATE` fires on
> **copy/cut**, not paste. FR-CB-07/08/09 exist because destination attribution is inherently
> probabilistic; the specification chooses to expose that uncertainty rather than fabricate
> precision. macOS is subject to the same limitation.

### 4.2 FR-BX — Browser Capture

| ID | Requirement | Priority | Verify |
|---|---|---|---|
| FR-BX-01 | The agent **MUST** ship a Manifest V3 extension for Chromium-based browsers that registers a **non-blocking** `chrome.webRequest.onBeforeRequest` listener with `"requestBody"` in `extraInfoSpec` to observe outbound requests and their bodies. | Must | T |
| FR-BX-02 | The extension **MUST NOT** request the `"webRequestBlocking"` permission, which is unavailable to non-policy-installed MV3 extensions. | Must | I |
| FR-BX-03 | The extension **MUST** additionally inject a content script at `document_start` in the MAIN world to wrap `window.fetch`, `XMLHttpRequest.prototype.send`, and `navigator.sendBeacon`, so that URLs placed in request bodies by web applications are observable. | Must | T |
| FR-BX-04 | The extension **MUST** observe `form` submissions (`submit` event, capture phase) and extract URL-bearing field values before submission. | Must | T |
| FR-BX-05 | The extension **MUST** observe navigations (`main_frame`) to detect a URL being acted upon, and **MUST NOT** treat the resulting page's own subresource requests as outbound links. | Must | T |
| FR-BX-06 | The extension **MUST** sample and limit intercepted request bodies such that it does not impose measurable page-load latency; it **MUST** operate within a per-request CPU budget of 1 ms and **MUST** abort scanning bodies larger than 256 KiB. | Must | T |
| FR-BX-07 | The extension **MUST NOT** transmit data to any host other than the local native-messaging host. All network egress occurs in the agent. | Must | I |
| FR-BX-08 | The extension **MUST** expose a per-site "don't observe this site" control, persisted locally. | Should | D |
| FR-BX-09 | The extension **MUST** declare the minimum host permissions necessary and **SHOULD** use `optional_host_permissions` with a justified onboarding request rather than `<all_urls>` at install time. | Should | I |
| FR-BX-10 | The agent **SHOULD** provide a Firefox (MV3-compatible) build, and **MAY** provide a Safari App Extension. | Should / Could | I |
| FR-BX-11 | The extension and native host **MUST** mutually authenticate using the native-messaging channel's origin binding plus an agent-issued per-install token, so that another local process cannot impersonate the extension. | Must | T |
| FR-BX-12 | The extension **MUST NOT** observe or transmit browsing activity on hosts matching the user's exclusion list, nor in incognito/private windows unless the user explicitly enables it. | Must | T |

> **Constraint note.** MV3 removed `webRequestBlocking` for ordinary extensions but left the
> **observational** `webRequest` API available, including `requestBody` [R5][R6]. Two documented
> limitations are inherited and accepted: requests served from the in-memory cache are **invisible**
> to `webRequest`, and the API does **not** expose individual WebSocket messages after the handshake
> [R5]. FR-BX-03 exists specifically to recover visibility into the fetch/XHR paths that
> `webRequest` may miss.

### 4.3 FR-NW — Network Metadata Capture

This channel is specified for completeness and scheduled last ([M3](#11-phased-delivery-roadmap))
because its cost/benefit ratio is the worst of the four.

| ID | Requirement | Priority | Verify |
|---|---|---|---|
| FR-NW-01 | The agent **MUST** default to **metadata-only** network observation: destination hostname (from DNS and/or TLS SNI), destination IP, port, and process identity. | Must | D |
| FR-NW-02 | The agent **MUST NOT** perform TLS interception unless the user has explicitly enabled it in settings, **and** has completed a dedicated warning flow that states plainly that the agent will be able to read all HTTPS traffic on the machine. | Must | D |
| FR-NW-03 | When TLS interception is enabled, the agent **MUST** generate a unique local root CA, store its private key in the OS keystore, scope issuance to a leaf per destination, and provide a one-click full removal of the CA and all issued leaves. | Must | T |
| FR-NW-04 | The agent **MUST** display a persistent, non-dismissible indicator in the tray/menubar for the entire duration that TLS interception is active. | Must | D |
| FR-NW-05 | The agent **MUST** document and surface the known limitation that certificate-pinned applications and browsers using a private trust store will bypass interception. | Must | I |
| FR-NW-06 | The agent **MUST** observe on Windows using ETW providers (DNS Client, TCPIP) and/or the Windows Filtering Platform in a **non-blocking, callout-free** configuration. | Should | T |
| FR-NW-07 | The agent **MUST** observe on macOS using the Network Extension framework **or** a `pcap`-based metadata reader, and **MUST** require the enabling user action mandated by the platform for that mechanism. | Should | T |
| FR-NW-08 | The network channel **MUST** be independently disableable without affecting the other channels. | Must | T |
| FR-NW-09 | The agent **MUST** correlate a network flow to a process (PID → image path → signing identity) and **MUST** suppress flows belonging to the agent itself and to the analysis endpoint. | Must | T |
| FR-NW-10 | Network observation **MUST NOT** degrade throughput measurably; the agent **MUST** be measured at ≤ 1% CPU on a 1 Gbps saturated link. | Must | T |

> **Constraint note.** Without decryption, only the **hostname** is recoverable — never the path,
> query string, or the URL embedded in a POST body. That is a fundamental property of TLS, not an
> implementation gap. This is why FR-NW-01 defaults to metadata-only and why the clipboard and
> browser channels carry the primary requirement for actual *URL link* visibility.

### 4.4 FR-NA — Native Application Capture

| ID | Requirement | Priority | Verify |
|---|---|---|---|
| FR-NA-01 | The agent **MUST** implement an Outlook observer using the Outlook Object Model (`Application.ItemSend`) to intercept outbound mail before transmission and extract URLs from the HTML and plain-text bodies. | Should | T |
| FR-NA-02 | For applications without a supported automation interface, the agent **SHOULD** observe composed message text via UI Automation (Windows) or the Accessibility API (macOS), reading only the focused editable element's value. | Could | T |
| FR-NA-03 | The agent **MUST** restrict native-app observation to an explicit, user-visible allowlist of applications. It **MUST NOT** enumerate or observe arbitrary windows by default. | Must | D |
| FR-NA-04 | The agent **MUST** document that Slack, Teams, WhatsApp Desktop, Discord, and Signal expose no supported public API for reading outbound messages, so coverage for those applications is inherently best-effort via FR-NA-02 and the clipboard channel. | Must | I |
| FR-NA-05 | The agent **MUST NOT** capture keystrokes. Any input observation **MUST** be limited to discrete, semantically meaningful UI Automation events on an allowlisted element, and this limitation **MUST** be stated in the privacy disclosure. | Must | I |
| FR-NA-06 | Native-app observation **MUST** be off by default and **MUST** be enabled per-application through an explicit user action. | Must | D |

> **Constraint note.** FR-NA-04 is deliberately blunt. Any specification promising reliable
> observation of outbound Teams/Slack/WhatsApp messages is promising something the platforms do not
> permit. The clipboard channel is the honest mechanism for those applications; FR-NA-02 is a
> supplement, not a guarantee.

### 4.5 FR-NM — Normalization & Extraction

| ID | Requirement | Priority | Verify |
|---|---|---|---|
| FR-NM-01 | The agent **MUST** extract candidate URLs from free text using a scanner conformant to RFC 3986 [R4], tolerating URLs without a scheme when the host is unambiguous (e.g. `example.com/path`). | Must | T |
| FR-NM-02 | The agent **MUST** discard candidates whose effective scheme is not `http` or `https`. Non-web schemes (`javascript:`, `data:`, `file:`, `mailto:`, `smb:`, custom app schemes) **MUST NOT** be transmitted. | Must | T |
| FR-NM-03 | The agent **MUST** percent-decode and then re-encode the URL, and **MUST** reject or truncate candidates exceeding a configured maximum length (default 8192 bytes) or containing control characters / `NUL`. | Must | T |
| FR-NM-04 | The agent **MUST** convert IDN hosts to ASCII (Punycode) for transmission while preserving the Unicode form for display, and **MUST** flag any mixed-script host to the endpoint. | Must | T |
| FR-NM-05 | The agent **MUST** remove a configurable set of tracking parameters (default: `utm_*`, `fbclid`, `gclid`, `mc_eid`, `igshid`) before transmission. | Should | T |
| FR-NM-06 | The agent **MUST** resolve redirectors where the target is statically recoverable from a query parameter (e.g. `?url=`, `?u=`, `?q=`, `?redirect=`) and **MUST** submit the innermost target as the primary URL, retaining the outer URL as context. | Should | T |
| FR-NM-07 | The agent **MUST** extract all distinct URLs from a single capture event and submit each as an independent observation sharing a common `event_id`. | Must | T |
| FR-NM-08 | The agent **MUST** deduplicate extracted URLs within a single capture event. | Must | T |
| FR-NM-09 | The normalizer **MUST** be a pure function of its input and configuration, and **MUST** have a property-based test suite asserting idempotence. | Should | T |

### 4.6 FR-DC — Deduplication & Cache

| ID | Requirement | Priority | Verify |
|---|---|---|---|
| FR-DC-01 | The agent **MUST** compute a stable content key for each observation as `SHA-256(canonical_url)` after redaction. | Must | T |
| FR-DC-02 | The agent **MUST** suppress duplicate observations within a sliding window (default 30 s, configurable 0–600 s) without a network round trip. | Must | T |
| FR-DC-03 | The agent **MUST** serve a cached verdict without contacting the endpoint when the cache entry is unexpired. | Must | T |
| FR-DC-04 | The cache **MUST** honor the endpoint-supplied `ttl_seconds`; entries with `verdict = unknown` **MUST** carry a TTL of ≤ 300 s. | Must | T |
| FR-DC-05 | The cache **MUST** be bounded (default 50 000 entries / 500 MB) and **MUST** evict by LRU. | Must | T |
| FR-DC-06 | A negative verdict (`benign`) **MUST** be cached for no longer than the endpoint-supplied TTL, and never longer than 7 days. | Should | T |
| FR-DC-07 | The user **MUST** be able to force re-analysis of a URL, bypassing the cache. | Should | D |
| FR-DC-08 | Cache keys for allowlisted hosts **MUST NOT** be transmitted, and locally-produced `benign` verdicts **MUST** be tagged with an `engine = "local-allowlist"` provenance marker. | Must | T |

### 4.7 FR-AN — Analysis Orchestration

| ID | Requirement | Priority | Verify |
|---|---|---|---|
| FR-AN-01 | The agent **MUST** submit observations to the Analysis Endpoint using the contract defined in [§5.4](#54-communication-interfaces--analysis-endpoint-api). | Must | T |
| FR-AN-02 | The agent **MUST** attach an `Idempotency-Key` header equal to the observation's content key, so that retries cannot produce duplicate analysis. | Must | T |
| FR-AN-03 | The agent **MUST** transmit only the fields defined in [§5.4.2](#542-request-body--post-v1analyze); free text surrounding the URL **MUST NOT** be transmitted by default. | Must | T |
| FR-AN-04 | The agent **MUST** apply a hard per-request timeout (default 8 s) and **MUST** abandon and requeue on expiry. | Must | T |
| FR-AN-05 | The agent **MUST** retry on transport failure and on `429`/`5xx` with exponential backoff and full jitter, capped at 10 attempts, honoring `Retry-After` when present. | Must | T |
| FR-AN-06 | The agent **MUST** batch submissions when more than 5 observations are queued (max 50 per batch), using the batch operation in [§5.4.3](#543-batch-operation--post-v1analyzebatch). | Should | T |
| FR-AN-07 | The agent **MUST** enforce a local egress rate limit (default 10 requests/minute, configurable) to prevent a capture loop from becoming a denial-of-service against the endpoint. | Must | T |
| FR-AN-08 | The agent **MUST** tripp a circuit breaker after 5 consecutive failures, halting submissions for 60 s and surfacing a "analysis unavailable" state in the tray/menubar. | Must | D |
| FR-AN-09 | The agent **MUST** validate every response against the schema and **MUST** reject any response failing signature verification ([NFR-S-04](#72-security)). Rejected responses **MUST NOT** be shown to the user. | Must | T |
| FR-AN-10 | The agent **MUST** treat an unrecognized `verdict` enum value as `unknown` and **MUST** forward the raw value verbatim into the audit record. | Must | T |
| FR-AN-11 | The agent **MUST NOT** follow, fetch, resolve, or render any URL it observes. It transmits the string only. | Must | I |
| FR-AN-12 | The agent **SHOULD** submit observations only when the machine is on an unmetered connection, if the user has marked the current connection as metered. | Could | D |

### 4.8 FR-UI — Presentation & Popup

| ID | Requirement | Priority | Verify |
|---|---|---|---|
| FR-UI-01 | On receiving a verdict that meets the alerting policy, the agent **MUST** display a popup within **250 ms** of verdict receipt. | Must | T |
| FR-UI-02 | The popup **MUST NOT** steal keyboard focus by default, and **MUST NOT** interrupt the user's current typing or clipboard operation. | Must | D |
| FR-UI-03 | The popup **MUST** display: the verdict in plain language, the destination host, a one-line summary of the finding, and the agent's confidence indicator. | Must | D |
| FR-UI-04 | The popup **MUST** auto-dismiss after a configurable duration (default 8 s for `benign`, 20 s for alerting verdicts), and **MUST** pause auto-dismiss while the pointer is over it or it has keyboard focus. | Must | T |
| FR-UI-05 | The popup **MUST** present plain-language verdict text as its primary content. A raw numeric risk score **MUST NOT** be the primary signal, though it **MAY** appear in the expanded detail view. | Must | D |
| FR-UI-06 | The popup **MUST** offer: **Dismiss**, **Details** (expands to full evidence), and **Open in browser** — the last **MUST** require an explicit user click and **MUST** be visually secondary. | Must | D |
| FR-UI-07 | The popup **MUST NOT** auto-open any URL under any circumstance. | Must | T |
| FR-UI-08 | The popup **MUST** be dismissible via `Escape` and via a click on its close affordance. | Should | D |
| FR-UI-09 | Benign verdicts **MUST NOT** produce a popup when **quiet mode** is enabled (default: enabled). In that mode benign verdicts are recorded in the tray/menubar history only. | Must | D |
| FR-UI-10 | The agent **MUST** coalesce popups: no more than 3 popups **MUST** be visible concurrently, and additional verdicts within a 5 s window **MUST** be collapsed into a single summary popup ("4 more links analyzed"). | Must | T |
| FR-UI-11 | The tray/menubar surface **MUST** show current state (Active / Paused / Degraded / TLS-interception-active) and provide **Pause for 15 min**, **Pause until resumed**, **Recent activity**, and **Settings**. | Must | D |
| FR-UI-12 | The popup and all UI **MUST** meet WCAG 2.1 AA contrast requirements, **MUST** be fully operable by keyboard, and **MUST** expose accessible names and roles to screen readers. | Must | T |
| FR-UI-13 | All UI strings **MUST** be externalized for localization. | Should | I |
| FR-UI-14 | The popup **MUST** render correctly on multi-monitor configurations, respecting the display containing the focused window, and **MUST** respect OS "do not disturb" / focus-assist settings. | Must | D |

### 4.9 FR-CF — Configuration & Policy

| ID | Requirement | Priority | Verify |
|---|---|---|---|
| FR-CF-01 | The agent **MUST** be fully functional with no user configuration after install, using documented defaults. | Must | D |
| FR-CF-02 | The user **MUST** be able to enable or disable each capture channel independently. | Must | D |
| FR-CF-03 | The user **MUST** be able to set the popup threshold as an ordered choice (`all`, `suspicious and above`, `malicious only`, `none`) — **not** as a raw numeric score. | Must | D |
| FR-CF-04 | The user **MUST** be able to maintain an allowlist and a denylist of hosts, editable in the UI, with import/export. | Must | D |
| FR-CF-05 | The user **MUST** be able to configure redaction behavior, retention period, and store size cap. | Must | D |
| FR-CF-06 | **Kill switch.** The tray/menubar **MUST** provide a single action that immediately halts all capture and all egress, with no residual background activity. The action **MUST** take effect within 1 s. | Must | T |
| FR-CF-07 | The user **MUST** be able to view, at any time: which channels are active, the timestamp of the last submitted observation, and the count of observations in the current session. | Must | D |
| FR-CF-08 | The user **MUST** be able to export the complete local audit trail as JSON Lines and CSV. | Should | D |
| FR-CF-09 | The user **MUST** be able to purge all local data in one action, with confirmation. | Must | D |
| FR-CF-10 | Configuration **MUST** be stored in a documented, versioned, human-readable format (TOML) and **MUST** be forward/backward tolerant of unknown keys. | Should | I |
| FR-CF-11 | The agent **MUST** ship a **dry-run mode** in which capture and logging are fully exercised but no network egress occurs. | Should | T |

### 4.10 FR-ST — Storage, Audit & Export

| ID | Requirement | Priority | Verify |
|---|---|---|---|
| FR-ST-01 | The agent **MUST** persist an audit record for every capture event, including suppressed and deduplicated events. | Must | T |
| FR-ST-02 | Each audit record **MUST** contain the fields in [§6.1](#61-data-entities). | Must | I |
| FR-ST-03 | The store **MUST** be encrypted at rest using a key held in DPAPI (Windows) or the Keychain (macOS). | Must | T |
| FR-ST-04 | Audit records **MUST** be tamper-evident: each record **MUST** carry a hash chained to its predecessor, and the agent **MUST** verify chain integrity on startup and report any break. | Should | T |
| FR-ST-05 | The agent **MUST** enforce the configured retention period by automatic purge, and **MUST** purge on uninstall. | Must | T |
| FR-ST-06 | The audit record **MUST** store the redacted URL and its hash. It **MUST NOT** store the pre-redaction URL unless the user has explicitly opted in to "store full URLs locally". | Must | T |
| FR-ST-07 | The store **MUST** survive an unclean shutdown without corruption, using WAL journaling. | Must | T |

### 4.11 FR-LC — Lifecycle

| ID | Requirement | Priority | Verify |
|---|---|---|---|
| FR-LC-01 | The agent **MUST** install per-user without administrative elevation on both platforms. | Must | D |
| FR-LC-02 | The agent **MUST** offer launch-at-login, enabled by default, and configurable in the UI. | Must | D |
| FR-LC-03 | All binaries **MUST** be code-signed (Authenticode / Developer ID) and notarized where applicable. | Must | I |
| FR-LC-04 | The agent **MUST** support self-update over HTTPS with signature verification of the update payload before execution. | Must | T |
| FR-LC-05 | The agent **MUST** record and expose its own version, endpoint contract version, and extension version in diagnostics. | Must | D |
| FR-LC-06 | Uninstall **MUST** remove all binaries, autostart entries, browser extensions, installed CAs (if any), and local data. | Must | T |

### 4.12 FR-EH — Error Handling & Resilience

| ID | Requirement | Priority | Verify |
|---|---|---|---|
| FR-EH-01 | The agent **MUST** continue capturing while the endpoint is unreachable, queueing observations durably. | Must | T |
| FR-EH-02 | The durable queue **MUST** be bounded (default 10 000 entries) and **MUST** drop oldest-first on overflow, incrementing a counter. | Must | T |
| FR-EH-03 | When the endpoint is unavailable for more than 60 s, the tray/menubar **MUST** display a **Degraded** state distinguishable from **Active**. | Must | D |
| FR-EH-04 | On queue drain after connectivity returns, the agent **MUST** process newest-first and **MUST** drop observations older than a configurable staleness horizon (default 24 h) rather than presenting stale verdicts. | Must | T |
| FR-EH-05 | A panic or unhandled error in any capture channel **MUST NOT** terminate the agent process; it **MUST** restart that channel with a bounded restart budget (5 attempts / 10 min) and then disable it with a visible state. | Must | T |
| FR-EH-06 | A malformed or hostile endpoint response **MUST NOT** crash the agent and **MUST NOT** be surfaced as a verdict. | Must | T |
| FR-EH-07 | The agent **MUST** handle system suspend/resume without losing queued observations or double-submitting. | Must | T |
| FR-EH-08 | The agent **MUST** maintain and expose counters for: captured, suppressed, deduplicated, submitted, failed, dropped, and cache hits. | Should | D |
| FR-EH-09 | If the local store becomes unwritable, the agent **MUST** continue operating in memory-only mode and **MUST** warn the user. | Should | T |

---

## 5. External Interface Requirements

### 5.1 User Interfaces

#### 5.1.1 Verdict Popup

```
┌──────────────────────────────────────────────────────────────┐
│  ⚠  Suspicious link detected                            [×]  │
│                                                              │
│  bit.ly/3xK9pQr  →  secure-login-verify[.]top               │
│                                                              │
│  This link was sent in Slack. It redirects through a link    │
│  shortener to a domain registered 2 days ago that imitates   │
│  a Microsoft sign-in page.                                   │
│                                                              │
│  Confidence: High                                            │
│                                                              │
│  [ Details ]                    [ Dismiss ]   [ Open anyway ]│
└──────────────────────────────────────────────────────────────┘
```

| Element | Requirement |
|---|---|
| Title | Verdict in plain language; icon and color mapped to verdict severity (never color alone — an icon and text label are also required, per [FR-UI-12](#48-fr-ui--presentation--popup)) |
| URL line | Display form (decoded, Unicode) with the destination host emphasized; the source and destination shown when a redirect was resolved |
| Explanation | Plain-language text from the endpoint's `explanation` field, truncated at 300 characters with expansion |
| Confidence | Human-readable mapping of the endpoint's `confidence` value |
| Actions | `Details`, `Dismiss`, `Open anyway` (secondary styling; requires explicit click) |
| Sizing | 360–420 px wide; height driven by content; never full-screen or modal |

#### 5.1.2 Detail View

Displays: full evidence array (redirect chain, domain age, certificate details, blocklist matches),
analyzer/engine versions, analysis timestamp, and the observation provenance (source channel,
attribution confidence, source application). Includes `Copy as text` and `Re-analyze`.

#### 5.1.3 Tray / Menubar

Status icon with four states (`Active`, `Paused`, `Degraded`, `TLS interception active`), plus menu
items: Pause 15 min, Pause until resumed, Recent activity, Settings, Diagnostics, Quit. The menu
**MUST** show the count of observations in the session ([FR-CF-07](#49-fr-cf--configuration--policy)).

#### 5.1.4 Onboarding

A one-time flow that (a) explains what WARDEN observes and what leaves the machine, (b) requests OS
permissions with justification, and (c) offers the browser extension install. It **MUST** be
skippable and **MUST** be re-openable from Settings.

#### 5.1.5 Settings

Tabbed: Channels, Presentation, Privacy & Redaction, Allow/Deny lists, Storage & Retention,
Diagnostics, About. Every control **MUST** state its default and **MUST** be keyboard reachable.

### 5.2 Hardware Interfaces

None. WARDEN requires no dedicated hardware and no elevated device access. macOS Accessibility and
Network Extension entitlements are software interfaces, covered below.

### 5.3 Software Interfaces

| ID | Interface | Platform | Usage |
|---|---|---|---|
| SI-01 | `AddClipboardFormatListener`, `WM_CLIPBOARDUPDATE`, `CF_UNICODETEXT`, `CF_HTML` | Windows | Clipboard change detection and content read |
| SI-02 | `NSPasteboard` (`changeCount`, `detect` methods, `accessBehavior`) | macOS | Clipboard change detection; URL-type pre-check; permission state |
| SI-03 | UI Automation (`UIAutomationCore`) | Windows | Native-app composed-text observation (allowlisted only) |
| SI-04 | Accessibility API (`AXUIElement`) | macOS | Native-app composed-text observation (allowlisted only) |
| SI-05 | Outlook Object Model (`Application.ItemSend`) | Windows | Outbound mail interception |
| SI-06 | ETW (`Microsoft-Windows-DNS-Client`, `Microsoft-Windows-TCPIP`) | Windows | DNS/flow metadata |
| SI-07 | Windows Filtering Platform (non-callout) | Windows | Flow metadata, optional |
| SI-08 | Network Extension framework / `pcap` | macOS | Flow and SNI metadata |
| SI-09 | DPAPI / Keychain | Both | Secret and store-key protection |
| SI-10 | Native messaging (Chromium), `runtime.connectNative` | Both | Browser extension ↔ agent bridge |
| SI-11 | `UNUserNotificationCenter` / Windows toast APIs | macOS / Windows | Popup presentation primitives |
| SI-12 | Named pipe (Windows) / XPC or UDS with peer credential check (macOS) | Both | Agent ↔ UI IPC |

### 5.4 Communication Interfaces — Analysis Endpoint API

This section is the **frozen contract** for the specialized analysis endpoint.

#### 5.4.1 Transport & Conventions

| Aspect | Specification |
|---|---|
| Protocol | HTTPS, TLS 1.2 minimum (1.3 preferred) |
| Base URL | `https://<configured-host>/v1` |
| Content type | `application/json; charset=utf-8` |
| Auth | `Authorization: Bearer <device-token>` |
| Versioning | Path-versioned (`/v1`); additive changes only within a major version |
| Certificate | Pinned by SPKI hash of the leaf or intermediate public key |
| Compression | `gzip` request bodies over 1 KiB |
| Clock | All timestamps RFC 3339 UTC with millisecond precision |
| Correlation | Agent sends `X-Warden-Request-Id`; endpoint echoes it in the response |

#### 5.4.2 Request Body — `POST /v1/analyze`

| Field | Type | Req. | Description |
|---|---|---|---|
| `event_id` | string (UUIDv7) | ✔ | Groups URLs extracted from one capture event |
| `observation_id` | string (UUIDv7) | ✔ | Identifies this single URL observation |
| `url` | string | ✔ | The redacted, canonical URL to analyze |
| `url_display` | string | | Decoded/Unicode form for display |
| `observed_at` | string (RFC 3339) | ✔ | When the agent observed it |
| `source` | enum | ✔ | `clipboard` \| `browser` \| `network` \| `native` |
| `attribution` | enum | ✔ | `high` \| `medium` \| `low` ([FR-CB-08](#41-fr-cb--clipboard-capture)) |
| `context.source_app` | string | | e.g. `Slack`, `Microsoft Outlook` |
| `context.source_app_id` | string | | Bundle ID / executable name |
| `context.window_title` | string | | Truncated to 200 chars; omitted if sensitive-app list matches |
| `context.browser` | string | | e.g. `Chrome 121.0.6167.85` |
| `context.page_origin` | string | | Origin of the page where the link was observed |
| `context.outer_url` | string | | The wrapper URL, when a redirector was unwrapped ([FR-NM-06](#45-fr-nm--normalization--extraction)) |
| `flags` | string[] | | `mixed_script_host`, `punycode_host`, `scheme_omitted`, `truncated` |
| `redaction.applied` | bool | ✔ | Whether secret parameters were stripped |
| `redaction.stripped_params` | string[] | | Names only — **never** values |
| `client.version` | string | ✔ | Agent semantic version |
| `client.contract_version` | string | ✔ | Agent's expected contract version |
| `client.os` | string | ✔ | e.g. `windows/10.0.22631`, `macos/14.4` |
| `client.device_id` | string | ✔ | Stable pseudonymous install identifier (random UUID, not hardware-derived) |

**Absent by design:** surrounding free text, page content, screenshots, keystrokes, full clipboard
contents, user identity, hardware identifiers.

**Example request**

```json
{
  "event_id": "0191f2c3-4d5e-7a80-9b1c-2d3e4f5a6b7c",
  "observation_id": "0191f2c3-4d5f-7b91-ac2d-3e4f5a6b7c8d",
  "url": "https://secure-login-verify.top/auth?ref=a1b2c3",
  "url_display": "https://secure-login-verify.top/auth?ref=a1b2c3",
  "observed_at": "2026-04-10T14:22:07.412Z",
  "source": "clipboard",
  "attribution": "medium",
  "context": {
    "source_app": "Slack",
    "source_app_id": "com.tinyspeck.slackmacgap",
    "window_title": "#engineering — Acme Corp",
    "outer_url": "https://bit.ly/3xK9pQr"
  },
  "flags": ["scheme_omitted"],
  "redaction": { "applied": true, "stripped_params": ["utm_source", "fbclid"] },
  "client": {
    "version": "1.0.0",
    "contract_version": "1.0",
    "os": "macos/14.4",
    "device_id": "b1f0c9d2-7e34-4a51-9c88-0a1b2c3d4e5f"
  }
}
```

#### 5.4.3 Batch Operation — `POST /v1/analyze:batch`

Accepts `{ "observations": [ <request body>, ... ] }` with 1–50 entries. Returns an array of
response objects in the **same order**, each carrying its `observation_id`. A failure to analyze one
entry **MUST NOT** fail the batch; that entry returns `verdict: "unknown"` with an `error` field.

#### 5.4.4 Response Body

| Field | Type | Req. | Description |
|---|---|---|---|
| `observation_id` | string | ✔ | Echo of the request field |
| `verdict_id` | string | ✔ | Endpoint-side identifier for this verdict |
| `verdict` | enum | ✔ | See [Appendix A](#appendix-a--verdict-taxonomy) |
| `risk_score` | integer 0–100 | ✔ | Monotonic severity; **not** shown as primary UI signal |
| `confidence` | number 0.0–1.0 | ✔ | Analyzer's confidence in its own verdict |
| `categories` | string[] | ✔ | e.g. `phishing`, `credential_harvesting`, `shortener` |
| `explanation` | string | ✔ | Plain-language, ≤ 600 chars, user-facing, no jargon |
| `recommended_action` | enum | ✔ | `allow` \| `warn` \| `block` \| `quarantine` |
| `evidence` | object[] | | Structured findings; see below |
| `redirect_chain` | string[] | | Observed redirect chain, when the endpoint followed it |
| `ttl_seconds` | integer | ✔ | Cache lifetime for this verdict |
| `analyzed_at` | string | ✔ | RFC 3339 |
| `engines` | object | ✔ | `{ "reputation": "2.1.4", "heuristics": "1.8.0", "ml": "0.9.2" }` |
| `signature` | string | ✔ | Base64 detached signature over the canonical response body |

**Evidence entry**

| Field | Type | Description |
|---|---|---|
| `kind` | string | `domain_age`, `blocklist_hit`, `certificate`, `redirect`, `content_similarity`, `homoglyph`, `reputation` |
| `summary` | string | One-line human-readable finding |
| `detail` | object | Kind-specific structured payload |
| `severity` | enum | `info` \| `low` \| `medium` \| `high` \| `critical` |

**Example response**

```json
{
  "observation_id": "0191f2c3-4d5f-7b91-ac2d-3e4f5a6b7c8d",
  "verdict_id": "v_01HQ8Z3K9M2P",
  "verdict": "phishing",
  "risk_score": 92,
  "confidence": 0.94,
  "categories": ["phishing", "credential_harvesting", "shortener", "newly_registered_domain"],
  "explanation": "This link redirects through a URL shortener to a domain registered 2 days ago that hosts a page imitating a Microsoft sign-in form. Do not enter your password.",
  "recommended_action": "block",
  "evidence": [
    { "kind": "domain_age", "summary": "Domain registered 2 days ago", "severity": "high",
      "detail": { "domain": "secure-login-verify.top", "age_days": 2, "registrar": "NameSilo" } },
    { "kind": "redirect", "summary": "Shortener redirect to a different registrable domain", "severity": "medium",
      "detail": { "from": "bit.ly", "to": "secure-login-verify.top", "hops": 2 } },
    { "kind": "content_similarity", "summary": "Page template matches a known Microsoft credential-harvesting kit", "severity": "critical",
      "detail": { "kit": "Evilginx-family", "similarity": 0.91 } }
  ],
  "redirect_chain": ["https://bit.ly/3xK9pQr", "https://secure-login-verify.top/auth?ref=a1b2c3"],
  "ttl_seconds": 3600,
  "analyzed_at": "2026-04-10T14:22:08.031Z",
  "engines": { "reputation": "2.1.4", "heuristics": "1.8.0", "ml": "0.9.2" },
  "signature": "MEUCIQDx...=="
}
```

#### 5.4.5 Other Operations

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/v1/health` | Liveness/readiness; returns `{status, contract_version}` |
| `GET` | `/v1/verdicts/{verdict_id}` | Retrieve a prior verdict (detail view refresh) |
| `POST` | `/v1/feedback` | User-reported false positive/negative: `{verdict_id, feedback: "false_positive"\|"false_negative"\|"correct"}` |
| `POST` | `/v1/device/register` | Exchange a provisioning code for a device token |

#### 5.4.6 Error Model

| HTTP | `error.code` | Agent behavior |
|---|---|---|
| 400 | `malformed_url` | Discard observation; audit as invalid. Do not retry. |
| 401 | `invalid_token` | Enter Degraded; prompt re-provisioning. Do not retry. |
| 403 | `device_revoked` | Halt all egress; require re-provisioning. |
| 413 | `payload_too_large` | Discard; log. Do not retry. |
| 422 | `unsupported_scheme` | Discard. Do not retry. |
| 429 | `rate_limited` | Honor `Retry-After`; backoff. |
| 500/502/503/504 | `server_error` | Backoff and retry per [FR-AN-05](#47-fr-an--analysis-orchestration). |
| — | transport failure | Backoff and retry. |

Error body: `{ "error": { "code": "...", "message": "...", "request_id": "..." } }`

#### 5.4.7 Non-Functional Contract

| Attribute | Requirement |
|---|---|
| p50 latency | ≤ 400 ms |
| p95 latency | ≤ 1 500 ms |
| p99 latency | ≤ 3 000 ms |
| Hard timeout | 8 000 ms ([FR-AN-04](#47-fr-an--analysis-orchestration)) |
| Availability | ≥ 99.5% monthly |
| Rate limit (per device) | ≥ 60 req/min, communicated via `X-RateLimit-*` headers |
| Idempotency | Same `Idempotency-Key` within 24 h returns the original verdict |
| Schema stability | Additive fields only within `v1`; unknown fields ignored by the agent |

---

## 6. Data Requirements

### 6.1 Data Entities

**`observation`** (audit; one row per extracted URL per capture event)

| Column | Type | Notes |
|---|---|---|
| `observation_id` | TEXT PK | UUIDv7 |
| `event_id` | TEXT | Groups URLs from one capture event |
| `observed_at` | INTEGER | Unix ms, monotonic-corrected |
| `source` | TEXT | Capture channel |
| `attribution` | TEXT | high/medium/low |
| `source_app_id` | TEXT NULL | |
| `window_title_hash` | BLOB NULL | Hashed, not plaintext, by default |
| `url_redacted` | TEXT NULL | Present only if "store full URLs locally" is on |
| `url_hash` | BLOB | SHA-256 of canonical redacted URL |
| `host` | TEXT | Registrable domain + subdomain |
| `disposition` | TEXT | `submitted` \| `cache_hit` \| `allowlisted` \| `deduplicated` \| `suppressed` \| `invalid` \| `queued` \| `dropped` |
| `prev_hash` | BLOB | Hash chain link ([FR-ST-04](#410-fr-st--storage-audit--export)) |
| `record_hash` | BLOB | Hash over this row + `prev_hash` |

**`verdict`**

| Column | Type | Notes |
|---|---|---|
| `verdict_id` | TEXT PK | Endpoint identifier |
| `url_hash` | BLOB IDX | |
| `verdict` | TEXT | Enum |
| `risk_score` | INTEGER | |
| `confidence` | REAL | |
| `categories` | TEXT | JSON array |
| `explanation` | TEXT | |
| `recommended_action` | TEXT | |
| `evidence` | TEXT | JSON |
| `engine_versions` | TEXT | JSON |
| `analyzed_at` | INTEGER | |
| `expires_at` | INTEGER IDX | `analyzed_at + ttl_seconds` |
| `signature_verified` | INTEGER | 0/1 |
| `raw_response` | BLOB | Retained for audit; encrypted |

**`queue`** — pending submissions with attempt count, next-attempt timestamp, and payload.
**`config`** — key/value, encrypted; version-stamped.
**`allowlist` / `denylist`** — host patterns with origin and created-at.

### 6.2 Data Classification

| Class | Examples | At rest | In transit | Retention default |
|---|---|---|---|---|
| **Secret** | Endpoint token, store key, CA private key | OS keystore only | TLS + pinning | Life of install |
| **Sensitive** | Observed URLs (pre-redaction), window titles | Not persisted by default | Never transmitted | n/a |
| **Personal** | Redacted URLs, source app names, timestamps | Encrypted store | Redacted URL + context only | 30 days |
| **Operational** | Counters, versions, error logs | Plaintext | Never | 7 days |

### 6.3 Retention & Purge

| ID | Requirement | Priority |
|---|---|---|
| DR-01 | Default retention for observation and verdict records **MUST** be 30 days, user-configurable from 1 to 365 days. | Must |
| DR-02 | Retention **MUST** be enforced by a purge task running at startup and every 6 hours. | Must |
| DR-03 | Purge **MUST** be a hard delete, including SQLite page reuse, so that deleted content is not trivially recoverable from the file. The agent **MUST** run `VACUUM` after a purge exceeding 10% of the store. | Should |
| DR-04 | Uninstall **MUST** delete the store, its key, and any backups. | Must |
| DR-05 | The agent **MUST** log the count and time range of records purged, to the audit trail (retaining only the counts). | Should |

### 6.4 Privacy Controls

| ID | Requirement | Priority |
|---|---|---|
| PR-01 | Before transmission, the agent **MUST** strip values of parameters matching a documented sensitive-name list. Initial list: `token`, `access_token`, `id_token`, `refresh_token`, `auth`, `authorization`, `apikey`, `api_key`, `key`, `secret`, `password`, `passwd`, `pwd`, `session`, `sessionid`, `sid`, `sig`, `signature`, `X-Amz-Signature`, `X-Amz-Credential`, `SAMLResponse`, `code`, `otp`, `magic`, `reset`, `invite`, `unsubscribe`, `confirm`. | Must |
| PR-02 | Where a sensitive parameter's **value** is stripped, the parameter **name** **MUST** be retained in `redaction.stripped_params` so the endpoint can reason about the shape of the URL without receiving the secret. | Must |
| PR-03 | The agent **MUST** detect capability-bearing path segments (high-entropy base64url/hex segments ≥ 20 chars) and **SHOULD** replace them with a fixed placeholder while preserving segment count and position. | Should |
| PR-04 | The agent **MUST** offer a **hash-only mode** in which the full URL never leaves the machine; instead the agent transmits only `SHA-256(salt‖url)` and the hostname. In this mode the endpoint returns reputation for the host and a `verdict` limited to host-based findings, and the agent **MUST** communicate that reduced fidelity in the popup. | Should |
| PR-05 | The agent **MUST** ship with a documented default redaction list and **MUST** allow the user to add or remove entries. | Must |
| PR-06 | The user **MUST** be able to inspect, in the UI, the exact payload that would be sent for a given URL, before enabling capture. | Should |
| PR-07 | The agent **MUST NOT** transmit any data when the current foreground application matches the user's exclusion list, and **MUST** record the suppression. | Must |

---

## 7. Non-Functional Requirements

### 7.1 Performance

| ID | Requirement | Target | Verify |
|---|---|---|---|
| NFR-P-01 | Capture-to-queue latency (clipboard change → observation queued) | ≤ 50 ms p95 | T |
| NFR-P-02 | Normalization + redaction latency per URL | ≤ 5 ms p95 | T |
| NFR-P-03 | Cache-hit verdict-to-popup latency | ≤ 100 ms p95 | T |
| NFR-P-04 | Cold-path verdict-to-popup latency (excluding endpoint time) | ≤ 250 ms p95 | T |
| NFR-P-05 | End-to-end, cache miss, endpoint responsive | ≤ 2 000 ms p95 | T |
| NFR-P-06 | Steady-state CPU, all channels active, idle | ≤ 1.0% of one core (30-min average) | T |
| NFR-P-07 | CPU during active browsing | ≤ 3.0% of one core (30-min average) | T |
| NFR-P-08 | Steady-state RSS | ≤ 80 MB | T |
| NFR-P-09 | Cold start to fully operational | ≤ 1 500 ms | T |
| NFR-P-10 | Added latency to a copy operation | ≤ 2 ms | T |
| NFR-P-11 | Battery impact | No statistically significant reduction in battery life over an 8-hour session | T |
| NFR-P-12 | macOS clipboard poll cost | ≤ 0.1% CPU at 500 ms interval | T |

### 7.2 Security

| ID | Requirement | Priority | Verify |
|---|---|---|---|
| NFR-S-01 | All binaries **MUST** be code-signed; updates **MUST** be signature-verified before execution. | Must | T |
| NFR-S-02 | The agent **MUST** verify update payload signatures against an embedded public key, not a fetched one. | Must | T |
| NFR-S-03 | Device tokens **MUST** be stored in DPAPI/Keychain, **MUST** be revocable, and **MUST NOT** appear in logs or crash reports. | Must | T |
| NFR-S-04 | The agent **MUST** pin the endpoint's certificate by SPKI hash and **MUST** cryptographically verify the `signature` field of every verdict response. Unsigned or mis-signed verdicts **MUST** be discarded. | Must | T |
| NFR-S-05 | The IPC channel between agent and UI **MUST** be access-controlled to the current user and **MUST** authenticate the peer (pipe ACL / peer credential check + session token). | Must | T |
| NFR-S-06 | The native-messaging host **MUST** validate the caller's origin and a per-install token ([FR-BX-11](#42-fr-bx--browser-capture)). | Must | T |
| NFR-S-07 | All parsing of untrusted input (URLs, clipboard content, endpoint responses, IPC messages) **MUST** be memory-safe and fuzz-tested. | Must | T |
| NFR-S-08 | The agent **MUST NOT** open an inbound network port. | Must | I |
| NFR-S-09 | Logs **MUST NOT** contain observed URLs, window titles, or tokens at default verbosity. | Must | I |
| NFR-S-10 | The agent **MUST** detect and report modification of its own binaries or autostart configuration. | Should | T |
| NFR-S-11 | The agent **MUST** pass a static analysis and dependency-vulnerability scan with no unresolved High/Critical findings at release. | Must | I |

### 7.3 Privacy & Compliance

| ID | Requirement | Priority |
|---|---|---|
| NFR-PR-01 | The agent **MUST** present a clear, plain-language disclosure during onboarding stating exactly what is observed, what leaves the machine, and where it goes. | Must |
| NFR-PR-02 | The agent **MUST** operate only with a durable, visible indicator that it is running ([FR-UI-11](#48-fr-ui--presentation--popup)) and **MUST NOT** provide any mechanism to hide that indicator ([C-08](#25-design--implementation-constraints)). | Must |
| NFR-PR-03 | The user **MUST** be able to export and delete all personal data at any time. | Must |
| NFR-PR-04 | Because observed URLs may constitute personal data under GDPR/UK GDPR, the endpoint **MUST** document its lawful basis, retention, and sub-processors; the agent **MUST** make that documentation reachable from Settings. | Must |
| NFR-PR-05 | The device identifier **MUST** be a randomly generated per-install UUID, **MUST NOT** be derived from hardware, and **MUST** be resettable. | Must |
| NFR-PR-06 | The agent **MUST NOT** transmit URLs observed while the user has paused capture, nor buffer them for later transmission. | Must |
| NFR-PR-07 | The system **MUST** be deployed only on a machine the user owns or is authorized to monitor, and this authorization **MUST** be stated in the onboarding disclosure. | Must |

### 7.4 Reliability & Availability

| ID | Requirement | Target |
|---|---|---|
| NFR-R-01 | Agent uptime while the user is logged in | ≥ 99.9% |
| NFR-R-02 | Crash-free session rate | ≥ 99.5% |
| NFR-R-03 | Observations lost due to agent failure | 0 (durable queue) |
| NFR-R-04 | Recovery from crash to fully operational | ≤ 3 s |
| NFR-R-05 | Unclean-shutdown store corruption rate | 0 |

### 7.5 Usability & Accessibility

| ID | Requirement |
|---|---|
| NFR-U-01 | A new user **MUST** reach a working default configuration without opening Settings. |
| NFR-U-02 | The onboarding flow **MUST** be completable in ≤ 4 steps and ≤ 90 seconds. |
| NFR-U-03 | Every verdict string **MUST** be comprehensible to a non-expert; a readability target of grade 9 or below applies to agent-authored strings. |
| NFR-U-04 | The UI **MUST** meet WCAG 2.1 AA, **MUST** be fully keyboard-operable, and **MUST** expose correct accessible roles/names. |
| NFR-U-05 | The popup **MUST NOT** be the sole means of accessing a verdict; every verdict **MUST** also be reachable from Recent activity. |
| NFR-U-06 | The agent **MUST** respect OS focus-assist / do-not-disturb settings. |

### 7.6 Maintainability & Observability

| ID | Requirement |
|---|---|
| NFR-M-01 | Capture channels **MUST** implement a common `CaptureChannel` trait so channels are independently testable and addable. |
| NFR-M-02 | The codebase **MUST** maintain ≥ 80% line coverage on the normalizer, redactor, deduplicator, and response validator. |
| NFR-M-03 | All telemetry **MUST** be opt-in, **MUST** exclude URLs and titles, and **MUST** be inspectable via a local diagnostics view before sending. |
| NFR-M-04 | The agent **MUST** produce a local diagnostic bundle on demand, with redaction applied. |
| NFR-M-05 | Endpoint contract changes **MUST** be validated against a consumer-driven contract test suite run in CI. |

### 7.7 Portability

| ID | Requirement |
|---|---|
| NFR-PT-01 | Platform-specific code **MUST** be isolated behind platform modules; ≥ 85% of the agent core **MUST** be platform-independent. |
| NFR-PT-02 | The agent **MUST** build reproducibly for Windows x64/ARM64 and macOS arm64/x86_64 from one source tree. |
| NFR-PT-03 | Adding a third OS **MUST** require no changes to the normalizer, deduplicator, analysis client, or store. |

---

## 8. Threat Model & Adversarial Considerations

### 8.1 Assets

| Asset | Sensitivity |
|---|---|
| Observed URLs | May contain credentials, capability tokens, or personal data |
| Endpoint device token | Grants submission rights |
| Local store key | Protects the audit trail |
| Local root CA private key (only if interception enabled) | Catastrophic if exfiltrated |
| Verdict integrity | A forged `benign` defeats the product's purpose |
| User's trust | The product is only useful if it is not itself a liability |

### 8.2 Adversaries

| ID | Adversary | Capability |
|---|---|---|
| ADV-1 | Network attacker (MITM) | On-path, can modify unencrypted or unpinned traffic |
| ADV-2 | Local unprivileged process | Same-user code execution |
| ADV-3 | Malicious endpoint or compromised service | Controls analysis responses |
| ADV-4 | Malicious URL author | Controls the analyzed string; aims to crash or fool the analyzer |
| ADV-5 | Local privileged attacker | Administrator/root |
| ADV-6 | The user's own future self / a second user of the machine | Reads the audit trail |

### 8.3 STRIDE Analysis

| Threat | Vector | Mitigation |
|---|---|---|
| **Spoofing** — fake agent submits garbage to endpoint | Local process impersonates agent | Device token in OS keystore ([NFR-S-03](#72-security)); per-install token on IPC |
| **Spoofing** — fake endpoint returns `benign` for everything | ADV-1 / ADV-3 | SPKI pinning + response signature verification ([NFR-S-04](#72-security)) |
| **Tampering** — audit trail rewritten to hide an observation | ADV-2 / ADV-5 | Hash-chained records ([FR-ST-04](#410-fr-st--storage-audit--export)) |
| **Tampering** — malicious update installed | ADV-1 / ADV-2 | Embedded-key signature verification ([NFR-S-02](#72-security)) |
| **Repudiation** — user denies a link left the machine | ADV-6 | Audit trail with hash chain and export ([FR-CF-08](#49-fr-cf--configuration--policy)) |
| **Information disclosure** — secrets in URLs sent to endpoint | Design flaw | Redaction ([PR-01](#64-privacy-controls)–[PR-05](#64-privacy-controls)), hash-only mode, payload preview |
| **Information disclosure** — local store read by another user | ADV-6 | Encrypted store, OS-key-protected ([FR-ST-03](#410-fr-st--storage-audit--export)) |
| **Information disclosure** — logs leak URLs | ADV-2 | Log policy ([NFR-S-09](#72-security)) |
| **DoS** — capture loop floods endpoint | Bug | Local rate limit + circuit breaker ([FR-AN-07](#47-fr-an--analysis-orchestration), [FR-AN-08](#47-fr-an--analysis-orchestration)) |
| **DoS** — pathological URL crashes the agent | ADV-4 | Bounded parsing, length caps, fuzzing ([NFR-S-07](#72-security), [FR-NM-03](#45-fr-nm--normalization--extraction)) |
| **Elevation of privilege** — interception CA abused to MITM other apps | ADV-3 / ADV-5 | CA private key in keystore, per-destination leaves, persistent indicator, one-click removal ([FR-NW-03](#43-fr-nw--network-metadata-capture)) |

### 8.4 Specific Abuse Cases

| ID | Abuse case | Required behavior |
|---|---|---|
| AB-01 | A URL contains a `NUL`, ANSI escape sequence, or bidi override to spoof the displayed host in the popup | The agent **MUST** strip control characters and RTL/LTR override characters before display, and **MUST** render the host from its own parsed value, never from raw user text ([FR-NM-03](#45-fr-nm--normalization--extraction), [FR-UI-03](#48-fr-ui--presentation--popup)). |
| AB-02 | A URL is 4 MB of data designed to exhaust memory | Length cap enforced before full parse ([FR-NM-03](#45-fr-nm--normalization--extraction)). |
| AB-03 | An endpoint response contains a `javascript:` URL in `evidence.detail` that the UI might render as a link | The UI **MUST** render all endpoint-supplied strings as inert text, and **MUST NOT** construct links from any endpoint-supplied field other than the validated `url`/`redirect_chain` entries already confirmed to be `http(s)` schemes. |
| AB-04 | A homoglyph domain (`аpple.com` with Cyrillic `а`) is displayed as `apple.com` | Mixed-script flagging ([FR-NM-04](#45-fr-nm--normalization--extraction)); the popup **MUST** display the Punycode form alongside the Unicode form when the flag is present. |
| AB-05 | The user is socially engineered by the popup itself into clicking "Open anyway" | The action **MUST** be visually secondary, **MUST** never be the default focus, and the popup **MUST** never auto-open ([FR-UI-06](#48-fr-ui--presentation--popup), [FR-UI-07](#48-fr-ui--presentation--popup)). |

### 8.5 Prompt Fatigue

A security tool that alerts too often is disabled by its user, which is a total failure of the
product's purpose. Design consequences, all **Must**:

1. Quiet mode is on by default — benign verdicts never pop up
   ([FR-UI-09](#48-fr-ui--presentation--popup)).
2. Popups coalesce ([FR-UI-10](#48-fr-ui--presentation--popup)).
3. Duplicate observations within the dedup window never alert twice
   ([FR-DC-02](#46-fr-dc--deduplication--cache)).
4. The user can suppress a specific host permanently from the popup itself, in one click.
5. The threshold is chosen by name, not by number ([FR-CF-03](#49-fr-cf--configuration--policy)),
   because users cannot reason about "score 65".

### 8.6 Misuse Resistance

WARDEN observes outbound communication, which is a dual-use capability. The following are **Must**
requirements, not policy preferences, because the same code that protects a user from a phishing
link can be repurposed to surveil a person without their knowledge:

| ID | Requirement |
|---|---|
| MR-01 | The agent **MUST NOT** implement any hidden, stealth, or unlisted operating mode. |
| MR-02 | The agent **MUST** display a persistent, user-visible indicator whenever it is running; this indicator **MUST NOT** be suppressible by configuration. |
| MR-03 | The agent **MUST NOT** transmit observations while the user has paused capture, and pause state **MUST** be persisted across restarts. |
| MR-04 | The onboarding disclosure **MUST** state that the software is to be installed only on machines the installer owns or is authorized to monitor. |
| MR-05 | The agent **MUST NOT** provide any remote-control or remote-configuration channel that can enable capture without local user action. |
| MR-06 | The extension **MUST** be installed from a signed, attributable store listing or a local signed package; it **MUST NOT** be sideloaded silently by the installer into a browser profile without an explicit user action. |

---

## 9. Verification & Acceptance

### 9.1 Test Strategy

| Level | Scope | Method |
|---|---|---|
| Unit | Normalizer, redactor, deduplicator, response validator, cache | Table-driven and property-based tests |
| Fuzz | URL parser, clipboard text parser, IPC decoder, response parser | `cargo-fuzz` targets, 24 h soak in CI |
| Integration | Channel → normalizer → queue → endpoint (mocked) → popup policy | Rust integration harness with a mock endpoint |
| Contract | Agent ↔ endpoint | Consumer-driven contract tests against the OpenAPI document |
| System | End-to-end on real OS + real browsers | Automated VM matrix, plus manual exploratory sessions |
| Performance | Latency and footprint budgets | Automated benchmark suite in CI, trend-tracked |
| Security | Pin bypass, IPC auth, store encryption, update signature | Adversarial test cases from [§8.3](#83-stride-analysis) |
| Accessibility | WCAG 2.1 AA | Automated audit + manual screen-reader pass |
| Soak | 7-day continuous run | Memory-leak and queue-growth monitoring |

**Platform test matrix:** Windows 11 x64, Windows 11 ARM64, Windows 10 22H2 x64, macOS 14
(Apple silicon), macOS 14 (Intel), macOS 13 (Intel). Browsers: Chrome, Edge, Brave, Firefox
(latest stable and one prior major).

### 9.2 Requirements Traceability (excerpt)

| Requirement | Design element | Test case | Milestone |
|---|---|---|---|
| [FR-CB-01](#41-fr-cb--clipboard-capture) | Clipboard channel (Win) | TC-CB-001 | M0 |
| [FR-CB-03](#41-fr-cb--clipboard-capture) | macOS pasteboard pre-check | TC-CB-011 | M2 |
| [FR-CB-07](#41-fr-cb--clipboard-capture) | Attribution correlator | TC-CB-020 | M0 |
| [FR-BX-01](#42-fr-bx--browser-capture) | Extension `webRequest` listener | TC-BX-001 | M1 |
| [FR-BX-03](#42-fr-bx--browser-capture) | MAIN-world content script | TC-BX-010 | M1 |
| [FR-NW-01](#43-fr-nw--network-metadata-capture) | ETW/NE metadata reader | TC-NW-001 | M3 |
| [FR-NA-01](#44-fr-na--native-application-capture) | Outlook OOM observer | TC-NA-001 | M2 |
| [FR-NM-01](#45-fr-nm--normalization--extraction) | URL scanner | TC-NM-001 | M0 |
| [PR-01](#64-privacy-controls) | Redactor | TC-PR-001 | M0 |
| [FR-AN-09](#47-fr-an--analysis-orchestration) | Response validator | TC-AN-020 | M0 |
| [FR-UI-01](#48-fr-ui--presentation--popup) | Popup presenter | TC-UI-001 | M0 |
| [NFR-P-05](#71-performance) | Whole pipeline | TC-PERF-005 | M0 |
| [NFR-S-04](#72-security) | Pinning + signature verify | TC-SEC-010 | M0 |
| [MR-02](#86-misuse-resistance) | Tray indicator | TC-MR-002 | M0 |

### 9.3 Milestone Acceptance Criteria

| Milestone | Accepted when… |
|---|---|
| **M0** | A URL copied to the clipboard on Windows is analyzed by the endpoint and produces a correct popup, with p95 end-to-end ≤ 2 s, and all M0 **Must** requirements pass. |
| **M1** | A URL sent from a web application in Chrome is intercepted by the extension and analyzed, with no measurable page-load regression. |
| **M2** | macOS reaches M0 parity, and allowlisted native applications are observable. |
| **M3** | Network metadata observation is active with ≤ 1% CPU overhead, and TLS interception is opt-in, clearly indicated, and fully removable. |
| **M4** | Full NFR suite passes; accessibility audit passes; retention, export, and purge verified; uninstall leaves no residue. |

### 9.4 Definition of Done (per requirement)

1. Implemented and merged.
2. Automated test exists and passes in CI.
3. Traceability row added ([§9.2](#92-requirements-traceability-excerpt)).
4. Verified on **both** target platforms, or explicitly marked platform-specific.
5. Security review completed if the requirement touches
   [NFR-S](#72-security), [PR](#64-privacy-controls), or [MR](#86-misuse-resistance).
6. User-facing documentation updated.

---

## 10. Risks, Constraints & Open Questions

### 10.1 Platform Constraints (verified)

| ID | Constraint | Consequence | Source |
|---|---|---|---|
| PC-01 | Windows has no global *paste* event; `WM_CLIPBOARDUPDATE` fires on copy/cut only. | Destination attribution is probabilistic ([FR-CB-07](#41-fr-cb--clipboard-capture)/08/09). | [R10] |
| PC-02 | macOS has no clipboard change notification; `changeCount` polling is the only mechanism. | Up to 500 ms observation latency; small constant CPU cost. | Platform API |
| PC-03 | macOS 15.4+ previews a Pasteboard Privacy prompt for programmatic pasteboard reads; `NSPasteboard.accessBehavior` is **read-only** and cannot be used to grant access. | The agent must guide the user to System Settings and must pre-check with `detect` to minimize prompts. | [R7][R8][R9] |
| PC-04 | The macOS pasteboard-privacy developer preview was deprecated in the 27.2 beta cycle and is not enforced by default as of this writing. | Requirements are written to be **forward-compatible** (FR-CB-03/04) rather than dependent on enforcement. Re-verify at each macOS major release. | [R9] |
| PC-05 | MV3 removed `webRequestBlocking` for non-policy extensions; observational `webRequest` including `requestBody` remains available. | FR-BX-01/02 are implementable; no blocking capability is assumed. | [R5][R6] |
| PC-06 | `webRequest` cannot see requests served from the in-memory cache, nor individual WebSocket messages. | FR-BX-03 wraps `fetch`/XHR/`sendBeacon` to recover the gap. WebSocket-borne links are **not** covered. | [R5] |
| PC-07 | TLS hides path, query, and body from passive observation; only SNI is visible. | Network channel can never reliably surface *URL links* — only hosts. This is why clipboard and browser are primary. | Cryptography |
| PC-08 | Certificate-pinned apps and browsers with private trust stores bypass local TLS interception. | Interception is best-effort and must be documented as such. | Platform behavior |
| PC-09 | Slack, Teams, WhatsApp Desktop, Discord, and Signal expose no public API for reading outbound messages. | FR-NA-04: native coverage for those apps is best-effort only. | Platform behavior |
| PC-10 | Browsers increasingly restrict extension installation and sideloading. | FR-BX-10/MR-06: the extension must be user-installed and store-distributed. | Platform policy |

### 10.2 Engineering Risks

| ID | Risk | L | I | Mitigation |
|---|---|---|---|---|
| R-01 | Clipboard attribution proves too unreliable to be useful | M | M | Confidence field + honest phrasing ([FR-CB-09](#41-fr-cb--clipboard-capture)); prefer browser channel for destination fidelity |
| R-02 | Extension review rejects broad host permissions | M | H | `optional_host_permissions` and staged consent ([FR-BX-09](#42-fr-bx--browser-capture)) |
| R-03 | Redaction breaks a legitimate analysis case | M | M | Hash-only mode; payload preview; user-editable list; feedback endpoint |
| R-04 | macOS permission friction causes onboarding abandonment | H | M | `detect` pre-check minimizes prompts; clear onboarding; forward-compatible design |
| R-05 | Native-app observation demands Accessibility permission that users refuse | H | M | Channel off by default; clipboard covers the use case |
| R-06 | TLS interception introduces a security liability worse than the risk it mitigates | M | H | Opt-in only, off by default, persistent indicator, one-click removal, CA key in keystore |
| R-07 | Endpoint latency variance blows the 2 s budget | M | M | Aggressive cache TTLs, batch, circuit breaker, local allowlist |
| R-08 | Scope is larger than available engineering capacity | H | H | Milestone partitioning ([§11](#11-phased-delivery-roadmap)); M0 is independently valuable |

### 10.3 Open Questions

| ID | Question | Owner | Needed by |
|---|---|---|---|
| Q-01 | Is the Analysis Endpoint an existing third-party service (e.g. VirusTotal, URLScan) or a service to be built? This determines whether [§5.4](#54-communication-interfaces--analysis-endpoint-api) is a spec or an adapter target. | Product | Before M0 |
| Q-02 | If the endpoint is third-party, is forwarding observed URLs to it acceptable under its terms and the user's privacy expectations? Many such services retain submitted URLs publicly. | Privacy | Before M0 |
| Q-03 | What is the false-positive tolerance? This sets the default popup threshold. | Product | Before M0 |
| Q-04 | Is "Open anyway" required at M0, or should it be deferred to reduce the social-engineering surface? | Security | Before M0 |
| Q-05 | Does the user want verdicts retained beyond 30 days for retrospective review? | Product | Before M4 |
| Q-06 | Should the macOS clipboard poll interval adapt to power state? | Engineering | M2 |

### 10.4 Deferred Capabilities

| Capability | Rationale for deferral |
|---|---|
| Enforcement (block the paste/send, sanitize the clipboard) | Changes WARDEN from advisor to data-path component; requires a much higher reliability bar |
| Local/on-device ML classification | Would eliminate most egress, but needs a labeled corpus and model-ops pipeline; strong v2 candidate |
| Central policy server / fleet management | Explicitly out of scope ([§1.2](#12-scope)) |
| SIEM / syslog export | Enterprise concern |
| Linux support | No stated requirement |
| Page-content analysis by the agent | Correctly the endpoint's job; keeps the agent's privilege footprint small |

---

## 11. Phased Delivery Roadmap

| Milestone | Theme | Requirements | Exit criterion |
|---|---|---|---|
| **M0** — Core loop | Clipboard → endpoint → popup on Windows | FR-CB-01/05/06/08/09/11, FR-NM-*, FR-DC-*, FR-AN-01..05/07..11, FR-UI-01..10, FR-CF-01..07, FR-ST-01..03/05..07, FR-LC-01..05, FR-EH-01..07, PR-01/02/04/05, NFR-P-*, NFR-S-01..05/07..09, MR-01..05 | [§9.3](#93-milestone-acceptance-criteria) M0 |
| **M1** — Browser | Extension capture on Windows | FR-BX-01..09/11/12, FR-NM-06, FR-AN-06/12, FR-DC-06/07 | M1 |
| **M2** — Parity & native | macOS port + allowlisted native apps | FR-CB-02/03/04/10/12, FR-NA-01/03/06, NFR-PT-01..03 | M2 |
| **M3** — Network | Metadata observation + opt-in interception | FR-NW-01..10, FR-NA-02/04/05 | M3 |
| **M4** — Hardening | A11y, retention, export, tamper-evidence, uninstall | FR-UI-11..14, FR-CF-08..11, FR-ST-04, PR-03/06/07, FR-NA-05, all remaining NFRs | M4 |

**Critical path:** M0 is the whole product's risk. If the clipboard → popup loop is not compelling at
M0, no amount of channel coverage in M1–M3 will rescue it. **Recommendation: ship M0, use it for two
weeks, and re-baseline M1–M3 against observed value.**

---

## 12. Appendices

### Appendix A — Verdict Taxonomy

| `verdict` | Meaning | Default popup (quiet mode) | Typical `risk_score` |
|---|---|---|---|
| `benign` | No adverse findings | No | 0–19 |
| `unknown` | Insufficient data to assess | No (logged) | 20–49 |
| `suspicious` | Adverse signals, not conclusive | Yes | 50–74 |
| `phishing` | Credential-harvesting or impersonation | Yes | 70–100 |
| `malware_distribution` | Delivers malicious payloads | Yes | 80–100 |
| `scam` | Fraudulent commercial intent | Yes | 60–95 |
| `adult` | Adult content (policy-dependent) | No by default | 0–49 |
| `blocked_by_policy` | User denylist or endpoint policy | Yes | 100 |

`recommended_action` mapping (agent-side default policy):

| `recommended_action` | Agent behavior |
|---|---|
| `allow` | Audit only |
| `warn` | Popup per threshold policy |
| `block` | Popup, always, regardless of quiet mode |
| `quarantine` | Popup, always, plus a persistent item in Recent activity until acknowledged |

### Appendix B — OpenAPI Fragment

```yaml
openapi: 3.1.0
info:
  title: WARDEN Analysis Endpoint
  version: "1.0"
servers:
  - url: https://analysis.example.com/v1
security:
  - bearerAuth: []
paths:
  /health:
    get:
      security: []
      responses:
        "200":
          description: Service healthy
          content:
            application/json:
              schema:
                type: object
                required: [status, contract_version]
                properties:
                  status: { type: string, enum: [ok, degraded] }
                  contract_version: { type: string }
  /analyze:
    post:
      summary: Analyze a single observed URL
      parameters:
        - name: Idempotency-Key
          in: header
          required: true
          schema: { type: string }
      requestBody:
        required: true
        content:
          application/json:
            schema: { $ref: "#/components/schemas/Observation" }
      responses:
        "200":
          description: Verdict
          content:
            application/json:
              schema: { $ref: "#/components/schemas/Verdict" }
        "400": { $ref: "#/components/responses/Error" }
        "401": { $ref: "#/components/responses/Error" }
        "403": { $ref: "#/components/responses/Error" }
        "422": { $ref: "#/components/responses/Error" }
        "429": { $ref: "#/components/responses/Error" }
        "503": { $ref: "#/components/responses/Error" }
  /analyze:batch:
    post:
      summary: Analyze up to 50 observed URLs
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [observations]
              properties:
                observations:
                  type: array
                  minItems: 1
                  maxItems: 50
                  items: { $ref: "#/components/schemas/Observation" }
      responses:
        "200":
          description: Verdicts in request order
          content:
            application/json:
              schema:
                type: object
                required: [verdicts]
                properties:
                  verdicts:
                    type: array
                    items: { $ref: "#/components/schemas/Verdict" }
  /feedback:
    post:
      summary: Report a verdict as incorrect
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [verdict_id, feedback]
              properties:
                verdict_id: { type: string }
                feedback:
                  type: string
                  enum: [correct, false_positive, false_negative]
      responses:
        "202": { description: Accepted }
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
  schemas:
    Observation:
      type: object
      required:
        - event_id
        - observation_id
        - url
        - observed_at
        - source
        - attribution
        - redaction
        - client
      properties:
        event_id: { type: string, format: uuid }
        observation_id: { type: string, format: uuid }
        url: { type: string, maxLength: 8192 }
        url_display: { type: string }
        observed_at: { type: string, format: date-time }
        source: { type: string, enum: [clipboard, browser, network, native] }
        attribution: { type: string, enum: [high, medium, low] }
        flags:
          type: array
          items:
            type: string
            enum: [mixed_script_host, punycode_host, scheme_omitted, truncated]
        context:
          type: object
          properties:
            source_app: { type: string }
            source_app_id: { type: string }
            window_title: { type: string, maxLength: 200 }
            browser: { type: string }
            page_origin: { type: string }
            outer_url: { type: string }
        redaction:
          type: object
          required: [applied]
          properties:
            applied: { type: boolean }
            stripped_params:
              type: array
              items: { type: string }
        client:
          type: object
          required: [version, contract_version, os, device_id]
          properties:
            version: { type: string }
            contract_version: { type: string }
            os: { type: string }
            device_id: { type: string, format: uuid }
    Verdict:
      type: object
      required:
        - observation_id
        - verdict_id
        - verdict
        - risk_score
        - confidence
        - categories
        - explanation
        - recommended_action
        - ttl_seconds
        - analyzed_at
        - engines
        - signature
      properties:
        observation_id: { type: string, format: uuid }
        verdict_id: { type: string }
        verdict:
          type: string
          enum:
            - benign
            - unknown
            - suspicious
            - phishing
            - malware_distribution
            - scam
            - adult
            - blocked_by_policy
        risk_score: { type: integer, minimum: 0, maximum: 100 }
        confidence: { type: number, minimum: 0, maximum: 1 }
        categories:
          type: array
          items: { type: string }
        explanation: { type: string, maxLength: 600 }
        recommended_action:
          type: string
          enum: [allow, warn, block, quarantine]
        evidence:
          type: array
          items:
            type: object
            required: [kind, summary, severity]
            properties:
              kind: { type: string }
              summary: { type: string }
              severity:
                type: string
                enum: [info, low, medium, high, critical]
              detail: { type: object }
        redirect_chain:
          type: array
          items: { type: string }
        ttl_seconds: { type: integer, minimum: 0, maximum: 2592000 }
        analyzed_at: { type: string, format: date-time }
        engines: { type: object }
        signature: { type: string }
  responses:
    Error:
      description: Error
      content:
        application/json:
          schema:
            type: object
            required: [error]
            properties:
              error:
                type: object
                required: [code, message]
                properties:
                  code: { type: string }
                  message: { type: string }
                  request_id: { type: string }
```

### Appendix C — Configuration Example

```toml
# ~/.config/warden/config.toml  (Windows: %APPDATA%\Warden\config.toml)
schema_version = 1

[agent]
launch_at_login = true
log_level = "info"          # trace | debug | info | warn | error
dry_run = false             # capture and log, never transmit

[endpoint]
base_url = "https://analysis.example.com/v1"
request_timeout_ms = 8000
max_attempts = 10
rate_limit_per_minute = 10
batch_threshold = 5
batch_max = 50

[channels.clipboard]
enabled = true
poll_interval_ms = 400       # macOS only
attribution_window_ms = 1500
max_content_bytes = 1048576
excluded_apps = ["1Password", "Bitwarden", "KeePassXC", "Terminal", "iTerm2"]

[channels.browser]
enabled = true
max_body_bytes = 262144      # 256 KiB
ignored_hosts = ["*.bank.example"]

[channels.network]
enabled = false
tls_interception = false     # requires explicit onboarding
capture_metadata_only = true

[channels.native]
enabled = false
allowlist = ["Microsoft Outlook"]
capture_keystrokes = false   # must remain false

[presentation]
quiet_mode = true
threshold = "suspicious"     # all | suspicious | malicious | none
auto_dismiss_benign_ms = 8000
auto_dismiss_alert_ms = 20000
max_concurrent_popups = 3
respect_do_not_disturb = true

[privacy]
redact_stripped_params_names = true
hash_only_mode = false
store_full_urls_locally = false
extra_sensitive_params = ["my_internal_token"]
extra_tracking_params = ["_hsenc"]

[storage]
retention_days = 30
max_entries = 50000
max_bytes = 524288000
audit_hash_chain = true

[dedup]
window_seconds = 30
```

### Appendix D — Requirement Index

| Area | IDs | Count | Milestone(s) |
|---|---|---|---|
| FR-CB Clipboard | FR-CB-01 … FR-CB-12 | 12 | M0, M2 |
| FR-BX Browser | FR-BX-01 … FR-BX-12 | 12 | M1 |
| FR-NW Network | FR-NW-01 … FR-NW-10 | 10 | M3 |
| FR-NA Native | FR-NA-01 … FR-NA-06 | 6 | M2, M3 |
| FR-NM Normalization | FR-NM-01 … FR-NM-09 | 9 | M0, M1 |
| FR-DC Dedup/Cache | FR-DC-01 … FR-DC-08 | 8 | M0, M1 |
| FR-AN Analysis | FR-AN-01 … FR-AN-12 | 12 | M0, M1 |
| FR-UI Presentation | FR-UI-01 … FR-UI-14 | 14 | M0, M4 |
| FR-CF Configuration | FR-CF-01 … FR-CF-11 | 11 | M0, M4 |
| FR-ST Storage | FR-ST-01 … FR-ST-07 | 7 | M0, M4 |
| FR-LC Lifecycle | FR-LC-01 … FR-LC-06 | 6 | M0 |
| FR-EH Resilience | FR-EH-01 … FR-EH-09 | 9 | M0 |
| NFR-P Performance | NFR-P-01 … NFR-P-12 | 12 | M0+ |
| NFR-S Security | NFR-S-01 … NFR-S-11 | 11 | M0+ |
| NFR-PR Privacy | NFR-PR-01 … NFR-PR-07 | 7 | M0+ |
| NFR-R Reliability | NFR-R-01 … NFR-R-05 | 5 | M0+ |
| NFR-U Usability | NFR-U-01 … NFR-U-06 | 6 | M0, M4 |
| NFR-M Maintainability | NFR-M-01 … NFR-M-05 | 5 | M0+ |
| NFR-PT Portability | NFR-PT-01 … NFR-PT-03 | 3 | M2 |
| DR Data Retention | DR-01 … DR-05 | 5 | M4 |
| PR Privacy Controls | PR-01 … PR-07 | 7 | M0, M4 |
| MR Misuse Resistance | MR-01 … MR-06 | 6 | M0+ |
| **Total** | | **183** | |

---

*End of document.*
