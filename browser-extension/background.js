/* WARDEN browser capture channel — MV3 service worker.
 *
 * Classic (non-module) worker on purpose: MV3 supports it, `node --check`
 * validates it, and there is no bundler in this project. Shared helpers come
 * from common.js via importScripts().
 *
 * Responsibilities
 *   FR-BX-01  non-blocking webRequest.onBeforeRequest with "requestBody"
 *   FR-BX-02  never requests the blocking webRequest permission
 *   FR-BX-05  main_frame navigation observation (and nothing else's frames)
 *   FR-BX-06  256 KiB body cap / ~1 ms per-request budget
 *   FR-BX-07  sole egress is chrome.runtime.sendNativeMessage
 *   FR-BX-08  per-site opt-out, persisted in chrome.storage.local
 *   FR-BX-09  degrades to "not enabled" without the optional host permission
 *   FR-BX-12  exclusion list + incognito gating
 *   SRS C-06  opt-in site blocking, enforced with declarativeNetRequest rules
 *
 * Stateless-safe: MV3 workers are killed and restarted at will, so every
 * decision is taken against chrome.storage.local, never against a module
 * global that may have been wiped. The tiny cache below is refreshed on every
 * storage change and is only ever a fast path over the authoritative store.
 */

importScripts('common.js', 'blocklist.js');

/* global WARDEN, WARDEN_BLOCK */

const W = WARDEN;
const B = WARDEN_BLOCK;

/** Native host badge kept in memory only as a fast path; storage is truth. */
let hostState = {
  permitted: null, // null = unknown, true/false = known
  lastError: '',
  sent: 0,
  dropped: 0
};

/** Fast-path cache. Rebuilt from storage on change; safe to be empty. */
let config = {
  excludedHosts: [],
  observeIncognito: false,
  observe: Object.assign({}, W.DEFAULT_OBSERVE),
  // SRS C-06: enforcement is opt-in, so this defaults to false.
  blockingEnabled: false,
  customBlocklist: [],
  hostBlocklist: [],
  loaded: false
};

const ALL_ORIGINS = { origins: ['<all_urls>'] };
const ADMIN_AUTH_KEY = 'wardenAdminOptionsAuth';
const ADMIN_AUTH_TTL_MS = 12 * 60 * 60 * 1000;

// --------------------------------------------------------------------------- //
// State
// --------------------------------------------------------------------------- //

function loadConfig() {
  return chrome.storage.local
    .get([
      W.KEYS.EXCLUDED_HOSTS,
      W.KEYS.INCOGNITO,
      W.KEYS.OBSERVE,
      W.KEYS.BLOCKING,
      W.KEYS.CUSTOM_BLOCKLIST,
      W.KEYS.HOST_BLOCKLIST
    ])
    .then((stored) => {
      const hosts = stored[W.KEYS.EXCLUDED_HOSTS];
      config.excludedHosts = Array.isArray(hosts) ? hosts : [];
      config.observeIncognito = stored[W.KEYS.INCOGNITO] === true;
      const observe = stored[W.KEYS.OBSERVE];
      config.observe = Object.assign({}, W.DEFAULT_OBSERVE, W.isPlainObject(observe) ? observe : {});
      config.blockingEnabled = stored[W.KEYS.BLOCKING] === true;
      const custom = stored[W.KEYS.CUSTOM_BLOCKLIST];
      config.customBlocklist = Array.isArray(custom) ? custom.slice() : [];
      const fromHost = stored[W.KEYS.HOST_BLOCKLIST];
      config.hostBlocklist = Array.isArray(fromHost) ? fromHost.slice() : [];
      config.loaded = true;
      return config;
    })
    .catch(() => config);
}

// Prime the cache; the first event may arrive before this settles, in which
// case the event path awaits the same loadConfig() promise below.
const configReady = loadConfig();

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== 'local') return;
  let blockingDirty = false;
  if (changes[W.KEYS.EXCLUDED_HOSTS]) {
    const next = changes[W.KEYS.EXCLUDED_HOSTS].newValue;
    config.excludedHosts = Array.isArray(next) ? next : [];
    blockingDirty = true; // the per-site opt-out is honoured by blocking too
  }
  if (changes[W.KEYS.INCOGNITO]) {
    config.observeIncognito = changes[W.KEYS.INCOGNITO].newValue === true;
  }
  if (changes[W.KEYS.OBSERVE]) {
    const next = changes[W.KEYS.OBSERVE].newValue;
    config.observe = Object.assign({}, W.DEFAULT_OBSERVE, W.isPlainObject(next) ? next : {});
  }
  if (changes[W.KEYS.BLOCKING]) {
    config.blockingEnabled = changes[W.KEYS.BLOCKING].newValue === true;
    blockingDirty = true;
  }
  if (changes[W.KEYS.CUSTOM_BLOCKLIST]) {
    const next = changes[W.KEYS.CUSTOM_BLOCKLIST].newValue;
    config.customBlocklist = Array.isArray(next) ? next.slice() : [];
    blockingDirty = true;
  }
  if (changes[W.KEYS.HOST_BLOCKLIST]) {
    // Written by refreshBlocklist() itself; it applies the rules right after.
    const next = changes[W.KEYS.HOST_BLOCKLIST].newValue;
    config.hostBlocklist = Array.isArray(next) ? next.slice() : [];
  }
  if (blockingDirty && config.loaded) applyRules();
});

function hasHostPermission() {
  return chrome.permissions
    .contains(ALL_ORIGINS)
    .then((granted) => {
      hostState.permitted = granted;
      return granted;
    })
    .catch(() => {
      hostState.permitted = false;
      return false;
    });
}

// --------------------------------------------------------------------------- //
// Gating
// --------------------------------------------------------------------------- //

/**
 * Decide whether an observation should be forwarded.
 *
 * `tab` is the tab the observation came from, or null when the capture path
 * has no tab attribution (a navigation recovered by the late sweep, or a
 * request with `tabId === -1`). A missing tab must NOT be treated as "do not
 * observe" — that silently dropped real observations. It only means the
 * per-tab signals (incognito, exclusion list) cannot be evaluated, so the
 * message goes out with an empty page_origin and the host decides.
 *
 * FR-BX-08 (per-site opt-out), FR-BX-09 (host permission), FR-BX-12
 * (incognito + exclusion list).
 */
function shouldObserve(tab, kind) {
  if (!config.loaded) return configReady.then(() => shouldObserve(tab, kind));
  if (!W.isValidKind(kind)) return Promise.resolve(false);
  if (config.observe[kind] === false) return Promise.resolve(false);

  if (tab) {
    // FR-BX-12: never observe private windows unless the user opted in.
    if (tab.incognito === true && config.observeIncognito !== true) return Promise.resolve(false);

    const url = typeof tab.url === 'string' && tab.url.length > 0 ? tab.url : '';
    const host = W.hostOf(url);
    // A tab we cannot attribute to an http(s) page is not observable.
    if (host.length === 0) return Promise.resolve(false);
    if (W.isExcluded(url, config.excludedHosts)) return Promise.resolve(false);
  }

  // FR-BX-09: without the optional host permission there is nothing to do.
  if (hostState.permitted === false) return Promise.resolve(false);
  if (hostState.permitted === true) return Promise.resolve(true);
  return hasHostPermission();
}

/** Resolve a tab by id, so page_origin and tab_title can be attached. */
function tabOf(tabId) {
  if (typeof tabId !== 'number' || tabId < 0) return Promise.resolve(null);
  return chrome.tabs
    .get(tabId)
    .then((tab) => tab || null)
    .catch(() => null);
}

// --------------------------------------------------------------------------- //
// Egress — the ONLY network-adjacent call in this extension (FR-BX-07)
// --------------------------------------------------------------------------- //

function noteStat(field) {
  chrome.storage.local
    .get([W.KEYS.STATS])
    .then((stored) => {
      const stats = W.isPlainObject(stored[W.KEYS.STATS]) ? stored[W.KEYS.STATS] : {};
      stats[field] = (typeof stats[field] === 'number' ? stats[field] : 0) + 1;
      stats.lastAt = Date.now();
      return chrome.storage.local.set({ [W.KEYS.STATS]: stats });
    })
    .catch(() => {
      /* stats are best-effort and must never break capture */
    });
}

/**
 * Send one frozen-shape message to the native host.
 *
 * The host may not be installed. sendNativeMessage surfaces that through
 * chrome.runtime.lastError inside the callback; we swallow it and log to the
 * service-worker console. The page must never learn anything about this.
 */
function sendNative(msg) {
  if (!msg) return;
  chrome.runtime.sendNativeMessage(W.NATIVE_HOST, msg, (response) => {
    void response;
    const err = chrome.runtime.lastError;
    if (err) {
      hostState.lastError = String(err.message || err);
      // Console only — never surfaced to the page or the popup UI as a crash.
      console.debug('[warden] native host unavailable:', hostState.lastError);
      noteStat('dropped');
      return;
    }
    hostState.sent += 1;
    hostState.lastError = '';
    noteStat('sent');
  });
}

/**
 * Forward a batch of observed URLs for one capture event. Each URL becomes its
 * own native message because the wire shape has exactly one `url` field.
 */
function forward(kind, urls, tab, pageUrl) {
  if (!Array.isArray(urls) || urls.length === 0) return;
  const originSource = tab && tab.url ? tab.url : typeof pageUrl === 'string' ? pageUrl : '';
  const pageOrigin = W.originOf(originSource);
  const title = W.clamp(tab && typeof tab.title === 'string' ? tab.title : '', W.MAX_TITLE_LEN);
  const limit = Math.min(urls.length, W.MAX_URLS_PER_EVENT);
  for (let i = 0; i < limit; i++) {
    const msg = W.buildNativeMessage(kind, urls[i], pageOrigin, title);
    if (!msg) continue;
    sendNative(msg);
  }
}

/**
 * Shared entry point for every capture path. Handles gating, extraction
 * budget, dedupe within the event, and the send.
 *
 * @param {string} kind frozen wire kind
 * @param {string} text text to scan for URLs
 * @param {Object|null} tab originating tab, or null when unattributable
 * @param {string} [pageUrl] the page the observation came from, when it is
 *   known separately from `tab` (used by the late navigation sweep so the
 *   FR-BX-12 exclusion check is not skipped)
 */
function observe(kind, text, tab, pageUrl) {
  if (typeof text !== 'string' || text.length === 0) return Promise.resolve(0);
  const gate = config.loaded ? Promise.resolve(true) : configReady;
  return gate.then(() => {
    const deadline = Date.now() + W.BUDGET_MS;
    const urls = W.extractUrls(text, { max: W.MAX_URLS_PER_EVENT, deadline: deadline });
    if (urls.length === 0) return 0;
    if (typeof pageUrl === 'string' && pageUrl.length > 0 && W.isExcluded(pageUrl, config.excludedHosts)) {
      return 0;
    }
    return shouldObserve(tab, kind).then((ok) => {
      if (!ok) return 0;
      forward(kind, urls, tab, pageUrl);
      return urls.length;
    });
  });
}

// --------------------------------------------------------------------------- //
// Site blocking — declarativeNetRequest dynamic rules (SRS C-06)
// --------------------------------------------------------------------------- //
//
// MV3 has no blocking webRequest, so enforcement uses dynamic DNR rules per
// domain: top-level navigation redirects to the bundled WARDEN interstitial,
// while embedded frames and other resources are blocked.
// Rules are BROWSER-SCOPED — they affect this browser profile only and never
// any other application on the machine.
//
// The effective list is the union of
//   1. hostBlocklist     — domains supplied by the native agent
//   2. customBlocklist   — the user's own list (options page)
//   3. DEFAULT_BLOCKLIST — the built-in starting set (blocklist.js)
// minus every host the user exempted with the per-site opt-out (excludedHosts),
// and only while `blockingEnabled` is true (default false — opt-in, SRS C-06).
//
// Failure policy: if the native host is missing, errors, or replies with
// anything malformed, the rules already installed are left exactly as they
// are. Nothing in this section throws into the extension host.

function hasDnr() {
  return !!(
    chrome.declarativeNetRequest &&
    chrome.declarativeNetRequest.updateDynamicRules &&
    chrome.declarativeNetRequest.getDynamicRules
  );
}

function logBlocking(what) {
  // Console only — a rule update must never surface to a page.
  console.debug('[warden] blocking:', what);
}

/** Ids of the rules this extension owns, from a getDynamicRules() result. */
function ownedRuleIds(rules) {
  const ids = [];
  if (!Array.isArray(rules)) return ids;
  for (const rule of rules) {
    if (!W.isPlainObject(rule) || typeof rule.id !== 'number') continue;
    if (rule.id < B.MIN_RULE_ID || rule.id > B.MAX_RULE_ID) continue;
    ids.push(rule.id);
  }
  return ids;
}

/**
 * The domains that should be blocked right now, after merging the three
 * sources and removing every host the user exempted. Empty while blocking is
 * off, which is what makes the master toggle remove all rules.
 */
function desiredDomains() {
  if (config.blockingEnabled !== true) return [];
  const merged = B.effectiveDomains(config.hostBlocklist, config.customBlocklist);
  return B.filterExempt(merged, config.excludedHosts);
}

function applyRulesNow() {
  if (!hasDnr()) return Promise.resolve(0);
  const rules = B.buildRules(desiredDomains(), B.MIN_RULE_ID);
  return chrome.declarativeNetRequest
    .getDynamicRules()
    .then((existing) => {
      const removeRuleIds = ownedRuleIds(existing);
      if (removeRuleIds.length === 0 && rules.length === 0) return 0;
      return chrome.declarativeNetRequest
        .updateDynamicRules({ removeRuleIds: removeRuleIds, addRules: rules })
        .then(() => rules.length);
    });
}

// Re-applies are serialised so two rapid changes can never race and leave the
// installed rules on an older list. The chain never rejects.
let applyChain = Promise.resolve();

function applyRules() {
  try {
    applyChain = applyChain.then(() => applyRulesNow()).catch((e) => {
      logBlocking('could not update rules: ' + String(e && e.message ? e.message : e));
      return 0;
    });
    return applyChain;
  } catch (e) {
    logBlocking('could not update rules: ' + String(e && e.message ? e.message : e));
    return Promise.resolve(0);
  }
}

/** Number of rules this extension currently has installed. */
function countActiveRules() {
  try {
    if (!hasDnr()) return Promise.resolve(0);
    return Promise.resolve()
      .then(() => chrome.declarativeNetRequest.getDynamicRules())
      .then((existing) => {
        const filters = new Set();
        for (const rule of Array.isArray(existing) ? existing : []) {
          if (rule && typeof rule.id === 'number' &&
              rule.id >= B.MIN_RULE_ID && rule.id <= B.MAX_RULE_ID &&
              rule.condition && typeof rule.condition.urlFilter === 'string') {
            filters.add(rule.condition.urlFilter);
          }
        }
        return filters.size;
      })
      .catch(() => 0);
  } catch (e) {
    return Promise.resolve(0);
  }
}

/**
 * Ask the native host for its blocklist.
 *
 * FROZEN protocol: exactly `{v:1, kind:'get_blocklist'}`, and the host replies
 * with one object `{v:1, blocklist:[...]}`. Resolves to an array of raw domain
 * strings, or null on every failure mode (host absent, runtime error, reply
 * absent or malformed) so the caller can keep the installed rules untouched.
 */
function requestHostBlocklist() {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendNativeMessage(
        W.NATIVE_HOST,
        { v: W.WIRE_VERSION, kind: 'get_blocklist' },
        (response) => {
          const err = chrome.runtime.lastError;
          if (err) {
            hostState.lastError = String(err.message || err);
            logBlocking('agent unreachable: ' + hostState.lastError);
            resolve(null);
            return;
          }
          if (!W.isPlainObject(response) || !Array.isArray(response.blocklist)) {
            logBlocking('agent reply was not {v, blocklist[]}; keeping current rules');
            resolve(null);
            return;
          }
          hostState.lastError = '';
          resolve(response.blocklist);
        }
      );
    } catch (e) {
      logBlocking('agent call failed: ' + String(e && e.message ? e.message : e));
      resolve(null);
    }
  });
}

/**
 * Fetch the agent's blocklist and apply the merged result.
 *
 * Resolves to the number of rules added, or null when the agent could not be
 * reached (the installed rules are then left as they were). The automatic
 * paths (worker start, 5-minute alarm) stay silent while blocking is off —
 * there is nothing to enforce, so the rules are simply removed and no host
 * traffic happens. `force` is the explicit "refresh now" gesture, which asks
 * the agent regardless so the list is cached for when the user turns it on.
 */
function refreshBlocklist(force) {
  if (config.blockingEnabled !== true && force !== true) return applyRules();
  return requestHostBlocklist().then((hostDomains) => {
    // null means an agent failure: keep the existing rules in place.
    if (hostDomains === null) return null;
    // Normalise/dedupe here so a hostile or buggy reply cannot bloat storage.
    config.hostBlocklist = B.parseList(hostDomains).valid;
    return chrome.storage.local
      .set({ [W.KEYS.HOST_BLOCKLIST]: config.hostBlocklist })
      .catch(() => {})
      .then(() => applyRules());
  });
}

// Worker startup: install whatever the stored configuration says. The agent is
// contacted automatically only when the user has turned blocking on.
configReady
  .then(() => applyRules()) // Rebuild cached domains to migrate older block rules.
  .then(() => refreshBlocklist())
  .catch(() => {});

// --------------------------------------------------------------------------- //
// FR-BX-01 / FR-BX-02 / FR-BX-05 — observational webRequest
// --------------------------------------------------------------------------- //

/**
 * NON-blocking listener. `blocking` is deliberately absent from
 * extraInfoSpec, and the manifest never requests the blocking webRequest
 * permission (FR-BX-02): it is unavailable to non-policy MV3 extensions.
 */
function onBeforeRequest(details) {
  // FR-BX-05: only main_frame navigations count as "acting on" a URL; the
  // page's own subresource traffic must never be reported as an outbound link.
  if (details.type !== 'main_frame') return;

  const tabId = details.tabId;
  if (typeof tabId !== 'number' || tabId < 0) return; // e.g. service-worker-initiated

  const url = details.url;
  if (!W.isHttpUrl(url)) return;
  if (W.isExcluded(url, config.excludedHosts)) return;

  // A main_frame request whose URL came from the page itself (a form GET or a
  // fetch to a remote endpoint) still carries a body worth scanning.
  const parts = [url];
  if (config.observe.request_body !== false && W.shouldScanBody(details)) {
    const text = W.bodyTextFromRequestDetails(details);
    if (text.length > 0) parts.push(text);
  }

  tabOf(tabId).then((tab) => {
    // Navigation itself is reported by webNavigation (kind "navigation");
    // here we only report URL strings found inside a submitted body.
    if (parts.length > 1) observe('request_body', parts.slice(1).join('\n'), tab);
    return undefined;
  });
}

if (chrome.webRequest && chrome.webRequest.onBeforeRequest) {
  chrome.webRequest.onBeforeRequest.addListener(
    onBeforeRequest,
    { urls: ['<all_urls>'], types: ['main_frame', 'xmlhttprequest', 'sub_frame'] },
    ['requestBody']
  );
}

// --------------------------------------------------------------------------- //
// FR-BX-05 — navigation observation
// --------------------------------------------------------------------------- //
//
// Only frameId === 0 is considered: a page's own iframes and subresources are
// never reported as outbound links the user acted upon.
//
// Title handling: at onCommitted the tab title is still the *previous*
// document's, so the navigation event is queued in chrome.storage.session and
// flushed when the tab reaches status "complete". The queue lives in session
// storage rather than in a Map because the MV3 worker can be killed between
// commit and load; a TTL sweep drops navigations that never complete.

const PENDING_PREFIX = 'pendingNav:';
const LAST_NAV_PREFIX = 'lastNav:';
const PENDING_TTL_MS = 30000;
const PENDING_FLUSH_MS = 8000;
const LAST_NAV_TTL_MS = 300000;

function queueNavigation(tabId, url, pageUrl) {
  if (typeof tabId !== 'number' || tabId < 0) return Promise.resolve();
  const entry = { url: url, at: Date.now(), pageUrl: pageUrl || url };
  return chrome.storage.session
    .set({ [PENDING_PREFIX + tabId]: entry })
    .catch(() => {});
}

/**
 * Consume the queued navigation for `tabId`, unless it is the one already
 * reported for that tab. A document can reach status "complete" more than once
 * (late subresources, bfcache restore), and reporting the same URL twice would
 * duplicate an observation the host cannot deduplicate.
 */
function takeNavigation(tabId) {
  const key = PENDING_PREFIX + tabId;
  const lastKey = LAST_NAV_PREFIX + tabId;
  return chrome.storage.session
    .get([key, lastKey])
    .then((stored) => {
      const entry = stored[key];
      if (!W.isPlainObject(entry) || typeof entry.url !== 'string') return null;
      chrome.storage.session.remove([key]).catch(() => {});
      const last = stored[lastKey];
      if (
        W.isPlainObject(last) &&
        last.url === entry.url &&
        typeof last.at === 'number' &&
        Date.now() - last.at < LAST_NAV_TTL_MS
      ) {
        return null;
      }
      return chrome.storage.session
        .set({ [lastKey]: { url: entry.url, at: Date.now() } })
        .catch(() => {})
        .then(() => ({ url: entry.url, pageUrl: entry.pageUrl || entry.url }));
    })
    .catch(() => null);
}

function sweepPendingNavigations() {
  return chrome.storage.session
    .get(null)
    .then((all) => {
      const stale = [];
      const flush = [];
      const now = Date.now();
      for (const key of Object.keys(all || {})) {
        const entry = all[key];
        // Expire the dedupe markers so session storage cannot grow forever.
        if (key.indexOf(LAST_NAV_PREFIX) === 0) {
          if (!W.isPlainObject(entry) || typeof entry.at !== 'number' || now - entry.at > LAST_NAV_TTL_MS) {
            stale.push(key);
          }
          continue;
        }
        if (key.indexOf(PENDING_PREFIX) !== 0) continue;
        if (!W.isPlainObject(entry) || typeof entry.at !== 'number') {
          stale.push(key);
          continue;
        }
        const age = now - entry.at;
        if (age > PENDING_TTL_MS) {
          stale.push(key);
          continue;
        }
        // A page that never reaches "complete" (long-polling SPA, download,
        // hung resource) would otherwise lose its navigation entirely, so
        // flush it late with no title rather than dropping the observation.
        if (age > PENDING_FLUSH_MS) {
          stale.push(key);
          // The tab is gone by now, so carry the page URL forward and let
          // observe() enforce the exclusion list against it.
          flush.push({ url: entry.url, pageUrl: entry.pageUrl || entry.url });
        }
      }
      const work = [];
      if (stale.length > 0) work.push(chrome.storage.session.remove(stale).catch(() => {}));
      for (const item of flush) observe('navigation', item.url, null, item.pageUrl);
      return Promise.all(work);
    })
    .catch(() => {});
}

if (chrome.webNavigation && chrome.webNavigation.onBeforeNavigate) {
  chrome.webNavigation.onBeforeNavigate.addListener((details) => {
    if (!details || details.frameId !== 0) return;
    if (!W.isHttpUrl(details.url)) return;
    // Remember the earliest intent. onCommitted overwrites it with the URL
    // that actually won the race (after any redirect). The returned promise
    // is deliberately surfaced so it can be awaited in tests and so the
    // listener never throws into the extension host.
    return queueNavigation(details.tabId, details.url, null);
  });
}

if (chrome.webNavigation && chrome.webNavigation.onCommitted) {
  chrome.webNavigation.onCommitted.addListener((details) => {
    if (!details || details.frameId !== 0) return;
    if (!W.isHttpUrl(details.url)) return;
    // The flush happens in tabs.onUpdated (status "complete") so that
    // `tab_title` is the destination page's title, not the previous one.
    // A late sweep catches pages that never reach "complete".
    return queueNavigation(details.tabId, details.url, details.url);
  });
}

// Flush the queued navigation once the document is settled and the real title
// is known, so `tab_title` is the title of the page the URL opened.
if (chrome.tabs && chrome.tabs.onUpdated) {
  chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (!changeInfo || changeInfo.status !== 'complete') return;
    takeNavigation(tabId).then((pending) => {
      if (!pending || pending.url.length === 0) return undefined;
      // The incognito decision belongs to shouldObserve(), not here: a tab in
      // a private window is observed only when the user opted in (FR-BX-12),
      // and swallowing the queued navigation here would silently break that.
      if (!tab) return undefined;
      return observe('navigation', pending.url, tab, pending.pageUrl);
    });
  });
}

if (chrome.alarms && chrome.alarms.onAlarm) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (!alarm) return;
    if (alarm.name === 'warden-sweep') sweepPendingNavigations();
    // SRS C-06: re-read the agent's blocklist every five minutes so a change on
    // the agent side reaches the browser without a reload.
    if (alarm.name === 'warden-blocklist') refreshBlocklist();
  });
  // Re-created idempotently on every worker start; periodInMinutes is 1.
  chrome.alarms.create('warden-sweep', { periodInMinutes: 1 });
  chrome.alarms.create('warden-blocklist', { periodInMinutes: 5 });
}

// --------------------------------------------------------------------------- //
// Messages from the ISOLATED-world bridge and from extension pages
// --------------------------------------------------------------------------- //

const BRIDGE_KINDS = { fetch: 1, xhr: 1, beacon: 1, form_submit: 1 };

function handleBridgeMessage(message, sender) {
  if (!W.isPlainObject(message)) return Promise.resolve(0);
  if (message.ns !== 'warden' || message.dir !== 'observe') return Promise.resolve(0);
  const kind = message.kind;
  if (BRIDGE_KINDS[kind] !== 1) return Promise.resolve(0);
  if (typeof message.text !== 'string') return Promise.resolve(0);
  // Only the top frame of a tab is a legitimate source of page-level capture.
  if (sender && sender.frameId !== undefined && sender.frameId !== 0) return Promise.resolve(0);
  const tab = sender && sender.tab ? sender.tab : null;
  return observe(kind, message.text, tab);
}

/** The blocking state every extension page renders, read from live DNR rules. */
function blockingStatus() {
  return countActiveRules().then((ruleCount) => ({
    enabled: config.blockingEnabled === true,
    ruleCount: ruleCount,
    customBlocklist: config.customBlocklist.slice(),
    hostCount: config.hostBlocklist.length,
    defaultCount: B.DEFAULT_BLOCKLIST.length
  }));
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!W.isPlainObject(message)) return false;

  // ---- content-script bridge path ----
  if (message.ns === 'warden' && message.dir === 'observe') {
    handleBridgeMessage(message, sender).then(
      (count) => sendResponse({ ok: true, observed: count }),
      () => sendResponse({ ok: false, observed: 0 })
    );
    return true; // async response
  }

  // ---- popup / options / onboarding path ----
  if (message.ns !== 'warden-ext') return false;

  const optionsPage = sender.url === chrome.runtime.getURL('options.html');
  if (optionsPage && message.cmd === 'adminLock') {
    const tabId = sender.tab && sender.tab.id;
    if (Number.isInteger(tabId)) {
      chrome.storage.session.get(ADMIN_AUTH_KEY).then((stored) => {
        const grants = stored[ADMIN_AUTH_KEY] || {};
        delete grants[String(tabId)];
        return chrome.storage.session.set({ [ADMIN_AUTH_KEY]: grants });
      }).then(() => sendResponse({ ok: true }))
        .catch(() => sendResponse({ ok: false, error: 'Could not reset authorization.' }));
    } else {
      sendResponse({ ok: true });
    }
    return true;
  }

  if (optionsPage && message.cmd === 'adminAuth') {
    const tabId = sender.tab && sender.tab.id;
    if (!Number.isInteger(tabId) || typeof message.password !== 'string' || message.password.length > 256) {
      sendResponse({ ok: false, error: 'Enter the administrator password.' });
      return false;
    }
    chrome.runtime.sendNativeMessage(W.NATIVE_HOST, {
      v: W.WIRE_VERSION,
      kind: 'admin_auth',
      username: 'Admin',
      password: message.password
    }, (response) => {
      const error = chrome.runtime.lastError;
      if (error || !response || response.authorized !== true) {
        sendResponse({ ok: false, error: error ? 'WARDEN native host is unavailable.' : 'Incorrect administrator password.' });
        return;
      }
      chrome.storage.session.get(ADMIN_AUTH_KEY).then((stored) => {
        const grants = stored[ADMIN_AUTH_KEY] || {};
        grants[String(tabId)] = Date.now() + ADMIN_AUTH_TTL_MS;
        return chrome.storage.session.set({ [ADMIN_AUTH_KEY]: grants });
      }).then(() => sendResponse({ ok: true }))
        .catch(() => sendResponse({ ok: false, error: 'Could not save administrator session.' }));
    });
    return true;
  }

  if (optionsPage) {
    const tabId = sender.tab && sender.tab.id;
    chrome.storage.session.get(ADMIN_AUTH_KEY).then((stored) => {
      const grants = stored[ADMIN_AUTH_KEY] || {};
      const expiresAt = Number.isInteger(tabId) ? grants[String(tabId)] : 0;
      if (!expiresAt || expiresAt <= Date.now()) {
        if (Number.isInteger(tabId)) delete grants[String(tabId)];
        sendResponse({ ok: false, error: 'Administrator authentication required.' });
        return;
      }
      handleExtensionCommand(message, sender, sendResponse);
    }).catch(() => sendResponse({ ok: false, error: 'Authorization check failed.' }));
    return true;
  }

  return handleExtensionCommand(message, sender, sendResponse);
});

function handleExtensionCommand(message, sender, sendResponse) {
  switch (message.cmd) {
    case 'siteState': {
      chrome.tabs
        .query({ active: true, currentWindow: true })
        .then((tabs) => {
          const tab = tabs && tabs[0] ? tabs[0] : null;
          const url = tab && typeof tab.url === 'string' ? tab.url : '';
          const host = W.hostOf(url);
          return hasHostPermission().then((permitted) =>
            countActiveRules().then((ruleCount) => {
              const effective = desiredDomains();
              sendResponse({
                ok: true,
                host: host,
                url: W.isHttpUrl(url) ? url : '',
                incognito: !!(tab && tab.incognito),
                excluded: host.length > 0 ? W.isExcluded(url, config.excludedHosts) : false,
                permitted: permitted,
                excludedHosts: config.excludedHosts.slice(),
                observeIncognito: config.observeIncognito,
                observe: Object.assign({}, config.observe),
                blocking: {
                  enabled: config.blockingEnabled === true,
                  ruleCount: ruleCount,
                  blocked: config.blockingEnabled === true && host.length > 0 && B.isBlocked(host, effective),
                  inCustomList: host.length > 0 && B.isBlocked(host, config.customBlocklist),
                  hostCount: config.hostBlocklist.length
                },
                native: { lastError: hostState.lastError, sent: hostState.sent, dropped: hostState.dropped }
              });
            })
          );
        })
        .catch(() => sendResponse({ ok: false, error: 'tab query failed' }));
      return true;
    }

    case 'setSiteExcluded': {
      const host = typeof message.host === 'string' ? message.host.trim().toLowerCase() : '';
      if (host.length === 0 || !W.isHostnameish(host)) {
        sendResponse({ ok: false, error: 'invalid host' });
        return false;
      }
      const excluded = message.excluded === true;
      chrome.storage.local
        .get([W.KEYS.EXCLUDED_HOSTS])
        .then((stored) => {
          const current = Array.isArray(stored[W.KEYS.EXCLUDED_HOSTS]) ? stored[W.KEYS.EXCLUDED_HOSTS] : [];
          let next;
          if (excluded) {
            next = current.indexOf(host) === -1 ? current.concat([host]) : current;
          } else {
            next = current.filter((h) => h !== host);
          }
          return chrome.storage.local.set({ [W.KEYS.EXCLUDED_HOSTS]: next });
        })
        .then(() => sendResponse({ ok: true, host: host, excluded: excluded }))
        .catch(() => sendResponse({ ok: false, error: 'storage write failed' }));
      return true;
    }

    case 'getConfig': {
      configReady
        .then(() => hasHostPermission())
        .then((permitted) =>
          countActiveRules().then((ruleCount) =>
            sendResponse({
              ok: true,
              excludedHosts: config.excludedHosts.slice(),
              observeIncognito: config.observeIncognito,
              observe: Object.assign({}, config.observe),
              permitted: permitted,
              blocking: {
                enabled: config.blockingEnabled === true,
                ruleCount: ruleCount,
                customBlocklist: config.customBlocklist.slice(),
                hostCount: config.hostBlocklist.length,
                defaultCount: B.DEFAULT_BLOCKLIST.length
              },
              native: { lastError: hostState.lastError, sent: hostState.sent, dropped: hostState.dropped },
              constants: {
                host: W.NATIVE_HOST,
                version: W.WIRE_VERSION,
                maxUrlLen: W.MAX_URL_LEN,
                maxBodyBytes: W.MAX_BODY_BYTES
              }
            })
          )
        );
      return true;
    }

    case 'setExcludedHosts': {
      const list = Array.isArray(message.hosts) ? message.hosts : [];
      const clean = [];
      for (const entry of list) {
        if (typeof entry !== 'string') continue;
        const host = entry.trim().toLowerCase().replace(/\.+$/, '');
        if (host.length === 0 || !W.isHostnameish(host)) continue;
        if (clean.indexOf(host) === -1) clean.push(host);
      }
      chrome.storage.local
        .set({ [W.KEYS.EXCLUDED_HOSTS]: clean })
        .then(() => sendResponse({ ok: true, hosts: clean }))
        .catch(() => sendResponse({ ok: false, error: 'storage write failed' }));
      return true;
    }

    case 'setObserveIncognito': {
      chrome.storage.local
        .set({ [W.KEYS.INCOGNITO]: message.value === true })
        .then(() => sendResponse({ ok: true, value: message.value === true }))
        .catch(() => sendResponse({ ok: false, error: 'storage write failed' }));
      return true;
    }

    case 'setObserve': {
      const next = Object.assign({}, config.observe);
      const incoming = W.isPlainObject(message.value) ? message.value : {};
      for (const key of Object.keys(W.DEFAULT_OBSERVE)) {
        if (typeof incoming[key] === 'boolean') next[key] = incoming[key];
      }
      chrome.storage.local
        .set({ [W.KEYS.OBSERVE]: next })
        .then(() => sendResponse({ ok: true, value: next }))
        .catch(() => sendResponse({ ok: false, error: 'storage write failed' }));
      return true;
    }

    case 'clearStats': {
      chrome.storage.local
        .set({ [W.KEYS.STATS]: {} })
        .then(() => sendResponse({ ok: true }))
        .catch(() => sendResponse({ ok: false, error: 'storage write failed' }));
      return true;
    }

    // ---- site blocking (SRS C-06) ----

    case 'getBlockingStatus': {
      blockingStatus()
        .then((status) => sendResponse(Object.assign({ ok: true }, status)))
        .catch(() => sendResponse({ ok: false, error: 'blocking status failed' }));
      return true;
    }

    case 'setBlockingEnabled': {
      const value = message.value === true;
      // Update the cache first so the rules are computed from the new value
      // even if the storage-change event lands after this handler returns.
      config.blockingEnabled = value;
      chrome.storage.local
        .set({ [W.KEYS.BLOCKING]: value })
        .catch(() => {})
        .then(() => applyRules())
        .then(() => blockingStatus())
        .then((status) => sendResponse(Object.assign({ ok: true }, status)))
        .catch(() => sendResponse({ ok: false, error: 'storage write failed' }));
      return true;
    }

    case 'setCustomBlocklist': {
      const parsed = B.parseList(typeof message.text === 'string' ? message.text : message.domains);
      config.customBlocklist = parsed.valid.slice();
      chrome.storage.local
        .set({ [W.KEYS.CUSTOM_BLOCKLIST]: config.customBlocklist })
        .catch(() => {})
        .then(() => applyRules())
        .then(() => blockingStatus())
        .then((status) =>
          sendResponse(
            Object.assign({ ok: true, valid: parsed.valid, invalid: parsed.invalid }, status)
          )
        )
        .catch(() => sendResponse({ ok: false, error: 'storage write failed' }));
      return true;
    }

    case 'refreshBlocklist': {
      // Explicit user gesture: always ask the agent, even while blocking is off.
      refreshBlocklist(true)
        .then((added) => {
          if (added === null) {
            // The agent could not be reached; the installed rules are intact.
            return blockingStatus().then((status) =>
              sendResponse(Object.assign({ ok: false, error: 'agent unreachable' }, status))
            );
          }
          return blockingStatus().then((status) => sendResponse(Object.assign({ ok: true }, status)));
        })
        .catch(() => sendResponse({ ok: false, error: 'refresh failed' }));
      return true;
    }

    case 'setSiteBlocked': {
      const host = B.normalizeDomain(typeof message.host === 'string' ? message.host : '');
      if (host === null) {
        sendResponse({ ok: false, error: 'invalid host' });
        return false;
      }
      const blocked = message.blocked === true;
      // Drop the host and any entry that covers it, so the toggle is decisive.
      let nextCustom = config.customBlocklist.filter(
        (h) => !W.hostMatches(h, host) && !W.hostMatches(host, h)
      );
      let nextExcluded = config.excludedHosts.slice();
      const writes = {};
      if (blocked) {
        nextCustom = nextCustom.concat([host]);
        // Blocking only applies to hosts the user has not exempted, so an
        // explicit block lifts every opt-out that covers this host.
        nextExcluded = nextExcluded.filter((h) => !W.hostMatches(h, host) && !W.hostMatches(host, h));
        config.blockingEnabled = true;
        writes[W.KEYS.BLOCKING] = true;
      } else if (B.isBlocked(host, B.effectiveDomains(config.hostBlocklist, []))) {
        // Removing the custom entry is not enough when the agent's own list or
        // the built-in set still covers the host. The per-site opt-out is the
        // only lever left, and blocking honours it. An existing opt-out that
        // already covers this host is left exactly where it is.
        const alreadyExempt = nextExcluded.some(
          (h) => W.hostMatches(host, h) || W.hostMatches(h, host)
        );
        if (!alreadyExempt) nextExcluded = nextExcluded.concat([host]);
      }
      writes[W.KEYS.CUSTOM_BLOCKLIST] = nextCustom;
      writes[W.KEYS.EXCLUDED_HOSTS] = nextExcluded;
      config.customBlocklist = nextCustom.slice();
      config.excludedHosts = nextExcluded.slice();
      chrome.storage.local
        .set(writes)
        .catch(() => {})
        .then(() => applyRules())
        .then(() => blockingStatus())
        .then((status) =>
          sendResponse(Object.assign({ ok: true, host: host, blocked: blocked }, status))
        )
        .catch(() => sendResponse({ ok: false, error: 'storage write failed' }));
      return true;
    }

    default:
      return false;
  }
}

// --------------------------------------------------------------------------- //
// Install / update
// --------------------------------------------------------------------------- //

chrome.runtime.onInstalled.addListener((details) => {
  Promise.all([
    chrome.storage.local.get([
      W.KEYS.EXCLUDED_HOSTS,
      W.KEYS.INCOGNITO,
      W.KEYS.OBSERVE,
      W.KEYS.ONBOARDED,
      W.KEYS.BLOCKING,
      W.KEYS.CUSTOM_BLOCKLIST
    ]),
    hasHostPermission()
  ])
    .then(([stored, permitted]) => {
      const patch = {};
      if (!Array.isArray(stored[W.KEYS.EXCLUDED_HOSTS])) patch[W.KEYS.EXCLUDED_HOSTS] = [];
      if (typeof stored[W.KEYS.INCOGNITO] !== 'boolean') patch[W.KEYS.INCOGNITO] = false;
      if (!W.isPlainObject(stored[W.KEYS.OBSERVE])) patch[W.KEYS.OBSERVE] = Object.assign({}, W.DEFAULT_OBSERVE);
      // SRS C-06: site blocking is opt-in and off until the user turns it on.
      if (typeof stored[W.KEYS.BLOCKING] !== 'boolean') patch[W.KEYS.BLOCKING] = false;
      if (!Array.isArray(stored[W.KEYS.CUSTOM_BLOCKLIST])) patch[W.KEYS.CUSTOM_BLOCKLIST] = [];
      if (Object.keys(patch).length > 0) chrome.storage.local.set(patch);

      // Route the user to onboarding when the optional permission is missing
      // (FR-BX-09) instead of silently observing nothing.
      if (!permitted && details.reason === 'install') {
        chrome.tabs.create({ url: chrome.runtime.getURL('onboarding.html') }).catch(() => {});
      }
      return undefined;
    })
    .catch(() => {});

  loadConfig();
});

// Re-evaluate the host permission whenever it changes, so the popup and the
// observation gate agree immediately.
if (chrome.permissions && chrome.permissions.onAdded) {
  chrome.permissions.onAdded.addListener(() => {
    hasHostPermission();
  });
}
if (chrome.permissions && chrome.permissions.onRemoved) {
  chrome.permissions.onRemoved.addListener(() => {
    hasHostPermission();
  });
}

// Expose internals for manual verification in the service-worker console only.
self.wardenDebug = {
  state: () => ({
    hostState: Object.assign({}, hostState),
    config: {
      excludedHosts: config.excludedHosts.slice(),
      observeIncognito: config.observeIncognito,
      observe: Object.assign({}, config.observe),
      blockingEnabled: config.blockingEnabled,
      customBlocklist: config.customBlocklist.slice(),
      hostBlocklist: config.hostBlocklist.slice(),
      loaded: config.loaded
    }
  }),
  extract: (text) => W.extractUrls(text),
  should: (tab, kind) => shouldObserve(tab, kind),
  build: (kind, url) => W.buildNativeMessage(kind, url, 'https://example.com', 'title'),
  // Blocking diagnostics: what would be installed, and what actually is.
  blocking: () => ({
    enabled: config.blockingEnabled,
    desired: desiredDomains(),
    rules: B.buildRules(desiredDomains(), B.MIN_RULE_ID)
  }),
  activeRuleIds: () =>
    Promise.resolve()
      .then(() => (hasDnr() ? chrome.declarativeNetRequest.getDynamicRules() : []))
      .then((rules) => ownedRuleIds(rules))
      .catch(() => []),
  refreshBlocklist: () => refreshBlocklist()
};
