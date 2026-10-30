/* Harness: runs the real background.js service worker against a stub chrome API
 * and asserts the exact messages handed to the native host.
 *
 * Usage: node /tmp/background_test.js
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const EXT = path.join(__dirname, '..');
const commonSrc = fs.readFileSync(path.join(EXT, 'common.js'), 'utf8');
const blocklistSrc = fs.readFileSync(path.join(EXT, 'blocklist.js'), 'utf8');

function makeChrome(initial, opts, shared) {
  const options = opts || {};
  const store = shared && shared.store ? shared.store : Object.assign(
    {
      excludedHosts: [],
      observeIncognito: false,
      observe: { navigation: true, request_body: true, form_submit: true, fetch: true, xhr: true, beacon: true }
    },
    initial || {}
  );
  const session = shared && shared.session ? shared.session : {};
  const native = [];
  let lastError = null;

  const listeners = {
    onBeforeRequest: [],
    onCommitted: [],
    onBeforeNavigate: [],
    onUpdated: [],
    onMessage: [],
    onAlarm: [],
    onInstalled: [],
    storageChanged: []
  };

  const chrome = {
    runtime: {
      id: 'testextensionid',
      lastError: null,
      getURL: (p) => 'chrome-extension://testextensionid/' + p,
      openOptionsPage: () => {},
      sendNativeMessage(host, msg, cb) {
        native.push({ host, msg });
        const err = options.hostError ? { message: options.hostError } : null;
        chrome.runtime.lastError = err;
        if (cb) {
          if (err) cb(undefined);
          else if (msg && msg.kind === 'get_blocklist') cb({ v: 1, blocklist: options.blocklistReply || [] });
          else cb({ ok: true });
        }
        chrome.runtime.lastError = null;
      },
      onMessage: { addListener: (fn) => listeners.onMessage.push(fn) },
      onInstalled: { addListener: (fn) => listeners.onInstalled.push(fn) }
    },
    storage: {
      local: {
        get(keys) {
          const out = {};
          const list = keys === null || keys === undefined ? Object.keys(store) : [].concat(keys);
          for (const k of list) if (k in store) out[k] = store[k];
          return Promise.resolve(JSON.parse(JSON.stringify(out)));
        },
        set(patch) {
          const changes = {};
          for (const k of Object.keys(patch)) {
            changes[k] = { oldValue: store[k], newValue: patch[k] };
            store[k] = patch[k];
          }
          for (const fn of listeners.storageChanged) fn(changes, 'local');
          return Promise.resolve();
        }
      },
      session: {
        get(keys) {
          const out = {};
          const list = keys === null || keys === undefined ? Object.keys(session) : [].concat(keys);
          for (const k of list) if (k in session) out[k] = session[k];
          return Promise.resolve(JSON.parse(JSON.stringify(out)));
        },
        set(patch) {
          Object.assign(session, patch);
          return Promise.resolve();
        },
        remove(keys) {
          for (const k of [].concat(keys)) delete session[k];
          return Promise.resolve();
        }
      },
      onChanged: { addListener: (fn) => listeners.storageChanged.push(fn) }
    },
    permissions: {
      contains() {
        return Promise.resolve(options.permitted !== false);
      },
      request(_p, cb) {
        if (cb) cb(options.permitted !== false);
      },
      remove(_p, cb) {
        if (cb) cb(true);
      },
      onAdded: { addListener: () => {} },
      onRemoved: { addListener: () => {} }
    },
    tabs: {
      get(tabId) {
        const tab = options.tabs && options.tabs[tabId];
        return tab ? Promise.resolve(tab) : Promise.reject(new Error('no tab'));
      },
      query() {
        return Promise.resolve(options.activeTab ? [options.activeTab] : []);
      },
      create() {
        return Promise.resolve({});
      },
      onUpdated: { addListener: (fn) => listeners.onUpdated.push(fn) }
    },
    webRequest: {
      onBeforeRequest: { addListener: (fn) => listeners.onBeforeRequest.push(fn) }
    },
    webNavigation: {
      onBeforeNavigate: { addListener: (fn) => listeners.onBeforeNavigate.push(fn) },
      onCommitted: { addListener: (fn) => listeners.onCommitted.push(fn) }
    },
    alarms: {
      create: () => {},
      onAlarm: { addListener: (fn) => listeners.onAlarm.push(fn) }
    },
    // Minimal declarativeNetRequest stub: the dynamic rules the service worker
    // installs are kept here so the tests can assert on them.
    declarativeNetRequest: {
      _rules: [],
      _updates: 0,
      getDynamicRules() {
        return Promise.resolve(chrome.declarativeNetRequest._rules.slice());
      },
      updateDynamicRules(options) {
        const remove = (options && options.removeRuleIds) || [];
        const add = (options && options.addRules) || [];
        chrome.declarativeNetRequest._updates++;
        chrome.declarativeNetRequest._rules = chrome.declarativeNetRequest._rules
          .filter((rule) => remove.indexOf(rule.id) === -1)
          .concat(add);
        return Promise.resolve();
      }
    }
  };

  const sandbox = {
    chrome,
    console,
    setTimeout,
    clearTimeout,
    Promise,
    Object,
    Array,
    JSON,
    Date,
    Math,
    String,
    Number,
    Boolean,
    Error,
    TypeError,
    TextDecoder,
    Uint8Array,
    ArrayBuffer,
    RegExp,
    URL,
    isNaN,
    parseInt,
    parseFloat
  };
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  // background.js calls importScripts('common.js', 'blocklist.js'); load the
  // real sources by name so the stub cannot drift from the worker.
  sandbox.importScripts = (...names) => {
    const files = names.length > 0 ? names : ['common.js', 'blocklist.js'];
    for (const name of files) {
      const src = name === 'blocklist.js' ? blocklistSrc : commonSrc;
      vm.runInContext(src, context, { filename: name });
    }
  };
  const context = vm.createContext(sandbox);
  vm.runInContext(fs.readFileSync(path.join(EXT, 'background.js'), 'utf8'), context, { filename: 'background.js' });

  return { chrome, listeners, native, store, session };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let pass = 0;
let fail = 0;
function check(name, cond, extra) {
  if (cond) {
    pass++;
    console.log('PASS  ' + name);
  } else {
    fail++;
    console.log('FAIL  ' + name + (extra !== undefined ? '  -> ' + JSON.stringify(extra) : ''));
  }
}

const KEYS = {
  v: 1,
  kind: 'navigation',
  url: 'https://example.com/x',
  page_origin: 'https://app.slack.com',
  tab_title: 'Slack',
  browser: 'chrome',
  ts: 1
};

function shapeOk(msg) {
  const keys = Object.keys(msg).sort().join(',');
  return (
    keys === 'browser,kind,page_origin,tab_title,ts,url,v' &&
    msg.v === 1 &&
    typeof msg.kind === 'string' &&
    typeof msg.url === 'string' &&
    typeof msg.page_origin === 'string' &&
    typeof msg.tab_title === 'string' &&
    msg.browser === 'chrome' &&
    typeof msg.ts === 'number'
  );
}

async function scenario(name, initial, opts, run) {
  const shared = { store: Object.assign({}, initial || {}), session: {} };
  const env = makeChrome(initial, opts, shared);
  env.store = shared.store;
  env.session = shared.session;
  await sleep(5); // let loadConfig settle
  await run(env);
  return env;
}

(async function main() {
  // 1. normal navigation -> exactly one message per URL, frozen shape
  await scenario('nav', {}, { permitted: true, tabs: { 7: { id: 7, url: 'https://app.slack.com/client', title: 'Slack', incognito: false } } }, async (env) => {
    await env.listeners.onCommitted[0]({ frameId: 0, tabId: 7, url: 'https://github.com/a/b' });
    env.listeners.onUpdated[0](7, { status: 'complete' }, { id: 7, url: 'https://github.com/a/b', title: 'GH', incognito: false });
    await sleep(20);
    check('navigation: one native message', env.native.length === 1, env.native.length);
    if (env.native.length) {
      const m = env.native[0].msg;
      check('navigation: host name', env.native[0].host === 'com.warden.agent', env.native[0].host);
      check('navigation: frozen shape', shapeOk(m), Object.keys(m));
      check('navigation: kind', m.kind === 'navigation', m.kind);
      check('navigation: url', m.url === 'https://github.com/a/b', m.url);
      check('navigation: page_origin is destination', m.page_origin === 'https://github.com', m.page_origin);
      check('navigation: tab_title', m.tab_title === 'GH', m.tab_title);
    }
  });

  // 2. duplicate "complete" events must not duplicate the observation
  await scenario('dedupe', {}, { permitted: true, tabs: { 7: { id: 7, url: 'https://app.slack.com/client', title: 'S', incognito: false } } }, async (env) => {
    env.listeners.onCommitted[0]({ frameId: 0, tabId: 7, url: 'https://github.com/a/b' });
    env.listeners.onUpdated[0](7, { status: 'complete' }, { id: 7, url: 'https://github.com/a/b', title: 'GH', incognito: false });
    await sleep(15);
    env.listeners.onUpdated[0](7, { status: 'complete' }, { id: 7, url: 'https://github.com/a/b', title: 'GH', incognito: false });
    await sleep(15);
    check('dedupe: still one message', env.native.length === 1, env.native.length);
  });

  // 3. subframe navigations are never observed (FR-BX-05)
  await scenario('subframe', {}, { permitted: true, tabs: { 7: { id: 7, url: 'https://example.com/', incognito: false } } }, async (env) => {
    env.listeners.onCommitted[0]({ frameId: 3, tabId: 7, url: 'https://ads.example.com/x' });
    await sleep(10);
    check('subframe: no message', env.native.length === 0, env.native.length);
  });

  // 4. excluded host (FR-BX-08 / FR-BX-12), including subdomains
  await scenario('excluded', { excludedHosts: ['example.com'] }, { permitted: true, tabs: { 7: { id: 7, url: 'https://mail.example.com/inbox', title: 'Mail', incognito: false } } }, async (env) => {
    env.listeners.onCommitted[0]({ frameId: 0, tabId: 7, url: 'https://deep.mail.example.com/x' });
    env.listeners.onUpdated[0](7, { status: 'complete' }, { id: 7, url: 'https://deep.mail.example.com/x', title: 'M', incognito: false });
    await sleep(20);
    check('excluded host: no message', env.native.length === 0, env.native.length);
  });

  // 5. incognito refused by default (FR-BX-12)
  await scenario('incognito-default', {}, { permitted: true, tabs: { 7: { id: 7, url: 'https://secret.example/a', title: 'S', incognito: true } } }, async (env) => {
    env.listeners.onCommitted[0]({ frameId: 0, tabId: 7, url: 'https://secret.example/a' });
    await sleep(20);
    check('incognito default off: no message', env.native.length === 0, env.native.length);
  });

  // 6. incognito observed when explicitly enabled
  await scenario('incognito-on', { observeIncognito: true }, { permitted: true, tabs: { 7: { id: 7, url: 'https://secret.example/a', title: 'S', incognito: true } } }, async (env) => {
    await env.listeners.onCommitted[0]({ frameId: 0, tabId: 7, url: 'https://secret.example/a' });
    env.listeners.onUpdated[0](7, { status: 'complete' }, { id: 7, url: 'https://secret.example/a', title: 'S', incognito: true });
    await sleep(20);
    check('incognito opt-in: one message', env.native.length === 1, env.native.length);
  });

  // 7. missing optional host permission -> nothing observed, silently (FR-BX-09)
  await scenario('no-permission', {}, { permitted: false, tabs: { 7: { id: 7, url: 'https://example.com/a', title: 'E', incognito: false } } }, async (env) => {
    env.listeners.onCommitted[0]({ frameId: 0, tabId: 7, url: 'https://example.com/a' });
    env.listeners.onUpdated[0](7, { status: 'complete' }, { id: 7, url: 'https://example.com/a', title: 'E', incognito: false });
    await sleep(20);
    check('no permission: no message', env.native.length === 0, env.native.length);
  });

  // 8. bridge message (fetch) from the MAIN world
  await scenario('bridge-fetch', {}, { permitted: true, tabs: { 7: { id: 7, url: 'https://app.slack.com/x', title: 'Slack', incognito: false } } }, async (env) => {
    let response;
    env.listeners.onMessage[0](
      { ns: 'warden', dir: 'observe', kind: 'fetch', text: 'body says https://pastebin.com/raw/abc and setup.py' },
      { frameId: 0, tab: { id: 7, url: 'https://app.slack.com/x', title: 'Slack', incognito: false } },
      (r) => { response = r; }
    );
    await sleep(20);
    check('bridge: one message', env.native.length === 1, env.native.length);
    if (env.native.length) {
      check('bridge: kind fetch', env.native[0].msg.kind === 'fetch', env.native[0].msg.kind);
      check('bridge: url extracted', env.native[0].msg.url === 'https://pastebin.com/raw/abc', env.native[0].msg.url);
      check('bridge: filename rejected', env.native[0].msg.url.indexOf('setup.py') === -1);
      check('bridge: frozen shape', shapeOk(env.native[0].msg), Object.keys(env.native[0].msg));
    }
    check('bridge: responds ok', response && response.ok === true, response);
  });

  // 9. bridge rejects a subframe sender and unknown kinds
  await scenario('bridge-reject', {}, { permitted: true, tabs: {} }, async (env) => {
    env.listeners.onMessage[0]({ ns: 'warden', dir: 'observe', kind: 'fetch', text: 'https://x.example/a' }, { frameId: 2, tab: { id: 1, url: 'https://x.example/' } }, () => {});
    env.listeners.onMessage[0]({ ns: 'warden', dir: 'observe', kind: 'websocket', text: 'https://x.example/a' }, { frameId: 0, tab: { id: 1, url: 'https://x.example/' } }, () => {});
    env.listeners.onMessage[0]({ ns: 'evil', dir: 'observe', kind: 'fetch', text: 'https://x.example/a' }, { frameId: 0, tab: { id: 1, url: 'https://x.example/' } }, () => {});
    await sleep(20);
    check('bridge: subframe/unknown-ns/unknown-kind rejected', env.native.length === 0, env.native.length);
  });

  // 10. non-http URL is never sent
  await scenario('scheme', {}, { permitted: true, tabs: { 7: { id: 7, url: 'https://example.com/', title: 'E', incognito: false } } }, async (env) => {
    env.listeners.onMessage[0]({ ns: 'warden', dir: 'observe', kind: 'fetch', text: 'javascript:alert(1) ftp://example.com/f' }, { frameId: 0, tab: { id: 7, url: 'https://example.com/', incognito: false } }, () => {});
    await sleep(20);
    check('scheme: javascript/ftp dropped', env.native.length === 0, env.native.length);
  });

  // 11. webRequest main_frame body scan (FR-BX-01)
  await scenario('webreq-body', {}, { permitted: true, tabs: { 9: { id: 9, url: 'https://docs.google.com/document/d/1', title: 'Doc', incognito: false } } }, async (env) => {
    const enc = new TextEncoder().encode(JSON.stringify({ note: 'look at https://evil.example/payload' }));
    env.listeners.onBeforeRequest[0]({
      type: 'main_frame',
      tabId: 9,
      url: 'https://docs.google.com/submit?x=1',
      requestBody: { raw: [{ bytes: enc.buffer }] }
    });
    await sleep(30);
    check('webRequest: body URL observed', env.native.length === 1, env.native.length);
    if (env.native.length) {
      check('webRequest: kind request_body', env.native[0].msg.kind === 'request_body', env.native[0].msg.kind);
      check('webRequest: url from body', env.native[0].msg.url === 'https://evil.example/payload', env.native[0].msg.url);
    }
  });

  // 12. 256 KiB body cap: a 300 KiB body is abandoned (FR-BX-06)
  await scenario('webrq-cap', {}, { permitted: true, tabs: { 9: { id: 9, url: 'https://example.com/', title: 'E', incognito: false } } }, async (env) => {
    const big = new Uint8Array(300 * 1024);
    big.fill(0x41);
    env.listeners.onBeforeRequest[0]({ type: 'main_frame', tabId: 9, url: 'https://example.com/up', requestBody: { raw: [{ bytes: big.buffer }] } });
    await sleep(30);
    check('webRequest: >256KiB body abandoned', env.native.length === 0, env.native.length);
  });

  // 13. subresource XHR is not treated as an outbound link (FR-BX-05)
  await scenario('webreq-sub', {}, { permitted: true, tabs: { 9: { id: 9, url: 'https://example.com/', title: 'E', incognito: false } } }, async (env) => {
    env.listeners.onBeforeRequest[0]({
      type: 'xmlhttprequest',
      tabId: 9,
      url: 'https://analytics.example/beacon',
      requestBody: { formData: { d: ['https://should-not-appear.example/x'] } }
    });
    await sleep(30);
    check('webRequest: subresource ignored', env.native.length === 0, env.native.length);
  });

  // 14. native host missing -> counted as dropped, no throw
  await scenario('host-missing', {}, { permitted: true, hostError: 'Specified native messaging host not found.', tabs: { 7: { id: 7, url: 'https://example.com/', title: 'E', incognito: false } } }, async (env) => {
    env.listeners.onMessage[0]({ ns: 'warden', dir: 'observe', kind: 'xhr', text: 'https://example.com/x' }, { frameId: 0, tab: { id: 7, url: 'https://example.com/', incognito: false } }, () => {});
    await sleep(20);
    check('host missing: attempt made, no crash', env.native.length === 1, env.native.length);
    check('host missing: stats dropped', env.store.stats && env.store.stats.dropped === 1, env.store.stats);
  });

  // 15. channel toggles are honoured
  await scenario('toggle', { observe: { navigation: true, request_body: true, form_submit: true, fetch: false, xhr: true, beacon: true } }, { permitted: true, tabs: {} }, async (env) => {
    env.listeners.onMessage[0]({ ns: 'warden', dir: 'observe', kind: 'fetch', text: 'https://example.com/nope' }, { frameId: 0, tab: { id: 1, url: 'https://example.com/' } }, () => {});
    env.listeners.onMessage[0]({ ns: 'warden', dir: 'observe', kind: 'xhr', text: 'https://example.com/yes' }, { frameId: 0, tab: { id: 1, url: 'https://example.com/' } }, () => {});
    await sleep(20);
    check('toggle: disabled channel suppressed', env.native.length === 1 && env.native[0].msg.url === 'https://example.com/yes', env.native.map((n) => n.msg));
  });

  // 16. popup/options commands
  await scenario('commands', { excludedHosts: ['a.com'] }, { permitted: true, activeTab: { id: 4, url: 'https://b.com/page', title: 'B', incognito: false } }, async (env) => {
    let state;
    env.listeners.onMessage[0]({ ns: 'warden-ext', cmd: 'siteState' }, {}, (r) => { state = r; });
    await sleep(30);
    check('siteState: host', state && state.host === 'b.com', state && state.host);
    check('siteState: not excluded', state && state.excluded === false, state && state.excluded);
    check('siteState: permitted', state && state.permitted === true, state && state.permitted);

    let write;
    env.listeners.onMessage[0]({ ns: 'warden-ext', cmd: 'setSiteExcluded', host: 'b.com', excluded: true }, {}, (r) => { write = r; });
    await sleep(30);
    check('setSiteExcluded: ok', write && write.ok === true, write);
    check('setSiteExcluded: persisted', env.store.excludedHosts.indexOf('b.com') !== -1, env.store.excludedHosts);

    let bad;
    env.listeners.onMessage[0]({ ns: 'warden-ext', cmd: 'setSiteExcluded', host: 'not a host!!', excluded: true }, {}, (r) => { bad = r; });
    await sleep(20);
    check('setSiteExcluded: rejects junk', bad && bad.ok === false, bad);

    let cfg;
    env.listeners.onMessage[0]({ ns: 'warden-ext', cmd: 'getConfig' }, {}, (r) => { cfg = r; });
    await sleep(30);
    check('getConfig: constants', cfg && cfg.constants.host === 'com.warden.agent' && cfg.constants.maxUrlLen === 8192, cfg && cfg.constants);
  });

  // 17. late flush: a navigation queued but never completed
  await scenario('late-flush', {}, { permitted: true, tabs: {} }, async (env) => {
    await env.listeners.onCommitted[0]({ frameId: 0, tabId: 11, url: 'https://slow.example/hang' });
    // Age the entry past the flush threshold.
    const key = 'pendingNav:11';
    check('late-flush: queued in session storage', !!env.session[key], Object.keys(env.session));
    env.session[key].at = Date.now() - 9000;
    env.listeners.onAlarm[0]({ name: 'warden-sweep' });
    await sleep(20);
    check('late-flush: URL recovered', env.native.length === 1 && env.native[0].msg.url === 'https://slow.example/hang', env.native.map((n) => n.msg));
    if (env.native.length) check('late-flush: shape still frozen', shapeOk(env.native[0].msg), Object.keys(env.native[0].msg));
  });

  // 17b. late sweep still honours the exclusion list (FR-BX-12)
  await scenario('late-flush-excluded', { excludedHosts: ['example.com'] }, { permitted: true, tabs: {} }, async (env) => {
    await env.listeners.onCommitted[0]({ frameId: 0, tabId: 13, url: 'https://app.example.com/x' });
    env.session['pendingNav:13'].at = Date.now() - 9000;
    env.listeners.onAlarm[0]({ name: 'warden-sweep' });
    await sleep(20);
    check('late-flush: excluded page suppressed', env.native.length === 0, env.native.length);
  });

  // 17c. no host permission -> the late sweep stays silent too (FR-BX-09)
  await scenario('late-flush-noperm', {}, { permitted: false, tabs: {} }, async (env) => {
    await env.listeners.onCommitted[0]({ frameId: 0, tabId: 14, url: 'https://example.com/x' });
    env.session['pendingNav:14'].at = Date.now() - 9000;
    env.listeners.onAlarm[0]({ name: 'warden-sweep' });
    await sleep(20);
    check('late-flush: no permission suppressed', env.native.length === 0, env.native.length);
  });

  // 18. stale pending entries are dropped
  await scenario('ttl', {}, { permitted: true, tabs: {} }, async (env) => {
    env.session['pendingNav:12'] = { url: 'https://ancient.example/x', at: Date.now() - 60000 };
    env.listeners.onAlarm[0]({ name: 'warden-sweep' });
    await sleep(20);
    check('ttl: stale navigation dropped', env.native.length === 0, env.native.length);
    check('ttl: entry removed', !env.session['pendingNav:12'], Object.keys(env.session));
  });

  // 19. blocking is opt-in (SRS C-06): off by default, no rules, no host probe
  await scenario('blocking-off', {}, { permitted: true, blocklistReply: ['agent.example'], tabs: {} }, async (env) => {
    await sleep(20);
    check('blocking: off by default installs no rules', env.chrome.declarativeNetRequest._rules.length === 0, env.chrome.declarativeNetRequest._rules);
    check('blocking: off by default does not probe the agent', env.native.length === 0, env.native.map((n) => n.msg));

    // The explicit "refresh now" gesture does ask, and caches for later.
    let refreshed;
    env.listeners.onMessage[0]({ ns: 'warden-ext', cmd: 'refreshBlocklist' }, {}, (r) => { refreshed = r; });
    await sleep(30);
    check('blocking: explicit refresh probes while off', env.native.length === 1 && env.native[0].msg.kind === 'get_blocklist', env.native.map((n) => n.msg));
    check('blocking: explicit refresh reports off + zero rules', refreshed && refreshed.ok === true && refreshed.enabled === false && refreshed.ruleCount === 0, refreshed);
    check('blocking: explicit refresh caches the agent list', JSON.stringify(env.store.hostBlocklist) === JSON.stringify(['agent.example']), env.store.hostBlocklist);
  });

  // 20. enabling installs the built-in rules; disabling removes every one
  await scenario('blocking-toggle', {}, { permitted: true, tabs: {} }, async (env) => {
    let on;
    env.listeners.onMessage[0]({ ns: 'warden-ext', cmd: 'setBlockingEnabled', value: true }, {}, (r) => { on = r; });
    await sleep(30);
    const rules = env.chrome.declarativeNetRequest._rules;
    check('blocking: enabling installs rules', on && on.ok === true && rules.length > 0, on);
    check('blocking: rules use the block action', rules.length > 0 && rules.every((r) => r.action.type === 'block'), rules.map((r) => r.action));
    check('blocking: rules use the ||domain^ filter', rules.length > 0 && rules.every((r) => typeof r.condition.urlFilter === 'string' && r.condition.urlFilter.indexOf('||') === 0 && r.condition.urlFilter.slice(-1) === '^'), rules.map((r) => r.condition.urlFilter));
    check('blocking: rules cover main_frame + sub_frame', rules.length > 0 && rules.every((r) => r.condition.resourceTypes.indexOf('main_frame') !== -1 && r.condition.resourceTypes.indexOf('sub_frame') !== -1));
    check('blocking: ids start at 1000 and are unique', rules.length > 0 && rules[0].id === 1000 && new Set(rules.map((r) => r.id)).size === rules.length, rules.map((r) => r.id));

    let off;
    env.listeners.onMessage[0]({ ns: 'warden-ext', cmd: 'setBlockingEnabled', value: false }, {}, (r) => { off = r; });
    await sleep(30);
    check('blocking: disabling removes every rule', off && off.ok === true && env.chrome.declarativeNetRequest._rules.length === 0, env.chrome.declarativeNetRequest._rules);
  });

  // 21. the frozen get_blocklist probe, and the agent's domains being merged in
  await scenario('blocking-host-list', { blockingEnabled: true }, { permitted: true, blocklistReply: ['agent.example', 'https://Sub.Agent.example/x'], tabs: {} }, async (env) => {
    await sleep(40);
    check('blocking: one get_blocklist probe at startup', env.native.length === 1, env.native.map((n) => n.msg));
    if (env.native.length) {
      const probe = env.native[0].msg;
      check('blocking: probe is frozen {v:1, kind:get_blocklist}', probe.v === 1 && probe.kind === 'get_blocklist' && Object.keys(probe).length === 2, probe);
    }
    const filters = env.chrome.declarativeNetRequest._rules.map((r) => r.condition.urlFilter);
    check('blocking: agent domain installed', filters.indexOf('||agent.example^') !== -1, filters);
    check('blocking: built-in defaults merged in', filters.indexOf('||pornhub.com^') !== -1, filters.length);
    check('blocking: agent list persisted', JSON.stringify(env.store.hostBlocklist) === JSON.stringify(['agent.example', 'sub.agent.example']), env.store.hostBlocklist);
  });

  // 22. a failing agent leaves the installed rules untouched
  await scenario('blocking-host-down', { blockingEnabled: true, hostBlocklist: ['kept.example'] }, { permitted: true, hostError: 'Specified native messaging host not found.', tabs: {} }, async (env) => {
    await sleep(40);
    check('blocking: failed probe still attempts the host', env.native.length === 1 && env.native[0].msg.kind === 'get_blocklist', env.native.map((n) => n.msg));
    check('blocking: failed probe does not touch the rules', env.chrome.declarativeNetRequest._updates === 0, env.chrome.declarativeNetRequest._updates);
  });

  // 23. the per-site opt-out wins over every blocking source
  await scenario('blocking-exempt', { blockingEnabled: true, excludedHosts: ['pornhub.com'] }, { permitted: true, tabs: {} }, async (env) => {
    await sleep(40);
    const filters = env.chrome.declarativeNetRequest._rules.map((r) => r.condition.urlFilter);
    check('blocking: exempted domain not blocked', filters.indexOf('||pornhub.com^') === -1, filters);
    check('blocking: other defaults still blocked', filters.indexOf('||xvideos.com^') !== -1, filters);
  });

  // 24. popup one-click block/unblock writes the user's own list
  await scenario('blocking-site', { blockingEnabled: true }, { permitted: true, activeTab: { id: 4, url: 'https://b.com/page', title: 'B', incognito: false }, tabs: {} }, async (env) => {
    let state;
    env.listeners.onMessage[0]({ ns: 'warden-ext', cmd: 'siteState' }, {}, (r) => { state = r; });
    await sleep(30);
    check('siteState: blocking status present', state && state.blocking && state.blocking.enabled === true, state && state.blocking);
    check('siteState: host not blocked yet', state && state.blocking.blocked === false, state && state.blocking);

    let blocked;
    env.listeners.onMessage[0]({ ns: 'warden-ext', cmd: 'setSiteBlocked', host: 'b.com', blocked: true }, {}, (r) => { blocked = r; });
    await sleep(30);
    check('setSiteBlocked: ok', blocked && blocked.ok === true && blocked.blocked === true, blocked);
    check('setSiteBlocked: persisted', env.store.customBlocklist.indexOf('b.com') !== -1, env.store.customBlocklist);

    const filters = env.chrome.declarativeNetRequest._rules.map((r) => r.condition.urlFilter);
    check('setSiteBlocked: rule installed', filters.indexOf('||b.com^') !== -1, filters);

    let unblocked;
    env.listeners.onMessage[0]({ ns: 'warden-ext', cmd: 'setSiteBlocked', host: 'b.com', blocked: false }, {}, (r) => { unblocked = r; });
    await sleep(30);
    check('setSiteBlocked: unblock ok', unblocked && unblocked.ok === true && unblocked.blocked === false, unblocked);
    const after = env.chrome.declarativeNetRequest._rules.map((r) => r.condition.urlFilter);
    check('setSiteBlocked: rule removed', after.indexOf('||b.com^') === -1, after);
  });

  console.log('\n' + pass + ' passed, ' + fail + ' failed');
  if (fail > 0) process.exitCode = 1;
})();
