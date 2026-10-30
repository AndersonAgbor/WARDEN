/* Harness for the MAIN-world content script: runs the real content.js inside a
 * fake page realm and asserts that (a) the page's APIs still behave exactly as
 * before and (b) the observations reaching window.postMessage are correct.
 *
 * Usage: node /tmp/content_test.js
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const EXT = path.join(__dirname, '..');
const commonSrc = fs.readFileSync(path.join(EXT, 'common.js'), 'utf8');
const contentSrc = fs.readFileSync(path.join(EXT, 'content.js'), 'utf8');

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

// ---------------------------------------------------------------- fake page --
function makePage() {
  const posts = [];
  const submitted = [];

  function FakeXHR() {
    this.readyState = 0;
    this.sent = [];
    this.opened = null;
    this.responseURL = '';
  }
  FakeXHR.prototype.open = function (method, url) {
    this.opened = { method, url, args: Array.prototype.slice.call(arguments) };
  };
  FakeXHR.prototype.send = function (body) {
    this.sent.push(body);
    return 'sent';
  };
  FakeXHR.prototype.setRequestHeader = function () {};

  class FakeFormData {
    constructor() {
      this._entries = [];
    }
    append(k, v) {
      this._entries.push([k, v]);
    }
    entries() {
      const list = this._entries.slice();
      let i = 0;
      return { next: () => (i < list.length ? { done: false, value: list[i++] } : { done: true, value: undefined }) };
    }
  }

  const listeners = {};
  const doc = {
    head: null,
    documentElement: {
      _attrs: {},
      setAttribute(k, v) { this._attrs[k] = v; },
      getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; }
    },
    createElement() {
      return {
        set src(v) { this._src = v; },
        get src() { return this._src; },
        set async(v) {},
        onload: null,
        onerror: null
      };
    },
    addEventListener(type, fn) {
      (listeners[type] = listeners[type] || []).push(fn);
    }
  };
  doc.head = doc.documentElement;

  const window = {
    location: { origin: 'https://app.slack.com', href: 'https://app.slack.com/client/T1/C1' },
    postMessage(data, target) {
      // The +1 path: dynamically injected extension script executes here.
      if (data && typeof data === 'object' && data.__loadCommon) {
        vm.runInContext(commonSrc, context);
        return;
      }
      posts.push({ data, target });
    },
    addEventListener(type, fn) {
      (listeners[type] = listeners[type] || []).push(fn);
    },
    document: doc,
    XMLHttpRequest: FakeXHR,
    FormData: FakeFormData,
    URLSearchParams,
    TextDecoder,
    Uint8Array,
    ArrayBuffer,
    Blob: class Blob {},
    ReadableStream: class ReadableStream {},
    fetch(input, init) {
      window.__fetchCalls.push([input, init]);
      return Promise.resolve({ ok: true, input, init });
    }
  };
  window.__fetchCalls = [];
  window.self = window;
  window.window = window;
  window.navigator = {
    _beacons: [],
    sendBeacon(url, data) {
      this._beacons.push([url, data]);
      return true;
    }
  };
  window.__beacons = window.navigator._beacons;

  const context = vm.createContext(window);

  // Emulate how content.js loads common.js: a <script src=...> whose onload
  // executes the shared file inside the same realm.
  const realCreate = doc.createElement;
  doc.createElement = function () {
    const el = realCreate();
    const originalSet = Object.getOwnPropertyDescriptor(el, 'src');
    Object.defineProperty(el, 'src', {
      set(v) {
        this._src = v;
        originalSet && originalSet.set && originalSet.set.call(this, v);
        // Simulate the extension resource loading synchronously on append.
      },
      get() { return this._src; },
      configurable: true
    });
    return el;
  };
  const realAppend = doc.documentElement.appendChild;
  doc.documentElement.appendChild = function (el) {
    if (el && el._src && el._src.indexOf('common.js') !== -1) {
      try {
        vm.runInContext(commonSrc, context);
        if (typeof el.onload === 'function') el.onload();
      } catch (e) {
        if (typeof el.onerror === 'function') el.onerror(e);
      }
    }
    if (typeof realAppend === 'function') return realAppend.call(this, el);
    return el;
  };

  return { window, context, posts, listeners, doc, FakeXHR, FakeFormData };
}

function boot() {
  const page = makePage();
  page.context.chrome = { runtime: { getURL: (p) => 'chrome-extension://wardentest/' + p } };
  vm.runInContext(contentSrc, page.context, { filename: 'content.js' });
  return page;
}

// ------------------------------------------------------------------- tests --
(async function main() {
  const page = boot();
  const w = page.window;

  check('common.js loaded into the page realm', !!(w.WARDEN && w.WARDEN.extractUrls));
  check('fetch wrapped', typeof w.fetch === 'function');

  // 1. fetch passes through with identical arguments and returns its result.
  const args = ['https://api.example.com/v1/post', { method: 'POST', body: 'note=https://pastebin.com/raw/xyz' }];
  const res = await w.fetch(args[0], args[1]);
  check('fetch passes through', res && res.ok === true && w.__fetchCalls.length === 1);
  check('fetch arguments unchanged', w.__fetchCalls[0][0] === args[0] && w.__fetchCalls[0][1] === args[1]);
  await new Promise((r) => setTimeout(r, 0));
  const fetchPosts = page.posts.filter((p) => p.data && p.data.kind === 'fetch');
  check('fetch postMessage sent', fetchPosts.length >= 1, page.posts.length);
  if (fetchPosts.length) {
    check(
      'fetch body URL observed',
      fetchPosts.some((p) => p.data.text.indexOf('https://pastebin.com/raw/xyz') !== -1),
      fetchPosts.map((p) => p.data.text)
    );
    check('fetch namespace', fetchPosts[0].data.ns === 'warden' && fetchPosts[0].data.dir === 'observe');
  }

  // 2. fetch with a JSON-ish object body.
  page.posts.length = 0;
  await w.fetch('https://api.example.com/send', { method: 'POST', body: { message: 'see https://github.com/a/b' } });
  await new Promise((r) => setTimeout(r, 0));
  const objPosts = page.posts.filter((p) => p.data.kind === 'fetch');
  check('fetch object body scanned', objPosts.some((p) => p.data.text.indexOf('https://github.com/a/b') !== -1), objPosts.map((p) => p.data.text));

  // 3. Blob body must be skipped, not consumed.
  page.posts.length = 0;
  const blob = new w.Blob(['https://should-not-be-read.example/x'], { type: 'text/plain' });
  await w.fetch('https://api.example.com/blob', { method: 'POST', body: blob });
  await new Promise((r) => setTimeout(r, 0));
  check('fetch Blob body skipped', !page.posts.some((p) => p.data.kind === 'fetch' && p.data.text.indexOf('should-not-be-read') !== -1), page.posts.length);
  check('fetch Blob passed through untouched', w.__fetchCalls[w.__fetchCalls.length - 1][1].body === blob);

  // 4. XHR: original send/open still run, URL and body observed.
  page.posts.length = 0;
  const xhr = new w.XMLHttpRequest();
  xhr.open('POST', 'https://hooks.slack.com/services/T/B');
  const xhrBody = 'payload=https%3A%2F%2Fdocs.google.com%2Fdocument%2Fd%2Fabc';
  const sendResult = xhr.send(xhrBody);
  check('xhr open recorded by wrapper', xhr.opened && xhr.opened.url === 'https://hooks.slack.com/services/T/B');
  check('xhr send passes through', sendResult === 'sent' && xhr.sent[0] === xhrBody);
  check('xhr send arguments unchanged', xhr.sent.length === 1);
  await new Promise((r) => setTimeout(r, 0));
  const xhrPosts = page.posts.filter((p) => p.data.kind === 'xhr');
  check('xhr postMessage sent', xhrPosts.length >= 1, page.posts.length);
  check('xhr URL observed', xhrPosts.some((p) => p.data.text.indexOf('https://hooks.slack.com/services/T/B') !== -1), xhrPosts.map((p) => p.data.text));
  check('xhr body URL observed', xhrPosts.some((p) => p.data.text.indexOf('docs.google.com') !== -1), xhrPosts.map((p) => p.data.text));
  check('xhr adds no enumerable expando', Object.keys(xhr).indexOf('__wardenUrl') === -1, Object.keys(xhr));

  // 5. sendBeacon: original still called, returns its value, body observed.
  page.posts.length = 0;
  const beaconData = new w.FormData();
  beaconData.append('msg', 'https://intranet.example.com/wiki/page');
  const beaconResult = w.navigator.sendBeacon('https://telemetry.example.com/collect', beaconData);
  check('beacon passes through', beaconResult === true && w.__beacons.length === 1);
  await new Promise((r) => setTimeout(r, 0));
  const beaconPosts = page.posts.filter((p) => p.data.kind === 'beacon');
  check('beacon postMessage sent', beaconPosts.length >= 1, page.posts.length);
  check('beacon FormData scanned', beaconPosts.some((p) => p.data.text.indexOf('https://intranet.example.com/wiki/page') !== -1), beaconPosts.map((p) => p.data.text));

  // 6. form submit in the capture phase.
  page.posts.length = 0;
  const form = {
    tagName: 'FORM',
    elements: [
      { tagName: 'INPUT', type: 'text', value: 'here is the link https://trello.com/c/abc123' },
      { tagName: 'INPUT', type: 'hidden', value: 'https://should-not-leak.example/x' },
      { tagName: 'INPUT', type: 'password', value: 'hunter2-via-https://leak.example/p' },
      { tagName: 'INPUT', type: 'text', value: '' },
      { tagName: 'INPUT', type: 'file', value: 'C:\\secret' }
    ],
    action: 'https://app.example.com/submit'
  };
  const submitHandlers = page.listeners.submit || [];
  check('submit listener registered', submitHandlers.length === 1);
  submitHandlers[0]({ target: form });
  await new Promise((r) => setTimeout(r, 0));
  const formPosts = page.posts.filter((p) => p.data.kind === 'form_submit');
  check('form_submit postMessage sent', formPosts.length === 1, page.posts.map((p) => p.data));
  if (formPosts.length) {
    check('form field URL observed', formPosts[0].data.text.indexOf('https://trello.com/c/abc123') !== -1, formPosts[0].data.text);
    check('form hidden field excluded', formPosts[0].data.text.indexOf('should-not-leak') === -1, formPosts[0].data.text);
    check('form password field excluded', formPosts[0].data.text.indexOf('hunter2') === -1, formPosts[0].data.text);
    check('form file field excluded', formPosts[0].data.text.indexOf('secret') === -1, formPosts[0].data.text);
  }

  // 7. a submit event whose target is an input inside a form.
  page.posts.length = 0;
  const outerForm = { tagName: 'FORM', elements: [{ tagName: 'INPUT', type: 'text', value: 'https://notion.so/page123' }], action: '' };
  submitHandlers[0]({ target: { tagName: 'INPUT', form: outerForm } });
  await new Promise((r) => setTimeout(r, 0));
  check('form_submit via inner input', page.posts.some((p) => p.data.kind === 'form_submit' && p.data.text.indexOf('https://notion.so/page123') !== -1), page.posts.length);

  // 8. filenames must not be emitted (the shared extractor does the filtering).
  page.posts.length = 0;
  await w.fetch('https://api.example.com/x', { method: 'POST', body: 'files: setup.py main.rs config.toml README.md' });
  await new Promise((r) => setTimeout(r, 0));
  const falsePosts = page.posts.filter((p) => p.data.kind === 'fetch' && /setup\.py|main\.rs|config\.toml|README\.md/.test(p.data.text));
  check('filenames never forwarded', falsePosts.length === 0, falsePosts.map((p) => p.data.text));

  // 9. the wrapper never throws even when the page's API does.
  w.fetch = function () {
    throw new Error('boom');
  };
  let threw = false;
  try {
    await w.fetch('https://api.example.com/nope');
  } catch (e) {
    threw = true;
  }
  check('replaced fetch is the page\'s own (sanity)', threw === true);

  // 10. postMessage payload is always cloneable primitives.
  const bad = page.posts.filter((p) => p.data && typeof p.data.text !== 'string');
  check('every payload carries a string body', bad.length === 0, bad.length);

  console.log('\n' + pass + ' passed, ' + fail + ' failed');
  if (fail > 0) process.exitCode = 1;
})();
