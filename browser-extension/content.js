/* WARDEN browser capture channel — MAIN-world observer (FR-BX-03 / FR-BX-04).
 *
 * Injected at document_start into the page's own JavaScript context so the
 * page's `fetch` / `XMLHttpRequest` / `sendBeacon` calls can be wrapped before
 * any application code runs. This recovers visibility into the paths
 * `webRequest` misses:
 *   - requests served from the in-memory cache
 *   - bodies that the page itself constructs and then never sends verbatim
 *
 * Hard rules:
 *   - NEVER break the wrapped APIs: every wrapper calls through with the
 *     original arguments, receivers and `this`, and re-throws nothing it did
 *     not receive.
 *   - NEVER block: all scanning is best-effort and bounded by the shared
 *     256 KiB / ~1 ms budget from common.js.
 *   - NEVER talk to the network. Results go out via window.postMessage only.
 *   - No `eval`, no remote code, no `innerHTML`.
 *
 * Extraction is delegated to the single shared implementation in common.js,
 * which is loaded asynchronously as a web-accessible extension resource and
 * cached process-wide to absorb later injections.
 */

(function () {
  'use strict';

  // ------------------------------------------------------------------ //
  // Shared-extractor loading
  // ------------------------------------------------------------------ //

  var pending = []; // captures queued while common.js loads

  function runCapture(text, kind) {
    if (typeof text !== 'string' || text.length === 0) return;
    if (text.length > 256 * 1024) text = text.slice(0, 256 * 1024);
    if (!window.WARDEN || typeof window.WARDEN.extractUrls !== 'function') {
      if (pending.length < 32) pending.push({ text: text, kind: kind, at: Date.now() });
      return;
    }
    var W = window.WARDEN;
    var urls = W.extractUrls(text, { max: W.MAX_URLS_PER_EVENT, deadline: Date.now() + W.BUDGET_MS });
    if (urls.length === 0) return;
    post(kind, urls.join('\n'));
  }

  function post(kind, text) {
    try {
      window.postMessage({ ns: 'warden', dir: 'observe', kind: kind, text: text }, window.location.origin);
    } catch (e) {
      // Some documents have an opaque origin; retry with the wildcard target.
      try {
        window.postMessage({ ns: 'warden', dir: 'observe', kind: kind, text: text }, '*');
      } catch (e2) {
        /* give up silently — capture must never break the page */
      }
    }
  }

  function drainPending() {
    var queued = pending;
    pending = [];
    var cutoff = Date.now() - 5000;
    for (var i = 0; i < queued.length; i++) {
      if (queued[i].at < cutoff) continue; // stale: the page has moved on
      runCapture(queued[i].text, queued[i].kind);
    }
  }

  function loadShared() {
    if (window.WARDEN && typeof window.WARDEN.extractUrls === 'function') {
      drainPending();
      return;
    }

    var runtime = typeof chrome !== 'undefined' && chrome.runtime ? chrome.runtime : null;
    if (!runtime || typeof runtime.getURL !== 'function') return;

    var root = document.head || document.documentElement;
    if (!root) {
      // Extremely early document_start can precede <html>; wait for it once.
      if (!document.__wardenWaiting) {
        document.__wardenWaiting = true;
        document.addEventListener(
          'readystatechange',
          function () {
            document.__wardenWaiting = false;
            loadShared();
          },
          { once: true }
        );
      }
      return;
    }

    // Already requested by an earlier injection into this same realm.
    if (root.getAttribute('data-warden-common') === '1') return;
    root.setAttribute('data-warden-common', '1');

    try {
      var script = document.createElement('script');
      script.src = runtime.getURL('common.js');
      script.async = false;
      script.onload = function () {
        drainPending();
      };
      script.onerror = function () {
        pending = [];
      };
      root.appendChild(script);
    } catch (e) {
      /* CSP on the page can block this; webRequest still covers most cases */
    }
  }

  loadShared();

  // ------------------------------------------------------------------ //
  // Small helpers
  // ------------------------------------------------------------------ //

  function safeUrl(value) {
    if (typeof value === 'string') return value;
    if (value && typeof value === 'object' && typeof value.url === 'string') return value.url;
    return '';
  }

  /**
   * Body values worth scanning. Body streams, Blobs and FormData-with-files
   * are skipped: consuming them would change the request the page sends.
   */
  function bodyText(value, depth) {
    var level = typeof depth === 'number' ? depth : 0;
    if (value === null || value === undefined || level > 3) return '';
    var t = typeof value;
    if (t === 'string') return value.length > 256 * 1024 ? value.slice(0, 256 * 1024) : value;
    if (t === 'number' || t === 'boolean') return '';
    if (t !== 'object') return '';

    if (typeof URLSearchParams !== 'undefined' && value instanceof URLSearchParams) {
      return String(value.toString()).slice(0, 256 * 1024);
    }
    if (typeof FormData !== 'undefined' && value instanceof FormData) {
      var entries = '';
      try {
        var iter = value.entries();
        var step = iter.next();
        var guard = 0;
        while (!step.done && guard < 64) {
          guard++;
          var pair = step.value;
          if (pair && typeof pair[1] === 'string') entries += pair[1] + '\n';
          if (entries.length > 256 * 1024) break;
          step = iter.next();
        }
      } catch (e) {
        return entries;
      }
      return entries;
    }
    // ArrayBuffer / typed array: decode only when it looks like text.
    if (typeof ArrayBuffer !== 'undefined' && (value instanceof ArrayBuffer || ArrayBuffer.isView(value))) {
      try {
        var view =
          value instanceof ArrayBuffer
            ? new Uint8Array(value)
            : new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
        if (view.byteLength === 0 || view.byteLength > 256 * 1024) return '';
        for (var i = 0; i < Math.min(view.byteLength, 256); i++) {
          if (view[i] === 0) return '';
        }
        return new TextDecoder('utf-8', { fatal: false }).decode(view);
      } catch (e) {
        return '';
      }
    }
    // Blob / ReadableStream / Document: not scannable without side effects.
    if (typeof Blob !== 'undefined' && value instanceof Blob) return '';
    if (typeof ReadableStream !== 'undefined' && value instanceof ReadableStream) return '';
    if (typeof Document !== 'undefined' && value instanceof Document) return '';

    if (Array.isArray(value)) {
      var chunks = [];
      for (var k = 0; k < value.length && k < 32; k++) {
        var piece = bodyText(value[k], level + 1);
        if (piece.length > 0) chunks.push(piece);
      }
      return chunks.join('\n');
    }
    // Plain object — typically a JSON body the application built by hand.
    var out = [];
    try {
      var keys = Object.keys(value);
      for (var n = 0; n < keys.length && n < 128; n++) {
        var sub = bodyText(value[keys[n]], level + 1);
        if (sub.length > 0) out.push(sub);
        if (out.length > 256) break;
      }
    } catch (e) {
      return out.join('\n');
    }
    return out.join('\n');
  }

  function scanBody(value, kind) {
    var text = bodyText(value, 0);
    if (text.length > 0) runCapture(text, kind);
  }

  // ------------------------------------------------------------------ //
  // FR-BX-03 — fetch
  // ------------------------------------------------------------------ //

  var nativeFetch = window.fetch;

  function wrappedFetch(input, init) {
    try {
      var url = safeUrl(input);
      if (url.indexOf('http') === 0) runCapture(url, 'fetch');

      if (init && typeof init === 'object' && init.body !== undefined && init.body !== null) {
        scanBody(init.body, 'fetch');
      }
      // A Request object as `input` carries its body in a stream; reading it
      // would consume the body the page is about to send, so it is skipped.
    } catch (e) {
      /* observation must never affect the request */
    }

    if (typeof nativeFetch !== 'function') return Promise.reject(new TypeError('fetch is not a function'));
    return nativeFetch.apply(this, arguments);
  }

  if (typeof nativeFetch === 'function' && !nativeFetch.__wardenWrapped) {
    try {
      Object.defineProperty(wrappedFetch, '__wardenWrapped', { value: true, enumerable: false });
      // Preserve identity hints some libraries probe for.
      Object.defineProperty(wrappedFetch, 'name', { value: 'fetch', configurable: true });
      Object.defineProperty(wrappedFetch, 'length', { value: nativeFetch.length, configurable: true });
      window.fetch = wrappedFetch;
    } catch (e) {
      /* leave the native fetch in place */
    }
  }

  // ------------------------------------------------------------------ //
  // FR-BX-03 — XMLHttpRequest.prototype.send
  // ------------------------------------------------------------------ //

  if (typeof XMLHttpRequest !== 'undefined' && XMLHttpRequest.prototype) {
    var proto = XMLHttpRequest.prototype;
    var nativeSend = proto.send;

    // Request URLs recorded by open() are held in a WeakMap rather than as an
    // expando on the instance, so the wrapper adds nothing enumerable that a
    // page could detect or tamper with.
    var openUrls = typeof WeakMap === 'function' ? new WeakMap() : null;

    if (typeof nativeSend === 'function' && !nativeSend.__wardenWrapped) {
      var wrappedSend = function (body) {
        try {
          var url = '';
          if (openUrls) {
            try {
              url = openUrls.get(this) || '';
            } catch (e) {
              url = '';
            }
          }
          if (url.length === 0) {
            try {
              // responseURL is only populated after completion, but it is the
              // only fallback when open() predates the wrapper.
              if (typeof this.responseURL === 'string') url = this.responseURL;
            } catch (e) {
              url = '';
            }
          }
          if (url.indexOf('http') === 0) runCapture(url, 'xhr');
          if (body !== undefined && body !== null) scanBody(body, 'xhr');
        } catch (e) {
          /* ignore */
        }
        return nativeSend.apply(this, arguments);
      };

      try {
        Object.defineProperty(wrappedSend, '__wardenWrapped', { value: true, enumerable: false });
        Object.defineProperty(wrappedSend, 'name', { value: 'send', configurable: true });
        proto.send = wrappedSend;
      } catch (e) {
        /* ignore */
      }
    }

    // Remember the URL from open() so send() can report it. Purely additive.
    var nativeOpen = proto.open;
    if (typeof nativeOpen === 'function' && !nativeOpen.__wardenWrapped) {
      var wrappedOpen = function (method, url) {
        try {
          var text = typeof url === 'string' ? url : '';
          if (text.length === 0 && url && typeof url === 'object' && typeof url.href === 'string') text = url.href;
          if (openUrls && text.length > 0) openUrls.set(this, text.slice(0, 8192));
        } catch (e) {
          /* ignore */
        }
        return nativeOpen.apply(this, arguments);
      };
      try {
        Object.defineProperty(wrappedOpen, '__wardenWrapped', { value: true, enumerable: false });
        Object.defineProperty(wrappedOpen, 'name', { value: 'open', configurable: true });
        proto.open = wrappedOpen;
      } catch (e) {
        /* ignore */
      }
    }
  }

  // ------------------------------------------------------------------ //
  // FR-BX-03 — navigator.sendBeacon
  // ------------------------------------------------------------------ //

  if (typeof navigator !== 'undefined' && typeof navigator.sendBeacon === 'function') {
    var nativeBeacon = navigator.sendBeacon;
    if (!nativeBeacon.__wardenWrapped) {
      var wrappedBeacon = function (url, data) {
        try {
          var text = safeUrl(url);
          if (text.indexOf('http') === 0) runCapture(text, 'beacon');
          if (data !== undefined && data !== null) scanBody(data, 'beacon');
        } catch (e) {
          /* ignore */
        }
        return nativeBeacon.apply(this, arguments);
      };
      try {
        Object.defineProperty(wrappedBeacon, '__wardenWrapped', { value: true, enumerable: false });
        Object.defineProperty(wrappedBeacon, 'name', { value: 'sendBeacon', configurable: true });
        navigator.sendBeacon = wrappedBeacon;
      } catch (e) {
        /* ignore */
      }
    }
  }

  // ------------------------------------------------------------------ //
  // FR-BX-04 — form submissions (capture phase, before the page's own handler)
  // ------------------------------------------------------------------ //

  function fieldValues(form) {
    var out = '';
    var elements;
    try {
      elements = form.elements;
    } catch (e) {
      return '';
    }
    var length = 0;
    try {
      length = elements ? elements.length : 0;
    } catch (e) {
      return '';
    }
    for (var i = 0; i < length && i < 256; i++) {
      var el = elements[i];
      if (!el || el.disabled) continue;
      var type = '';
      try {
        type = String(el.type || '').toLowerCase();
      } catch (e) {
        type = '';
      }
      // Passwords and files are excluded by design: a URL never needs them,
      // and shipping them to the host would be a credential-handling bug.
      if (type === 'password' || type === 'file' || type === 'hidden') continue;
      var value = '';
      try {
        value = typeof el.value === 'string' ? el.value : '';
      } catch (e) {
        continue;
      }
      if (value.length === 0) continue;
      out += value + '\n';
      if (out.length > 256 * 1024) break;
    }
    return out;
  }

  function onFormSubmit(event) {
    try {
      var target = event && event.target;
      if (!target) return;
      var form = null;
      if (target.tagName && String(target.tagName).toLowerCase() === 'form') form = target;
      else if (target.form) form = target.form;
      if (!form) return;

      var text = fieldValues(form);
      if (text.length > 0) runCapture(text, 'form_submit');
    } catch (e) {
      /* ignore */
    }
  }

  // Capture phase on the window: runs before page-level handlers, but never
  // calls preventDefault or stopPropagation, so submission is unaffected.
  window.addEventListener('submit', onFormSubmit, true);

  // FormData built by hand and handed to fetch is covered by the fetch hook;
  // this covers the classic <form> path that never goes through fetch/XHR.
})();
