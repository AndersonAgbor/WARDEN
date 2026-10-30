/* WARDEN browser capture channel — ISOLATED-world bridge.
 *
 * Runs before content.js (manifest ordering) so the listener exists before the
 * MAIN-world hooks can post anything.
 *
 * The MAIN world cannot reach chrome.runtime, so this script is the only
 * channel between page-observed activity and the service worker. It does:
 *   1. validate window.postMessage payloads (same window, exact namespace,
 *      expected direction, known kind, bounded text)
 *   2. ask the service worker whether this site is observable, cheaply, by
 *      letting the worker apply the exclusion list and permission checks
 *   3. forward with chrome.runtime.sendMessage
 *
 * Nothing here reads the DOM, and nothing here makes a network request
 * (FR-BX-07).
 */

(function () {
  'use strict';

  var NS = 'warden';
  var DIR = 'observe';
  var KINDS = { fetch: 1, xhr: 1, beacon: 1, form_submit: 1 };
  var MAX_TEXT = 256 * 1024; // mirrors FR-BX-06's 256 KiB body budget

  /** Rate limiter: the page can post at will, and we must not amplify it. */
  var WINDOW_MS = 1000;
  var MAX_PER_WINDOW = 40;
  var budget = { start: 0, count: 0 };

  function withinBudget() {
    var now = Date.now();
    if (now - budget.start >= WINDOW_MS) {
      budget.start = now;
      budget.count = 0;
    }
    budget.count += 1;
    return budget.count <= MAX_PER_WINDOW;
  }

  function onMessage(event) {
    // Only same-window messages: a cross-origin frame must not be able to
    // inject observations into this tab.
    if (event.source !== window) return;
    if (event.origin !== window.location.origin && event.origin !== 'null') {
      // Same-window posts always carry the page's own origin (or "null" for
      // opaque origins such as sandboxed iframes / data: documents).
      return;
    }

    var data = event.data;
    if (!data || typeof data !== 'object') return;
    if (data.ns !== NS || data.dir !== DIR) return;

    var kind = data.kind;
    if (KINDS[kind] !== 1) return;

    var text = data.text;
    if (typeof text !== 'string' || text.length === 0) return;
    if (text.length > MAX_TEXT) text = text.slice(0, MAX_TEXT);

    if (!withinBudget()) return;

    var url = '';
    try {
      url = String(window.location.href || '');
    } catch (e) {
      url = '';
    }

    try {
      chrome.runtime.sendMessage(
        { ns: NS, dir: DIR, kind: kind, text: text, page: url.slice(0, 512) },
        function () {
          // The service worker may answer {ok:false} when the site is opted
          // out or the host permission is missing. Read lastError so Chrome
          // does not log an unchecked-runtime-error warning; the page must
          // never learn the outcome either way.
          void chrome.runtime.lastError;
        }
      );
    } catch (e) {
      // Extension context invalidated (reload/update). Stay silent.
    }
  }

  window.addEventListener('message', onMessage, false);
})();
