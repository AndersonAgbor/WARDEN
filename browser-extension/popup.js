/* WARDEN browser capture channel — toolbar popup.
 *
 * One-click per-site opt-out (FR-BX-08) plus an honest statement of whether
 * observation is actually possible right now (FR-BX-09), and the one-click
 * per-site block/unblock with the live rule count (SRS C-06). Renders with
 * textContent only; never innerHTML with observed data.
 */

(function () {
  'use strict';

  var W = WARDEN;
  var state = null;

  var elHost = document.getElementById('host');
  var elDetail = document.getElementById('detail');
  var elDot = document.getElementById('dot');
  var elStatus = document.getElementById('status-text');
  var elToggle = document.getElementById('site-toggle');
  var elBlockDot = document.getElementById('block-dot');
  var elBlockText = document.getElementById('block-text');
  var elBlockToggle = document.getElementById('block-toggle');
  var elNative = document.getElementById('native');

  function setStatus(kind, text) {
    elDot.className = 'dot ' + kind;
    elStatus.textContent = text;
  }

  function setBlockStatus(kind, text) {
    elBlockDot.className = 'dot ' + kind;
    elBlockText.textContent = text;
  }

  function send(message) {
    return new Promise(function (resolve) {
      chrome.runtime.sendMessage(message, function (response) {
        void chrome.runtime.lastError;
        resolve(response || null);
      });
    });
  }

  /** Blocking row + one-click per-site block/unblock for the active tab. */
  function renderBlocking() {
    var blocking = state && state.blocking ? state.blocking : null;

    if (!state || !state.ok || !state.url || !state.host) {
      elBlockToggle.hidden = true;
    } else {
      var blocked = !!(blocking && blocking.blocked);
      elBlockToggle.hidden = false;
      elBlockToggle.textContent = blocked ? 'Unblock this site' : 'Block this site';
      elBlockToggle.dataset.blocked = blocked ? '1' : '0';
      elBlockToggle.className = blocked ? 'block' : 'block primary';
    }

    if (!blocking) {
      setBlockStatus('', 'Blocking: unknown');
      return;
    }
    if (blocking.enabled !== true) {
      setBlockStatus('off', 'Blocking: off (default)');
    } else if (blocking.blocked) {
      setBlockStatus('warn', 'Blocking: on — this site is blocked (' + blocking.ruleCount + ' domains)');
    } else {
      setBlockStatus('on', 'Blocking: on — ' + blocking.ruleCount + ' domains');
    }
  }

  function render() {
    if (!state || !state.ok) {
      elHost.textContent = 'Unavailable';
      elDetail.textContent = 'The background worker did not answer. Reopen the popup.';
      setStatus('off', 'Unknown');
      elToggle.hidden = true;
      renderBlocking();
      return;
    }

    if (!state.url) {
      elHost.textContent = 'No web page';
      elDetail.textContent = 'This tab is not an http/https page, so there is nothing to observe.';
      setStatus('off', 'Idle');
      elToggle.hidden = true;
    } else {
      elHost.textContent = state.host || '(unknown host)';
      elDetail.textContent = state.url;
      if (!state.permitted) {
        setStatus('warn', 'Not enabled — host permission missing');
      } else if (state.excluded) {
        setStatus('off', 'Excluded — this site is not observed');
      } else if (state.incognito) {
        setStatus('warn', 'Private window');
      } else {
        setStatus('on', 'Observing URLs on this site');
      }

      elToggle.hidden = false;
      elToggle.textContent = state.excluded ? 'Observe this site again' : "Don't observe this site";
      elToggle.dataset.excluded = state.excluded ? '1' : '0';
    }

    renderBlocking();

    if (state.native && state.native.lastError) {
      elNative.textContent = 'Native host: not reachable (' + state.native.lastError + ')';
    } else if (state.native && state.native.sent > 0) {
      elNative.textContent = 'Native host: ' + state.native.sent + ' observation(s) delivered this session.';
    } else {
      elNative.textContent = 'Native host: waiting for the first observation.';
    }
  }

  function refresh() {
    return send({ ns: 'warden-ext', cmd: 'siteState' }).then(function (response) {
      state = response;
      render();
    });
  }

  elToggle.addEventListener('click', function () {
    if (!state || !state.host) return;
    var makeExcluded = elToggle.dataset.excluded !== '1';
    elToggle.disabled = true;
    send({ ns: 'warden-ext', cmd: 'setSiteExcluded', host: state.host, excluded: makeExcluded }).then(function () {
      elToggle.disabled = false;
      refresh();
    });
  });

  elBlockToggle.addEventListener('click', function () {
    if (!state || !state.host) return;
    var makeBlocked = elBlockToggle.dataset.blocked !== '1';
    elBlockToggle.disabled = true;
    send({ ns: 'warden-ext', cmd: 'setSiteBlocked', host: state.host, blocked: makeBlocked }).then(function () {
      elBlockToggle.disabled = false;
      refresh();
    });
  });

  document.getElementById('open-options').addEventListener('click', function () {
    chrome.runtime.openOptionsPage();
    window.close();
  });

  document.getElementById('open-onboarding').addEventListener('click', function () {
    chrome.tabs.create({ url: chrome.runtime.getURL('onboarding.html') });
    window.close();
  });

  // Surface the frozen contract constants in the tooltip for support purposes.
  document.body.title =
    'host=' + W.NATIVE_HOST + ' contract=v' + W.WIRE_VERSION + ' maxUrl=' + W.MAX_URL_LEN + 'B';

  refresh();
})();
