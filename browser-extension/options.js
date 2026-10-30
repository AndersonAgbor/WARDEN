/* WARDEN browser capture channel — options page.
 *
 * FR-BX-08: the per-site exclusion list, persisted in chrome.storage.local and
 * edited here as well as from the popup.
 * FR-BX-09: host permission granted/revoked on demand, with an honest status.
 * FR-BX-12: incognito observation is opt-in and off by default.
 * SRS C-06: site blocking is opt-in; the master toggle and the user's own
 * domain list live here, validated with the shared blocklist.js logic.
 *
 * All rendering uses textContent; the exclusion list and the blocked-domain
 * list are user input and must never be interpolated into HTML.
 */

(function () {
  'use strict';

  var W = WARDEN;
  var B = WARDEN_BLOCK;
  var ALL_ORIGINS = { origins: ['<all_urls>'] };

  var els = {
    adminLock: document.getElementById('admin-lock'),
    adminLogin: document.getElementById('admin-login'),
    adminPassword: document.getElementById('admin-password'),
    adminSubmit: document.getElementById('admin-submit'),
    adminError: document.getElementById('admin-error'),
    permDot: document.getElementById('perm-dot'),
    permText: document.getElementById('perm-text'),
    permNote: document.getElementById('perm-note'),
    grant: document.getElementById('grant'),
    revoke: document.getElementById('revoke'),
    hostInput: document.getElementById('host-input'),
    addHost: document.getElementById('add-host'),
    hostList: document.getElementById('host-list'),
    blockingEnabled: document.getElementById('blocking-enabled'),
    blockingNote: document.getElementById('blocking-note'),
    customList: document.getElementById('custom-blocklist'),
    customCount: document.getElementById('custom-count'),
    blockingInvalid: document.getElementById('blocking-invalid'),
    saveBlocklist: document.getElementById('save-blocklist'),
    refreshBlocklist: document.getElementById('refresh-blocklist'),
    ruleCount: document.getElementById('rule-count'),
    incognito: document.getElementById('incognito'),
    incognitoNote: document.getElementById('incognito-note'),
    nativeNote: document.getElementById('native-note'),
    kHost: document.getElementById('k-host'),
    kVersion: document.getElementById('k-version'),
    kMaxUrl: document.getElementById('k-maxurl'),
    kMaxBody: document.getElementById('k-maxbody'),
    kSent: document.getElementById('k-sent'),
    kDropped: document.getElementById('k-dropped'),
    clearStats: document.getElementById('clear-stats'),
    saveNote: document.getElementById('save-note')
  };

  var config = null;
  var lockReady = Promise.resolve(null);

  function send(message) {
    return new Promise(function (resolve) {
      chrome.runtime.sendMessage(message, function (response) {
        void chrome.runtime.lastError;
        resolve(response || null);
      });
    });
  }

  // The background worker independently checks the page's per-tab grant for
  // every options request; this form is only the user-facing lock surface.
  els.adminLogin.addEventListener('submit', function (event) {
    event.preventDefault();
    els.adminError.textContent = '';
    els.adminSubmit.disabled = true;
    els.adminSubmit.textContent = 'VERIFYING…';
    lockReady.then(function () {
      return send({ ns: 'warden-ext', cmd: 'adminAuth', password: els.adminPassword.value });
    }).then(function (response) {
      if (!response || !response.ok) {
        els.adminError.textContent = response && response.error ? response.error : 'Could not verify with WARDEN.';
        els.adminSubmit.disabled = false;
        els.adminSubmit.textContent = 'Unlock settings';
        els.adminPassword.focus();
        els.adminPassword.select();
        return;
      }
      els.adminPassword.value = '';
      els.adminLock.hidden = true;
      refresh();
    });
  });

  function flash(text) {
    els.saveNote.textContent = text || '';
    if (!text) return;
    window.setTimeout(function () {
      if (els.saveNote.textContent === text) els.saveNote.textContent = '';
    }, 2200);
  }

  // ------------------------------------------------------------------ //
  // Permission state
  // ------------------------------------------------------------------ //

  function renderPermission(permitted) {
    els.permDot.className = 'dot ' + (permitted ? 'on' : 'off');
    els.permText.textContent = permitted ? 'Enabled' : 'Not enabled';
    els.permNote.textContent = permitted
      ? 'WARDEN can observe the sites you visit.'
      : 'WARDEN is installed but observing nothing right now. Click "Enable observation" to grant access to page URLs.';
    els.grant.disabled = permitted;
    els.revoke.disabled = !permitted;
  }

  function refreshPermission() {
    return chrome.permissions
      .contains(ALL_ORIGINS)
      .then(renderPermission)
      .catch(function () {
        renderPermission(false);
      });
  }

  els.grant.addEventListener('click', function () {
    // chrome.permissions.request must run inside the user gesture; do not
    // await anything before this call.
    try {
      chrome.permissions.request(ALL_ORIGINS, function (granted) {
        void chrome.runtime.lastError;
        renderPermission(granted === true);
        if (granted) flash('Observation enabled.');
      });
    } catch (e) {
      els.permNote.textContent = 'The browser refused the request: ' + String(e && e.message ? e.message : e);
    }
  });

  els.revoke.addEventListener('click', function () {
    chrome.permissions.remove(ALL_ORIGINS, function (removed) {
      void chrome.runtime.lastError;
      renderPermission(removed ? false : true);
      if (removed) flash('Observation disabled. Nothing will be captured.');
    });
  });

  // ------------------------------------------------------------------ //
  // Exclusion list
  // ------------------------------------------------------------------ //

  function renderHosts(hosts) {
    els.hostList.textContent = '';
    if (!hosts || hosts.length === 0) {
      var empty = document.createElement('li');
      var text = document.createElement('span');
      text.className = 'muted';
      text.textContent = 'No excluded sites. WARDEN observes everything it is permitted to see.';
      empty.appendChild(text);
      els.hostList.appendChild(empty);
      return;
    }
    hosts.forEach(function (host) {
      var li = document.createElement('li');
      var code = document.createElement('code');
      code.textContent = host; // textContent only — never innerHTML
      var remove = document.createElement('button');
      remove.className = 'danger';
      remove.textContent = 'Remove';
      remove.addEventListener('click', function () {
        var next = hosts.filter(function (h) {
          return h !== host;
        });
        saveHosts(next, 'Removed ' + host + '.');
      });
      li.appendChild(code);
      li.appendChild(remove);
      els.hostList.appendChild(li);
    });
  }

  function saveHosts(hosts, note) {
    return send({ ns: 'warden-ext', cmd: 'setExcludedHosts', hosts: hosts }).then(function (response) {
      if (response && response.ok) {
        config.excludedHosts = response.hosts;
        renderHosts(response.hosts);
        if (note) flash(note);
      } else {
        flash('Could not save the list.');
      }
    });
  }

  function normaliseHost(raw) {
    var value = String(raw || '').trim().toLowerCase();
    if (value.length === 0) return '';
    // Accept a pasted URL and reduce it to its host.
    if (value.indexOf('://') !== -1) value = W.hostOf(value);
    value = value.replace(/^\.+/, '').replace(/\.+$/, '');
    var slash = value.indexOf('/');
    if (slash !== -1) value = value.slice(0, slash);
    var colon = value.indexOf(':');
    if (colon !== -1 && /^\d+$/.test(value.slice(colon + 1))) value = value.slice(0, colon);
    if (!W.isHostnameish(value)) return '';
    return value;
  }

  els.addHost.addEventListener('click', function () {
    var host = normaliseHost(els.hostInput.value);
    if (host.length === 0) {
      flash('Enter a hostname such as example.com.');
      return;
    }
    var current = config && Array.isArray(config.excludedHosts) ? config.excludedHosts : [];
    if (current.indexOf(host) !== -1) {
      flash(host + ' is already excluded.');
      return;
    }
    els.hostInput.value = '';
    saveHosts(current.concat([host]), 'No longer observing ' + host + '.');
  });

  els.hostInput.addEventListener('keydown', function (event) {
    if (event.key === 'Enter') els.addHost.click();
  });

  // ------------------------------------------------------------------ //
  // Blocking (SRS C-06)
  // ------------------------------------------------------------------ //

  function renderBlockingNote(enabled) {
    els.blockingNote.textContent = enabled
      ? 'On. Listed hosts are blocked in this browser only; other applications are unaffected.'
      : 'Off — the default. No blocking rules are installed.';
  }

  function renderRuleCount(count) {
    els.ruleCount.textContent = 'Blocked domains now in effect: ' + (count || 0) + '.';
  }

  function renderCustomCount(valid, invalid) {
    var v = Array.isArray(valid) ? valid.length : 0;
    var bad = Array.isArray(invalid) ? invalid : [];
    els.customCount.textContent = v + ' valid, ' + bad.length + ' invalid';
    els.blockingInvalid.textContent =
      bad.length > 0 ? 'Ignored: ' + bad.slice(0, 8).join(', ') + (bad.length > 8 ? ', …' : '') : '';
  }

  function renderBlocking(info) {
    if (!info) return;
    els.blockingEnabled.checked = info.enabled === true;
    renderBlockingNote(info.enabled === true);
    renderRuleCount(info.ruleCount);
    if (Array.isArray(info.customBlocklist)) {
      els.customList.value = info.customBlocklist.join('\n');
      renderCustomCount(info.customBlocklist, []);
    }
  }

  function refreshBlocking() {
    return send({ ns: 'warden-ext', cmd: 'getBlockingStatus' }).then(function (response) {
      if (response && response.ok) renderBlocking(response);
      return response;
    });
  }

  // Live validation as the user types; the background re-validates on save and
  // is authoritative, so both sides use the same blocklist.js logic.
  els.customList.addEventListener('input', function () {
    var parsed = B.parseList(els.customList.value);
    renderCustomCount(parsed.valid, parsed.invalid);
  });

  function saveCustom(note) {
    return send({ ns: 'warden-ext', cmd: 'setCustomBlocklist', text: els.customList.value }).then(
      function (response) {
        if (!response || !response.ok) {
          flash('Could not save the blocked domains.');
          return;
        }
        renderCustomCount(response.valid, response.invalid);
        renderRuleCount(response.ruleCount);
        if (note) flash(note);
      }
    );
  }

  // Save when the field is left, or on demand; never mid-keystroke.
  els.customList.addEventListener('change', function () {
    saveCustom('Blocked domains saved.');
  });

  els.saveBlocklist.addEventListener('click', function () {
    saveCustom('Blocked domains saved.');
  });

  els.blockingEnabled.addEventListener('change', function () {
    var value = els.blockingEnabled.checked;
    els.blockingEnabled.disabled = true;
    send({ ns: 'warden-ext', cmd: 'setBlockingEnabled', value: value }).then(function (response) {
      els.blockingEnabled.disabled = false;
      if (!response || !response.ok) {
        flash('Could not change the blocking setting.');
        return refreshBlocking();
      }
      renderBlockingNote(response.enabled === true);
      renderRuleCount(response.ruleCount);
      flash(value ? 'Blocking enabled.' : 'Blocking disabled — all rules removed.');
      return undefined;
    });
  });

  els.refreshBlocklist.addEventListener('click', function () {
    els.refreshBlocklist.disabled = true;
    send({ ns: 'warden-ext', cmd: 'refreshBlocklist' }).then(function (response) {
      els.refreshBlocklist.disabled = false;
      if (!response) {
        flash('The background worker did not answer. Reopen this page.');
        return;
      }
      renderBlockingNote(response.enabled === true);
      renderRuleCount(response.ruleCount);
      if (!response.ok) {
        flash(
          response.enabled === true
            ? 'Agent unreachable — the existing rules were kept.'
            : 'Blocking is off, so no rules are installed.'
        );
        return;
      }
      if (response.enabled !== true) {
        flash('Agent blocklist fetched. Blocking is off, so no rules are installed yet.');
        return;
      }
      flash('Blocklist refreshed: ' + (response.ruleCount || 0) + ' domain(s) in effect.');
    });
  });

  // ------------------------------------------------------------------ //
  // Incognito
  // ------------------------------------------------------------------ //

  els.incognito.addEventListener('change', function () {
    var value = els.incognito.checked;
    send({ ns: 'warden-ext', cmd: 'setObserveIncognito', value: value }).then(function (response) {
      if (response && response.ok) {
        config.observeIncognito = response.value;
        flash(value ? 'Private-window observation enabled.' : 'Private-window observation disabled.');
        renderIncognitoNote();
      }
    });
  });

  function renderIncognitoNote() {
    if (!config) return;
    if (!config.observeIncognito) {
      els.incognitoNote.textContent = 'Off. Nothing from a private window is observed.';
    } else {
      els.incognitoNote.textContent =
        'On. Pages in private windows will be observed, subject to the exclusion list. The browser must also allow this extension in incognito.';
    }
  }

  // ------------------------------------------------------------------ //
  // Capture channels
  // ------------------------------------------------------------------ //

  var kindInputs = Array.prototype.slice.call(document.querySelectorAll('input[data-kind]'));

  function renderKinds(observe) {
    kindInputs.forEach(function (input) {
      input.checked = observe[input.dataset.kind] !== false;
    });
  }

  kindInputs.forEach(function (input) {
    input.addEventListener('change', function () {
      var value = {};
      kindInputs.forEach(function (other) {
        value[other.dataset.kind] = other.checked;
      });
      send({ ns: 'warden-ext', cmd: 'setObserve', value: value }).then(function (response) {
        if (response && response.ok) {
          config.observe = response.value;
          renderKinds(response.value);
          flash('Capture channels updated.');
        }
      });
    });
  });

  // ------------------------------------------------------------------ //
  // Native host panel
  // ------------------------------------------------------------------ //

  function renderNative(info, constants) {
    if (info && info.lastError) {
      els.nativeNote.textContent = 'Not reachable: ' + info.lastError;
    } else {
      els.nativeNote.textContent = 'Ready. Messages are sent only to the local host below.';
    }
    els.kHost.textContent = constants.host;
    els.kVersion.textContent = String(constants.version);
    els.kMaxUrl.textContent = String(constants.maxUrlLen);
    els.kMaxBody.textContent = String(Math.round(constants.maxBodyBytes / 1024));
    els.kSent.textContent = String((info && info.sent) || 0);
    els.kDropped.textContent = String((info && info.dropped) || 0);
  }

  els.clearStats.addEventListener('click', function () {
    send({ ns: 'warden-ext', cmd: 'clearStats' }).then(function () {
      flash('Counters reset.');
      refresh();
    });
  });

  // ------------------------------------------------------------------ //
  // Boot
  // ------------------------------------------------------------------ //

  function refresh() {
    return send({ ns: 'warden-ext', cmd: 'getConfig' }).then(function (response) {
      if (!response || !response.ok) return refreshPermission();
      config = response;
      renderHosts(response.excludedHosts);
      els.incognito.checked = response.observeIncognito === true;
      renderKinds(response.observe);
      renderIncognitoNote();
      renderBlocking(response.blocking);
      renderNative(response.native, response.constants);
      return refreshPermission();
    });
  }

  // Refreshing the page requires authentication again, even in the same tab.
  lockReady = send({ ns: 'warden-ext', cmd: 'adminLock' });
})();
