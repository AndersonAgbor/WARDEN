/* WARDEN browser capture channel — onboarding / permission request page.
 *
 * This is the one place the optional `<all_urls>` host permission is asked
 * for (SRS FR-BX-09). chrome.permissions.request is called directly inside the
 * click handler, because it must run within a user gesture.
 *
 * While the permission is absent the extension degrades to "not enabled":
 * no listener fires, nothing is observed, and nothing is sent.
 */

(function () {
  'use strict';

  var ALL_ORIGINS = { origins: ['<all_urls>'] };

  var dot = document.getElementById('perm-dot');
  var text = document.getElementById('perm-text');
  var detail = document.getElementById('perm-detail');
  var note = document.getElementById('note');
  var grant = document.getElementById('grant');
  var skip = document.getElementById('skip');

  function render(permitted) {
    dot.className = 'dot ' + (permitted ? 'on' : 'off');
    text.textContent = permitted ? 'Observation enabled' : 'Not enabled — nothing is being observed';
    detail.textContent = permitted
      ? 'You can revoke this at any time from the options page, and exclude individual sites there.'
      : 'The extension is installed and idle. It will stay idle until you grant access below.';
    grant.disabled = permitted;
    grant.textContent = permitted ? 'Enabled' : 'Enable observation';
  }

  function check() {
    chrome.permissions
      .contains(ALL_ORIGINS)
      .then(render)
      .catch(function () {
        render(false);
      });
  }

  grant.addEventListener('click', function () {
    note.className = '';
    note.textContent = 'Waiting for your decision…';
    try {
      // No await before this call: the request must ride the user gesture.
      chrome.permissions.request(ALL_ORIGINS, function (granted) {
        void chrome.runtime.lastError;
        if (granted) {
          note.textContent = 'Observations will now reach the WARDEN agent on this machine.';
          render(true);
          window.setTimeout(function () {
            window.close();
          }, 1200);
        } else {
          note.className = 'denied';
          note.textContent =
            'Permission was not granted, so nothing will be observed. You can try again here or from the options page.';
          render(false);
        }
      });
    } catch (e) {
      note.className = 'denied';
      note.textContent = 'The browser refused the request: ' + String(e && e.message ? e.message : e);
    }
  });

  skip.addEventListener('click', function () {
    window.close();
  });

  // The host name is shown so the user can check it against their native host
  // registration; it is a constant, never user input.
  detail.title = 'Native host: ' + WARDEN.NATIVE_HOST;

  check();
})();
