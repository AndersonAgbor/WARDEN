'use strict';

document.getElementById('go-back').addEventListener('click', function () {
  history.back();
});

document.getElementById('settings').addEventListener('click', function () {
  if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.openOptionsPage) {
    chrome.runtime.openOptionsPage();
  }
});
