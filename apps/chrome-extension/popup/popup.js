'use strict';

import { decideActionButton } from './action-button-logic.cjs';

const statusText   = document.getElementById('status-text');
const signedInDiv  = document.getElementById('signed-in');
const signedOutDiv = document.getElementById('signed-out');
const userEmailEl  = document.getElementById('user-email');
const signInBtn    = document.getElementById('sign-in-btn');
const signOutBtn   = document.getElementById('sign-out-btn');
const optionsBtn   = document.getElementById('options-btn');
const actionBtn    = document.getElementById('action-btn');
const versionInfo  = document.getElementById('version-info');

// __VERSION__ and __BUILD_NUMBER__ are injected at build time from
// src/core/Config.gs by apps/chrome-extension/build/build.mjs.
versionInfo.textContent = 'Version ' + __VERSION__ + ', Build ' + __BUILD_NUMBER__;

function showAuthState(authStatus) {
  if (authStatus.status === 'signed_in') {
    statusText.textContent = 'Signed in';
    userEmailEl.textContent = authStatus.email || '';
    signedInDiv.hidden  = false;
    signedOutDiv.hidden = true;
    updateActionButton().catch(err =>
      console.warn('[Forensic Email] updateActionButton failed:', err));
  } else if (authStatus.status === 'error') {
    showError(authStatus.message || 'unknown error');
    signedOutDiv.hidden = false;
    hideActionButton();
  } else {
    statusText.textContent = 'Not signed in.';
    signedInDiv.hidden  = true;
    signedOutDiv.hidden = false;
    hideActionButton();
  }
}

function showError(msg) {
  statusText.textContent = 'Error: ' + msg;
  signedInDiv.hidden  = true;
  signedOutDiv.hidden = true;
  hideActionButton();
}

function hideActionButton() {
  actionBtn.hidden = true;
  actionBtn.textContent = '';
  delete actionBtn.dataset.action;
  delete actionBtn.dataset.threadId;
}

function sendMessage(type) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage({ type }, (response) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
      } else {
        resolve(response);
      }
    });
  });
}

function sendTabMessage(tabId, message) {
  return new Promise((resolve, reject) => {
    chrome.tabs.sendMessage(tabId, message, (response) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
      } else {
        resolve(response);
      }
    });
  });
}

async function updateActionButton() {
  hideActionButton();

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const isGmailTab = !!(tab && tab.url && tab.url.startsWith('https://mail.google.com/'));

  let viewState = null;
  if (isGmailTab) {
    try {
      viewState = await sendTabMessage(tab.id, { type: 'GET_VIEW_STATE' });
    } catch {
      // Content script not loaded into this tab yet — fail closed.
      viewState = null;
    }
  }

  const decision = decideActionButton({
    authStatus:     'signed_in',
    isGmailTab,
    viewState,
    sidebarVisible: !!(viewState && viewState.sidebarVisible),
  });

  if (!decision) return;

  actionBtn.textContent = decision.label;
  actionBtn.dataset.action = decision.action;
  if (decision.threadId) actionBtn.dataset.threadId = decision.threadId;
  actionBtn.hidden = false;
  actionBtn.dataset.tabId = String(tab.id);
}

actionBtn.addEventListener('click', () => {
  const action   = actionBtn.dataset.action;
  const threadId = actionBtn.dataset.threadId || null;
  const tabId    = Number(actionBtn.dataset.tabId);
  if (!action || !Number.isFinite(tabId)) return;
  sendTabMessage(tabId, { type: action, threadId })
    .catch(err => console.warn('[Forensic Email] action send failed:', err))
    .finally(() => window.close());
});

sendMessage('GET_STATUS')
  .then(showAuthState)
  .catch(err => showError(err.message));

// Sign-in must not depend on the SIGN_IN sendMessage round-trip. In MV3, the
// service worker can be suspended mid-flow while chrome.identity.getAuthToken
// is waiting on the user, and the response sometimes never reaches the popup
// even when the token is granted successfully. Instead we fire SIGN_IN and
// poll GET_STATUS until the token shows up in Chrome's identity cache.
const SIGN_IN_POLL_INTERVAL_MS = 1000;
const SIGN_IN_POLL_TIMEOUT_MS  = 60000;
let signInPollTimer = null;

function stopSignInPolling() {
  if (signInPollTimer !== null) {
    clearInterval(signInPollTimer);
    signInPollTimer = null;
  }
}

signInBtn.addEventListener('click', () => {
  statusText.textContent = 'Signing in…';
  signedInDiv.hidden  = true;
  signedOutDiv.hidden = true;
  hideActionButton();

  // Fire-and-forget — the response may never arrive, and that's fine.
  sendMessage('SIGN_IN').catch(err =>
    console.warn('[Forensic Email] SIGN_IN sendMessage failed:', err));

  stopSignInPolling();
  const startedAt = Date.now();
  signInPollTimer = setInterval(() => {
    if (Date.now() - startedAt > SIGN_IN_POLL_TIMEOUT_MS) {
      stopSignInPolling();
      showError("Sign-in didn't complete — please try again.");
      signedOutDiv.hidden = false;
      return;
    }
    sendMessage('GET_STATUS')
      .then(authStatus => {
        if (authStatus && authStatus.status === 'signed_in') {
          stopSignInPolling();
          showAuthState(authStatus);
        }
      })
      .catch(() => { /* keep polling */ });
  }, SIGN_IN_POLL_INTERVAL_MS);
});

optionsBtn.addEventListener('click', () => {
  chrome.runtime.openOptionsPage();
  window.close();
});

signOutBtn.addEventListener('click', () => {
  statusText.textContent = 'Signing out…';
  signedInDiv.hidden  = true;
  signedOutDiv.hidden = true;
  hideActionButton();
  sendMessage('SIGN_OUT')
    .then(showAuthState)
    .catch(err => showError(err.message));
});
