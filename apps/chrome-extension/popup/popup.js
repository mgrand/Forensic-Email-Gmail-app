'use strict';

const statusText   = document.getElementById('status-text');
const signedInDiv  = document.getElementById('signed-in');
const signedOutDiv = document.getElementById('signed-out');
const userEmailEl  = document.getElementById('user-email');
const signInBtn    = document.getElementById('sign-in-btn');
const signOutBtn   = document.getElementById('sign-out-btn');

function showAuthState(authStatus) {
  if (authStatus.status === 'signed_in') {
    statusText.textContent = 'Signed in';
    userEmailEl.textContent = authStatus.email || '';
    signedInDiv.hidden  = false;
    signedOutDiv.hidden = true;
  } else if (authStatus.status === 'error') {
    showError(authStatus.message || 'unknown error');
    signedOutDiv.hidden = false;
  } else {
    statusText.textContent = 'Not signed in.';
    signedInDiv.hidden  = true;
    signedOutDiv.hidden = false;
  }
}

function showError(msg) {
  statusText.textContent = 'Error: ' + msg;
  signedInDiv.hidden  = true;
  signedOutDiv.hidden = true;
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

sendMessage('GET_STATUS')
  .then(showAuthState)
  .catch(err => showError(err.message));

signInBtn.addEventListener('click', () => {
  statusText.textContent = 'Signing in…';
  signedInDiv.hidden  = true;
  signedOutDiv.hidden = true;
  sendMessage('SIGN_IN')
    .then(showAuthState)
    .catch(err => showError(err.message));
});

signOutBtn.addEventListener('click', () => {
  statusText.textContent = 'Signing out…';
  signedInDiv.hidden  = true;
  signedOutDiv.hidden = true;
  sendMessage('SIGN_OUT')
    .then(showAuthState)
    .catch(err => showError(err.message));
});
