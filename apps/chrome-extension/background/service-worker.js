'use strict';

import { getAuthToken, fetchUserEmail, removeToken, getStatus } from './auth.js';

chrome.runtime.onInstalled.addListener(() => {
  console.log('[Forensic Email] Extension installed.');
});

async function handleMessage(message) {
  switch (message.type) {
    case 'GET_STATUS':
      return getStatus();

    case 'SIGN_IN': {
      const token = await getAuthToken(true);
      const email = await fetchUserEmail(token);
      return { status: 'signed_in', email };
    }

    case 'SIGN_OUT': {
      let token;
      try {
        token = await getAuthToken(false);
      } catch {
        return { status: 'signed_out' };
      }
      if (token) await removeToken(token);
      return { status: 'signed_out' };
    }

    default:
      return { status: 'ok' };
  }
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  console.log('[Forensic Email] Service worker received message:', message.type);
  handleMessage(message)
    .then(sendResponse)
    .catch(err => sendResponse({ status: 'error', message: err.message }));
  return true;
});
