'use strict';

// Pure decision logic for the popup's context-aware action button.
// Returns the button to render, or null when no button should appear.
//
// Inputs are plain data so this file can be unit-tested without any
// chrome.* mocks. popup.js wires the chrome.tabs / chrome.runtime
// glue around this function.

function decideActionButton({ authStatus, isGmailTab, viewState, sidebarVisible }) {
  if (authStatus !== 'signed_in') return null;
  if (!isGmailTab)                return null;
  if (!viewState)                 return null;

  if (viewState.state === 'inbox-list') {
    return { label: 'Refresh', action: 'REFRESH_INBOX' };
  }
  if (viewState.state === 'email-open' && !sidebarVisible) {
    return {
      label:    'Show risk assessment',
      action:   'SHOW_RISK_ASSESSMENT',
      threadId: viewState.threadId || null,
    };
  }
  return null;
}

module.exports = { decideActionButton };
