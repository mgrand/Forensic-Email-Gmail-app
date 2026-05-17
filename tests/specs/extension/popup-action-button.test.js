'use strict';

// Tests the pure popup decision logic: which (if any) context-aware
// button should appear above the Sign out button. Mirrors the rules
// summarized in the plan's signed-in/tab-state/sidebar matrix.

const { decideActionButton } = require(
  '../../../apps/chrome-extension/popup/action-button-logic.cjs'
);

describe('decideActionButton', () => {
  test('signed-out: no button, even when the active tab is Gmail inbox', () => {
    expect(decideActionButton({
      authStatus:     'signed_out',
      isGmailTab:     true,
      viewState:      { state: 'inbox-list', threadId: null },
      sidebarVisible: false,
    })).toBeNull();
  });

  test('signed-in, non-Gmail tab: no button', () => {
    expect(decideActionButton({
      authStatus:     'signed_in',
      isGmailTab:     false,
      viewState:      null,
      sidebarVisible: false,
    })).toBeNull();
  });

  test('signed-in, Gmail tab, content script unreachable: no button', () => {
    expect(decideActionButton({
      authStatus:     'signed_in',
      isGmailTab:     true,
      viewState:      null,
      sidebarVisible: false,
    })).toBeNull();
  });

  test('signed-in, Gmail inbox list: Refresh button', () => {
    expect(decideActionButton({
      authStatus:     'signed_in',
      isGmailTab:     true,
      viewState:      { state: 'inbox-list', threadId: null },
      sidebarVisible: false,
    })).toEqual({ label: 'Refresh', action: 'REFRESH_INBOX' });
  });

  test('signed-in, Gmail inbox list with sidebar visible: still Refresh', () => {
    // The inbox-sidebar interaction rule: Refresh is always shown in the
    // inbox view, even if the sidebar is up from a prior dot click.
    expect(decideActionButton({
      authStatus:     'signed_in',
      isGmailTab:     true,
      viewState:      { state: 'inbox-list', threadId: null },
      sidebarVisible: true,
    })).toEqual({ label: 'Refresh', action: 'REFRESH_INBOX' });
  });

  test('signed-in, Gmail email open, sidebar hidden: Show risk assessment with threadId', () => {
    expect(decideActionButton({
      authStatus:     'signed_in',
      isGmailTab:     true,
      viewState:      { state: 'email-open', threadId: 'abc123' },
      sidebarVisible: false,
    })).toEqual({
      label:    'Show risk assessment',
      action:   'SHOW_RISK_ASSESSMENT',
      threadId: 'abc123',
    });
  });

  test('signed-in, Gmail email open, sidebar visible: no button', () => {
    expect(decideActionButton({
      authStatus:     'signed_in',
      isGmailTab:     true,
      viewState:      { state: 'email-open', threadId: 'abc123' },
      sidebarVisible: true,
    })).toBeNull();
  });

  test('signed-in, Gmail other state (compose, settings, transitional): no button', () => {
    expect(decideActionButton({
      authStatus:     'signed_in',
      isGmailTab:     true,
      viewState:      { state: 'other', threadId: null },
      sidebarVisible: false,
    })).toBeNull();
  });

  test('email-open with missing threadId still returns the button (threadId null)', () => {
    // main.js falls back to currentThreadId when the popup passes null.
    expect(decideActionButton({
      authStatus:     'signed_in',
      isGmailTab:     true,
      viewState:      { state: 'email-open', threadId: null },
      sidebarVisible: false,
    })).toEqual({
      label:    'Show risk assessment',
      action:   'SHOW_RISK_ASSESSMENT',
      threadId: null,
    });
  });
});
