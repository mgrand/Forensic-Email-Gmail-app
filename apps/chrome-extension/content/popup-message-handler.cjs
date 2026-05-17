'use strict';

// Pure message router for popup-originated messages received by the
// content script. Dependencies are injected so this file can be
// unit-tested without chrome.* mocks. main.js wires real
// implementations of getViewState / isSidebarVisible / refreshInbox /
// showRiskAssessment.

async function handlePopupMessage(message, deps) {
  switch (message && message.type) {
    case 'GET_VIEW_STATE': {
      const { state, threadId } = deps.getViewState();
      return { state, threadId, sidebarVisible: deps.isSidebarVisible() };
    }
    case 'REFRESH_INBOX':
      await deps.refreshInbox();
      return { status: 'ok' };
    case 'SHOW_RISK_ASSESSMENT':
      await deps.showRiskAssessment((message && message.threadId) || null);
      return { status: 'ok' };
    default:
      return null;
  }
}

module.exports = { handlePopupMessage };
