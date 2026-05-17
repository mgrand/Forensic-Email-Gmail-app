'use strict';

// Tests the content-script message router that responds to popup-originated
// messages (GET_VIEW_STATE, REFRESH_INBOX, SHOW_RISK_ASSESSMENT). Dependencies
// are injected, so no chrome.* mocks are needed.

const { handlePopupMessage } = require(
  '../../../apps/chrome-extension/content/popup-message-handler.cjs'
);

function makeDeps(overrides = {}) {
  return {
    getViewState:       jest.fn(() => ({ state: 'inbox-list', threadId: null })),
    isSidebarVisible:   jest.fn(() => false),
    refreshInbox:       jest.fn(async () => {}),
    showRiskAssessment: jest.fn(async () => {}),
    ...overrides,
  };
}

describe('handlePopupMessage', () => {
  test('GET_VIEW_STATE returns merged {state, threadId, sidebarVisible}', async () => {
    const deps = makeDeps({
      getViewState:     jest.fn(() => ({ state: 'email-open', threadId: 'abc' })),
      isSidebarVisible: jest.fn(() => true),
    });
    const reply = await handlePopupMessage({ type: 'GET_VIEW_STATE' }, deps);
    expect(reply).toEqual({ state: 'email-open', threadId: 'abc', sidebarVisible: true });
    expect(deps.getViewState).toHaveBeenCalledTimes(1);
    expect(deps.isSidebarVisible).toHaveBeenCalledTimes(1);
  });

  test('GET_VIEW_STATE with sidebar hidden returns sidebarVisible:false', async () => {
    const deps = makeDeps({
      getViewState:     jest.fn(() => ({ state: 'inbox-list', threadId: null })),
      isSidebarVisible: jest.fn(() => false),
    });
    const reply = await handlePopupMessage({ type: 'GET_VIEW_STATE' }, deps);
    expect(reply).toEqual({ state: 'inbox-list', threadId: null, sidebarVisible: false });
  });

  test('REFRESH_INBOX awaits deps.refreshInbox exactly once and returns ok', async () => {
    const deps = makeDeps();
    const reply = await handlePopupMessage({ type: 'REFRESH_INBOX' }, deps);
    expect(reply).toEqual({ status: 'ok' });
    expect(deps.refreshInbox).toHaveBeenCalledTimes(1);
    expect(deps.showRiskAssessment).not.toHaveBeenCalled();
  });

  test('SHOW_RISK_ASSESSMENT with explicit threadId forwards it', async () => {
    const deps = makeDeps();
    const reply = await handlePopupMessage(
      { type: 'SHOW_RISK_ASSESSMENT', threadId: 'abc' }, deps
    );
    expect(reply).toEqual({ status: 'ok' });
    expect(deps.showRiskAssessment).toHaveBeenCalledTimes(1);
    expect(deps.showRiskAssessment).toHaveBeenCalledWith('abc');
  });

  test('SHOW_RISK_ASSESSMENT without threadId passes null (main.js fills in current thread)', async () => {
    const deps = makeDeps();
    await handlePopupMessage({ type: 'SHOW_RISK_ASSESSMENT' }, deps);
    expect(deps.showRiskAssessment).toHaveBeenCalledWith(null);
  });

  test('unknown message type returns null and calls no deps', async () => {
    const deps = makeDeps();
    const reply = await handlePopupMessage({ type: 'WAT' }, deps);
    expect(reply).toBeNull();
    expect(deps.getViewState).not.toHaveBeenCalled();
    expect(deps.isSidebarVisible).not.toHaveBeenCalled();
    expect(deps.refreshInbox).not.toHaveBeenCalled();
    expect(deps.showRiskAssessment).not.toHaveBeenCalled();
  });

  test('null/undefined message returns null without throwing', async () => {
    const deps = makeDeps();
    await expect(handlePopupMessage(null, deps)).resolves.toBeNull();
    await expect(handlePopupMessage(undefined, deps)).resolves.toBeNull();
  });

  test('REFRESH_INBOX surfaces refreshInbox rejection to the caller', async () => {
    const deps = makeDeps({
      refreshInbox: jest.fn(async () => { throw new Error('cache wipe failed'); }),
    });
    await expect(handlePopupMessage({ type: 'REFRESH_INBOX' }, deps))
      .rejects.toThrow('cache wipe failed');
  });
});
