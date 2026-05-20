'use strict';

// Pins state classification for Gmail URL hashes, especially label and
// category hashes whose names happen to be 8+ "safe" characters (e.g.
// #label/MyMonthlyReports, #category/promotions).  These used to be
// misclassified as STATE.OTHER because EMAIL_HASH_RE matched them before
// LIST_HASH_RE got a chance to.

const vm   = require('vm');
const fs   = require('fs');
const path = require('path');

const SRC = path.resolve(
  __dirname,
  '../../../apps/chrome-extension/content/state-detector.js'
);

function loadDetector({ hash, hasBody = false, hasRow = false, jslogElements = [] }) {
  const documentMock = {
    body: {},
    querySelector(sel) {
      if (sel === 'div.a3s') return hasBody ? {} : null;
      if (sel === 'tr.zA, tr[role="row"]') return hasRow ? {} : null;
      return null;
    },
    querySelectorAll(sel) {
      if (sel === '[jslog]') {
        return jslogElements.map((jslog) => ({ getAttribute: () => jslog }));
      }
      return [];
    },
    addEventListener() {},
  };

  const sandbox = {
    window: {
      location: { hash },
      addEventListener() {},
    },
    document: documentMock,
    atob: (b64) => Buffer.from(b64, 'base64').toString('binary'),
    BigInt,
    MutationObserver: function () { return { observe() {} }; },
    setTimeout, clearTimeout, queueMicrotask,
    console,
  };
  vm.createContext(sandbox);

  // Strip `export ` so the module body runs as a plain script and STATE /
  // detectState / etc. become accessible properties of the sandbox.
  const src = fs.readFileSync(SRC, 'utf8').replace(/\bexport\s+/g, '');
  vm.runInContext(src, sandbox);
  return sandbox;
}

describe('state-detector detectState()', () => {
  test('#inbox with thread rows → inbox-list', () => {
    const ctx = loadDetector({ hash: '#inbox', hasRow: true });
    expect(ctx.detectState()).toEqual({ state: 'inbox-list', threadId: null });
  });

  test('#label/Foo (short label) with thread rows → inbox-list', () => {
    const ctx = loadDetector({ hash: '#label/Foo', hasRow: true });
    expect(ctx.detectState()).toEqual({ state: 'inbox-list', threadId: null });
  });

  test('#label/MyMonthlyReports (8+ safe chars) with thread rows → inbox-list', () => {
    // Regression pin: before the LIST/EMAIL precedence swap, EMAIL_HASH_RE
    // matched this hash first.  No div.a3s was present, so detectState
    // returned STATE.OTHER and inline dots + the popup's Refresh button
    // disappeared whenever the user filtered by a label whose name was 8+
    // characters of [A-Za-z0-9_-].
    const ctx = loadDetector({ hash: '#label/MyMonthlyReports', hasRow: true });
    expect(ctx.detectState()).toEqual({ state: 'inbox-list', threadId: null });
  });

  test('#category/promotions with thread rows → inbox-list', () => {
    const ctx = loadDetector({ hash: '#category/promotions', hasRow: true });
    expect(ctx.detectState()).toEqual({ state: 'inbox-list', threadId: null });
  });

  test('#search/from%3Asomeone with thread rows → inbox-list', () => {
    const ctx = loadDetector({ hash: '#search/from%3Asomeone', hasRow: true });
    expect(ctx.detectState()).toEqual({ state: 'inbox-list', threadId: null });
  });

  test('#label/Foo without thread rows → other', () => {
    const ctx = loadDetector({ hash: '#label/Foo', hasRow: false });
    expect(ctx.detectState()).toEqual({ state: 'other', threadId: null });
  });

  test('#label/MyLabel/THREAD_ID with body mounted → email-open', () => {
    // A jslog "1:<base64>" blob containing "thread-f:DECIMAL" yields the hex
    // thread ID.  thread-f:255 → "ff".  Two copies make it the most frequent
    // hex in the DOM, mirroring how Gmail repeats the open thread ID across
    // toolbar buttons.
    const jslog = '1:' + Buffer.from('thread-f:255').toString('base64');
    const ctx = loadDetector({
      hash: '#label/MyLabel/FMfcgzGxSqRZBwbXfgKpkLvqfRSlnQHV',
      hasBody: true,
      jslogElements: [jslog, jslog],
    });
    expect(ctx.detectState()).toEqual({ state: 'email-open', threadId: 'ff' });
  });

  test('#label/MyLabel/THREAD_ID without body → other (URL ahead of render)', () => {
    const ctx = loadDetector({
      hash: '#label/MyLabel/FMfcgzGxSqRZBwbXfgKpkLvqfRSlnQHV',
      hasBody: false,
    });
    expect(ctx.detectState()).toEqual({ state: 'other', threadId: null });
  });

  test('#settings (unknown view) → other', () => {
    const ctx = loadDetector({ hash: '#settings', hasRow: true });
    expect(ctx.detectState()).toEqual({ state: 'other', threadId: null });
  });
});
