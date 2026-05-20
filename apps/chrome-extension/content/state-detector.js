'use strict';

// State detector — observes Gmail's URL hash and DOM to classify the current
// view as one of three states and notifies subscribers when the state changes.
//
//   email-open  — a single conversation is being viewed; threadId is the hex
//                 ID extracted from the URL hash.
//   inbox-list  — a thread list is being viewed (inbox, label, search, etc.).
//   other       — anything else (compose-only, settings, transitional state).

// Matches Gmail URL hashes that point at a specific email/thread:
//   #inbox/THREAD_ID, #label/NAME/THREAD_ID, #search/QUERY/THREAD_ID, etc.
// Modern Gmail uses mixed-case alphanumeric permanent IDs (e.g. FMfcgz…) that
// the Gmail REST API does not accept; the hex thread ID is recovered from
// jslog attributes in the DOM instead, so the captured group is unused.
const EMAIL_HASH_RE = /^#(?:[^/]+\/)+[A-Za-z0-9_-]{8,}(?:[?&].*)?$/;

// Matches Gmail URL hashes that point at a list view (no trailing thread ID).
// Anything ending with a thread-ID hex string is intercepted by EMAIL_HASH_RE
// before this regex is tried.
const LIST_HASH_RE =
  /^#(inbox|starred|sent|drafts|imp|important|chats|scheduled|snoozed|all|spam|trash|category\/[^/]+|label\/[^/]+|search\/[^/]+)\/?(?:[?&].*)?$/i;

export const STATE = Object.freeze({
  EMAIL_OPEN: 'email-open',
  INBOX_LIST: 'inbox-list',
  OTHER:      'other',
});

// Decodes the base64 "1:..." segment of a Gmail jslog attribute and returns
// the embedded "thread-f:DECIMAL" thread ID converted to lowercase hex, or
// null if the attribute does not carry one.
function _hexFromJslog(jslog) {
  if (!jslog) return null;
  const blob = jslog.match(/(?:^|; )1:([A-Za-z0-9+/=._-]+)/);
  if (!blob) return null;
  try {
    let b64 = blob[1].replace(/\./g, '').replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    const dec = atob(b64).match(/thread-f:(\d+)/);
    if (!dec) return null;
    return BigInt(dec[1]).toString(16);
  } catch {
    return null;
  }
}

// When a thread is open, Gmail's toolbar buttons (Reply, Archive, Delete, …)
// all carry the open thread's "thread-f:DECIMAL" inside their jslog attribute,
// while inbox rows behind the email each carry their own ID only once. Taking
// the most frequent hex ID reliably picks the open thread.
function findOpenThreadHexId() {
  const counts = new Map();
  for (const el of document.querySelectorAll('[jslog]')) {
    const hex = _hexFromJslog(el.getAttribute('jslog'));
    if (hex) counts.set(hex, (counts.get(hex) || 0) + 1);
  }
  let bestId = null, bestCnt = 0;
  for (const [id, cnt] of counts) {
    if (cnt > bestCnt) { bestId = id; bestCnt = cnt; }
  }
  return bestId;
}

function detectState() {
  const hash = window.location.hash;

  // LIST_HASH_RE is tested first because EMAIL_HASH_RE matches any
  // "prefix/suffix" hash whose suffix is 8+ characters from [A-Za-z0-9_-],
  // which includes label/category hashes like #label/MyMonthlyReports or
  // #category/promotions.  LIST_HASH_RE only matches single-segment list
  // hashes (label/NAME, no trailing thread ID), so it correctly rejects the
  // open-email forms (label/NAME/THREAD_ID, etc.), letting EMAIL_HASH_RE
  // handle those on the next branch.
  if (LIST_HASH_RE.test(hash) && document.querySelector('tr.zA, tr[role="row"]')) {
    return { state: STATE.INBOX_LIST, threadId: null };
  }

  if (EMAIL_HASH_RE.test(hash)) {
    // The plan calls out: "Don't trust the URL hash alone for 'email open' —
    // Gmail sometimes shows a thread overlay without changing the URL."
    // Conversely, the URL can advertise a thread ID before Gmail has rendered
    // the body.  Confirm the email body has actually mounted, and recover the
    // hex thread ID from the DOM (the URL hash carries an API-incompatible
    // permanent ID).
    if (document.querySelector('div.a3s')) {
      const threadId = findOpenThreadHexId();
      if (threadId) return { state: STATE.EMAIL_OPEN, threadId };
    }
    return { state: STATE.OTHER, threadId: null };
  }

  return { state: STATE.OTHER, threadId: null };
}

const listeners = new Set();
let lastState    = null;
let lastThreadId = null;
let debounceTimer = null;
let started      = false;

function maybeEmit() {
  const { state, threadId } = detectState();
  if (state === lastState && threadId === lastThreadId) return;
  lastState    = state;
  lastThreadId = threadId;
  for (const listener of listeners) {
    try { listener({ state, threadId }); }
    catch (err) { console.error('[Forensic Email] state listener error:', err); }
  }
}

function schedule() {
  // Debounce — Gmail mutates aggressively during navigation. 100 ms gives the
  // hash and DOM time to settle without making the sidebar feel sluggish.
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(maybeEmit, 100);
}

export function startStateDetector() {
  if (started) return;
  started = true;

  const observer = new MutationObserver(schedule);
  observer.observe(document.body, { childList: true, subtree: true });
  window.addEventListener('hashchange', schedule);

  schedule();
}

export function onStateChange(listener) {
  listeners.add(listener);
  if (lastState !== null) {
    queueMicrotask(() => listener({ state: lastState, threadId: lastThreadId }));
  }
  return () => listeners.delete(listener);
}

// Synchronous snapshot for callers (e.g. the popup-message handler) that need
// the current view state without subscribing to changes. Returns the last
// emitted state, which may be null before the first detection pass completes.
export function getCurrentState() {
  return { state: lastState, threadId: lastThreadId };
}
