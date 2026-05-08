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
// Thread IDs are lowercase hex strings, typically 16 characters.
const EMAIL_HASH_RE = /^#(?:[^/]+\/)+([0-9a-f]{8,})(?:[?&].*)?$/;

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

function detectState() {
  const hash = window.location.hash;

  const emailMatch = EMAIL_HASH_RE.exec(hash);
  if (emailMatch) {
    // The plan calls out: "Don't trust the URL hash alone for 'email open' —
    // Gmail sometimes shows a thread overlay without changing the URL."
    // Conversely, the URL can advertise a thread ID before Gmail has rendered
    // the body.  Confirm the email body has actually mounted.
    if (document.querySelector('div.a3s')) {
      return { state: STATE.EMAIL_OPEN, threadId: emailMatch[1] };
    }
    return { state: STATE.OTHER, threadId: null };
  }

  if (LIST_HASH_RE.test(hash) && document.querySelector('tr.zA, tr[role="row"]')) {
    return { state: STATE.INBOX_LIST, threadId: null };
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
