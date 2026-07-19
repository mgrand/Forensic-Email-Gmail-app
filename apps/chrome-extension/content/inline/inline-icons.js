'use strict';

// Inserts a small risk icon into each Gmail inbox thread row. Risk level is
// encoded redundantly in color + shape + glyph (see shared-risk-icons.cjs) so
// the rating is readable without color perception. Cached results are shown
// immediately via a batch storage lookup; uncached threads are queued for
// background analysis with a concurrency cap of 4.

import { buildRiskIconSvg, riskTooltip } from '../shared-risk-icons.cjs';

const SEEN_ATTR    = 'data-fe-seen';   // value = threadId, marks rows already processed
const MAX_CONCURRENT = 4;

// Bounded retry for transient analysis failures (network still down during
// browser startup, Gmail 429/5xx, service worker unreachable). Each thread
// gets at most MAX_ANALYZE_ATTEMPTS total tries; failed threads are collected
// and requeued together in one delayed pass rather than immediately, so a
// cold-start burst of failures doesn't hammer the API while it's unhappy.
const MAX_ANALYZE_ATTEMPTS = 2;
const RETRY_DELAY_MS       = 15000;

let active        = false;
let observer      = null;
let debounceTimer = null;
const pendingQueue = []; // thread IDs awaiting analysis
let inFlight      = 0;
const inFlightSet = new Set();  // thread IDs currently being analyzed
const failCounts   = new Map(); // threadId → failed attempts so far
const retryPending = new Set(); // thread IDs awaiting the delayed retry pass
let retryTimer     = null;

let onDotClick           = null;  // callback registered by main.js
let clickListenerAttached = false;

// Registers a callback invoked when the user clicks a dot cell. The callback
// receives (threadId, cellEl); main.js uses this to pop the sidebar with the
// thread's risk analysis without opening the email.
export function setOnDotClick(cb) {
  onDotClick = cb;
}

// Suppresses Gmail's row-click handlers on the dot cell (Gmail listens on
// mousedown/mouseup as well as click) and forwards completed clicks to the
// registered callback. Skips cells whose dot hasn't been rendered yet — those
// rows are still SEEN but have no risk data to show.
function handleDotPointer(e) {
  const cell = e.target.closest('td.fe-dot-cell');
  if (!cell) return;
  if (!active) return;
  if (!cell.querySelector('.fe-risk-dot')) return;

  e.stopPropagation();
  if (e.type !== 'click') return;
  e.preventDefault();

  const row = cell.closest('tr');
  if (!row) return;
  const threadId = row.getAttribute(SEEN_ATTR);
  if (!threadId) return;
  if (onDotClick) onDotClick(threadId, cell);
}

function sendMessage(msg) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, response => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
      } else {
        resolve(response);
      }
    });
  });
}

// Gmail renders thread rows as tr.zA in standard layout; some layouts use
// tr[role="row"] inside the main pane. Prefer the well-known class.
function getThreadRows() {
  const rows = document.querySelectorAll('tr.zA');
  if (rows.length > 0) return rows;
  const main = document.querySelector('[role="main"]');
  return main ? main.querySelectorAll('tr[role="row"]') : [];
}

// Thread IDs are lowercase hex strings. Gmail historically exposed them via
// data-thread-id or encoded in anchor hrefs (#inbox/ID, #label/NAME/ID).
// Current Gmail markup omits both and embeds an internal "thread-f:DECIMAL"
// permanent ID inside a base64 blob in the row's jslog attribute. Convert
// that decimal to lowercase hex — the form the Gmail REST API accepts.
function extractThreadId(row) {
  const tid = row.getAttribute('data-thread-id');
  if (tid) return tid;

  const anchor = row.querySelector('a[href]');
  if (anchor) {
    const m = (anchor.getAttribute('href') || '').match(/#(?:[^/]+\/)+([0-9a-f]{8,})$/);
    if (m) return m[1];
  }

  const jslog = row.getAttribute('jslog');
  if (!jslog) return null;
  const blob = jslog.match(/(?:^|; )1:([A-Za-z0-9+/=._-]+)/);
  if (!blob) return null;
  try {
    let b64 = blob[1].replace(/\./g, '').replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    const decoded = atob(b64);
    const dec = decoded.match(/thread-f:(\d+)/);
    if (!dec) return null;
    return BigInt(dec[1]).toString(16);
  } catch {
    return null;
  }
}

// threadIds are hex — no CSS escaping needed for the attribute selector.
function findRow(threadId) {
  return document.querySelector(`tr[data-thread-id="${threadId}"]`)
      || document.querySelector(`tr[${SEEN_ATTR}="${threadId}"]`);
}

function getOrCreateDotCell(row) {
  let cell = row.querySelector('td.fe-dot-cell');
  if (!cell) {
    cell = document.createElement('td');
    cell.className = 'fe-dot-cell';
    row.insertBefore(cell, row.firstChild);
  }
  return cell;
}

const DOT_ICON_SIZE_PX = 14;

// The .fe-risk-dot element stays a <span> wrapper (SVG elements don't support
// the title-attribute tooltip) holding the shape+glyph icon.
function setDotOnRow(row, riskRating) {
  const cell = getOrCreateDotCell(row);
  const dot  = document.createElement('span');
  dot.className = 'fe-risk-dot';
  dot.title = riskTooltip(riskRating);
  dot.appendChild(buildRiskIconSvg(document, riskRating, DOT_ICON_SIZE_PX));
  cell.replaceChildren(dot);
}

function setPulsingDotOnRow(row) {
  const cell = getOrCreateDotCell(row);
  const dot  = document.createElement('span');
  dot.className = 'fe-risk-dot fe-risk-dot-analyzing';
  dot.title = 'Forensic Email: Analyzing…';
  cell.replaceChildren(dot);
}

function clearDotCell(row) {
  const cell = row.querySelector('td.fe-dot-cell');
  if (cell) cell.replaceChildren();
}

async function drainQueue() {
  while (pendingQueue.length > 0 && inFlight < MAX_CONCURRENT) {
    const threadId = pendingQueue.shift();
    inFlight++;
    analyzeThread(threadId).finally(() => {
      inFlight--;
      drainQueue();
    });
  }
}

// Records a failed attempt and, while the per-thread attempt budget lasts,
// books the thread onto the shared delayed retry pass. Returns false once the
// budget is exhausted so the caller can clear the dot and give up.
function scheduleRetry(threadId) {
  const attempts = (failCounts.get(threadId) || 0) + 1;
  if (attempts >= MAX_ANALYZE_ATTEMPTS) return false;
  failCounts.set(threadId, attempts);
  retryPending.add(threadId);
  if (!retryTimer) retryTimer = setTimeout(runRetryPass, RETRY_DELAY_MS);
  return true;
}

function runRetryPass() {
  retryTimer = null;
  const threadIds = [...retryPending];
  retryPending.clear();
  if (!active) return;
  for (const threadId of threadIds) {
    if (inFlightSet.has(threadId)) continue;
    if (!findRow(threadId)) continue;
    pendingQueue.push(threadId);
  }
  drainQueue();
}

async function analyzeThread(threadId) {
  inFlightSet.add(threadId);
  let riskRating = null;
  let retryable  = false;
  try {
    const response = await sendMessage({ type: 'ANALYZE_THREAD', threadId });
    if (response?.status === 'ok' && response.result?.riskRating) {
      riskRating = response.result.riskRating;
    } else {
      retryable = response?.status === 'error' && response.retryable === true;
    }
  } catch {
    // No response at all — service worker unreachable, the classic
    // still-booting failure. Always worth one retry.
    retryable = true;
  } finally {
    inFlightSet.delete(threadId);
  }

  const row = findRow(threadId);
  if (riskRating) {
    failCounts.delete(threadId);
    if (row) setDotOnRow(row, riskRating);
    return;
  }
  // Keep the pulsing dot in place while a retry is booked; it becomes a real
  // dot or gets cleared when the retry resolves.
  if (retryable && row && scheduleRetry(threadId)) return;
  failCounts.delete(threadId);
  if (row) clearDotCell(row);
}

// Walks every SEEN row and resets the ones whose dot has gone missing or is
// still pulsing. Gmail re-uses <tr> DOM slots on navigation back from an
// email and on inbox mutations like delete: it rebuilds tr.innerHTML for a
// new thread, stripping our injected <td.fe-dot-cell>, but the SEEN_ATTR on
// the <tr> itself survives — so without this sweep, processRows would skip
// those rows permanently and they'd stay dot-less until a full page refresh.
// Runs on every processRows pass to catch in-inbox mutations, not just on
// startInlineIcons. Rows whose analysis is still in flight — or booked on the
// delayed retry pass — are left alone so the response (or retry) can land.
function _resetIncompleteRows() {
  const rows = document.querySelectorAll('tr[' + SEEN_ATTR + ']');
  for (const row of rows) {
    const tid = row.getAttribute(SEEN_ATTR);
    if (inFlightSet.has(tid)) continue;
    if (retryPending.has(tid)) continue;
    const dot = row.querySelector('.fe-risk-dot');
    const isComplete = dot && !dot.classList.contains('fe-risk-dot-analyzing');
    if (!isComplete) {
      row.removeAttribute(SEEN_ATTR);
      clearDotCell(row);
    }
  }
}

async function processRows() {
  if (!active) return;

  _resetIncompleteRows();

  const rows    = getThreadRows();
  const newRows = [];

  for (const row of rows) {
    if (row.getAttribute(SEEN_ATTR)) continue;
    const threadId = extractThreadId(row);
    if (!threadId) continue;
    row.setAttribute(SEEN_ATTR, threadId);
    newRows.push({ row, threadId });
  }

  if (newRows.length === 0) return;

  // One batch storage read for all new thread IDs, then show cached results
  // immediately and queue cache misses for background analysis.
  let cachedResults = {};
  try {
    const response = await sendMessage({
      type: 'GET_CACHED_RESULTS',
      threadIds: newRows.map(r => r.threadId),
    });
    if (response?.status === 'ok') cachedResults = response.results || {};
  } catch {
    // Extension context unavailable — treat all as cache misses.
  }

  for (const { row, threadId } of newRows) {
    if (!active) return;
    const result = cachedResults[threadId];
    if (result?.riskRating) {
      setDotOnRow(row, result.riskRating);
    } else {
      setPulsingDotOnRow(row);
      pendingQueue.push(threadId);
    }
  }

  drainQueue();
}

function scheduleProcess() {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(processRows, 150);
}

export function startInlineIcons() {
  active = true;
  _resetIncompleteRows();
  processRows();

  if (!observer) {
    observer = new MutationObserver(scheduleProcess);
    observer.observe(document.body, { childList: true, subtree: true });
  }
  // Capture-phase listeners on document so we intercept dot clicks before Gmail
  // sees them. Attached once at module load; the active-flag guard inside
  // handleDotPointer makes it a no-op when paused.
  if (!clickListenerAttached) {
    document.addEventListener('mousedown', handleDotPointer, true);
    document.addEventListener('mouseup',   handleDotPointer, true);
    document.addEventListener('click',     handleDotPointer, true);
    clickListenerAttached = true;
  }
}

// Pauses processing when the user navigates away from the inbox list. Dots
// already rendered are left in place; rows that were never analyzed are
// recovered on the next startInlineIcons via _resetIncompleteRows.
export function stopInlineIcons() {
  active = false;
  pendingQueue.length = 0;
  clearTimeout(debounceTimer);
  // Drop retry bookkeeping — rows still pulsing are recovered from scratch by
  // _resetIncompleteRows on the next startInlineIcons, with a fresh attempt
  // budget.
  clearTimeout(retryTimer);
  retryTimer = null;
  retryPending.clear();
  failCounts.clear();
}

// Strips SEEN_ATTR + dot cells from every row and re-runs processRows so the
// inbox is re-analyzed from scratch. Used by the popup's "Refresh" action
// after the background cache has been wiped — without this sweep, the rows
// would still carry SEEN_ATTR and processRows would skip them.
export function resetAllRowsAndReprocess() {
  if (!active) return;
  pendingQueue.length = 0;
  inFlightSet.clear();
  clearTimeout(retryTimer);
  retryTimer = null;
  retryPending.clear();
  failCounts.clear();
  for (const row of document.querySelectorAll('tr[' + SEEN_ATTR + ']')) {
    row.removeAttribute(SEEN_ATTR);
    clearDotCell(row);
  }
  processRows();
}
