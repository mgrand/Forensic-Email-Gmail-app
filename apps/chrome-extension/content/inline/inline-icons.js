'use strict';

// Inserts a small colored risk dot into each Gmail inbox thread row.
// Cached results are shown immediately via a batch storage lookup; uncached
// threads are queued for background analysis with a concurrency cap of 4.

const SEEN_ATTR    = 'data-fe-seen';   // value = threadId, marks rows already processed
const MAX_CONCURRENT = 4;

// Risk level → dot background color (mirrors add-on severity palette).
const RISK_COLOR = {
  LOW:      '#4caf50',
  MEDIUM:   '#ff9800',
  HIGH:     '#ff5722',
  CRITICAL: '#f44336',
};

let active        = false;
let observer      = null;
let debounceTimer = null;
const pendingQueue = []; // thread IDs awaiting analysis
let inFlight      = 0;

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

function setDotOnRow(row, riskRating) {
  const cell  = getOrCreateDotCell(row);
  const color = RISK_COLOR[riskRating] || '#9e9e9e';
  cell.innerHTML =
    `<span class="fe-risk-dot" style="background:${color}" ` +
    `title="Forensic Email: ${riskRating} risk"></span>`;
}

function setPulsingDotOnRow(row) {
  const cell = getOrCreateDotCell(row);
  cell.innerHTML =
    '<span class="fe-risk-dot fe-risk-dot-analyzing" ' +
    'title="Forensic Email: Analyzing…"></span>';
}

function clearDotCell(row) {
  const cell = row.querySelector('td.fe-dot-cell');
  if (cell) cell.innerHTML = '';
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

async function analyzeThread(threadId) {
  try {
    const response = await sendMessage({ type: 'ANALYZE_THREAD', threadId });
    const row = findRow(threadId);
    if (!row) return;
    if (response?.status === 'ok' && response.result?.riskRating) {
      setDotOnRow(row, response.result.riskRating);
    } else {
      clearDotCell(row);
    }
  } catch {
    const row = findRow(threadId);
    if (row) clearDotCell(row);
  }
}

async function processRows() {
  if (!active) return;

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
  processRows();

  if (!observer) {
    observer = new MutationObserver(scheduleProcess);
    observer.observe(document.body, { childList: true, subtree: true });
  }
}

// Pauses processing when the user navigates away from the inbox list.
// Dots already rendered are left in place; Gmail replaces row elements when
// switching folders, so SEEN_ATTR markers are naturally cleaned up.
export function stopInlineIcons() {
  active = false;
  pendingQueue.length = 0;
  clearTimeout(debounceTimer);
}
