'use strict';

// Matches Gmail URL hashes that indicate a specific email/thread is open.
// Handles patterns like #inbox/THREAD_ID, #label/NAME/THREAD_ID, etc.
// Thread IDs are lowercase hex strings, typically 16 characters.
const EMAIL_HASH_RE = /^#(?:[^/]+\/)+([0-9a-f]{8,})(?:[?&].*)?$/;

function getOpenThreadId() {
  const m = EMAIL_HASH_RE.exec(window.location.hash);
  return m ? m[1] : null;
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

// Finds or creates the result div inside Gmail's right rail.
function getOrCreateResultDiv() {
  let div = document.getElementById('fe-result');
  if (div) return div;
  const rail = document.querySelector('[role="complementary"]');
  if (!rail) return null;
  div = document.createElement('div');
  div.id = 'fe-result';
  div.style.cssText = [
    'padding:8px',
    'font-size:11px',
    'font-family:monospace',
    'white-space:pre-wrap',
    'overflow-wrap:anywhere',
    'max-height:60vh',
    'overflow-y:auto',
    'border-top:1px solid #e0e0e0',
  ].join(';');
  rail.prepend(div);
  return div;
}

let lastThreadId = null;

async function analyzeCurrentEmail() {
  const threadId = getOpenThreadId();

  // Not an email view, or the same thread is already showing.
  if (!threadId || threadId === lastThreadId) return;
  lastThreadId = threadId;

  const div = getOrCreateResultDiv();
  if (div) div.textContent = 'Analyzing…';

  try {
    const response = await sendMessage({ type: 'ANALYZE_MESSAGE', threadId });
    if (!div) return;
    if (response.status === 'error') {
      div.textContent = 'Error: ' + response.message;
    } else {
      div.textContent = JSON.stringify(response.result, null, 2);
    }
  } catch (err) {
    if (div) div.textContent = 'Error: ' + err.message;
  }
}

// Debounce DOM mutations — Gmail mutates aggressively during navigation.
let debounceTimer = null;
function scheduleCheck() {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(analyzeCurrentEmail, 100);
}

const observer = new MutationObserver(scheduleCheck);
observer.observe(document.body, { childList: true, subtree: true });

// Also re-check on popstate/hashchange in case MutationObserver fires before
// the hash has settled.
window.addEventListener('hashchange', scheduleCheck);

console.log('[Forensic Email] Content script loaded on:', window.location.href);
analyzeCurrentEmail();
