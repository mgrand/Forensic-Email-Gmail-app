'use strict';

import { startStateDetector, onStateChange, STATE, getCurrentState } from './state-detector.js';
import { mountSidebar } from './sidebar/sidebar.js';
import {
  startInlineIcons, stopInlineIcons, setOnDotClick, resetAllRowsAndReprocess,
} from './inline/inline-icons.js';
import { startPixelRemover, stopPixelRemover } from './modifier/pixel-remover.js';
import { startLinkRewriter, stopLinkRewriter } from './modifier/link-rewriter.js';
import { getDomModificationEnabled, DOM_MOD_KEY } from '../shared/settings.js';
import { handlePopupMessage } from './popup-message-handler.cjs';

// DETECTION_MODULES and TRUST_KEYS are globals from core-bundle.js (content script).
/* global DETECTION_MODULES, TRUST_KEYS */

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

let sidebarApi   = null;
let currentThreadId = null;
// Monotonically increasing token used to ignore stale analysis responses when
// the user navigates between emails before the previous request returns.
let analysisToken = 0;

function ensureSidebar() {
  if (!sidebarApi) sidebarApi = mountSidebar();
  return sidebarApi;
}

async function analyzeAndShow(threadId) {
  const sidebar = ensureSidebar();
  sidebar.setLoading();

  const myToken = ++analysisToken;
  try {
    const response = await sendMessage({ type: 'ANALYZE_MESSAGE', threadId });
    if (myToken !== analysisToken) return;
    if (!response) {
      sidebar.setError('Empty response from analyzer.');
    } else if (response.status === 'error') {
      sidebar.setError(response.message || 'Analyzer reported an error.');
    } else if (response.result) {
      sidebar.setResult(response.result);
      // Both modifiers run after the result is displayed so risk indicators
      // reflect the original email, not the cleaned version. Local counters
      // accumulate independently and are merged into a single sidebar update.
      if (await getDomModificationEnabled()) {
        let modPixels = 0;
        let modLinks  = 0;
        function updateMods() {
          sidebar.setModifications({ pixelsRemoved: modPixels, linksRewritten: modLinks });
        }
        startPixelRemover((count) => { modPixels = count; updateMods(); });
        startLinkRewriter((count) => { modLinks  = count; updateMods(); });
      }
    } else {
      sidebar.setError('Unexpected response from analyzer.');
    }
  } catch (err) {
    if (myToken !== analysisToken) return;
    sidebar.setError(err.message);
  }
}

// Inbox-list dot click — pops the sidebar with the clicked thread's analysis
// without opening the email. ANALYZE_THREAD is cache-first, so previously
// scored threads render instantly. currentThreadId is deliberately NOT set
// here: the trust-toggle storage listener uses it to drive analyzeAndShow,
// which starts the pixel/link modifiers — wrong for an email that isn't open.
setOnDotClick(async (threadId, cellEl) => {
  const sidebar = ensureSidebar();
  sidebar.setMode('inbox-list', { anchorEl: cellEl });
  sidebar.setLoading();

  const myToken = ++analysisToken;
  try {
    const response = await sendMessage({ type: 'ANALYZE_THREAD', threadId });
    if (myToken !== analysisToken) return;
    if (!response) {
      sidebar.setError('Empty response from analyzer.');
    } else if (response.status === 'error') {
      sidebar.setError(response.message || 'Analyzer reported an error.');
    } else if (response.result) {
      sidebar.setResult(response.result);
    } else {
      sidebar.setError('Unexpected response from analyzer.');
    }
  } catch (err) {
    if (myToken !== analysisToken) return;
    sidebar.setError(err.message);
  }
});

onStateChange(({ state, threadId }) => {
  if (state === STATE.EMAIL_OPEN) {
    stopInlineIcons();
    // Snap the sidebar back to its top-right placement before the
    // currentThreadId guard so that opening the same thread that was just
    // inspected via an inbox-dot click still re-anchors correctly.
    if (sidebarApi) sidebarApi.setMode('email-open');
    if (threadId === currentThreadId) return;
    currentThreadId = threadId;
    stopPixelRemover();
    stopLinkRewriter();
    analyzeAndShow(threadId);
  } else if (state === STATE.INBOX_LIST) {
    stopPixelRemover();
    stopLinkRewriter();
    currentThreadId = null;
    analysisToken++;
    if (sidebarApi) sidebarApi.hide();
    startInlineIcons();
  } else {
    stopInlineIcons();
    stopPixelRemover();
    stopLinkRewriter();
    currentThreadId = null;
    analysisToken++;
    if (sidebarApi) sidebarApi.hide();
  }
});

// ─── Settings / trust propagation ───────────────────────────────────────────
// When the options page changes module settings or trust state, re-analyze
// the currently open email so the sidebar reflects the new configuration
// without requiring the user to navigate away and back.
{
  const moduleKeys   = new Set(DETECTION_MODULES.map(m => m.key));
  const trustPrefixes = Object.values(TRUST_KEYS);

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'sync') return;

    let analysisAffected = false;
    let domModDisabled   = false;

    for (const k of Object.keys(changes)) {
      if (moduleKeys.has(k)) {
        analysisAffected = true;
      } else if (trustPrefixes.some(p => k.startsWith(p))) {
        analysisAffected = true;
      } else if (k === DOM_MOD_KEY && changes[k].newValue === 'false') {
        domModDisabled = true;
      }
    }

    if (analysisAffected && currentThreadId !== null) {
      stopPixelRemover();
      stopLinkRewriter();
      analyzeAndShow(currentThreadId);
    } else if (domModDisabled && currentThreadId !== null) {
      stopPixelRemover();
      stopLinkRewriter();
      if (sidebarApi) sidebarApi.setModifications({ pixelsRemoved: 0, linksRewritten: 0 });
    }
  });
}

// ─── Popup-originated messages (popup → content script) ────────────────────
// The popup uses chrome.tabs.sendMessage to drive context-aware actions.
// Returning true keeps the channel open so the async reply lands.
chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  const result = handlePopupMessage(message, {
    getViewState:     getCurrentState,
    isSidebarVisible: () => !!sidebarApi && sidebarApi.isVisible(),
    refreshInbox: async () => {
      await sendMessage({ type: 'CLEAR_CACHE_ALL' });
      resetAllRowsAndReprocess();
    },
    showRiskAssessment: (threadId) => analyzeAndShow(threadId || currentThreadId),
  });
  if (result === null) return false;
  Promise.resolve(result)
    .then(sendResponse)
    .catch(err => sendResponse({ status: 'error', message: err.message }));
  return true;
});

console.log('[Forensic Email] Content script loaded on:', window.location.href);
startStateDetector();
