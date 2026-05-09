'use strict';

import { startStateDetector, onStateChange, STATE } from './state-detector.js';
import { mountSidebar } from './sidebar/sidebar.js';
import { startInlineIcons, stopInlineIcons } from './inline/inline-icons.js';
import { startPixelRemover, stopPixelRemover } from './modifier/pixel-remover.js';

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
      // Pixel removal runs after the result is displayed so risk indicators
      // reflect the original email, not the cleaned version.
      startPixelRemover((count) => {
        sidebar.setModifications({ pixelsRemoved: count });
      });
    } else {
      sidebar.setError('Unexpected response from analyzer.');
    }
  } catch (err) {
    if (myToken !== analysisToken) return;
    sidebar.setError(err.message);
  }
}

onStateChange(({ state, threadId }) => {
  if (state === STATE.EMAIL_OPEN) {
    stopInlineIcons();
    if (threadId === currentThreadId) return;
    currentThreadId = threadId;
    stopPixelRemover();
    analyzeAndShow(threadId);
  } else if (state === STATE.INBOX_LIST) {
    stopPixelRemover();
    currentThreadId = null;
    analysisToken++;
    if (sidebarApi) sidebarApi.hide();
    startInlineIcons();
  } else {
    stopInlineIcons();
    stopPixelRemover();
    currentThreadId = null;
    analysisToken++;
    if (sidebarApi) sidebarApi.hide();
  }
});

console.log('[Forensic Email] Content script loaded on:', window.location.href);
startStateDetector();
