'use strict';

import { startStateDetector, onStateChange, STATE } from './state-detector.js';
import { mountSidebar } from './sidebar/sidebar.js';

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
    if (threadId === currentThreadId) return;
    currentThreadId = threadId;
    analyzeAndShow(threadId);
  } else {
    // Cancel any in-flight analysis updates and hide the sidebar.
    currentThreadId = null;
    analysisToken++;
    if (sidebarApi) sidebarApi.hide();
  }
});

console.log('[Forensic Email] Content script loaded on:', window.location.href);
startStateDetector();
