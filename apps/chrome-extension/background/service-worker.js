'use strict';

import { getAuthToken, fetchUserEmail, removeToken, getStatus } from './auth.js';
import { fetchRawMessage, fetchLatestMessageId } from './gmail-api.js';
import { analyzeMessage } from './analyze.js';
import { getCachedResults, setCachedResult, evictStaleEntries, clearAllCachedEntries, refreshTrustHash } from './cache.js';

// Load the detection engine into global scope. importScripts is synchronous,
// so analyzeEmailLocally, CONFIG, and _safeSubstring are available before any
// message handler fires. The path is resolved relative to the service worker's
// own URL (background/), so we use chrome.runtime.getURL to get an absolute URL
// that points at the extension root where core-bundle.js actually lives.
/* global TRUST_KEYS */
importScripts(chrome.runtime.getURL('core-bundle.js'));

// ─── Startup content-script injection sweep ────────────────────────────────
// Chrome injects manifest-declared content scripts only into pages that load
// after the extension has initialized. At browser startup with session
// restore, a Gmail tab is often rendered before that happens, so the content
// script never lands in it and no risk indicators appear until the user
// refreshes the page. On chrome.runtime.onStartup this sweep programmatically
// injects the content script into any already-open Gmail tab that doesn't
// have it.
//
// The sweep runs ONLY at browser startup — never on ordinary service-worker
// restarts. When the worker starts because the extension was reloaded,
// updated, or re-enabled over a live Gmail tab, the previous content script
// is orphaned in the page: its chrome.* APIs are dead but its DOM observers
// and risk-button code are still running, and its loaded-marker lives in the
// old isolated world where the new context's probe cannot see it. Injecting
// a fresh copy alongside that orphan makes the two fight over the risk-
// button element (the orphan repaints it gray, the live copy repaints it the
// risk color, each repaint retriggering the other's MutationObserver — a
// continuous flash). At browser startup no orphan can exist, so injecting is
// safe. The probe skips tabs that already got the manifest injection;
// main.js also guards itself, so a lost race between the probe and a
// mid-load manifest injection stays harmless.
async function injectIntoOpenGmailTabs() {
  let tabs;
  try {
    tabs = await chrome.tabs.query({ url: 'https://mail.google.com/*' });
  } catch (err) {
    console.warn('[Forensic Email] Gmail tab query failed:', err.message);
    return;
  }
  for (const tab of tabs) {
    try {
      const [probe] = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: () => window.__forensicEmailLoaded === true,
      });
      if (probe?.result) continue;
      await chrome.scripting.insertCSS({
        target: { tabId: tab.id },
        files: ['content/inline/inline-icons.css'],
      });
      await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        files: ['core-bundle.js', 'content/main.js'],
      });
      console.log('[Forensic Email] Injected content script into restored Gmail tab', tab.id);
    } catch (err) {
      // Discarded or still-loading tabs can't always be scripted; they get the
      // normal manifest injection when they (re)load, so skipping is safe.
      console.warn('[Forensic Email] Injection skipped for tab', tab.id, '—', err.message);
    }
  }
}

chrome.runtime.onInstalled.addListener(() => {
  console.log('[Forensic Email] Extension installed.');
  evictStaleEntries().catch(() => {});
  refreshTrustHash().catch(() => {});
});

chrome.runtime.onStartup.addListener(() => {
  injectIntoOpenGmailTabs();
  evictStaleEntries().catch(() => {});
  refreshTrustHash().catch(() => {});
});

// Recompute the trust hash whenever any trust entry in chrome.storage.sync
// changes. This is the single chokepoint that catches every trust mutation
// (options-page removals, sidebar toggles, Reply-To cascade writes) — they all
// ultimately land in sync storage and trigger this listener. The hash lives in
// chrome.storage.local; each device computes its own copy from the synced
// trust entries, so cross-device behavior is automatic.
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== 'sync') return;
  const trustPrefixes = Object.values(TRUST_KEYS);
  for (const key of Object.keys(changes)) {
    if (trustPrefixes.some(p => key.startsWith(p))) {
      refreshTrustHash().catch(() => {});
      return;
    }
  }
});

// Calls fn(token), retrying once after clearing a stale cached token on 401.
async function withAuthRetry(fn) {
  let token = await getAuthToken(false);
  if (!token) throw new Error('Not signed in. Click the extension icon to sign in.');
  try {
    return await fn(token);
  } catch (err) {
    if (err.code !== 401) throw err;
    await removeToken(token);
    token = await getAuthToken(false);
    if (!token) throw new Error('Session expired. Click the extension icon to sign in again.');
    return fn(token);
  }
}

async function handleMessage(message) {
  switch (message.type) {
    case 'GET_STATUS':
      return getStatus();

    case 'SIGN_IN': {
      const token = await getAuthToken(true);
      const email = await fetchUserEmail(token);
      return { status: 'signed_in', email };
    }

    case 'SIGN_OUT': {
      let token;
      try { token = await getAuthToken(false); } catch { /* already signed out */ }
      if (token) await removeToken(token);
      return { status: 'signed_out' };
    }

    case 'ANALYZE_MESSAGE': {
      const { threadId, messageId: explicitMsgId } = message;
      return withAuthRetry(async (token) => {
        const msgId = explicitMsgId || await fetchLatestMessageId(threadId, token);
        const raw   = await fetchRawMessage(msgId, token);
        const result = await analyzeMessage(raw);
        return { status: 'ok', result, messageId: msgId };
      });
    }

    // Batch cache lookup — no auth required, returns immediately from storage.
    case 'GET_CACHED_RESULTS': {
      const results = await getCachedResults(message.threadIds || []);
      return { status: 'ok', results };
    }

    // Wipes every fe_cache_* entry. Triggered by the popup "Refresh" action
    // so subsequent dot computations recompute from a fresh Gmail fetch.
    case 'CLEAR_CACHE_ALL': {
      const cleared = await clearAllCachedEntries();
      return { status: 'ok', cleared };
    }

    // Cache-aware analysis for inbox-list inline icons.
    case 'ANALYZE_THREAD': {
      const { threadId } = message;
      const cached = (await getCachedResults([threadId]))[threadId];
      if (cached) return { status: 'ok', result: cached, cached: true };
      return withAuthRetry(async (token) => {
        const msgId  = await fetchLatestMessageId(threadId, token);
        const raw    = await fetchRawMessage(msgId, token);
        const result = await analyzeMessage(raw);
        await setCachedResult(threadId, result);
        return { status: 'ok', result, cached: false, messageId: msgId };
      });
    }

    default:
      return { status: 'ok' };
  }
}

// Classifies a failure for the content script's bounded retry (inline inbox
// dots). Only genuinely transient failures report retryable: Gmail rate
// limiting (429), Gmail server errors (5xx), and network unavailability
// (fetch's "Failed to fetch", typical while the machine is still coming up
// after browser startup). Everything else — auth failures, other HTTP 4xx,
// analyzer errors — would fail identically on retry, so retrying only burns
// API quota.
function isTransientError(err) {
  if (typeof err.code === 'number') return err.code === 429 || err.code >= 500;
  return /failed to fetch|network/i.test(err.message || '');
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  console.log('[Forensic Email] Service worker received message:', message.type);
  handleMessage(message)
    .then(sendResponse)
    .catch(err => {
      console.error('[Forensic Email] handleMessage failed for', message.type, err);
      sendResponse({ status: 'error', message: err.message, retryable: isTransientError(err) });
    });
  return true;
});
