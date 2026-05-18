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

chrome.runtime.onInstalled.addListener(() => {
  console.log('[Forensic Email] Extension installed.');
  evictStaleEntries().catch(() => {});
  refreshTrustHash().catch(() => {});
});

chrome.runtime.onStartup.addListener(() => {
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

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  console.log('[Forensic Email] Service worker received message:', message.type);
  handleMessage(message)
    .then(sendResponse)
    .catch(err => {
      console.error('[Forensic Email] handleMessage failed for', message.type, err);
      sendResponse({ status: 'error', message: err.message });
    });
  return true;
});
