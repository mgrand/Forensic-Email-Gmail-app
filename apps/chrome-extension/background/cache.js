'use strict';

import { clearAllCachedEntriesFrom, CACHE_PREFIX } from './cache-clear.cjs';
import { computeTrustHash } from '../shared/trust-state.js';

const MAX_AGE_MS     = 30 * 24 * 60 * 60 * 1000; // 30 days
const MAX_ENTRIES    = 1000;
const TRUST_HASH_KEY = 'fe_trust_hash';

// Returns a map of threadId → cached result (or null) for each ID in the array.
// A single chrome.storage.local.get call fetches all cache entries plus the
// current trust hash. An entry is treated as a miss when its trustHash differs
// from the current value (or is absent — covers entries written before this
// field existed).
export async function getCachedResults(threadIds) {
  const cacheKeys   = threadIds.map(id => CACHE_PREFIX + id);
  const data        = await chrome.storage.local.get([...cacheKeys, TRUST_HASH_KEY]);
  const currentHash = data[TRUST_HASH_KEY] ?? '';
  const now         = Date.now();
  const out         = {};
  for (const threadId of threadIds) {
    const entry = data[CACHE_PREFIX + threadId];
    const valid = entry
      && now - entry.analyzedAt <= MAX_AGE_MS
      && entry.trustHash === currentHash;
    out[threadId] = valid ? entry.result : null;
  }
  return out;
}

export async function setCachedResult(threadId, result) {
  const data      = await chrome.storage.local.get(TRUST_HASH_KEY);
  const trustHash = data[TRUST_HASH_KEY] ?? '';
  await chrome.storage.local.set({
    [CACHE_PREFIX + threadId]: { result, analyzedAt: Date.now(), trustHash },
  });
}

// Recomputes the trust hash from the current chrome.storage.sync state and
// writes it to chrome.storage.local. Called by the service worker on trust
// mutations (via chrome.storage.onChanged) and on install/startup so the hash
// is always in sync with the underlying trust entries.
export async function refreshTrustHash() {
  const hash = await computeTrustHash();
  await chrome.storage.local.set({ [TRUST_HASH_KEY]: hash });
}

// Removes entries older than MAX_AGE_MS and trims to MAX_ENTRIES by LRU.
// Called on extension install and startup so the cache never grows unbounded.
export async function evictStaleEntries() {
  const all  = await chrome.storage.local.get(null);
  const now  = Date.now();
  const live = [];
  const dead = [];

  for (const [key, value] of Object.entries(all)) {
    if (!key.startsWith(CACHE_PREFIX)) continue;
    if (now - value.analyzedAt > MAX_AGE_MS) {
      dead.push(key);
    } else {
      live.push({ key, analyzedAt: value.analyzedAt });
    }
  }

  if (live.length > MAX_ENTRIES) {
    live.sort((a, b) => a.analyzedAt - b.analyzedAt);
    const excess = live.splice(0, live.length - MAX_ENTRIES);
    dead.push(...excess.map(e => e.key));
  }

  if (dead.length > 0) await chrome.storage.local.remove(dead);
}

// Removes every fe_cache_* entry from chrome.storage.local. Invoked by the
// service worker on a 'CLEAR_CACHE_ALL' message (popup "Refresh" action).
export async function clearAllCachedEntries() {
  return clearAllCachedEntriesFrom(chrome.storage.local);
}
