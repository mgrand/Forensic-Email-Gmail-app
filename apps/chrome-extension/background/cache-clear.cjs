'use strict';

// Pure cache-clear helper, parameterized on the storage shim so a
// Jest mock can stand in for chrome.storage.local during unit tests.
// cache.js exports a thin ESM wrapper that binds chrome.storage.local.

const CACHE_PREFIX = 'fe_cache_';

async function clearAllCachedEntriesFrom(storage) {
  const all  = await storage.get(null);
  const keys = Object.keys(all).filter(k => k.startsWith(CACHE_PREFIX));
  if (keys.length > 0) await storage.remove(keys);
  return keys.length;
}

module.exports = { clearAllCachedEntriesFrom, CACHE_PREFIX };
