'use strict';

// Tests the pure cache-clear helper used by the 'CLEAR_CACHE_ALL' service
// worker handler. An in-memory storage stub stands in for chrome.storage.local.

const { clearAllCachedEntriesFrom, CACHE_PREFIX } = require(
  '../../../apps/chrome-extension/background/cache-clear.cjs'
);

function makeStorageStub(initial) {
  const data = { ...initial };
  return {
    data,
    get:    jest.fn(async (_) => ({ ...data })),
    remove: jest.fn(async (keys) => {
      for (const k of [].concat(keys)) delete data[k];
    }),
  };
}

describe('clearAllCachedEntriesFrom', () => {
  test('removes only fe_cache_* keys, leaves unrelated keys intact', async () => {
    const storage = makeStorageStub({
      [CACHE_PREFIX + 'thread1']: { result: {}, analyzedAt: 1 },
      [CACHE_PREFIX + 'thread2']: { result: {}, analyzedAt: 2 },
      'mod_auth':                 'true',
      'trustedDomain.example.com': 'true',
    });

    const count = await clearAllCachedEntriesFrom(storage);

    expect(count).toBe(2);
    expect(storage.data).toEqual({
      'mod_auth':                 'true',
      'trustedDomain.example.com': 'true',
    });
    expect(storage.remove).toHaveBeenCalledTimes(1);
    expect(storage.remove.mock.calls[0][0].sort()).toEqual(
      [CACHE_PREFIX + 'thread1', CACHE_PREFIX + 'thread2'].sort()
    );
  });

  test('empty storage returns 0 and never calls remove', async () => {
    const storage = makeStorageStub({});
    const count = await clearAllCachedEntriesFrom(storage);
    expect(count).toBe(0);
    expect(storage.remove).not.toHaveBeenCalled();
  });

  test('storage with no cache keys returns 0 and never calls remove', async () => {
    const storage = makeStorageStub({
      'mod_auth':                 'true',
      'trustedDomain.example.com': 'true',
    });
    const count = await clearAllCachedEntriesFrom(storage);
    expect(count).toBe(0);
    expect(storage.remove).not.toHaveBeenCalled();
    expect(storage.data).toEqual({
      'mod_auth':                 'true',
      'trustedDomain.example.com': 'true',
    });
  });

  test('storage containing only fe_cache_* keys: all removed', async () => {
    const storage = makeStorageStub({
      [CACHE_PREFIX + 'a']: { result: {}, analyzedAt: 1 },
      [CACHE_PREFIX + 'b']: { result: {}, analyzedAt: 2 },
      [CACHE_PREFIX + 'c']: { result: {}, analyzedAt: 3 },
    });
    const count = await clearAllCachedEntriesFrom(storage);
    expect(count).toBe(3);
    expect(storage.data).toEqual({});
  });

  test('CACHE_PREFIX is the expected fe_cache_ value', () => {
    expect(CACHE_PREFIX).toBe('fe_cache_');
  });
});
