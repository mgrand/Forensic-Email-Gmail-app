'use strict';

// Verifies that the default module configuration matches the intended
// on-by-default / off-by-default split.  Content Analysis (urgency) and
// Credential Harvesting (credentials) are disabled by default so that users
// are not shown unreliable content-analysis results until they opt in.

const { createAnalyzerContext } = require('../../setup/context');

let ctx;
beforeAll(() => {
  ctx = createAnalyzerContext();
});

// ─── DETECTION_MODULES default-on / default-off split ────────────────────────

describe('DETECTION_MODULES default configuration', () => {
  test('Content Analysis (urgency) has defaultOn: false', () => {
    const m = ctx.DETECTION_MODULES.find(m => m.modKey === 'urgency');
    expect(m).toBeDefined();
    expect(m.defaultOn).toBe(false);
  });

  test('Credential Harvesting (credentials) has defaultOn: false', () => {
    const m = ctx.DETECTION_MODULES.find(m => m.modKey === 'credentials');
    expect(m).toBeDefined();
    expect(m.defaultOn).toBe(false);
  });

  const DEFAULT_ON_MODULES = ['auth', 'routing', 'typosquatting', 'links', 'attachments', 'html'];
  DEFAULT_ON_MODULES.forEach(modKey => {
    test(modKey + ' does not have defaultOn: false', () => {
      const m = ctx.DETECTION_MODULES.find(m => m.modKey === modKey);
      expect(m).toBeDefined();
      expect(m.defaultOn).not.toBe(false);
    });
  });
});

// ─── Module label / key consistency ──────────────────────────────────────────

describe('Content Analysis module metadata', () => {
  test('label is "Content Analysis"', () => {
    const m = ctx.DETECTION_MODULES.find(m => m.modKey === 'urgency');
    expect(m.label).toBe('Content Analysis');
  });

  test('summaryLabel is "content analysis"', () => {
    const m = ctx.DETECTION_MODULES.find(m => m.modKey === 'urgency');
    expect(m.summaryLabel).toBe('content analysis');
  });

  test('storage key is mod_urgency', () => {
    const m = ctx.DETECTION_MODULES.find(m => m.modKey === 'urgency');
    expect(m.key).toBe('mod_urgency');
  });
});

// ─── getModuleSettings default behavior (pure logic, no chrome mock needed) ──
// The default logic in settings.js is: modules with defaultOn: false require
// stored[key] === 'true' to be enabled; all others require stored[key] !== 'false'.
// These tests verify the DETECTION_MODULES configuration drives that logic correctly
// by exercising the same conditional used in getModuleSettings().

describe('getModuleSettings default logic', () => {
  function simulateGetModuleSettings(storedValues) {
    const mods = {};
    for (const m of ctx.DETECTION_MODULES) {
      mods[m.modKey] = m.defaultOn === false
        ? storedValues[m.key] === 'true'
        : storedValues[m.key] !== 'false';
    }
    return mods;
  }

  test('with empty storage: urgency and credentials are false, all others true', () => {
    const mods = simulateGetModuleSettings({});
    expect(mods.urgency).toBe(false);
    expect(mods.credentials).toBe(false);
    expect(mods.auth).toBe(true);
    expect(mods.routing).toBe(true);
    expect(mods.typosquatting).toBe(true);
    expect(mods.links).toBe(true);
    expect(mods.attachments).toBe(true);
    expect(mods.html).toBe(true);
  });

  test('with urgency explicitly enabled: urgency is true', () => {
    const mods = simulateGetModuleSettings({ mod_urgency: 'true' });
    expect(mods.urgency).toBe(true);
  });

  test('with credentials explicitly enabled: credentials is true', () => {
    const mods = simulateGetModuleSettings({ mod_credentials: 'true' });
    expect(mods.credentials).toBe(true);
  });

  test('with auth explicitly disabled: auth is false', () => {
    const mods = simulateGetModuleSettings({ mod_auth: 'false' });
    expect(mods.auth).toBe(false);
  });

  test('urgency remains false when stored value is absent (not "true")', () => {
    const mods = simulateGetModuleSettings({ mod_urgency: 'false' });
    expect(mods.urgency).toBe(false);
  });
});
