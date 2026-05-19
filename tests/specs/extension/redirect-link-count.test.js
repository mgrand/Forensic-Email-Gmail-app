'use strict';

// Cross-checks the analyzer's redirect-tracking link count against the
// Chrome extension's rewriter guard chain on a real high-link newsletter.
//
// Both code paths must produce the same number — when they diverged
// (analyzer 29 vs. rewriter 32) it was because CONFIG.MAX_LINKS capped
// the analyzer's link extraction at 30. This test pins the contract so a
// regression in either path is caught.

const { loadEmail }            = require('../../lib/email-loader');
const { createAnalyzerContext } = require('../../setup/context');

const EMAIL = 'legitimate/Don’t stay silent 🤐, AI runs radio stations 📻, LLM progress in 5 mins 🕰.eml';
const EXPECTED_COUNT = 32;

describe('redirect-tracking count: analyzer vs. rewriter guard chain', () => {
  let ctx;
  let emailData;

  beforeAll(async () => {
    ctx = createAnalyzerContext();
    ({ emailData } = await loadEmail(EMAIL));
  });

  test(`analyzer flags ${EXPECTED_COUNT} redirect-tracking links`, () => {
    const result = ctx.checkLinks(emailData.links, {});
    const indicator = result.indicators.find(
      (i) => i.category === 'Redirect Tracking URLs'
    );
    expect(indicator).toBeDefined();
    // The description's first line begins with "<count> links pass through…".
    const firstLine = indicator.description.split('\n')[0];
    const match = firstLine.match(/^(\d+) links? /);
    expect(match).not.toBeNull();
    expect(parseInt(match[1], 10)).toBe(EXPECTED_COUNT);
  });

  test(`rewriter guard chain would rewrite ${EXPECTED_COUNT} links`, () => {
    // Mirrors rewriteLinksIn() in apps/chrome-extension/content/modifier/
    // link-rewriter.js — using the same three globals (_extractRedirectTarget,
    // _registeredDomain, _isSocialShareIntent) the extension calls.
    let count = 0;
    for (const link of emailData.links) {
      const href = link.href;
      if (!href || !href.startsWith('http')) continue;
      const target = ctx._extractRedirectTarget(href);
      if (!target || !target.url) continue;
      let hostname;
      try { hostname = new URL(href).hostname; } catch { continue; }
      if (ctx._registeredDomain(hostname) === ctx._registeredDomain(target.host)) continue;
      if (ctx._isSocialShareIntent(hostname.toLowerCase(), href.toLowerCase())) continue;
      count++;
    }
    expect(count).toBe(EXPECTED_COUNT);
  });
});
