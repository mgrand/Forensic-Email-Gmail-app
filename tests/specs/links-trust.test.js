'use strict';

/**
 * links-trust.test.js
 *
 * Tests for the Anchor Text Mismatch trust feature:
 *   - checkLinks() produces HIGH / ALLOWLISTED indicators based on
 *     trustState.mismatch entries.
 *   - _buildAnchorMismatchIndicators() splits pairs correctly and returns
 *     the right indicator objects and link arrays.
 *
 * Also tests the parallel Embedded Public Suffix trust feature:
 *   - checkLinks() produces HIGH / ALLOWLISTED indicators based on
 *     trustState.embeddedSuffix entries.
 *   - _buildEmbeddedSuffixIndicators() splits links correctly and returns
 *     the right indicator objects and link arrays.
 */

const { createAnalyzerContext } = require('../setup/context');

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Creates a link whose anchor text shows textDomain but whose href goes to
 * urlDomain — guaranteed to trigger anchor-text-mismatch detection.
 */
function mismatchLink(urlDomain, textDomain) {
  return {
    href: 'https://' + urlDomain + '/page',
    text: 'Click here at ' + textDomain + ' for details'
  };
}

/**
 * Returns a trustState with the given domain pre-trusted for anchor mismatch.
 */
function mismatchTrustState(domain) {
  return { mismatch: { [domain]: '2026-03-08T12:00:00Z' } };
}

// ---------------------------------------------------------------------------
// checkLinks() — Anchor Text Mismatch trust-aware severity
// ---------------------------------------------------------------------------

describe('checkLinks() — Anchor Text Mismatch trust awareness', function () {

  test('untrusted mismatch → one HIGH indicator, no ALLOWLISTED indicator', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks([mismatchLink('evil.com', 'google.com')]).indicators;

    var high      = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    var allowlist = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch (trusted)'; });

    expect(high).toHaveLength(1);
    expect(high[0].severity).toBe('high');
    expect(allowlist).toHaveLength(0);
  });

  test('trusted mismatch → one ALLOWLISTED indicator, no HIGH indicator', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks([mismatchLink('evil.com', 'google.com')], mismatchTrustState('evil.com')).indicators;

    var high      = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    var allowlist = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch (trusted)'; });

    expect(high).toHaveLength(0);
    expect(allowlist).toHaveLength(1);
    expect(allowlist[0].severity).toBe('allowlisted');
  });

  test('mixed mismatches (one trusted, one not) → both HIGH and ALLOWLISTED indicators', function () {
    var ctx   = createAnalyzerContext();
    var links = [
      mismatchLink('evil.com',   'google.com'),   // untrusted
      mismatchLink('tracker.net', 'amazon.com')   // trusted
    ];
    var indicators = ctx.checkLinks(links, mismatchTrustState('tracker.net')).indicators;

    var high      = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    var allowlist = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch (trusted)'; });

    expect(high).toHaveLength(1);
    expect(high[0].severity).toBe('high');
    expect(allowlist).toHaveLength(1);
    expect(allowlist[0].severity).toBe('allowlisted');
  });

  test('HIGH indicator carries trustDomain pointing to the untrusted destination domain', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks([mismatchLink('evil.com', 'google.com')]).indicators;

    var high = indicators.find(function (i) { return i.category === 'Anchor Text Mismatch'; });
    expect(high).toBeDefined();
    expect(high.trustDomain).toBe('evil.com');
  });

  test('ALLOWLISTED indicator carries trustDomain pointing to the trusted destination domain', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks([mismatchLink('evil.com', 'google.com')], mismatchTrustState('evil.com')).indicators;

    var allowlist = indicators.find(function (i) { return i.category === 'Anchor Text Mismatch (trusted)'; });
    expect(allowlist).toBeDefined();
    expect(allowlist.trustDomain).toBe('evil.com');
  });

  test('both indicator types carry allAnchorMismatches listing all pairs', function () {
    var ctx   = createAnalyzerContext();
    var links = [
      mismatchLink('evil.com',    'google.com'),
      mismatchLink('tracker.net', 'amazon.com')
    ];
    var indicators = ctx.checkLinks(links, mismatchTrustState('tracker.net')).indicators;

    var high      = indicators.find(function (i) { return i.category === 'Anchor Text Mismatch'; });
    var allowlist = indicators.find(function (i) { return i.category === 'Anchor Text Mismatch (trusted)'; });

    expect(high.allAnchorMismatches).toHaveLength(2);
    expect(allowlist.allAnchorMismatches).toHaveLength(2);
  });

  test('link whose anchor domain matches href domain → no anchor mismatch indicators', function () {
    var ctx        = createAnalyzerContext();
    // text contains "google.com" and href goes to google.com — no mismatch
    var links      = [{ href: 'https://google.com/page', text: 'Visit google.com today' }];
    var indicators = ctx.checkLinks(links).indicators;

    var mismatch = indicators.filter(function (i) {
      return i.category === 'Anchor Text Mismatch' ||
             i.category === 'Anchor Text Mismatch (trusted)';
    });
    expect(mismatch).toHaveLength(0);
  });

  test('detailData.linkIndicators stores untrusted links under "Anchor Text Mismatch"', function () {
    var ctx   = createAnalyzerContext();
    var links = [
      mismatchLink('evil.com',    'google.com'),
      mismatchLink('tracker.net', 'amazon.com')
    ];
    var linkData = ctx.checkLinks(links, mismatchTrustState('tracker.net')).detailData.linkIndicators;

    expect(linkData['Anchor Text Mismatch']).toBeDefined();
    expect(linkData['Anchor Text Mismatch']).toHaveLength(1);
    expect(linkData['Anchor Text Mismatch'][0].urlDomain).toBe('evil.com');
  });

  test('detailData.linkIndicators stores trusted links under "Anchor Text Mismatch (trusted)"', function () {
    var ctx   = createAnalyzerContext();
    var links = [
      mismatchLink('evil.com',    'google.com'),
      mismatchLink('tracker.net', 'amazon.com')
    ];
    var linkData = ctx.checkLinks(links, mismatchTrustState('tracker.net')).detailData.linkIndicators;

    expect(linkData['Anchor Text Mismatch (trusted)']).toBeDefined();
    expect(linkData['Anchor Text Mismatch (trusted)']).toHaveLength(1);
    expect(linkData['Anchor Text Mismatch (trusted)'][0].urlDomain).toBe('tracker.net');
  });
});

// ---------------------------------------------------------------------------
// checkLinks() — Anchor Text Mismatch severity downgrade when the actual
// destination is the sender's own registered domain.
// ---------------------------------------------------------------------------

describe('checkLinks() — Anchor Text Mismatch (Sender Domain) downgrade', function () {

  test('actual destination shares the sender\'s registered domain → MEDIUM Anchor Text Mismatch (Sender Domain)', function () {
    var ctx        = createAnalyzerContext();
    // Anchor text says boot.dev; link actually goes to linkedin.com.
    // From-domain is www.linkedin.com — same registered domain (linkedin.com).
    var indicators = ctx.checkLinks(
      [mismatchLink('linkedin.com', 'boot.dev')],
      {},
      'www.linkedin.com'
    ).indicators;

    var high        = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    var senderMedium = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch (Sender Domain)'; });

    expect(high).toHaveLength(0);
    expect(senderMedium).toHaveLength(1);
    expect(senderMedium[0].severity).toBe('medium');
    expect(senderMedium[0].trustDomain).toBe('linkedin.com');
  });

  test('actual destination differs from sender\'s domain → HIGH Anchor Text Mismatch (unchanged)', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks(
      [mismatchLink('evil.com', 'google.com')],
      {},
      'linkedin.com'
    ).indicators;

    var high        = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    var senderMedium = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch (Sender Domain)'; });

    expect(high).toHaveLength(1);
    expect(high[0].severity).toBe('high');
    expect(senderMedium).toHaveLength(0);
  });

  test('mixed pairs (one to sender domain, one elsewhere) → both HIGH and MEDIUM indicators', function () {
    var ctx        = createAnalyzerContext();
    var links      = [
      mismatchLink('evil.com',     'google.com'),   // different domain → HIGH
      mismatchLink('linkedin.com', 'boot.dev')      // sender domain    → MEDIUM
    ];
    var indicators = ctx.checkLinks(links, {}, 'linkedin.com').indicators;

    var high        = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    var senderMedium = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch (Sender Domain)'; });

    expect(high).toHaveLength(1);
    expect(high[0].severity).toBe('high');
    expect(high[0].trustDomain).toBe('evil.com');
    expect(senderMedium).toHaveLength(1);
    expect(senderMedium[0].severity).toBe('medium');
    expect(senderMedium[0].trustDomain).toBe('linkedin.com');
  });

  test('sender-domain match compares registered domain, not full hostname', function () {
    var ctx        = createAnalyzerContext();
    // href goes to www.linkedin.com; sender is noreply@mail.linkedin.com.
    // Registered domain (linkedin.com) matches → MEDIUM.
    var indicators = ctx.checkLinks(
      [mismatchLink('www.linkedin.com', 'boot.dev')],
      {},
      'mail.linkedin.com'
    ).indicators;

    var senderMedium = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch (Sender Domain)'; });
    expect(senderMedium).toHaveLength(1);
    expect(senderMedium[0].severity).toBe('medium');
  });

  test('trust wins over sender-domain match → ALLOWLISTED, not MEDIUM', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks(
      [mismatchLink('linkedin.com', 'boot.dev')],
      mismatchTrustState('linkedin.com'),
      'linkedin.com'
    ).indicators;

    var high         = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    var senderMedium = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch (Sender Domain)'; });
    var trusted      = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch (trusted)'; });

    expect(high).toHaveLength(0);
    expect(senderMedium).toHaveLength(0);
    expect(trusted).toHaveLength(1);
    expect(trusted[0].severity).toBe('allowlisted');
  });

  test('no fromDomain supplied → all untrusted pairs stay HIGH (backwards compatible)', function () {
    var ctx        = createAnalyzerContext();
    // Without fromDomain the analyzer cannot make the sender-domain comparison.
    var indicators = ctx.checkLinks([mismatchLink('linkedin.com', 'boot.dev')]).indicators;

    var high        = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    var senderMedium = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch (Sender Domain)'; });

    expect(high).toHaveLength(1);
    expect(high[0].severity).toBe('high');
    expect(senderMedium).toHaveLength(0);
  });

  test('detailData.linkIndicators stores sender-domain links under "Anchor Text Mismatch (Sender Domain)"', function () {
    var ctx      = createAnalyzerContext();
    var links    = [
      mismatchLink('evil.com',     'google.com'),   // → HIGH
      mismatchLink('linkedin.com', 'boot.dev')      // → MEDIUM
    ];
    var linkData = ctx.checkLinks(links, {}, 'linkedin.com').detailData.linkIndicators;

    expect(linkData['Anchor Text Mismatch']).toBeDefined();
    expect(linkData['Anchor Text Mismatch']).toHaveLength(1);
    expect(linkData['Anchor Text Mismatch'][0].urlDomain).toBe('evil.com');

    expect(linkData['Anchor Text Mismatch (Sender Domain)']).toBeDefined();
    expect(linkData['Anchor Text Mismatch (Sender Domain)']).toHaveLength(1);
    expect(linkData['Anchor Text Mismatch (Sender Domain)'][0].urlDomain).toBe('linkedin.com');
  });
});

// ---------------------------------------------------------------------------
// _buildAnchorMismatchIndicators()
// ---------------------------------------------------------------------------

describe('_buildAnchorMismatchIndicators()', function () {
  var PAIR_A = { textDomain: 'google.com',  urlDomain: 'evil.com',    display: 'google.com',  actual: 'https://evil.com'    };
  var PAIR_B = { textDomain: 'amazon.com',  urlDomain: 'tracker.net', display: 'amazon.com',  actual: 'https://tracker.net' };

  test('empty pairs → no indicators and empty link arrays', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx._buildAnchorMismatchIndicators([], {});

    expect(result.indicators).toHaveLength(0);
    expect(result.untrustedLinks).toHaveLength(0);
    expect(result.trustedLinks).toHaveLength(0);
  });

  test('all untrusted → one HIGH indicator, no ALLOWLISTED, empty trustedLinks', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx._buildAnchorMismatchIndicators([PAIR_A], {});

    expect(result.indicators).toHaveLength(1);
    expect(result.indicators[0].severity).toBe('high');
    expect(result.indicators[0].category).toBe('Anchor Text Mismatch');
    expect(result.untrustedLinks).toHaveLength(1);
    expect(result.trustedLinks).toHaveLength(0);
  });

  test('all trusted → one ALLOWLISTED indicator, no HIGH, empty untrustedLinks', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx._buildAnchorMismatchIndicators([PAIR_A], { mismatch: { 'evil.com': '2026-03-08T12:00:00Z' } });

    expect(result.indicators).toHaveLength(1);
    expect(result.indicators[0].severity).toBe('allowlisted');
    expect(result.indicators[0].category).toBe('Anchor Text Mismatch (trusted)');
    expect(result.untrustedLinks).toHaveLength(0);
    expect(result.trustedLinks).toHaveLength(1);
  });

  test('mixed pairs → two indicators, correct split of link arrays', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx._buildAnchorMismatchIndicators([PAIR_A, PAIR_B], { mismatch: { 'tracker.net': '2026-03-08T12:00:00Z' } });

    expect(result.indicators).toHaveLength(2);
    expect(result.untrustedLinks).toHaveLength(1);
    expect(result.trustedLinks).toHaveLength(1);
    expect(result.untrustedLinks[0].urlDomain).toBe('evil.com');
    expect(result.trustedLinks[0].urlDomain).toBe('tracker.net');
  });

  test('HIGH indicator trustDomain is the first untrusted urlDomain', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx._buildAnchorMismatchIndicators([PAIR_A, PAIR_B], {});

    var high = result.indicators.find(function (i) { return i.severity === 'high'; });
    expect(high.trustDomain).toBe('evil.com');
  });

  test('ALLOWLISTED indicator trustDomain is the first trusted urlDomain', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx._buildAnchorMismatchIndicators([PAIR_A, PAIR_B], {
      mismatch: { 'evil.com': '2026-03-08T12:00:00Z', 'tracker.net': '2026-03-08T12:00:00Z' }
    });

    var allowlist = result.indicators.find(function (i) { return i.severity === 'allowlisted'; });
    expect(allowlist.trustDomain).toBe('evil.com');
  });

  test('indicators carry allAnchorMismatches with the full input pair list', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx._buildAnchorMismatchIndicators([PAIR_A, PAIR_B], { mismatch: { 'tracker.net': '2026-03-08T12:00:00Z' } });

    result.indicators.forEach(function (ind) {
      expect(ind.allAnchorMismatches).toHaveLength(2);
    });
  });

  // ---- fromDomain (sender-domain downgrade) ----

  var PAIR_SENDER = {
    textDomain: 'boot.dev', urlDomain: 'www.linkedin.com',
    display:    'boot.dev', actual:    'https://www.linkedin.com'
  };

  test('fromDomain matching a pair\'s registered domain → MEDIUM Anchor Text Mismatch (Sender Domain)', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx._buildAnchorMismatchIndicators([PAIR_SENDER], {}, 'linkedin.com');

    expect(result.indicators).toHaveLength(1);
    expect(result.indicators[0].severity).toBe('medium');
    expect(result.indicators[0].category).toBe('Anchor Text Mismatch (Sender Domain)');
    expect(result.untrustedLinks).toHaveLength(0);
    expect(result.senderDomainLinks).toHaveLength(1);
    expect(result.senderDomainLinks[0].urlDomain).toBe('www.linkedin.com');
    expect(result.trustedLinks).toHaveLength(0);
  });

  test('mixed pairs with fromDomain → three indicators (HIGH + MEDIUM + ALLOWLISTED)', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx._buildAnchorMismatchIndicators(
      [PAIR_A, PAIR_B, PAIR_SENDER],
      { mismatch: { 'tracker.net': '2026-03-08T12:00:00Z' } },
      'linkedin.com'
    );

    var high         = result.indicators.filter(function (i) { return i.severity === 'high'; });
    var senderMedium = result.indicators.filter(function (i) { return i.severity === 'medium'; });
    var trusted      = result.indicators.filter(function (i) { return i.severity === 'allowlisted'; });

    expect(high).toHaveLength(1);
    expect(high[0].trustDomain).toBe('evil.com');
    expect(senderMedium).toHaveLength(1);
    expect(senderMedium[0].trustDomain).toBe('www.linkedin.com');
    expect(trusted).toHaveLength(1);
    expect(trusted[0].trustDomain).toBe('tracker.net');

    expect(result.untrustedLinks).toHaveLength(1);
    expect(result.senderDomainLinks).toHaveLength(1);
    expect(result.trustedLinks).toHaveLength(1);
  });

  test('empty fromDomain → no sender-domain split (all untrusted stay HIGH)', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx._buildAnchorMismatchIndicators([PAIR_SENDER], {}, '');

    expect(result.indicators).toHaveLength(1);
    expect(result.indicators[0].severity).toBe('high');
    expect(result.senderDomainLinks).toHaveLength(0);
    expect(result.untrustedLinks).toHaveLength(1);
  });

  test('trust wins over sender-domain match → ALLOWLISTED (not MEDIUM)', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx._buildAnchorMismatchIndicators(
      [PAIR_SENDER],
      { mismatch: { 'www.linkedin.com': '2026-03-08T12:00:00Z' } },
      'linkedin.com'
    );

    expect(result.indicators).toHaveLength(1);
    expect(result.indicators[0].severity).toBe('allowlisted');
    expect(result.senderDomainLinks).toHaveLength(0);
    expect(result.trustedLinks).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------
// checkLinks() — Embedded Public Suffix trust awareness
// ---------------------------------------------------------------------------

/**
 * Returns a link whose hostname embeds a public suffix in a non-terminal position
 * and whose registered domain (eTLD+1) is the given embeddedDomain.
 * e.g. embeddedSuffixLink('evil.net') → href: https://amazon.com.evil.net/page
 */
function embeddedSuffixLink(registeredDomain) {
  // Prepend 'amazon.com.' so 'com' appears before the real suffix,
  // triggering _hasEmbeddedPublicSuffix().
  var hostname = 'amazon.com.' + registeredDomain;
  return {
    href: 'https://' + hostname + '/page',
    text: 'Click here'
  };
}

/**
 * Returns a trustState with the full hostname pre-trusted for Embedded Public Suffix.
 * e.g. embeddedSuffixTrustState('evil.net') trusts 'amazon.com.evil.net'.
 */
function embeddedSuffixTrustState(registeredDomain) {
  return { embeddedSuffix: { ['amazon.com.' + registeredDomain]: '2026-03-08T12:00:00Z' } };
}

describe('checkLinks() — Embedded Public Suffix trust awareness', function () {

  test('untrusted embedded suffix → one HIGH indicator, no ALLOWLISTED indicator', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks([embeddedSuffixLink('evil.net')]).indicators;

    var high      = indicators.filter(function (i) { return i.category === 'Embedded Public Suffix'; });
    var allowlist = indicators.filter(function (i) { return i.category === 'Embedded Public Suffix (trusted)'; });

    expect(high).toHaveLength(1);
    expect(high[0].severity).toBe('high');
    expect(allowlist).toHaveLength(0);
  });

  test('trusted embedded suffix → one ALLOWLISTED indicator, no HIGH indicator', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks([embeddedSuffixLink('evil.net')], embeddedSuffixTrustState('evil.net')).indicators;

    var high      = indicators.filter(function (i) { return i.category === 'Embedded Public Suffix'; });
    var allowlist = indicators.filter(function (i) { return i.category === 'Embedded Public Suffix (trusted)'; });

    expect(high).toHaveLength(0);
    expect(allowlist).toHaveLength(1);
    expect(allowlist[0].severity).toBe('allowlisted');
  });

  test('mixed links (one trusted domain, one not) → both HIGH and ALLOWLISTED indicators', function () {
    var ctx   = createAnalyzerContext();
    var links = [
      embeddedSuffixLink('evil.net'),    // untrusted
      embeddedSuffixLink('trusted.net')  // trusted
    ];
    var indicators = ctx.checkLinks(links, embeddedSuffixTrustState('trusted.net')).indicators;

    var high      = indicators.filter(function (i) { return i.category === 'Embedded Public Suffix'; });
    var allowlist = indicators.filter(function (i) { return i.category === 'Embedded Public Suffix (trusted)'; });

    expect(high).toHaveLength(1);
    expect(high[0].severity).toBe('high');
    expect(allowlist).toHaveLength(1);
    expect(allowlist[0].severity).toBe('allowlisted');
  });

  test('HIGH indicator carries trustDomain equal to the full untrusted hostname', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks([embeddedSuffixLink('evil.net')]).indicators;

    var high = indicators.find(function (i) { return i.category === 'Embedded Public Suffix'; });
    expect(high).toBeDefined();
    expect(high.trustDomain).toBe('amazon.com.evil.net');
  });

  test('ALLOWLISTED indicator carries trustDomain equal to the full trusted hostname', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks([embeddedSuffixLink('evil.net')], embeddedSuffixTrustState('evil.net')).indicators;

    var allowlist = indicators.find(function (i) { return i.category === 'Embedded Public Suffix (trusted)'; });
    expect(allowlist).toBeDefined();
    expect(allowlist.trustDomain).toBe('amazon.com.evil.net');
  });

  test('both indicator types carry allEmbeddedSuffixLinks listing all flagged links', function () {
    var ctx   = createAnalyzerContext();
    var links = [
      embeddedSuffixLink('evil.net'),
      embeddedSuffixLink('trusted.net')
    ];
    var indicators = ctx.checkLinks(links, embeddedSuffixTrustState('trusted.net')).indicators;

    var high      = indicators.find(function (i) { return i.category === 'Embedded Public Suffix'; });
    var allowlist = indicators.find(function (i) { return i.category === 'Embedded Public Suffix (trusted)'; });

    expect(high.allEmbeddedSuffixLinks).toHaveLength(2);
    expect(allowlist.allEmbeddedSuffixLinks).toHaveLength(2);
  });

  test('detailData.linkIndicators stores untrusted links under "Embedded Public Suffix"', function () {
    var ctx   = createAnalyzerContext();
    var links = [
      embeddedSuffixLink('evil.net'),
      embeddedSuffixLink('trusted.net')
    ];
    var linkData = ctx.checkLinks(links, embeddedSuffixTrustState('trusted.net')).detailData.linkIndicators;

    expect(linkData['Embedded Public Suffix']).toBeDefined();
    expect(linkData['Embedded Public Suffix']).toHaveLength(1);
    expect(linkData['Embedded Public Suffix'][0].embeddedDomain).toBe('amazon.com.evil.net');
  });

  test('detailData.linkIndicators stores trusted links under "Embedded Public Suffix (trusted)"', function () {
    var ctx   = createAnalyzerContext();
    var links = [
      embeddedSuffixLink('evil.net'),
      embeddedSuffixLink('trusted.net')
    ];
    var linkData = ctx.checkLinks(links, embeddedSuffixTrustState('trusted.net')).detailData.linkIndicators;

    expect(linkData['Embedded Public Suffix (trusted)']).toBeDefined();
    expect(linkData['Embedded Public Suffix (trusted)']).toHaveLength(1);
    expect(linkData['Embedded Public Suffix (trusted)'][0].embeddedDomain).toBe('amazon.com.trusted.net');
  });

  test('two links with the same full hostname → one indicator', function () {
    var ctx   = createAnalyzerContext();
    // Duplicate links to the same full hostname collapse to one indicator.
    var links = [
      { href: 'https://amazon.com.evil.net/page',  text: 'Link A' },
      { href: 'https://amazon.com.evil.net/other', text: 'Link B' }
    ];
    var indicators = ctx.checkLinks(links).indicators;

    var high = indicators.filter(function (i) { return i.category === 'Embedded Public Suffix'; });
    expect(high).toHaveLength(1);
    expect(high[0].trustDomain).toBe('amazon.com.evil.net');
  });

  test('two links with different registered domains → two HIGH indicators', function () {
    var ctx   = createAnalyzerContext();
    var links = [
      embeddedSuffixLink('evil.net'),
      embeddedSuffixLink('attacker.org')
    ];
    var indicators = ctx.checkLinks(links).indicators;

    var high = indicators.filter(function (i) { return i.category === 'Embedded Public Suffix'; });
    expect(high).toHaveLength(2);

    var domains = high.map(function (i) { return i.trustDomain; }).sort();
    expect(domains).toEqual(['amazon.com.attacker.org', 'amazon.com.evil.net']);
  });
});

// ---------------------------------------------------------------------------
// _buildEmbeddedSuffixIndicators()
// ---------------------------------------------------------------------------

describe('_buildEmbeddedSuffixIndicators()', function () {
  var LINK_A = { url: 'https://amazon.com.evil.net/page',     text: '', embeddedDomain: 'evil.net'    };
  var LINK_B = { url: 'https://paypal.com.attacker.org/page', text: '', embeddedDomain: 'attacker.org' };

  test('empty links → no indicators and empty link arrays', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx._buildEmbeddedSuffixIndicators([], {});

    expect(result.indicators).toHaveLength(0);
    expect(result.untrustedLinks).toHaveLength(0);
    expect(result.trustedLinks).toHaveLength(0);
  });

  test('all untrusted → one HIGH indicator, no ALLOWLISTED, empty trustedLinks', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx._buildEmbeddedSuffixIndicators([LINK_A], {});

    expect(result.indicators).toHaveLength(1);
    expect(result.indicators[0].severity).toBe('high');
    expect(result.indicators[0].category).toBe('Embedded Public Suffix');
    expect(result.untrustedLinks).toHaveLength(1);
    expect(result.trustedLinks).toHaveLength(0);
  });

  test('all trusted → one ALLOWLISTED indicator, no HIGH, empty untrustedLinks', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx._buildEmbeddedSuffixIndicators([LINK_A], { embeddedSuffix: { 'evil.net': '2026-03-08T12:00:00Z' } });

    expect(result.indicators).toHaveLength(1);
    expect(result.indicators[0].severity).toBe('allowlisted');
    expect(result.indicators[0].category).toBe('Embedded Public Suffix (trusted)');
    expect(result.untrustedLinks).toHaveLength(0);
    expect(result.trustedLinks).toHaveLength(1);
  });

  test('mixed links → two indicators, correct split of link arrays', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx._buildEmbeddedSuffixIndicators([LINK_A, LINK_B], { embeddedSuffix: { 'attacker.org': '2026-03-08T12:00:00Z' } });

    expect(result.indicators).toHaveLength(2);
    expect(result.untrustedLinks).toHaveLength(1);
    expect(result.trustedLinks).toHaveLength(1);
    expect(result.untrustedLinks[0].embeddedDomain).toBe('evil.net');
    expect(result.trustedLinks[0].embeddedDomain).toBe('attacker.org');
  });

  test('HIGH indicator trustDomain is the first untrusted embeddedDomain', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx._buildEmbeddedSuffixIndicators([LINK_A, LINK_B], {});

    var high = result.indicators.find(function (i) { return i.severity === 'high'; });
    expect(high.trustDomain).toBe('evil.net');
  });

  test('ALLOWLISTED indicator trustDomain is the first trusted embeddedDomain', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx._buildEmbeddedSuffixIndicators([LINK_A, LINK_B], {
      embeddedSuffix: { 'evil.net': '2026-03-08T12:00:00Z', 'attacker.org': '2026-03-08T12:00:00Z' }
    });

    var allowlist = result.indicators.find(function (i) { return i.severity === 'allowlisted'; });
    expect(allowlist.trustDomain).toBe('evil.net');
  });

  test('indicators carry allEmbeddedSuffixLinks with the full input link list', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx._buildEmbeddedSuffixIndicators([LINK_A, LINK_B], { embeddedSuffix: { 'attacker.org': '2026-03-08T12:00:00Z' } });

    result.indicators.forEach(function (ind) {
      expect(ind.allEmbeddedSuffixLinks).toHaveLength(2);
    });
  });
});

// ---------------------------------------------------------------------------
// checkLinks() — mailto: Anchor Text Mismatch
// ---------------------------------------------------------------------------

/**
 * Creates a mailto: link with the given destination address and anchor text.
 */
function mailtoLink(mailtoAddr, textContent) {
  return { href: 'mailto:' + mailtoAddr, text: textContent };
}

describe('checkLinks() — mailto: Anchor Text Mismatch', function () {

  test('email address in text, different domain → HIGH Anchor Text Mismatch', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks([mailtoLink('phisher@evil.com', 'Contact support@paypal.com')]).indicators;

    var high = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    expect(high).toHaveLength(1);
    expect(high[0].severity).toBe('high');
  });

  test('email address in text, same domain → no indicator', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks([mailtoLink('help@paypal.com', 'Contact support@paypal.com')]).indicators;

    var mismatch = indicators.filter(function (i) {
      return i.category === 'Anchor Text Mismatch' || i.category === 'Anchor Text Mismatch (trusted)';
    });
    expect(mismatch).toHaveLength(0);
  });

  test('bare domain in text, different domain → HIGH Anchor Text Mismatch', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks([mailtoLink('phisher@evil.com', 'Visit paypal.com for help')]).indicators;

    var high = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    expect(high).toHaveLength(1);
    expect(high[0].severity).toBe('high');
  });

  test('mailto: href with no @ → no indicator', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks([mailtoLink('noreply', 'Contact paypal.com')]).indicators;

    var mismatch = indicators.filter(function (i) {
      return i.category === 'Anchor Text Mismatch' || i.category === 'Anchor Text Mismatch (trusted)';
    });
    expect(mismatch).toHaveLength(0);
  });

  test('mailto: empty href → no indicator', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks([mailtoLink('', 'Contact paypal.com')]).indicators;

    var mismatch = indicators.filter(function (i) {
      return i.category === 'Anchor Text Mismatch' || i.category === 'Anchor Text Mismatch (trusted)';
    });
    expect(mismatch).toHaveLength(0);
  });

  test('no domain or email in anchor text → no indicator', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks([mailtoLink('phisher@evil.com', 'Click here for help')]).indicators;

    var mismatch = indicators.filter(function (i) {
      return i.category === 'Anchor Text Mismatch' || i.category === 'Anchor Text Mismatch (trusted)';
    });
    expect(mismatch).toHaveLength(0);
  });

  test('trusted mailto: mismatch domain → ALLOWLISTED Anchor Text Mismatch (trusted)', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks([mailtoLink('phisher@evil.com', 'Contact support@paypal.com')], mismatchTrustState('evil.com')).indicators;

    var high      = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    var allowlist = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch (trusted)'; });

    expect(high).toHaveLength(0);
    expect(allowlist).toHaveLength(1);
    expect(allowlist[0].severity).toBe('allowlisted');
  });
});
