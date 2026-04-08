'use strict';

/**
 * links-trust.test.js
 *
 * Tests for the Anchor Text Mismatch trust feature:
 *   - checkLinks() produces HIGH / ALLOWLISTED indicators based on
 *     trustedMismatch.* UserProperties entries.
 *   - _buildAnchorMismatchIndicators() splits pairs correctly and returns
 *     the right indicator objects and link arrays.
 *
 * Also tests the parallel Embedded Public Suffix trust feature:
 *   - checkLinks() produces HIGH / ALLOWLISTED indicators based on
 *     trustedEmbeddedSuffix.* UserProperties entries.
 *   - _buildEmbeddedSuffixIndicators() splits links correctly and returns
 *     the right indicator objects and link arrays.
 */

const { createAnalyzerContext } = require('../setup/context');
const propsMock = require('../mocks/properties-service');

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
 * Returns a PropertiesService mock with the given domain pre-trusted.
 */
function propsWithTrust(domain) {
  var props = propsMock.create();
  props.getUserProperties().setProperty('trustedMismatch.' + domain, '2026-03-08T12:00:00Z');
  return props;
}

// ---------------------------------------------------------------------------
// checkLinks() — Anchor Text Mismatch trust-aware severity
// ---------------------------------------------------------------------------

describe('checkLinks() — Anchor Text Mismatch trust awareness', function () {

  test('untrusted mismatch → one HIGH indicator, no ALLOWLISTED indicator', function () {
    var ctx = createAnalyzerContext();
    var indicators = ctx.checkLinks([mismatchLink('evil.com', 'google.com')]);

    var high      = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    var allowlist = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch (trusted)'; });

    expect(high).toHaveLength(1);
    expect(high[0].severity).toBe('high');
    expect(allowlist).toHaveLength(0);
  });

  test('trusted mismatch → one ALLOWLISTED indicator, no HIGH indicator', function () {
    var ctx = createAnalyzerContext({ PropertiesService: propsWithTrust('evil.com') });
    var indicators = ctx.checkLinks([mismatchLink('evil.com', 'google.com')]);

    var high      = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    var allowlist = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch (trusted)'; });

    expect(high).toHaveLength(0);
    expect(allowlist).toHaveLength(1);
    expect(allowlist[0].severity).toBe('allowlisted');
  });

  test('mixed mismatches (one trusted, one not) → both HIGH and ALLOWLISTED indicators', function () {
    var ctx = createAnalyzerContext({ PropertiesService: propsWithTrust('tracker.net') });
    var links = [
      mismatchLink('evil.com',   'google.com'),   // untrusted
      mismatchLink('tracker.net', 'amazon.com')   // trusted
    ];
    var indicators = ctx.checkLinks(links);

    var high      = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    var allowlist = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch (trusted)'; });

    expect(high).toHaveLength(1);
    expect(high[0].severity).toBe('high');
    expect(allowlist).toHaveLength(1);
    expect(allowlist[0].severity).toBe('allowlisted');
  });

  test('HIGH indicator carries trustDomain pointing to the untrusted destination domain', function () {
    var ctx = createAnalyzerContext();
    var indicators = ctx.checkLinks([mismatchLink('evil.com', 'google.com')]);

    var high = indicators.find(function (i) { return i.category === 'Anchor Text Mismatch'; });
    expect(high).toBeDefined();
    expect(high.trustDomain).toBe('evil.com');
  });

  test('ALLOWLISTED indicator carries trustDomain pointing to the trusted destination domain', function () {
    var ctx = createAnalyzerContext({ PropertiesService: propsWithTrust('evil.com') });
    var indicators = ctx.checkLinks([mismatchLink('evil.com', 'google.com')]);

    var allowlist = indicators.find(function (i) { return i.category === 'Anchor Text Mismatch (trusted)'; });
    expect(allowlist).toBeDefined();
    expect(allowlist.trustDomain).toBe('evil.com');
  });

  test('both indicator types carry allAnchorMismatches listing all pairs', function () {
    var ctx = createAnalyzerContext({ PropertiesService: propsWithTrust('tracker.net') });
    var links = [
      mismatchLink('evil.com',    'google.com'),
      mismatchLink('tracker.net', 'amazon.com')
    ];
    var indicators = ctx.checkLinks(links);

    var high      = indicators.find(function (i) { return i.category === 'Anchor Text Mismatch'; });
    var allowlist = indicators.find(function (i) { return i.category === 'Anchor Text Mismatch (trusted)'; });

    expect(high.allAnchorMismatches).toHaveLength(2);
    expect(allowlist.allAnchorMismatches).toHaveLength(2);
  });

  test('link whose anchor domain matches href domain → no anchor mismatch indicators', function () {
    var ctx = createAnalyzerContext();
    // text contains "google.com" and href goes to google.com — no mismatch
    var links = [{ href: 'https://google.com/page', text: 'Visit google.com today' }];
    var indicators = ctx.checkLinks(links);

    var mismatch = indicators.filter(function (i) {
      return i.category === 'Anchor Text Mismatch' ||
             i.category === 'Anchor Text Mismatch (trusted)';
    });
    expect(mismatch).toHaveLength(0);
  });

  test('fe_link_indicators stores untrusted links under "Anchor Text Mismatch"', function () {
    var ctx = createAnalyzerContext({ PropertiesService: propsWithTrust('tracker.net') });
    var links = [
      mismatchLink('evil.com',    'google.com'),
      mismatchLink('tracker.net', 'amazon.com')
    ];
    ctx.checkLinks(links);

    var raw      = ctx.PropertiesService.getUserProperties().getProperty('fe_link_indicators');
    var linkData = JSON.parse(raw);

    expect(linkData['Anchor Text Mismatch']).toBeDefined();
    expect(linkData['Anchor Text Mismatch']).toHaveLength(1);
    expect(linkData['Anchor Text Mismatch'][0].urlDomain).toBe('evil.com');
  });

  test('fe_link_indicators stores trusted links under "Anchor Text Mismatch (trusted)"', function () {
    var ctx = createAnalyzerContext({ PropertiesService: propsWithTrust('tracker.net') });
    var links = [
      mismatchLink('evil.com',    'google.com'),
      mismatchLink('tracker.net', 'amazon.com')
    ];
    ctx.checkLinks(links);

    var raw      = ctx.PropertiesService.getUserProperties().getProperty('fe_link_indicators');
    var linkData = JSON.parse(raw);

    expect(linkData['Anchor Text Mismatch (trusted)']).toBeDefined();
    expect(linkData['Anchor Text Mismatch (trusted)']).toHaveLength(1);
    expect(linkData['Anchor Text Mismatch (trusted)'][0].urlDomain).toBe('tracker.net');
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
    var props  = { 'trustedMismatch.evil.com': '2026-03-08T12:00:00Z' };
    var result = ctx._buildAnchorMismatchIndicators([PAIR_A], props);

    expect(result.indicators).toHaveLength(1);
    expect(result.indicators[0].severity).toBe('allowlisted');
    expect(result.indicators[0].category).toBe('Anchor Text Mismatch (trusted)');
    expect(result.untrustedLinks).toHaveLength(0);
    expect(result.trustedLinks).toHaveLength(1);
  });

  test('mixed pairs → two indicators, correct split of link arrays', function () {
    var ctx    = createAnalyzerContext();
    var props  = { 'trustedMismatch.tracker.net': '2026-03-08T12:00:00Z' };
    var result = ctx._buildAnchorMismatchIndicators([PAIR_A, PAIR_B], props);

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
    var ctx   = createAnalyzerContext();
    var props = {
      'trustedMismatch.evil.com':    '2026-03-08T12:00:00Z',
      'trustedMismatch.tracker.net': '2026-03-08T12:00:00Z'
    };
    var result = ctx._buildAnchorMismatchIndicators([PAIR_A, PAIR_B], props);

    var allowlist = result.indicators.find(function (i) { return i.severity === 'allowlisted'; });
    expect(allowlist.trustDomain).toBe('evil.com');
  });

  test('indicators carry allAnchorMismatches with the full input pair list', function () {
    var ctx    = createAnalyzerContext();
    var props  = { 'trustedMismatch.tracker.net': '2026-03-08T12:00:00Z' };
    var result = ctx._buildAnchorMismatchIndicators([PAIR_A, PAIR_B], props);

    result.indicators.forEach(function (ind) {
      expect(ind.allAnchorMismatches).toHaveLength(2);
    });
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
 * Returns a PropertiesService mock with the full hostname produced by
 * embeddedSuffixLink(registeredDomain) pre-trusted for Embedded Public Suffix.
 * e.g. propsWithEmbeddedSuffixTrust('evil.net') trusts 'amazon.com.evil.net'.
 */
function propsWithEmbeddedSuffixTrust(registeredDomain) {
  var props = propsMock.create();
  props.getUserProperties().setProperty('trustedEmbeddedSuffix.amazon.com.' + registeredDomain, '2026-03-08T12:00:00Z');
  return props;
}

describe('checkLinks() — Embedded Public Suffix trust awareness', function () {

  test('untrusted embedded suffix → one HIGH indicator, no ALLOWLISTED indicator', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks([embeddedSuffixLink('evil.net')]);

    var high      = indicators.filter(function (i) { return i.category === 'Embedded Public Suffix'; });
    var allowlist = indicators.filter(function (i) { return i.category === 'Embedded Public Suffix (trusted)'; });

    expect(high).toHaveLength(1);
    expect(high[0].severity).toBe('high');
    expect(allowlist).toHaveLength(0);
  });

  test('trusted embedded suffix → one ALLOWLISTED indicator, no HIGH indicator', function () {
    var ctx        = createAnalyzerContext({ PropertiesService: propsWithEmbeddedSuffixTrust('evil.net') });
    var indicators = ctx.checkLinks([embeddedSuffixLink('evil.net')]);

    var high      = indicators.filter(function (i) { return i.category === 'Embedded Public Suffix'; });
    var allowlist = indicators.filter(function (i) { return i.category === 'Embedded Public Suffix (trusted)'; });

    expect(high).toHaveLength(0);
    expect(allowlist).toHaveLength(1);
    expect(allowlist[0].severity).toBe('allowlisted');
  });

  test('mixed links (one trusted domain, one not) → both HIGH and ALLOWLISTED indicators', function () {
    var ctx   = createAnalyzerContext({ PropertiesService: propsWithEmbeddedSuffixTrust('trusted.net') });
    var links = [
      embeddedSuffixLink('evil.net'),    // untrusted
      embeddedSuffixLink('trusted.net')  // trusted
    ];
    var indicators = ctx.checkLinks(links);

    var high      = indicators.filter(function (i) { return i.category === 'Embedded Public Suffix'; });
    var allowlist = indicators.filter(function (i) { return i.category === 'Embedded Public Suffix (trusted)'; });

    expect(high).toHaveLength(1);
    expect(high[0].severity).toBe('high');
    expect(allowlist).toHaveLength(1);
    expect(allowlist[0].severity).toBe('allowlisted');
  });

  test('HIGH indicator carries trustDomain equal to the full untrusted hostname', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkLinks([embeddedSuffixLink('evil.net')]);

    var high = indicators.find(function (i) { return i.category === 'Embedded Public Suffix'; });
    expect(high).toBeDefined();
    expect(high.trustDomain).toBe('amazon.com.evil.net');
  });

  test('ALLOWLISTED indicator carries trustDomain equal to the full trusted hostname', function () {
    var ctx        = createAnalyzerContext({ PropertiesService: propsWithEmbeddedSuffixTrust('evil.net') });
    var indicators = ctx.checkLinks([embeddedSuffixLink('evil.net')]);

    var allowlist = indicators.find(function (i) { return i.category === 'Embedded Public Suffix (trusted)'; });
    expect(allowlist).toBeDefined();
    expect(allowlist.trustDomain).toBe('amazon.com.evil.net');
  });

  test('both indicator types carry allEmbeddedSuffixLinks listing all flagged links', function () {
    var ctx   = createAnalyzerContext({ PropertiesService: propsWithEmbeddedSuffixTrust('trusted.net') });
    var links = [
      embeddedSuffixLink('evil.net'),
      embeddedSuffixLink('trusted.net')
    ];
    var indicators = ctx.checkLinks(links);

    var high      = indicators.find(function (i) { return i.category === 'Embedded Public Suffix'; });
    var allowlist = indicators.find(function (i) { return i.category === 'Embedded Public Suffix (trusted)'; });

    expect(high.allEmbeddedSuffixLinks).toHaveLength(2);
    expect(allowlist.allEmbeddedSuffixLinks).toHaveLength(2);
  });

  test('fe_link_indicators stores untrusted links under "Embedded Public Suffix"', function () {
    var ctx   = createAnalyzerContext({ PropertiesService: propsWithEmbeddedSuffixTrust('trusted.net') });
    var links = [
      embeddedSuffixLink('evil.net'),
      embeddedSuffixLink('trusted.net')
    ];
    ctx.checkLinks(links);

    var raw      = ctx.PropertiesService.getUserProperties().getProperty('fe_link_indicators');
    var linkData = JSON.parse(raw);

    expect(linkData['Embedded Public Suffix']).toBeDefined();
    expect(linkData['Embedded Public Suffix']).toHaveLength(1);
    expect(linkData['Embedded Public Suffix'][0].embeddedDomain).toBe('amazon.com.evil.net');
  });

  test('fe_link_indicators stores trusted links under "Embedded Public Suffix (trusted)"', function () {
    var ctx   = createAnalyzerContext({ PropertiesService: propsWithEmbeddedSuffixTrust('trusted.net') });
    var links = [
      embeddedSuffixLink('evil.net'),
      embeddedSuffixLink('trusted.net')
    ];
    ctx.checkLinks(links);

    var raw      = ctx.PropertiesService.getUserProperties().getProperty('fe_link_indicators');
    var linkData = JSON.parse(raw);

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
    var indicators = ctx.checkLinks(links);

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
    var indicators = ctx.checkLinks(links);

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
    var props  = { 'trustedEmbeddedSuffix.evil.net': '2026-03-08T12:00:00Z' };
    var result = ctx._buildEmbeddedSuffixIndicators([LINK_A], props);

    expect(result.indicators).toHaveLength(1);
    expect(result.indicators[0].severity).toBe('allowlisted');
    expect(result.indicators[0].category).toBe('Embedded Public Suffix (trusted)');
    expect(result.untrustedLinks).toHaveLength(0);
    expect(result.trustedLinks).toHaveLength(1);
  });

  test('mixed links → two indicators, correct split of link arrays', function () {
    var ctx    = createAnalyzerContext();
    var props  = { 'trustedEmbeddedSuffix.attacker.org': '2026-03-08T12:00:00Z' };
    var result = ctx._buildEmbeddedSuffixIndicators([LINK_A, LINK_B], props);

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
    var ctx   = createAnalyzerContext();
    var props = {
      'trustedEmbeddedSuffix.evil.net':    '2026-03-08T12:00:00Z',
      'trustedEmbeddedSuffix.attacker.org': '2026-03-08T12:00:00Z'
    };
    var result = ctx._buildEmbeddedSuffixIndicators([LINK_A, LINK_B], props);

    var allowlist = result.indicators.find(function (i) { return i.severity === 'allowlisted'; });
    expect(allowlist.trustDomain).toBe('evil.net');
  });

  test('indicators carry allEmbeddedSuffixLinks with the full input link list', function () {
    var ctx    = createAnalyzerContext();
    var props  = { 'trustedEmbeddedSuffix.attacker.org': '2026-03-08T12:00:00Z' };
    var result = ctx._buildEmbeddedSuffixIndicators([LINK_A, LINK_B], props);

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
    var ctx = createAnalyzerContext();
    var indicators = ctx.checkLinks([mailtoLink('phisher@evil.com', 'Contact support@paypal.com')]);

    var high = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    expect(high).toHaveLength(1);
    expect(high[0].severity).toBe('high');
  });

  test('email address in text, same domain → no indicator', function () {
    var ctx = createAnalyzerContext();
    var indicators = ctx.checkLinks([mailtoLink('help@paypal.com', 'Contact support@paypal.com')]);

    var mismatch = indicators.filter(function (i) {
      return i.category === 'Anchor Text Mismatch' || i.category === 'Anchor Text Mismatch (trusted)';
    });
    expect(mismatch).toHaveLength(0);
  });

  test('bare domain in text, different domain → HIGH Anchor Text Mismatch', function () {
    var ctx = createAnalyzerContext();
    var indicators = ctx.checkLinks([mailtoLink('phisher@evil.com', 'Visit paypal.com for help')]);

    var high = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    expect(high).toHaveLength(1);
    expect(high[0].severity).toBe('high');
  });

  test('mailto: href with no @ → no indicator', function () {
    var ctx = createAnalyzerContext();
    var indicators = ctx.checkLinks([mailtoLink('noreply', 'Contact paypal.com')]);

    var mismatch = indicators.filter(function (i) {
      return i.category === 'Anchor Text Mismatch' || i.category === 'Anchor Text Mismatch (trusted)';
    });
    expect(mismatch).toHaveLength(0);
  });

  test('mailto: empty href → no indicator', function () {
    var ctx = createAnalyzerContext();
    var indicators = ctx.checkLinks([mailtoLink('', 'Contact paypal.com')]);

    var mismatch = indicators.filter(function (i) {
      return i.category === 'Anchor Text Mismatch' || i.category === 'Anchor Text Mismatch (trusted)';
    });
    expect(mismatch).toHaveLength(0);
  });

  test('no domain or email in anchor text → no indicator', function () {
    var ctx = createAnalyzerContext();
    var indicators = ctx.checkLinks([mailtoLink('phisher@evil.com', 'Click here for help')]);

    var mismatch = indicators.filter(function (i) {
      return i.category === 'Anchor Text Mismatch' || i.category === 'Anchor Text Mismatch (trusted)';
    });
    expect(mismatch).toHaveLength(0);
  });

  test('trusted mailto: mismatch domain → ALLOWLISTED Anchor Text Mismatch (trusted)', function () {
    var ctx = createAnalyzerContext({ PropertiesService: propsWithTrust('evil.com') });
    var indicators = ctx.checkLinks([mailtoLink('phisher@evil.com', 'Contact support@paypal.com')]);

    var high      = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    var allowlist = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch (trusted)'; });

    expect(high).toHaveLength(0);
    expect(allowlist).toHaveLength(1);
    expect(allowlist[0].severity).toBe('allowlisted');
  });
});
