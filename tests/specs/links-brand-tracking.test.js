'use strict';

/**
 * links-brand-tracking.test.js
 *
 * Tests for BRAND_CLICK_TRACKING_HOSTS_SET — the hostname-exact-match
 * companion to EMAIL_CLICK_TRACKING_DOMAINS_SET.  A brand's dedicated
 * click-tracking subdomain (e.g. click.t.delta.com) should be recognized
 * as an Opaque Redirect Tracking URL when the anchor text names a
 * different domain, while sibling subdomains of the same registered
 * domain (e.g. www.delta.com) must remain untouched.
 */

const { createAnalyzerContext } = require('../setup/context');

function makeLink(href, text) {
  return { href: href, text: text };
}

describe('checkLinks() — BRAND_CLICK_TRACKING_HOSTS_SET', function () {

  test('click.t.delta.com with mismatched anchor → Opaque Redirect Tracking URL', function () {
    var ctx = createAnalyzerContext();
    var indicators = ctx.checkLinks([
      makeLink('https://click.t.delta.com/f/a/xyz?dest=hilton.com', 'hilton.com')
    ]).indicators;

    var opaque   = indicators.filter(function (i) { return i.category === 'Opaque Redirect Tracking URL'; });
    var mismatch = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });

    expect(opaque).toHaveLength(1);
    expect(opaque[0].severity).toBe('low');
    expect(mismatch).toHaveLength(0);
  });

  test('www.delta.com is not a tracker — mismatched anchor → Anchor Text Mismatch (not opaque)', function () {
    var ctx = createAnalyzerContext();
    var indicators = ctx.checkLinks([
      makeLink('https://www.delta.com/booking', 'hilton.com')
    ]).indicators;

    var opaque   = indicators.filter(function (i) { return i.category === 'Opaque Redirect Tracking URL'; });
    var mismatch = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });

    expect(opaque).toHaveLength(0);
    expect(mismatch).toHaveLength(1);
  });

  test('delta.com itself is not a tracker — mismatched anchor → Anchor Text Mismatch (not opaque)', function () {
    var ctx = createAnalyzerContext();
    var indicators = ctx.checkLinks([
      makeLink('https://delta.com/booking', 'hilton.com')
    ]).indicators;

    var opaque   = indicators.filter(function (i) { return i.category === 'Opaque Redirect Tracking URL'; });
    var mismatch = indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });

    expect(opaque).toHaveLength(0);
    expect(mismatch).toHaveLength(1);
  });

  test('CLICK.T.DELTA.COM (upper-case host) → still recognized as tracker', function () {
    var ctx = createAnalyzerContext();
    var indicators = ctx.checkLinks([
      makeLink('https://CLICK.T.DELTA.COM/f/a/xyz?dest=hilton.com', 'hilton.com')
    ]).indicators;

    var opaque = indicators.filter(function (i) { return i.category === 'Opaque Redirect Tracking URL'; });
    expect(opaque).toHaveLength(1);
  });
});
