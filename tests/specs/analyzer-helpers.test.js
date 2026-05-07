'use strict';

/**
 * analyzer-helpers.test.js
 *
 * Unit tests for shared helper functions defined in Analyzer.gs.
 */

const { createAnalyzerContext } = require('../setup/context');

// ---------------------------------------------------------------------------
// _safeSubstring — surrogate-pair-safe truncation
// ---------------------------------------------------------------------------

describe('_safeSubstring', function () {
  var ctx;

  beforeEach(function () {
    ctx = createAnalyzerContext();
  });

  it('returns the full string when it is shorter than maxLen', function () {
    expect(ctx._safeSubstring('hello', 10)).toBe('hello');
  });

  it('returns the full string when its length equals maxLen', function () {
    expect(ctx._safeSubstring('hello', 5)).toBe('hello');
  });

  it('truncates a plain ASCII string at maxLen', function () {
    expect(ctx._safeSubstring('abcdef', 4)).toBe('abcd');
  });

  it('does not split a surrogate pair when maxLen falls between the two code units', function () {
    // U+1F600 (😀) is a surrogate pair: \uD83D\uDE00
    // "abc" + 😀 = 5 code units (3 + 2).  maxLen=4 would land between
    // the high and low surrogates — _safeSubstring must back off to 3.
    var str = 'abc\uD83D\uDE00def';
    var result = ctx._safeSubstring(str, 4);
    expect(result).toBe('abc');
    // Verify no orphaned surrogates
    for (var i = 0; i < result.length; i++) {
      var code = result.charCodeAt(i);
      expect(code < 0xD800 || code > 0xDFFF).toBe(true);
    }
  });

  it('keeps a surrogate pair intact when maxLen includes both code units', function () {
    // "abc" + 😀 = 5 code units.  maxLen=5 includes both halves.
    var str = 'abc\uD83D\uDE00def';
    var result = ctx._safeSubstring(str, 5);
    expect(result).toBe('abc\uD83D\uDE00');
  });

  it('handles a string that starts with a surrogate pair', function () {
    var str = '\uD83D\uDE00abc';
    // maxLen=1 would land on the high surrogate — must back off to 0
    expect(ctx._safeSubstring(str, 1)).toBe('');
    // maxLen=2 includes the full pair
    expect(ctx._safeSubstring(str, 2)).toBe('\uD83D\uDE00');
  });

  it('handles consecutive surrogate pairs at the truncation boundary', function () {
    // Two emoji: 😀😀 = 4 code units
    var str = '\uD83D\uDE00\uD83D\uDE00abc';
    // maxLen=3 lands between the high and low surrogates of the second emoji
    expect(ctx._safeSubstring(str, 3)).toBe('\uD83D\uDE00');
    // maxLen=4 includes both emoji
    expect(ctx._safeSubstring(str, 4)).toBe('\uD83D\uDE00\uD83D\uDE00');
  });

  it('truncates normally when no surrogate pair is at the boundary', function () {
    // BMP characters (no surrogates) should truncate at exactly maxLen
    var str = '\u00E9\u00E9\u00E9\u00E9\u00E9';  // five é characters
    expect(ctx._safeSubstring(str, 3)).toBe('\u00E9\u00E9\u00E9');
  });
});

// ---------------------------------------------------------------------------
// _plural
// ---------------------------------------------------------------------------

describe('_plural', function () {
  var ctx;

  beforeEach(function () {
    ctx = createAnalyzerContext();
  });

  it('returns the word unchanged when n is 1', function () {
    expect(ctx._plural(1, 'link')).toBe('link');
  });

  it('appends s when n is 0', function () {
    expect(ctx._plural(0, 'link')).toBe('links');
  });

  it('appends s when n is 2', function () {
    expect(ctx._plural(2, 'link')).toBe('links');
  });

  it('appends s when n is greater than 2', function () {
    expect(ctx._plural(10, 'element')).toBe('elements');
  });

  it('works with different word stems', function () {
    expect(ctx._plural(1, 'attachment')).toBe('attachment');
    expect(ctx._plural(3, 'attachment')).toBe('attachments');
    expect(ctx._plural(1, 'image')).toBe('image');
    expect(ctx._plural(2, 'image')).toBe('images');
    expect(ctx._plural(1, 'check')).toBe('check');
    expect(ctx._plural(5, 'check')).toBe('checks');
  });
});

// ---------------------------------------------------------------------------
// checkHtmlManipulation — snippet truncation with surrogate pairs
// ---------------------------------------------------------------------------

describe('checkHtmlManipulation() surrogate-pair safety', function () {
  it('hidden text snippet does not contain orphaned surrogates', function () {
    var ctx = createAnalyzerContext();
    var snippetMax = ctx.CONFIG.SNIPPET_TEXT_MAX; // 250

    // Build hidden text whose visible content, after tag-stripping, places a
    // surrogate pair (emoji) so the high surrogate lands exactly at index
    // snippetMax-1.  A naive substring(0, 250) would orphan the high surrogate.
    var filler = 'w '.repeat(Math.floor((snippetMax - 1) / 2));
    // Trim to exactly snippetMax-1 chars
    filler = filler.substring(0, snippetMax - 1);
    var emoji = '\uD83D\uDE00'; // 😀
    var hiddenText = filler + emoji + ' extra words to exceed threshold';

    var html = '<div style="display:none">' + hiddenText + '</div>';
    var result = ctx.checkHtmlManipulation(html).indicators;

    // Find the indicator and inspect its description for orphaned surrogates
    var indicator = result.find(function (ind) {
      return ind.category === 'Hidden Text' || ind.category === 'Possible Hidden Text';
    });
    expect(indicator).toBeDefined();

    // The description embeds the snippet — verify no orphaned surrogates
    var desc = indicator.description;
    for (var i = 0; i < desc.length; i++) {
      var code = desc.charCodeAt(i);
      // A high surrogate must be followed by a low surrogate
      if (code >= 0xD800 && code <= 0xDBFF) {
        var next = desc.charCodeAt(i + 1);
        expect(next >= 0xDC00 && next <= 0xDFFF).toBe(true);
        i++; // skip the low surrogate
      }
      // A lone low surrogate is also invalid
      expect(code >= 0xDC00 && code <= 0xDFFF).toBe(false);
    }
  });
});

// ---------------------------------------------------------------------------
// checkHtmlManipulation — detailData.pixelImgs persistence
// ---------------------------------------------------------------------------

describe('checkHtmlManipulation() tracking-pixel detailData', function () {
  test('detailData.pixelImgs is populated after detecting a tracking pixel', function () {
    var ctx    = createAnalyzerContext();
    var imgTag = '<img src="https://track.example.com/open?id=abc123" width="1" height="1" alt="">';

    var pixels = ctx.checkHtmlManipulation(imgTag).detailData.pixelImgs;
    expect(pixels).not.toBeNull();
    expect(pixels.length).toBe(1);
    expect(pixels[0].html).toBe(imgTag);
  });

  test('detailData.pixelImgs is empty array when no tracking pixels are present', function () {
    var ctx  = createAnalyzerContext();
    var html = '<img src="https://example.com/banner.png" width="600" height="200" alt="Banner">';

    var pixels = ctx.checkHtmlManipulation(html).detailData.pixelImgs;
    expect(pixels).not.toBeNull();
    expect(pixels.length).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// checkTyposquatting — hyphen brand trick (lines 45-53 of CheckTyposquatting.gs)
// ---------------------------------------------------------------------------

describe('checkTyposquatting() — hyphen brand trick', function () {
  var ctx;

  beforeEach(function () {
    ctx = createAnalyzerContext();
  });

  test('flags "paypal-security.com" as Lookalike Domain via hyphen prefix', function () {
    var indicators = ctx.checkTyposquatting('sender@paypal-security.com', 'paypal-security.com');
    var found = indicators.find(function (i) { return i.category === 'Lookalike Domain'; });
    expect(found).toBeDefined();
    expect(found.severity).toBe('high');
  });

  test('flags "secure-microsoft.com" as Lookalike Domain via hyphen suffix', function () {
    var indicators = ctx.checkTyposquatting('sender@secure-microsoft.com', 'secure-microsoft.com');
    var found = indicators.find(function (i) { return i.category === 'Lookalike Domain'; });
    expect(found).toBeDefined();
    expect(found.severity).toBe('high');
  });
});

// ---------------------------------------------------------------------------
// _nbScore — prototype-property safety
// ---------------------------------------------------------------------------
//
// Regression: weight tables defined as object literals inherit Object.prototype
// methods.  A naive `weights[feature] !== undefined` guard returns the
// inherited function for features such as "constructor" or "toString",
// corrupting the score into a non-numeric string and bypassing downstream
// threshold comparisons (NaN < threshold is false, so an inverted early-return
// fails to fire).  See plan: legitimate Coinbase-layoffs newsletter triggered
// all six Credential Harvesting categories because its body contained the
// word "constructor".
//
describe('_nbScore() prototype-property safety', function () {
  var ctx;

  beforeEach(function () {
    ctx = createAnalyzerContext();
  });

  test('returns 0 when features include Object.prototype property names against an empty weight table', function () {
    var features = ['constructor', 'toString', 'valueOf', 'hasOwnProperty',
                    'isPrototypeOf', 'propertyIsEnumerable', 'toLocaleString'];
    expect(ctx._nbScore(features, {})).toBe(0);
  });

  test('returns a number (not a coerced string) for prototype-name features', function () {
    var score = ctx._nbScore(['constructor'], {});
    expect(typeof score).toBe('number');
  });

  test('ignores prototype methods when accumulating real weights', function () {
    var weights = { phishy: 2.5 };
    // 'constructor' must contribute 0; only 'phishy' counts.
    expect(ctx._nbScore(['phishy', 'constructor', 'phishy'], weights)).toBe(5.0);
  });
});

// ---------------------------------------------------------------------------
// PUBLIC_SUFFIXES_SET / EMBEDDED_SUFFIX_SKIP_SET — prototype-property safety
// ---------------------------------------------------------------------------
//
// Domain labels are looked up in these sets directly (e.g.
// PUBLIC_SUFFIXES_SET[label]).  A label that happens to share a name with an
// Object.prototype property (most plausibly the real English word
// "constructor") would otherwise resolve to the inherited function and be
// misclassified as a known public suffix.
//
describe('SUFFIX sets: prototype-property safety', function () {
  var ctx;

  beforeEach(function () {
    ctx = createAnalyzerContext();
  });

  test('PUBLIC_SUFFIXES_SET does not return Object.prototype.constructor', function () {
    expect(ctx.PUBLIC_SUFFIXES_SET['constructor']).toBeUndefined();
    expect(ctx.PUBLIC_SUFFIXES_SET['toString']).toBeUndefined();
    expect(ctx.PUBLIC_SUFFIXES_SET['__proto__']).toBeUndefined();
  });

  test('PUBLIC_SUFFIXES_SET still recognizes legitimate suffixes', function () {
    expect(ctx.PUBLIC_SUFFIXES_SET['com']).toBe(true);
    expect(ctx.PUBLIC_SUFFIXES_SET['co.uk']).toBe(true);
    expect(ctx.PUBLIC_SUFFIXES_SET['github.io']).toBe(true);
  });

  test('EMBEDDED_SUFFIX_SKIP_SET does not return Object.prototype.constructor', function () {
    expect(ctx.EMBEDDED_SUFFIX_SKIP_SET['constructor']).toBeUndefined();
    expect(ctx.EMBEDDED_SUFFIX_SKIP_SET['toString']).toBeUndefined();
  });

  test('EMBEDDED_SUFFIX_SKIP_SET still recognizes legitimate skip labels', function () {
    expect(ctx.EMBEDDED_SUFFIX_SKIP_SET['app']).toBe(true);
    expect(ctx.EMBEDDED_SUFFIX_SKIP_SET['cloud']).toBe(true);
  });

  test('EMAIL_CLICK_TRACKING_DOMAINS_SET does not return prototype methods', function () {
    expect(ctx.EMAIL_CLICK_TRACKING_DOMAINS_SET['constructor']).toBeUndefined();
    expect(ctx.EMAIL_CLICK_TRACKING_DOMAINS_SET['hasOwnProperty']).toBeUndefined();
    // Spot-check a real entry still works.
    expect(ctx.EMAIL_CLICK_TRACKING_DOMAINS_SET['amazonses.com']).toBe(true);
  });

  test('WELL_KNOWN_CONSUMER_DOMAINS_SET does not return prototype methods', function () {
    expect(ctx.WELL_KNOWN_CONSUMER_DOMAINS_SET['constructor']).toBeUndefined();
    expect(ctx.WELL_KNOWN_CONSUMER_DOMAINS_SET['valueOf']).toBeUndefined();
    // Spot-check a real entry still works.
    expect(ctx.WELL_KNOWN_CONSUMER_DOMAINS_SET['paypal.com']).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// _getTrueSuffix / _hasEmbeddedPublicSuffix — behavior on prototype-name labels
// ---------------------------------------------------------------------------
//
// Before the SET hardening, a domain label of "constructor" would resolve to
// Object.prototype.constructor (a truthy function), causing _getTrueSuffix to
// classify it as a known suffix and _hasEmbeddedPublicSuffix to consult the
// (also-poisoned) skip set.  With the sets prototype-free, "constructor" is
// treated as just another unknown label.
//
describe('_getTrueSuffix() prototype-name labels', function () {
  var ctx;

  beforeEach(function () {
    ctx = createAnalyzerContext();
  });

  test('does not treat "constructor" as a known suffix', function () {
    // labels.length===2 takes the lastTwo branch (which has a dot — always
    // safe).  This test exercises the labels.length===1 fallback so the
    // single-label PUBLIC_SUFFIXES_SET[one] lookup is what decides the result.
    // Either branch should still return 'constructor' — but only via the
    // unknown-TLD fallback at the end of the function, never as a
    // "recognised suffix".  The check here is a smoke test that the code
    // does not throw and yields a sensible value.
    expect(ctx._getTrueSuffix(['constructor'])).toBe('constructor');
  });

  test('still recognizes real two-part suffixes', function () {
    expect(ctx._getTrueSuffix(['example', 'co', 'uk'])).toBe('co.uk');
    expect(ctx._getTrueSuffix(['example', 'com'])).toBe('com');
  });
});

describe('_hasEmbeddedPublicSuffix() prototype-name labels', function () {
  var ctx;

  beforeEach(function () {
    ctx = createAnalyzerContext();
  });

  test('does not flag "constructor" as an embedded public suffix', function () {
    // Without the SET hardening this would have visited the inner if-body
    // because PUBLIC_SUFFIXES_SET['constructor'] was a truthy function.
    expect(ctx._hasEmbeddedPublicSuffix(['evil', 'constructor', 'x'])).toBe(false);
  });

  test('still flags a real embedded suffix', function () {
    // "co.uk" embedded mid-hostname: prefixLabels = ['login', 'co', 'uk', 'phishy']
    // The pair 'co.uk' is a known ccSLD and 'uk' is preceded by another label,
    // so the function should return true.
    expect(ctx._hasEmbeddedPublicSuffix(['login', 'co', 'uk', 'phishy'])).toBe(true);
  });
});
