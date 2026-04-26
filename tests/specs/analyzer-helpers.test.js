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
    var result = ctx.checkHtmlManipulation(html);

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
// checkHtmlManipulation — fe_pixel_imgs UserProperties persistence
// ---------------------------------------------------------------------------

describe('checkHtmlManipulation() tracking-pixel UserProperties persistence', function () {
  test('fe_pixel_imgs is populated after detecting a tracking pixel', function () {
    var ctx = createAnalyzerContext();
    var pixelSrc = 'https://track.example.com/open?id=abc123';
    var html = '<img src="' + pixelSrc + '" width="1" height="1" alt="">';

    ctx.checkHtmlManipulation(html);

    var raw = ctx.PropertiesService.getUserProperties().getProperty('fe_pixel_imgs');
    expect(raw).not.toBeNull();
    var pixels = JSON.parse(raw);
    expect(pixels.length).toBe(1);
    expect(pixels[0].src).toBe(pixelSrc);
  });

  test('fe_pixel_imgs is empty array when no tracking pixels are present', function () {
    var ctx = createAnalyzerContext();
    var html = '<img src="https://example.com/banner.png" width="600" height="200" alt="Banner">';

    ctx.checkHtmlManipulation(html);

    var raw = ctx.PropertiesService.getUserProperties().getProperty('fe_pixel_imgs');
    expect(raw).not.toBeNull();
    var pixels = JSON.parse(raw);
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
