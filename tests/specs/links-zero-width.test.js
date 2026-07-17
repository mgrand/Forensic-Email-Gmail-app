'use strict';

/**
 * links-zero-width.test.js
 *
 * Unit tests for the Invisible Unicode in URL check in CheckLinks.js.
 * One test per invisible character covered by the detection regex, plus a
 * clean-URL regression test to verify no false positives.
 */

const { createAnalyzerContext } = require('../setup/context');

const CHARS = [
  { name: 'U+00AD Soft Hyphen',               char: '\u00AD' },
  { name: 'U+034F Combining Grapheme Joiner',  char: '\u034F' },
  { name: 'U+200B Zero Width Space',           char: '\u200B' },
  { name: 'U+200C Zero Width Non-Joiner',      char: '\u200C' },
  { name: 'U+200D Zero Width Joiner',          char: '\u200D' },
  { name: 'U+2060 Word Joiner',                char: '\u2060' },
  { name: 'U+3164 Hangul Filler',              char: '\u3164' },
  { name: 'U+FEFF Zero Width No-Break Space',  char: '\uFEFF' },
  { name: 'U+FFA0 Halfwidth Hangul Filler',    char: '\uFFA0' },
];

describe('checkLinks() — Invisible Unicode in URL', function () {
  CHARS.forEach(function (entry) {
    test(entry.name + ' in href triggers high-severity indicator', function () {
      var ctx       = createAnalyzerContext();
      var url       = 'https://pay' + entry.char + 'pal.com/login';
      var result    = ctx.checkLinks([{ href: url, text: 'PayPal' }]).indicators;
      var indicator = result.find(function (i) {
        return i.category === 'Invisible Unicode in URL';
      });
      expect(indicator).toBeDefined();
      expect(indicator.severity).toBe('high');
      expect(indicator.module).toBe('Link Analysis');
    });
  });

  test('clean URL produces no Invisible Unicode indicator', function () {
    var ctx    = createAnalyzerContext();
    var result = ctx.checkLinks([{ href: 'https://paypal.com/login', text: 'PayPal' }]).indicators;
    var found  = result.find(function (i) {
      return i.category === 'Invisible Unicode in URL';
    });
    expect(found).toBeUndefined();
  });
});
