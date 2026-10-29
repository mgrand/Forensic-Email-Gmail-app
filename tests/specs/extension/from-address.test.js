'use strict';

// Unit tests for apps/chrome-extension/background/from-address.cjs — the
// repair of From headers that postal-mime leaves as undecoded encoded words.

const {
  buildFromStringForAnalyzer,
  decodeEncodedWordsLeniently,
  formatAddress,
} = require('../../../apps/chrome-extension/background/from-address.cjs');

describe('formatAddress', () => {
  test('formats name and address', () => {
    expect(formatAddress({ name: 'Alice', address: 'a@x.com' })).toBe('Alice <a@x.com>');
  });

  test('returns the bare address when there is no name', () => {
    expect(formatAddress({ name: '', address: 'a@x.com' })).toBe('a@x.com');
  });

  test('returns empty string for a missing address object', () => {
    expect(formatAddress(undefined)).toBe('');
  });
});

describe('decodeEncodedWordsLeniently', () => {
  test('ignores surplus base64 padding instead of producing NUL bytes', () => {
    expect(decodeEncodedWordsLeniently('=?utf-8?b?bHVib3dza2lAdmlzYS5jb20==?='))
      .toBe('lubowski@visa.com');
  });

  test('decodes NUL-free bytes labeled "unicode" as UTF-8, not UTF-16', () => {
    expect(decodeEncodedWordsLeniently('=?unicode?b?amJlbm5ldHRAZ21zc3IuY29t=?='))
      .toBe('jbennett@gmssr.com');
  });

  test('still decodes genuine UTF-16 bytes as UTF-16', () => {
    // "Hi" in UTF-16LE is 48 00 69 00 → base64 "SABpAA==".
    expect(decodeEncodedWordsLeniently('=?utf-16le?b?SABpAA==?=')).toBe('Hi');
  });

  test('decodes Q encoding, including underscores as spaces', () => {
    expect(decodeEncodedWordsLeniently('=?iso-8859-1?q?Caf=E9_Bar?= <c@x.com>'))
      .toBe('Café Bar <c@x.com>');
  });

  test('joins adjacent encoded words without the whitespace between them', () => {
    expect(decodeEncodedWordsLeniently('=?utf-8?q?Ab?= =?utf-8?q?cd?='))
      .toBe('Abcd');
  });

  test('falls back to windows-1252 for an unknown charset', () => {
    expect(decodeEncodedWordsLeniently('=?x-bogus?q?=E9?=')).toBe('é');
  });
});

describe('buildFromStringForAnalyzer', () => {
  test('uses the parsed address when postal-mime decoded it', () => {
    expect(buildFromStringForAnalyzer(
      { name: 'Alice', address: 'a@x.com' }, 'Alice <a@x.com>'
    )).toBe('Alice <a@x.com>');
  });

  test('accepts an array of address objects', () => {
    expect(buildFromStringForAnalyzer(
      [{ name: '', address: 'a@x.com' }], 'a@x.com'
    )).toBe('a@x.com');
  });

  test('re-decodes the raw header when the address is still an encoded word', () => {
    const raw = '=?utf-8?b?bHVib3dza2lAdmlzYS5jb20==?=';
    expect(buildFromStringForAnalyzer(
      { name: 'lubowski@visa.com\u0000\u0000', address: raw }, raw
    )).toBe('lubowski@visa.com');
  });

  test('returns empty string when there is no From', () => {
    expect(buildFromStringForAnalyzer(undefined, '')).toBe('');
  });
});
