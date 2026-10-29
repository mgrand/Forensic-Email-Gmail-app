'use strict';

// Builds the "Name <address>" From string that the analyzer receives, from
// postal-mime's parsed From object.
//
// postal-mime mis-handles a From header that consists of nothing but an RFC
// 2047 encoded word (e.g. "=?utf-8?b?bHVib3dza2lAdmlzYS5jb20==?="), a
// pattern common in phishing mail:
//   - it returns the undecoded encoded word as the address, and
//   - its strict decoder turns surplus base64 padding into NUL bytes and
//     decodes the non-standard "unicode" charset as UTF-16, producing
//     garbage in the display name.
// When the parsed address is still an encoded word, this module re-decodes
// the raw header leniently instead, so the analyzer sees the address a mail
// client would display.
//
// Shared by background/analyze.js and tests/lib/email-loader.js so that the
// spec suite exercises exactly the From value the extension produces.

const ENCODED_WORD_RE = /=\?([^?\s]+)\?([BbQq])\?([^?]*)\?=/g;
const ENCODED_WORD_TEST_RE = /=\?[^?\s]+\?[BbQq]\?[^?]*\?=/;

// Decodes base64 text, tolerating missing or surplus "=" padding and stray
// non-alphabet characters, which strict decoders turn into NUL bytes.
function _decodeBase64Leniently(text) {
  let clean = text.replace(/[^A-Za-z0-9+/]/g, '');
  if (clean.length % 4 === 1) clean = clean.slice(0, -1);
  while (clean.length % 4 !== 0) clean += '=';
  const binary = atob(clean);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

// Decodes RFC 2047 "Q" encoding: underscores are spaces, =XX is a hex byte.
function _decodeQuotedPrintableWord(text) {
  const bytes = [];
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '_') {
      bytes.push(0x20);
    } else if (ch === '=' && /^[0-9A-Fa-f]{2}$/.test(text.substr(i + 1, 2))) {
      bytes.push(parseInt(text.substr(i + 1, 2), 16));
      i += 2;
    } else {
      bytes.push(ch.charCodeAt(0) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

// Decodes bytes in the declared charset.  Unknown charsets fall back to
// windows-1252.  A UTF-16 label (which "unicode" maps to) is overridden to
// UTF-8 when the bytes contain no NUL — genuine UTF-16 text of any length
// always has NULs, so such a label is a mislabel of single-byte text.
function _decodeBytesInCharset(bytes, charset) {
  let decoder;
  try {
    decoder = new TextDecoder(charset.replace(/\*.*$/, ''));
  } catch (err) {
    decoder = new TextDecoder('windows-1252');
  }
  if (decoder.encoding.indexOf('utf-16') === 0 && bytes.indexOf(0) === -1) {
    decoder = new TextDecoder('utf-8');
  }
  return decoder.decode(bytes);
}

// Replaces every RFC 2047 encoded word in a header value with its decoded
// text.  Whitespace between adjacent encoded words is dropped, per RFC 2047.
function decodeEncodedWordsLeniently(headerValue) {
  return headerValue
    .replace(/(\?=)\s+(?==\?)/g, '$1')
    .replace(ENCODED_WORD_RE, (match, charset, encoding, text) => {
      const bytes = encoding.toUpperCase() === 'B'
        ? _decodeBase64Leniently(text)
        : _decodeQuotedPrintableWord(text);
      return _decodeBytesInCharset(bytes, charset);
    });
}

// Formats a postal-mime address object as "Name <address>", or just the
// address when there is no display name.
function formatAddress(addrObj) {
  if (!addrObj) return '';
  const name = addrObj.name || '';
  const addr = addrObj.address || '';
  return name ? `${name} <${addr}>` : addr;
}

// Returns the From string for the analyzer.  parsedFrom is postal-mime's
// From value (an address object, or an array of them); rawFromHeader is the
// header's undecoded value, used only when postal-mime left an encoded word
// undecoded in the address.
function buildFromStringForAnalyzer(parsedFrom, rawFromHeader) {
  const fromObj = Array.isArray(parsedFrom) ? parsedFrom[0] : parsedFrom;
  if (!fromObj || !ENCODED_WORD_TEST_RE.test(fromObj.address || '') || !rawFromHeader) {
    return formatAddress(fromObj);
  }
  return decodeEncodedWordsLeniently(rawFromHeader).trim();
}

module.exports = {
  buildFromStringForAnalyzer,
  decodeEncodedWordsLeniently,
  formatAddress,
};
