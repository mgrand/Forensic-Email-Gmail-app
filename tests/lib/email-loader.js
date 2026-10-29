'use strict';

const fs           = require('fs');
const path         = require('path');
const { simpleParser } = require('mailparser');
const PostalMime   = require('postal-mime').default || require('postal-mime');
const { buildFromStringForAnalyzer } =
  require('../../apps/chrome-extension/background/from-address.cjs');

const EMAIL_DIR = path.resolve(__dirname, '../../test-emails');

/**
 * Parses a raw .eml file and returns the { emailData, msgMock } pair that
 * Forensic Email's analysis modules expect.
 *
 * emailData mirrors the object built by onGmailMessage() in Main.gs.
 * msgMock  mirrors the GmailMessage object — only the methods called by the
 *          analysis modules are implemented (primarily getAttachments(), used
 *          by checkDangerousAttachments).
 *
 * @param {string} relativePath Path to the .eml file relative to test-emails/.
 * @returns {Promise<{ emailData: Object, msgMock: Object }>}
 */
async function loadEmail(relativePath) {
  var fullPath = path.join(EMAIL_DIR, relativePath);

  if (!fs.existsSync(fullPath)) {
    throw new Error(
      'Email fixture not found: ' + fullPath + '\n' +
      'Download the email from Gmail (⋮ → Download message) and save it to test-emails/' + relativePath
    );
  }

  var raw    = fs.readFileSync(fullPath);
  var rawStr = raw.toString();
  var parsed = await simpleParser(raw);
  // The From address is built exactly as the Chrome extension builds it —
  // postal-mime plus buildFromStringForAnalyzer() — because mailparser
  // handles malformed From headers differently (e.g. it strips parenthesized
  // comments that postal-mime keeps as part of the display name), and those
  // headers are exactly what the analyzer's sender checks are meant to catch.
  var postalParsed = await PostalMime.parse(raw);
  var rawFromHeader = _getAllHeaderRaw(rawStr, 'From')[0] || '';

  var htmlBody       = parsed.html || parsed.textAsHtml || '';
  var body           = _normalizeQuoteChars((parsed.text || '').substring(0, 8000));
  var bodyForUrgency = _plainBodyWithoutAltText(htmlBody).substring(0, 8000) || body;

  var emailData = {
    subject:        parsed.subject  || '',
    from:           buildFromStringForAnalyzer(postalParsed.from, rawFromHeader),
    date:           parsed.date     ? parsed.date.toDateString() : '',
    body:           body,
    bodyForUrgency: bodyForUrgency,
    htmlBody:       htmlBody,
    links:    _extractLinks(htmlBody),
    headers: {
      // Use headers.get() for raw string values — these headers are not
      // structured by mailparser and are returned as plain strings.
      authResults:    _getHeader(parsed, 'authentication-results'),
      arcAuthResults: _getHeader(parsed, 'arc-authentication-results'),
      // Singleton header values — used to detect duplicate-header injection.
      fromValues:      _getAllHeaderRaw(rawStr, 'From'),
      dateValues:      _getAllHeaderRaw(rawStr, 'Date'),
      messageIdValues: _getAllHeaderRaw(rawStr, 'Message-ID'),
      subjectValues:   _getAllHeaderRaw(rawStr, 'Subject'),
      // Reply-To and To are structured address headers in mailparser; use the
      // pre-parsed properties when available, fall back to raw header strings.
      replyTo: parsed.replyTo
        ? parsed.replyTo.text
        : _getHeader(parsed, 'reply-to'),
      to: _getHeader(parsed, 'to'),
      cc: _getHeader(parsed, 'cc'),
      bcc: _getHeader(parsed, 'bcc'),
      // Delivered-To and forwarding headers are routing headers — not
      // structured by mailparser; read as raw strings.
      deliveredTo:         _getHeader(parsed, 'delivered-to'),
      deliveredToCount:    _countHeader(parsed, 'delivered-to'),
      deliveredToAll:      _getAllHeader(parsed, 'delivered-to'),
      sender:              _getHeader(parsed, 'sender'),
      returnPath:          _getHeader(parsed, 'return-path'),
      xYahooForwarded:     _getHeader(parsed, 'x-yahoo-forwarded'),
      xGoogleOriginalFrom: _getHeader(parsed, 'x-google-original-from'),
      resentFrom:          _getHeader(parsed, 'resent-from'),
      resentSender:        _getHeader(parsed, 'resent-sender'),
      // Routing-indicator headers — mirrors the fields added in Main.gs.
      receivedCount:     _countHeader(parsed, 'received'),
      receivedAll:       _getAllHeaderRaw(rawStr, 'Received'),
      xReceivedCount:    _countHeader(parsed, 'x-received'),
      dkimSignature:     _getHeader(parsed, 'dkim-signature'),
      xForwardedTo:      _getHeader(parsed, 'x-forwarded-to'),
      xOriginalTo:       _getHeader(parsed, 'x-original-to'),
      xGoogleSmtpSource: _getHeader(parsed, 'x-google-smtp-source'),
    },
  };

  var msgMock = _buildMsgMock(parsed, emailData, body, htmlBody);

  return { emailData: emailData, msgMock: msgMock };
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Returns the RFC 2822 header block — everything before the first blank line.
 * Mirrors _headerSection() in Main.gs.
 */
function _headerSection(rawStr) {
  var idx = rawStr.search(/\r?\n\r?\n/);
  return idx === -1 ? rawStr : rawStr.substring(0, idx);
}

/**
 * Returns all values of a named header from the raw .eml string as an array.
 * Mirrors _getAllHeaders() in Main.gs — handles folded continuation lines and
 * returns one trimmed string per occurrence.  Scans only the header block so
 * that body text starting with "From:", "Subject:", etc. is not mistaken for
 * a real header (e.g. digest emails that quote original messages).
 */
function _getAllHeaderRaw(rawStr, name) {
  var headerStr = _headerSection(rawStr);
  var re = new RegExp('^' + name + ':[ \\t]*(.*(?:\\r?\\n[ \\t]+.*)*)', 'gmi');
  var results = [];
  var m;
  while ((m = re.exec(headerStr)) !== null) {
    results.push(m[1].replace(/\r?\n[ \t]+/g, ' ').trim());
  }
  return results;
}

/**
 * Returns the raw string value of a header, or '' if absent.
 * mailparser stores headers in a Map; values are strings for most headers.
 */
function _countHeader(parsed, name) {
  var val = parsed.headers.get(name.toLowerCase());
  if (val === undefined || val === null) return 0;
  return Array.isArray(val) ? val.length : 1;
}

function _getHeader(parsed, name) {
  var val = parsed.headers.get(name.toLowerCase());
  if (val === undefined || val === null) return '';
  if (Array.isArray(val)) val = val[0];
  if (typeof val === 'string') return val;
  // For structured address headers (e.g., Return-Path, Sender), prefer the
  // pre-formatted text representation. Use a typeof check — not a truthiness
  // check — so that empty addresses (Return-Path: <>) return '' rather than
  // falling through to val.value, which may be a non-string array.
  if (typeof val.text === 'string') return val.text;
  var v = val.value;
  if (Array.isArray(v)) v = v[0];
  if (typeof v === 'string') return v;
  /* istanbul ignore next */
  return String(val);
}

function _getAllHeader(parsed, name) {
  var val = parsed.headers.get(name.toLowerCase());
  if (val === undefined || val === null) return [];
  if (!Array.isArray(val)) val = [val];
  return val.map(function (v) {
    if (typeof v === 'string') return v;
    return v.text || v.value || String(v);
  });
}

/**
 * Mirrors the subset of GmailMessage that analysis modules call.
 * Only methods actually used by check*() functions are implemented;
 * any unexpected call will throw, making the gap visible immediately.
 */
function _buildMsgMock(parsed, emailData, body, htmlBody) {
  return {
    getSubject:   function () { return emailData.subject; },
    getFrom:      function () { return emailData.from; },
    getDate:      function () { return parsed.date || new Date(0); },
    getPlainBody: function () { return body; },
    getBody:      function () { return htmlBody; },
    getHeader:    function (name) { return _getHeader(parsed, name.toLowerCase()); },

    /**
     * Returns an array of attachment mock objects.
     * Each exposes the three methods checkDangerousAttachments() calls:
     *   getName(), getContentType(), getSize().
     */
    getAttachments: function () {
      return (parsed.attachments || []).map(function (att) {
        return {
          getName:        function () { return att.filename    || ''; },
          getContentType: function () { return att.contentType || ''; },
          getSize:        function () { return att.size        || 0;  },
        };
      });
    },
  };
}

/**
 * Mirrors _plainBodyWithoutAltText() from Main.gs: strips <img> tags (and
 * therefore their alt attributes) before extracting plain text from HTML,
 * then normalizes apostrophe-like characters and acute accent HTML entities.
 * Used to populate emailData.bodyForUrgency consistently with production.
 */
function _plainBodyWithoutAltText(html) {
  if (!html) return '';
  return _normalizeQuoteChars(html
    .replace(/<img\b[^>]*>/gi, '')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim());
}

/**
 * Mirrors _normalizeQuoteChars() from Main.gs.
 * Folds apostrophe-like Unicode characters and HTML entities to a plain
 * ASCII apostrophe; decodes acute accent HTML entities to U+00B4.
 */
function _normalizeQuoteChars(text) {
  if (!text) return text;
  return text
    .replace(/&apos;/gi,  "'")
    .replace(/&#39;/g,    "'")
    .replace(/&#x27;/gi,  "'")
    .replace(/[\u2018\u2019\u02BC\u02BB\u201B]/g, "'")
    .replace(/&acute;/gi, '\u00B4')
    .replace(/&#180;/g,   '\u00B4')
    .replace(/&#xB4;/gi,  '\u00B4');
}

/**
 * Replicates the _extractLinks() logic from Main.gs so that emailData.links
 * is populated the same way the production code populates it.
 * Skips mailto: and javascript: hrefs.
 */
function _extractLinks(html) {
  var links = [];
  var re = /<a(?:[^>"']|"[^"]*"|'[^']*')+href=["']([^"'#][^"']*)["'](?:[^>"']|"[^"]*"|'[^']*')*>([\s\S]*?)<\/a>/gi;
  var m;
  while ((m = re.exec(html)) !== null) {
    var href = m[1];
    if (href.indexOf('javascript:') === 0) continue;
    var text = m[2]
      .replace(/<\/?(div|p|li|br|tr|td|th|h[1-6]|ol|ul|table|blockquote|hr|dt|dd|dl|pre|section|article|header|footer|nav|aside|figcaption|figure|main|details|summary)\b[^>]*\/?>/gi, ' ')
      .replace(/<[^>]+>/g, '')
      .replace(/\s+/g, ' ')
      .trim()
      .substring(0, 100);
    links.push({ href: href, text: text });
  }
  return links;
}

module.exports = { loadEmail: loadEmail };
