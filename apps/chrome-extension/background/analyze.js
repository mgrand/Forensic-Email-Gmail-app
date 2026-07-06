'use strict';

// analyzeEmailLocally, CONFIG, and _safeSubstring are globals injected by
// importScripts('core-bundle.js') in the service worker before this code runs.
/* global analyzeEmailLocally, CONFIG, _safeSubstring */

import { parseRawMessage } from './mime-parser.js';
import { getModuleSettings } from '../shared/settings.js';
import { loadTrustState }    from '../shared/trust-state.js';

// ─── Message-text normalization helpers ─────────────────────────────────────
// These three functions are pure JS but are kept here, outside the core bundle,
// because they operate on the parsed MIME message rather than the analyzer's
// emailData input.

function _normalizeQuoteChars(text) {
  if (!text) return text;
  return text
    .replace(/&apos;/gi,  "'")
    .replace(/&#39;/g,    "'")
    .replace(/&#x27;/gi,  "'")
    .replace(/[‘’ʼʻ‛]/g, "'")
    .replace(/&acute;/gi, '´')
    .replace(/&#180;/g,   '´')
    .replace(/&#xB4;/gi,  '´');
}

function _plainBodyWithoutAltText(html) {
  if (!html) return '';
  var result = [];
  var i      = 0;
  var len    = html.length;
  while (i < len) {
    var lt = html.indexOf('<', i);
    if (lt === -1) { result.push(html.slice(i)); break; }
    if (lt > i) result.push(html.slice(i, lt));
    var j = lt + 1, inQ = '', tagEnd = -1;
    while (j < len) {
      var ch = html.charAt(j);
      if (inQ) { if (ch === inQ) inQ = ''; }
      else if (ch === '"' || ch === "'") { inQ = ch; }
      else if (ch === '>') { tagEnd = j; break; }
      j++;
    }
    if (tagEnd === -1) { result.push(html.slice(lt)); break; }
    var tagName = (html.substring(lt + 1, tagEnd).match(/^\/?(\w+)/) || [])[1] || '';
    if (tagName.toLowerCase() !== 'img') result.push(' ');
    i = tagEnd + 1;
  }
  return _normalizeQuoteChars(result.join('').replace(/\s+/g, ' ').trim());
}

// Port of _extractLinks from Main.gs. Uses CONFIG.ANCHOR_TEXT_MAX_LENGTH
// and _safeSubstring from the core bundle.
function _extractLinks(html) {
  var links = [];
  var re = /<a(?:[^>"']|"[^"]*"|'[^']*')+href=(?:"([^"#][^"]*)"|'([^'#][^']*)')(?:[^>"']|"[^"]*"|'[^']*')*>([\s\S]*?)<\/a>/gi;
  var m;
  while ((m = re.exec(html)) !== null) {
    var href = m[1] || m[2];
    if (href.indexOf('javascript:') === 0) continue;
    var text = m[3]
      .replace(/<\/?(div|p|li|br|tr|td|th|h[1-6]|ol|ul|table|blockquote|hr|dt|dd|dl|pre|section|article|header|footer|nav|aside|figcaption|figure|main|details|summary)\b[^>]*\/?>/gi, ' ')
      .replace(/<[^>]+>/g, '')
      .replace(/\s+/g, ' ')
      .trim();
    text = _safeSubstring(text, CONFIG.ANCHOR_TEXT_MAX_LENGTH);
    links.push({ href, text });
  }
  return links;
}

// ─── Header helpers ──────────────────────────────────────────────────────────

function getHeader(headers, name) {
  const key = name.toLowerCase();
  const h = headers.find(h => h.key === key);
  return h ? h.value : '';
}

function getAllHeaders(headers, name) {
  const key = name.toLowerCase();
  return headers.filter(h => h.key === key).map(h => h.value);
}

function countHeaders(headers, name) {
  return getAllHeaders(headers, name).length;
}

function formatAddress(addrObj) {
  if (!addrObj) return '';
  const name = addrObj.name || '';
  const addr = addrObj.address || '';
  return name ? `${name} <${addr}>` : addr;
}

// ─── emailData construction ───────────────────────────────────────────────────

function buildEmailData(parsed) {
  const hdrs      = parsed.headers || [];
  const plainText = parsed.text   || '';
  const htmlBody  = parsed.html   || '';

  const body = _normalizeQuoteChars(plainText);
  const bodyForUrgency = _plainBodyWithoutAltText(htmlBody);

  const fromRaw = parsed.from;
  const fromObj = Array.isArray(fromRaw) ? fromRaw[0] : fromRaw;

  const dateRaw  = parsed.date;
  const dateStr  = dateRaw
    ? (dateRaw instanceof Date ? dateRaw : new Date(dateRaw)).toDateString()
    : '';

  return {
    subject:        parsed.subject || '',
    from:           formatAddress(fromObj),
    date:           dateStr,
    body,
    bodyForUrgency,
    htmlBody,
    links:          _extractLinks(htmlBody),
    headers: {
      authResults:         getHeader(hdrs, 'Authentication-Results'),
      arcAuthResults:      getHeader(hdrs, 'ARC-Authentication-Results'),
      fromValues:          getAllHeaders(hdrs, 'From'),
      dateValues:          getAllHeaders(hdrs, 'Date'),
      messageIdValues:     getAllHeaders(hdrs, 'Message-ID'),
      subjectValues:       getAllHeaders(hdrs, 'Subject'),
      replyTo:             getHeader(hdrs, 'Reply-To'),
      deliveredTo:         getHeader(hdrs, 'Delivered-To'),
      deliveredToCount:    countHeaders(hdrs, 'Delivered-To'),
      deliveredToAll:      getAllHeaders(hdrs, 'Delivered-To'),
      to:                  getHeader(hdrs, 'To'),
      cc:                  getHeader(hdrs, 'Cc'),
      bcc:                 getHeader(hdrs, 'Bcc'),
      sender:              getHeader(hdrs, 'Sender'),
      returnPath:          getHeader(hdrs, 'Return-Path'),
      xYahooForwarded:     getHeader(hdrs, 'X-Yahoo-Forwarded'),
      xGoogleOriginalFrom: getHeader(hdrs, 'X-Google-Original-From'),
      resentFrom:          getHeader(hdrs, 'Resent-From'),
      resentSender:        getHeader(hdrs, 'Resent-Sender'),
      receivedCount:       countHeaders(hdrs, 'Received'),
      receivedAll:         getAllHeaders(hdrs, 'Received'),
      xReceivedCount:      countHeaders(hdrs, 'X-Received'),
      dkimSignature:       getHeader(hdrs, 'DKIM-Signature'),
      xForwardedTo:        getHeader(hdrs, 'X-Forwarded-To'),
      xOriginalTo:         getHeader(hdrs, 'X-Original-To'),
      xGoogleSmtpSource:   getHeader(hdrs, 'X-Google-Smtp-Source'),
    },
  };
}

// ─── Public entry point ───────────────────────────────────────────────────────

export async function analyzeMessage(rawBase64url) {
  const parsed = await parseRawMessage(rawBase64url);
  const emailData = buildEmailData(parsed);

  const messageMock = {
    getAttachments: () => (parsed.attachments || []).map(att => ({
      getName:        () => att.filename || '',
      getContentType: () => att.mimeType || '',
    })),
  };

  const [mods, trustState] = await Promise.all([getModuleSettings(), loadTrustState()]);
  const result = analyzeEmailLocally(emailData, messageMock, mods, trustState);

  // From/Subject/Date ride along with the (cached) result so the sidebar's
  // paid "Copy report" export can identify the email. The raw Date header is
  // used because emailData.date is reduced to a date-only string. Report
  // formatting tolerates absence — cache entries written before this field
  // existed simply omit the lines.
  result.emailMeta = {
    from:    emailData.from,
    subject: emailData.subject,
    date:    getHeader(parsed.headers || [], 'Date'),
  };
  return result;
}
