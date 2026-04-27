#!/usr/bin/env node
'use strict';

const vm   = require('vm');
const fs   = require('fs');
const path = require('path');
const { simpleParser } = require('mailparser');

// ─────────────────────────────────────────────────────────────────────────────
// Entry point
// ─────────────────────────────────────────────────────────────────────────────

async function main() {
  var emlPath = process.argv[2];
  if (!emlPath) {
    console.error('Usage: forensic-email-cli <path-to-email.eml>');
    process.exit(1);
  }

  var resolvedPath = path.resolve(emlPath);
  if (!fs.existsSync(resolvedPath)) {
    console.error('File not found: ' + resolvedPath);
    process.exit(1);
  }

  var { emailData, msgMock } = await loadEmail(resolvedPath);
  var result = runAnalysis(emailData, msgMock);
  printResult(result, emailData);
}

// ─────────────────────────────────────────────────────────────────────────────
// Analysis — runs app source files in a vm sandbox (same technique as tests)
// ─────────────────────────────────────────────────────────────────────────────

var SRC_DIR = path.resolve(__dirname, '../../src');

var ANALYZER_FILES = [
  'core/Config.gs',
  'core/BayesWeights.gs',
  'core/Analyzer.gs',
  'core/CheckAuth.gs',
  'core/CheckRouting.gs',
  'core/CheckTyposquatting.gs',
  'core/CheckLinks.gs',
  'core/CheckUrgency.gs',
  'core/CheckCredentials.gs',
  'core/CheckAttachments.gs',
  'core/CheckHtml.gs',
];

function buildContext() {
  var store = Object.create(null);
  var props = {
    getProperty:    function (k)   { return Object.prototype.hasOwnProperty.call(store, k) ? store[k] : null; },
    setProperty:    function (k,v) { store[k] = v; },
    deleteProperty: function (k)   { delete store[k]; },
    getProperties:  function ()    { return Object.assign(Object.create(null), store); },
  };
  var scriptStore = Object.create(null);
  var scriptProps = {
    getProperty:    function (k)   { return Object.prototype.hasOwnProperty.call(scriptStore, k) ? scriptStore[k] : null; },
    setProperty:    function (k,v) { scriptStore[k] = v; },
    deleteProperty: function (k)   { delete scriptStore[k]; },
    getProperties:  function ()    { return Object.assign(Object.create(null), scriptStore); },
  };

  var context = {
    GmailApp: {
      setCurrentMessageAccessToken: function () {},
      getMessageById: function () { return null; },
    },
    PropertiesService: {
      getUserProperties:   function () { return props; },
      getScriptProperties: function () { return scriptProps; },
    },
    Logger: {
      log: function () {},
    },
    console: console,
  };

  vm.createContext(context);

  ANALYZER_FILES.forEach(function (file) {
    var filePath = path.join(SRC_DIR, file);
    var src      = fs.readFileSync(filePath, 'utf8');
    vm.runInContext(src, context, { filename: filePath });
  });

  return context;
}

function runAnalysis(emailData, msgMock) {
  var ctx  = buildContext();
  var mods = { auth: true, routing: true, typosquatting: true, links: true,
               urgency: true, credentials: true, attachments: true, html: true };
  return ctx.analyzeEmailLocally(emailData, msgMock, mods);
}

// ─────────────────────────────────────────────────────────────────────────────
// Email loading — adapted from tests/lib/email-loader.js
// ─────────────────────────────────────────────────────────────────────────────

async function loadEmail(fullPath) {
  var raw    = fs.readFileSync(fullPath);
  var rawStr = raw.toString();
  var parsed = await simpleParser(raw);

  var htmlBody       = parsed.html || parsed.textAsHtml || '';
  var body           = _normalizeQuoteChars((parsed.text || '').substring(0, 8000));
  var bodyForUrgency = _plainBodyWithoutAltText(htmlBody).substring(0, 8000) || body;

  var emailData = {
    subject:        parsed.subject  || '',
    from:           parsed.from     ? parsed.from.text : '',
    date:           parsed.date     ? parsed.date.toDateString() : '',
    body:           body,
    bodyForUrgency: bodyForUrgency,
    htmlBody:       htmlBody,
    links:          _extractLinks(htmlBody),
    headers: {
      authResults:         _getHeader(parsed, 'authentication-results'),
      arcAuthResults:      _getHeader(parsed, 'arc-authentication-results'),
      fromValues:          _getAllHeaderRaw(rawStr, 'From'),
      dateValues:          _getAllHeaderRaw(rawStr, 'Date'),
      messageIdValues:     _getAllHeaderRaw(rawStr, 'Message-ID'),
      subjectValues:       _getAllHeaderRaw(rawStr, 'Subject'),
      replyTo:             parsed.replyTo ? parsed.replyTo.text : _getHeader(parsed, 'reply-to'),
      to:                  _getHeader(parsed, 'to'),
      cc:                  _getHeader(parsed, 'cc'),
      bcc:                 _getHeader(parsed, 'bcc'),
      deliveredTo:         _getHeader(parsed, 'delivered-to'),
      deliveredToCount:    _countHeader(parsed, 'delivered-to'),
      deliveredToAll:      _getAllHeader(parsed, 'delivered-to'),
      sender:              _getHeader(parsed, 'sender'),
      returnPath:          _getHeader(parsed, 'return-path'),
      xYahooForwarded:     _getHeader(parsed, 'x-yahoo-forwarded'),
      xGoogleOriginalFrom: _getHeader(parsed, 'x-google-original-from'),
      resentFrom:          _getHeader(parsed, 'resent-from'),
      resentSender:        _getHeader(parsed, 'resent-sender'),
      receivedCount:       _countHeader(parsed, 'received'),
      xReceivedCount:      _countHeader(parsed, 'x-received'),
      dkimSignature:       _getHeader(parsed, 'dkim-signature'),
      xForwardedTo:        _getHeader(parsed, 'x-forwarded-to'),
      xOriginalTo:         _getHeader(parsed, 'x-original-to'),
      xGoogleSmtpSource:   _getHeader(parsed, 'x-google-smtp-source'),
    },
  };

  var msgMock = {
    getSubject:   function () { return emailData.subject; },
    getFrom:      function () { return emailData.from; },
    getDate:      function () { return parsed.date || new Date(0); },
    getPlainBody: function () { return body; },
    getBody:      function () { return htmlBody; },
    getHeader:    function (name) { return _getHeader(parsed, name.toLowerCase()); },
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

  return { emailData: emailData, msgMock: msgMock };
}

function _headerSection(rawStr) {
  var idx = rawStr.search(/\r?\n\r?\n/);
  return idx === -1 ? rawStr : rawStr.substring(0, idx);
}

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
  if (typeof val.text === 'string') return val.text;
  var v = val.value;
  if (Array.isArray(v)) v = v[0];
  if (typeof v === 'string') return v;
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
  return _normalizeQuoteChars(html
    .replace(/<img\b[^>]*>/gi, '')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim());
}

function _extractLinks(html) {
  var links = [];
  var re = /<a(?:[^>"']|"[^"]*"|'[^']*')+href=["']([^"'#][^"']*)["'](?:[^>"']|"[^"]*"|'[^']*')*>([\s\S]*?)<\/a>/gi;
  var m;
  while ((m = re.exec(html)) !== null && links.length < 30) {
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

// ─────────────────────────────────────────────────────────────────────────────
// Output formatting
// ─────────────────────────────────────────────────────────────────────────────

var SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info', 'allowlisted'];

var RISK_COLORS = {
  CRITICAL: '\x1b[1;31m', // bold red
  HIGH:     '\x1b[31m',   // red
  MEDIUM:   '\x1b[33m',   // yellow
  LOW:      '\x1b[32m',   // green
};

var SEVERITY_COLORS = {
  critical:    '\x1b[1;31m',
  high:        '\x1b[31m',
  medium:      '\x1b[33m',
  low:         '\x1b[32m',
  info:        '\x1b[36m',
  allowlisted: '\x1b[90m',
};

var USE_COLOR = !!process.stdout.isTTY;
var RESET = USE_COLOR ? '\x1b[0m' : '';
var BOLD  = USE_COLOR ? '\x1b[1m' : '';

function colorize(text, colorCode) {
  if (!USE_COLOR) return text;
  return colorCode + text + RESET;
}

function printResult(result, emailData) {
  var hr = '─'.repeat(60);

  console.log('');
  console.log(colorize(hr, BOLD));
  console.log(colorize('  Forensic Email Analysis', BOLD));
  console.log(colorize(hr, BOLD));

  console.log('');
  if (emailData.subject) console.log(BOLD + 'Subject: ' + RESET + emailData.subject);
  if (emailData.from)    console.log(BOLD + 'From:    ' + RESET + emailData.from);
  if (emailData.date)    console.log(BOLD + 'Date:    ' + RESET + emailData.date);

  console.log('');
  var riskColor = RISK_COLORS[result.riskRating] || '';
  console.log(BOLD + 'Risk Rating: ' + RESET + colorize(result.riskRating, riskColor + '\x1b[1m'));
  console.log(BOLD + 'Summary:     ' + RESET + result.summary);

  if (!result.indicators || result.indicators.length === 0) {
    console.log('');
    console.log(colorize('No threat indicators found.', '\x1b[32m'));
    console.log('');
    return;
  }

  // Group by module
  var byModule = Object.create(null);
  result.indicators.forEach(function (ind) {
    var mod = ind.module || 'Unknown';
    if (!byModule[mod]) byModule[mod] = [];
    byModule[mod].push(ind);
  });

  // Sort within each module by severity
  Object.keys(byModule).forEach(function (mod) {
    byModule[mod].sort(function (a, b) {
      var ai = SEVERITY_ORDER.indexOf((a.severity || 'low').toLowerCase());
      var bi = SEVERITY_ORDER.indexOf((b.severity || 'low').toLowerCase());
      return (ai === -1 ? 99 : ai) - (bi === -1 ? 99 : bi);
    });
  });

  console.log('');
  console.log(colorize(hr, BOLD));
  console.log(colorize('  Threat Indicators', BOLD));
  console.log(colorize(hr, BOLD));

  Object.keys(byModule).forEach(function (mod) {
    console.log('');
    console.log(colorize('[ ' + mod + ' ]', BOLD));

    byModule[mod].forEach(function (ind) {
      var sev      = (ind.severity || 'low').toLowerCase();
      var sevColor = SEVERITY_COLORS[sev] || '';
      var sevLabel = colorize(sev.toUpperCase().padEnd(11), sevColor);
      console.log('  ' + sevLabel + ' ' + colorize(ind.category || '', BOLD));
      if (ind.description) {
        var desc = ind.description;
        // Wrap long descriptions at 72 chars with indent
        var words = desc.split(' ');
        var line  = '             ';
        words.forEach(function (w) {
          if (line.length + w.length + 1 > 80) {
            console.log(line);
            line = '             ' + w;
          } else {
            line += (line.trim() ? ' ' : '') + w;
          }
        });
        if (line.trim()) console.log(line);
      }
    });
  });

  console.log('');
  console.log(colorize(hr, BOLD));
  console.log('');
}

// ─────────────────────────────────────────────────────────────────────────────

main().catch(function (err) {
  console.error('Error: ' + err.message);
  process.exit(1);
});
