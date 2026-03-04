'use strict';

/**
 * main.test.js
 *
 * Tests for Main.gs trigger functions and _extractLinks helper.
 */

const { createMainContext } = require('../setup/main-context');

// ---------------------------------------------------------------------------
// _extractLinks
// ---------------------------------------------------------------------------

describe('_extractLinks()', function () {
  test('extracts href and cleaned anchor text from <a> tags', function () {
    var ctx = createMainContext();
    var html = '<a href="https://example.com/page"><b>Click here</b></a>';
    var links = ctx._extractLinks(html);

    expect(links).toHaveLength(1);
    expect(links[0].href).toBe('https://example.com/page');
    expect(links[0].text).toBe('Click here');
  });

  test('skips mailto: and javascript: links', function () {
    var ctx = createMainContext();
    var html =
      '<a href="mailto:test@example.com">Email</a>' +
      '<a href="javascript:void(0)">JS</a>' +
      '<a href="https://real.com">Real</a>';
    var links = ctx._extractLinks(html);

    expect(links).toHaveLength(1);
    expect(links[0].href).toBe('https://real.com');
  });

  test('skips anchor-only (#) links', function () {
    var ctx = createMainContext();
    var html = '<a href="#section">Jump</a><a href="https://real.com">Real</a>';
    var links = ctx._extractLinks(html);

    expect(links).toHaveLength(1);
    expect(links[0].href).toBe('https://real.com');
  });

  test('caps links at CONFIG.MAX_LINKS', function () {
    var ctx = createMainContext();
    var parts = [];
    for (var i = 0; i < 40; i++) {
      parts.push('<a href="https://example.com/' + i + '">Link ' + i + '</a>');
    }
    var links = ctx._extractLinks(parts.join(''));

    expect(links).toHaveLength(ctx.CONFIG.MAX_LINKS);
  });

  test('truncates anchor text at CONFIG.ANCHOR_TEXT_MAX_LENGTH', function () {
    var ctx = createMainContext();
    var longText = 'A'.repeat(200);
    var html = '<a href="https://example.com">' + longText + '</a>';
    var links = ctx._extractLinks(html);

    expect(links[0].text).toHaveLength(ctx.CONFIG.ANCHOR_TEXT_MAX_LENGTH);
  });

  test('returns empty array for null/undefined input', function () {
    var ctx = createMainContext();
    expect(ctx._extractLinks(null)).toEqual([]);
    expect(ctx._extractLinks(undefined)).toEqual([]);
    expect(ctx._extractLinks('')).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// onGmailMessage
// ---------------------------------------------------------------------------

describe('onGmailMessage()', function () {
  test('calls setCurrentMessageAccessToken and returns a built card', function () {
    var tokenUsed = null;
    var messageIdUsed = null;

    var msgMock = {
      getSubject:   function () { return 'Test Subject'; },
      getFrom:      function () { return 'sender@example.com'; },
      getDate:      function () { return new Date('2024-01-15'); },
      getPlainBody: function () { return 'Hello, this is a test email body.'; },
      getBody:      function () { return '<html><body><p>Hello</p></body></html>'; },
      getHeader:    function () { return ''; },
      getAttachments: function () { return []; }
    };

    var ctx = createMainContext({
      GmailApp: {
        setCurrentMessageAccessToken: function (token) { tokenUsed = token; },
        getMessageById: function (id) { messageIdUsed = id; return msgMock; }
      }
    });

    var event = {
      gmail: {
        messageId:   'msg-123',
        accessToken: 'token-abc'
      }
    };

    var result = ctx.onGmailMessage(event);

    expect(tokenUsed).toBe('token-abc');
    expect(messageIdUsed).toBe('msg-123');
    // result should be a built card (mock object with _type)
    expect(result._type).toBe('CardBuilder');
    // Should have sections (Risk Assessment, Threat Indicators, Disclaimer)
    expect(result._sections.length).toBe(3);
  });
});

// ---------------------------------------------------------------------------
// onHomepage
// ---------------------------------------------------------------------------

describe('onHomepage()', function () {
  test('returns a built card with Forensic Email header', function () {
    var ctx = createMainContext();
    var card = ctx.onHomepage({});

    expect(card._type).toBe('CardBuilder');
    expect(card._header._title).toBe('Forensic Email');
  });
});

// ---------------------------------------------------------------------------
// onSettings
// ---------------------------------------------------------------------------

describe('onSettings()', function () {
  test('returns an action response that pushes a settings card', function () {
    var ctx = createMainContext();
    var response = ctx.onSettings({});

    expect(response._type).toBe('ActionResponseBuilder');
    expect(response._navigation).toBeDefined();
    expect(response._navigation._card).toBeDefined();
    expect(response._navigation._card._header._title).toBe('Settings');
  });
});
