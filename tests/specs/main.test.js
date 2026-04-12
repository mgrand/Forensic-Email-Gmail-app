'use strict';

/**
 * main.test.js
 *
 * Tests for Main.gs trigger functions and _extractLinks helper.
 */

const { createMainContext } = require('../setup/main-context');

// ---------------------------------------------------------------------------
// Helpers shared by recordScanStatistics tests
// ---------------------------------------------------------------------------

function makeCalendarApp(tz) {
  return {
    getDefaultCalendar: function () {
      return { getTimeZone: function () { return tz; } };
    }
  };
}

/**
 * Returns a Utilities mock whose formatDate always returns the same fixed
 * strings for the two patterns used by recordScanStatistics.
 *
 * @param {string} dateStr  - yyyy-MM-dd value, e.g. "2026-03-07"
 * @param {string} isoRaw   - raw offset string (no colon), e.g. "2026-03-07T14:23:45-0500"
 */
function makeUtilities(dateStr, isoRaw) {
  return {
    formatDate: function (date, tz, pattern) {
      return pattern === 'yyyy-MM-dd' ? dateStr : isoRaw;
    }
  };
}

// ---------------------------------------------------------------------------
// _headerSection
// ---------------------------------------------------------------------------

describe('_headerSection()', function () {
  test('returns only the header block when body is separated by \\n\\n', function () {
    var ctx = createMainContext();
    var raw = 'From: sender@example.com\nSubject: Hello\n\nFrom: body line\nSubject: also body';
    expect(ctx._headerSection(raw)).toBe('From: sender@example.com\nSubject: Hello');
  });

  test('handles \\r\\n\\r\\n (CRLF) line endings', function () {
    var ctx = createMainContext();
    var raw = 'From: sender@example.com\r\nSubject: Hello\r\n\r\nBody text';
    expect(ctx._headerSection(raw)).toBe('From: sender@example.com\r\nSubject: Hello');
  });

  test('returns full content when no blank line is present', function () {
    var ctx = createMainContext();
    var raw = 'From: sender@example.com\nSubject: Hello';
    expect(ctx._headerSection(raw)).toBe(raw);
  });

  test('_getAllHeaders on header section does not match body-level From:/Subject: lines', function () {
    var ctx = createMainContext();
    // Simulate a digest: one real From header, then a body quoting another From/Subject.
    var raw =
      'From: real@example.com\n' +
      'Subject: Real Subject\n' +
      '\n' +
      'Original Message:\n' +
      'From: quoted@example.com\n' +
      'Subject: Quoted Subject\n';

    var headerSection = ctx._headerSection(raw);
    expect(ctx._getAllHeaders(headerSection, 'From')).toEqual(['real@example.com']);
    expect(ctx._getAllHeaders(headerSection, 'Subject')).toEqual(['Real Subject']);
  });
});

// ---------------------------------------------------------------------------
// _plainBodyWithoutAltText
// ---------------------------------------------------------------------------

describe('_plainBodyWithoutAltText()', function () {
  test('returns empty string for falsy input', function () {
    var ctx = createMainContext();
    expect(ctx._plainBodyWithoutAltText(null)).toBe('');
    expect(ctx._plainBodyWithoutAltText(undefined)).toBe('');
    expect(ctx._plainBodyWithoutAltText('')).toBe('');
  });

  test('strips non-img tags and replaces them with a space', function () {
    var ctx = createMainContext();
    expect(ctx._plainBodyWithoutAltText('<p>Hello <b>world</b></p>')).toBe('Hello world');
  });

  test('drops <img> tags entirely (no replacement space)', function () {
    var ctx = createMainContext();
    // img between two words — no extra space should be inserted
    expect(ctx._plainBodyWithoutAltText('before<img src="x.png" alt="pic">after'))
      .toBe('beforeafter');
  });

  test('handles <img> whose attribute value contains ">"', function () {
    var ctx = createMainContext();
    // The '>' inside alt="a>b" must not end the tag early.
    expect(ctx._plainBodyWithoutAltText('A<img alt="a>b" src="x.png">B')).toBe('AB');
  });

  test('handles a non-img tag whose attribute value contains ">"', function () {
    var ctx = createMainContext();
    // The '>' inside data-x="1>0" must not end the tag early, leaving ">text" visible.
    expect(ctx._plainBodyWithoutAltText('<span data-x="1>0">text</span>')).toBe('text');
  });

  test('collapses multiple spaces and trims', function () {
    var ctx = createMainContext();
    expect(ctx._plainBodyWithoutAltText('  <p>  hello  </p>  ')).toBe('hello');
  });
});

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

  test('skips javascript: links but passes mailto: links through', function () {
    var ctx = createMainContext();
    var html =
      '<a href="mailto:test@example.com">Email</a>' +
      '<a href="javascript:void(0)">JS</a>' +
      '<a href="https://real.com">Real</a>';
    var links = ctx._extractLinks(html);

    expect(links).toHaveLength(2);
    expect(links.some(function (l) { return l.href === 'mailto:test@example.com'; })).toBe(true);
    expect(links.some(function (l) { return l.href === 'https://real.com'; })).toBe(true);
    expect(links.every(function (l) { return l.href.indexOf('javascript:') !== 0; })).toBe(true);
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

  test('extracts href from single-quoted href attributes', function () {
    var ctx = createMainContext();
    var html = "<a href='https://example.com/page'>Click here</a>";
    var links = ctx._extractLinks(html);

    expect(links).toHaveLength(1);
    expect(links[0].href).toBe('https://example.com/page');
    expect(links[0].text).toBe('Click here');
  });

  test('does not truncate double-quoted href containing an apostrophe', function () {
    var ctx = createMainContext();
    var html = '<a href="https://example.com/it\'s-here">Link</a>';
    var links = ctx._extractLinks(html);

    expect(links).toHaveLength(1);
    expect(links[0].href).toBe("https://example.com/it's-here");
  });

  test('does not truncate single-quoted href containing a double-quote', function () {
    var ctx = createMainContext();
    var html = '<a href=\'https://example.com/say-"hello"\'>Link</a>';
    var links = ctx._extractLinks(html);

    expect(links).toHaveLength(1);
    expect(links[0].href).toBe('https://example.com/say-"hello"');
  });

  test('skips anchor-only (#) links in single-quoted hrefs', function () {
    var ctx = createMainContext();
    var html = "<a href='#section'>Jump</a><a href='https://real.com'>Real</a>";
    var links = ctx._extractLinks(html);

    expect(links).toHaveLength(1);
    expect(links[0].href).toBe('https://real.com');
  });

  test('extracts href when a preceding attribute value contains ">"', function () {
    var ctx = createMainContext();
    var html = '<a data-x="a>b" href="https://example.com/page">Link</a>';
    var links = ctx._extractLinks(html);

    expect(links).toHaveLength(1);
    expect(links[0].href).toBe('https://example.com/page');
  });

  test('returns empty array for null/undefined input', function () {
    var ctx = createMainContext();
    expect(ctx._extractLinks(null)).toEqual([]);
    expect(ctx._extractLinks(undefined)).toEqual([]);
    expect(ctx._extractLinks('')).toEqual([]);
  });

  test('block-level tags insert a space so adjacent text segments are not concatenated', function () {
    var ctx = createMainContext();
    // Without the fix, "Parkflächen." + "Es" would concatenate to "Parkflächen.Es",
    // causing TEXT_DOMAIN_RE to match "chen.es" as a Spanish domain.
    var html = '<a href="https://example.com">' +
      '<ul><li><span>Parkfl\u00e4chen.</span></li>' +
      '<li><span>Es sind viele.</span></li></ul>' +
      '</a>';
    var links = ctx._extractLinks(html);
    expect(links[0].text).toMatch(/Parkfl\u00e4chen\.\s+Es/);
    expect(links[0].text).not.toMatch(/Parkfl\u00e4chen\.Es/);
  });

  test('p and div boundaries insert a space', function () {
    var ctx = createMainContext();
    var html = '<a href="https://example.com">' +
      '<div>First line.</div><div>Second line.</div>' +
      '<p>Third.</p><p>Fourth.</p>' +
      '</a>';
    var links = ctx._extractLinks(html);
    expect(links[0].text).not.toMatch(/line\.Second/);
    expect(links[0].text).not.toMatch(/Second line\.Third/);
  });

  test('br inserts a space', function () {
    var ctx = createMainContext();
    var html = '<a href="https://example.com">First.<br>Second.</a>';
    var links = ctx._extractLinks(html);
    expect(links[0].text).toMatch(/First\.\s+Second/);
    expect(links[0].text).not.toMatch(/First\.Second/);
  });

  test('inline tags (span, b, em) do not insert extra spaces', function () {
    var ctx = createMainContext();
    var html = '<a href="https://example.com"><span><b>Bold</b> and <em>italic</em></span></a>';
    var links = ctx._extractLinks(html);
    expect(links[0].text).toBe('Bold and italic');
  });

  test('anchor text truncation does not split a surrogate pair', function () {
    var ctx = createMainContext();
    var maxLen = ctx.CONFIG.ANCHOR_TEXT_MAX_LENGTH; // 100
    // Build anchor text that is exactly maxLen code units, with the last
    // character being a surrogate pair (emoji 😀 = \uD83D\uDE00).
    // The high surrogate lands at index maxLen-1, low at maxLen — a naive
    // substring(0, maxLen) would orphan the high surrogate.
    var filler = 'A'.repeat(maxLen - 1);
    var emoji  = '\uD83D\uDE00';
    var html = '<a href="https://example.com">' + filler + emoji + 'extra</a>';
    var links = ctx._extractLinks(html);

    // _safeSubstring must back off to maxLen-1 (dropping the emoji entirely)
    expect(links[0].text).toBe(filler);
    // Verify no orphaned surrogates in the result
    for (var i = 0; i < links[0].text.length; i++) {
      var code = links[0].text.charCodeAt(i);
      expect(code < 0xD800 || code > 0xDFFF).toBe(true);
    }
  });
});

// ---------------------------------------------------------------------------
// _buildEmailData — surrogate-pair-safe body truncation
// ---------------------------------------------------------------------------

describe('_buildEmailData() surrogate-pair safety', function () {
  function makeMsgMock(plainBody, htmlBody) {
    return {
      getSubject:     function () { return 'Test'; },
      getFrom:        function () { return 'sender@example.com'; },
      getDate:        function () { return new Date('2024-01-15'); },
      getPlainBody:   function () { return plainBody; },
      getBody:        function () { return htmlBody || plainBody; },
      getRawContent:  function () { return ''; },
      getHeader:      function () { return ''; },
      getAttachments: function () { return []; }
    };
  }

  test('body truncation does not split a surrogate pair', function () {
    var ctx = createMainContext();
    var maxLen = ctx.CONFIG.BODY_MAX_LENGTH;
    // Place an emoji so its high surrogate is at maxLen-1
    var filler = 'x'.repeat(maxLen - 1);
    var emoji  = '\uD83D\uDE00';
    var plainBody = filler + emoji + 'after';

    var data = ctx._buildEmailData(makeMsgMock(plainBody), true);

    // Must back off to maxLen-1, not orphan the high surrogate
    expect(data.body.length).toBe(maxLen - 1);
    for (var i = 0; i < data.body.length; i++) {
      var code = data.body.charCodeAt(i);
      expect(code < 0xD800 || code > 0xDFFF).toBe(true);
    }
  });

  test('bodyForUrgency truncation does not split a surrogate pair', function () {
    var ctx = createMainContext();
    var maxLen = ctx.CONFIG.BODY_MAX_LENGTH;
    var filler = 'x'.repeat(maxLen - 1);
    var emoji  = '\uD83D\uDE00';
    // htmlBody with no <img> tags so _plainBodyWithoutAltText passes it through
    var htmlBody = '<p>' + filler + emoji + 'after</p>';

    var data = ctx._buildEmailData(makeMsgMock('short', htmlBody), true);

    expect(data.bodyForUrgency.length).toBeLessThanOrEqual(maxLen);
    for (var i = 0; i < data.bodyForUrgency.length; i++) {
      var code = data.bodyForUrgency.charCodeAt(i);
      expect(code < 0xD800 || code > 0xDFFF).toBe(true);
    }
  });

  test('body is not truncated when truncate is false', function () {
    var ctx = createMainContext();
    var maxLen = ctx.CONFIG.BODY_MAX_LENGTH;
    var filler = 'x'.repeat(maxLen - 1);
    var emoji  = '\uD83D\uDE00';
    var plainBody = filler + emoji + 'after';

    var data = ctx._buildEmailData(makeMsgMock(plainBody), false);

    expect(data.body.length).toBe(plainBody.length);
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
      getRawContent: function () { return ''; },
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
    // Should have sections (Risk Assessment, Threat Indicators — legal notice
    // is inside the collapsible indicators section, not a separate section)
    expect(result._sections.length).toBe(2);
  });
});

// ---------------------------------------------------------------------------
// onAnalyzeFullEmail
// ---------------------------------------------------------------------------

describe('onAnalyzeFullEmail()', function () {
  test('calls getMessageById, analyzes the email, and returns a built card', function () {
    var msgMock = {
      getSubject:    function () { return 'Re-analysis'; },
      getFrom:       function () { return 'sender@example.com'; },
      getDate:       function () { return new Date('2024-06-01'); },
      getPlainBody:  function () { return 'Full email body for analysis.'; },
      getBody:       function () { return '<html><body>Full</body></html>'; },
      getRawContent: function () { return ''; },
      getHeader:     function () { return ''; },
      getAttachments: function () { return []; }
    };

    var messageIdUsed = null;
    var ctx = createMainContext({
      GmailApp: {
        setCurrentMessageAccessToken: function () {},
        getMessageById: function (id) { messageIdUsed = id; return msgMock; }
      }
    });

    var event = { gmail: { messageId: 'msg-456', accessToken: 'tok-xyz' } };
    var result = ctx.onAnalyzeFullEmail(event);

    expect(messageIdUsed).toBe('msg-456');
    // onAnalyzeFullEmail wraps the card in an ActionResponseBuilder with updateCard navigation.
    expect(result._type).toBe('ActionResponseBuilder');
    expect(result._navigation._card._type).toBe('CardBuilder');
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

// ---------------------------------------------------------------------------
// recordScanStatistics
// ---------------------------------------------------------------------------

describe('recordScanStatistics()', function () {
  test('creates statistics with count 1 on the first scan', function () {
    var ctx = createMainContext({
      CalendarApp: makeCalendarApp('America/New_York'),
      Utilities:   makeUtilities('2026-03-07', '2026-03-07T14:23:45-0500')
    });

    var stats = ctx.recordScanStatistics();

    expect(stats.todayScanCount).toBe(1);
    expect(stats.totalScanCount).toBe(1);
    expect(stats.lastScanTime).toBe('2026-03-07T14:23:45-05:00');
  });

  test('increments both counts on a second scan on the same day', function () {
    var ctx = createMainContext({
      CalendarApp: makeCalendarApp('America/New_York'),
      Utilities:   makeUtilities('2026-03-07', '2026-03-07T14:23:45-0500')
    });

    ctx.recordScanStatistics();
    var stats = ctx.recordScanStatistics();

    expect(stats.todayScanCount).toBe(2);
    expect(stats.totalScanCount).toBe(2);
  });

  test('resets todayScanCount to 1 when the date has changed', function () {
    // Simulate two scans on different days by returning different date strings
    // on each formatDate call for the yyyy-MM-dd pattern.
    var dateQueue = ['2026-03-06', '2026-03-07'];
    var isoQueue  = ['2026-03-06T22:00:00-0500', '2026-03-07T09:00:00-0500'];
    var dateIdx = 0;
    var isoIdx  = 0;

    var ctx = createMainContext({
      CalendarApp: makeCalendarApp('America/New_York'),
      Utilities: {
        formatDate: function (date, tz, pattern) {
          return pattern === 'yyyy-MM-dd' ? dateQueue[dateIdx++] : isoQueue[isoIdx++];
        }
      }
    });

    ctx.recordScanStatistics(); // day 1
    var stats = ctx.recordScanStatistics(); // day 2

    expect(stats.todayScanCount).toBe(1);
    expect(stats.totalScanCount).toBe(2);
  });

  test('persists statistics to UserProperties under the key "statistics"', function () {
    var ctx = createMainContext({
      CalendarApp: makeCalendarApp('America/New_York'),
      Utilities:   makeUtilities('2026-03-07', '2026-03-07T14:23:45-0500')
    });

    ctx.recordScanStatistics();

    var raw    = ctx.PropertiesService.getUserProperties().getProperty('statistics');
    var stored = JSON.parse(raw);

    expect(stored.todayScanCount).toBe(1);
    expect(stored.totalScanCount).toBe(1);
    expect(stored.lastScanTime).toBe('2026-03-07T14:23:45-05:00');
  });

  test('lastScanTime is an ISO 8601 string with a colon in the timezone offset', function () {
    var ctx = createMainContext({
      CalendarApp: makeCalendarApp('America/New_York'),
      Utilities:   makeUtilities('2026-03-07', '2026-03-07T14:23:45-0500')
    });

    var stats = ctx.recordScanStatistics();

    expect(stats.lastScanTime).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}$/);
  });

  test('reads existing statistics from UserProperties before updating', function () {
    var ctx = createMainContext({
      CalendarApp: makeCalendarApp('America/New_York'),
      Utilities:   makeUtilities('2026-03-07', '2026-03-07T14:23:45-0500')
    });

    // Pre-seed UserProperties with 5 prior total scans and 3 today.
    var existing = {
      lastScanTime:   '2026-03-07T10:00:00-05:00',
      todayScanCount: 3,
      totalScanCount: 5
    };
    ctx.PropertiesService.getUserProperties()
      .setProperty('statistics', JSON.stringify(existing));

    var stats = ctx.recordScanStatistics();

    expect(stats.todayScanCount).toBe(4);
    expect(stats.totalScanCount).toBe(6);
  });
});
