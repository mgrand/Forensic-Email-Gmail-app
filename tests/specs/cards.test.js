'use strict';

/**
 * cards.test.js
 *
 * Tests for Cards.gs card builders: buildResultCard, buildHomepageCard,
 * buildSettingsCard, and their widget structure.
 *
 * Also covers trust management action handlers for Anchor Text Mismatch
 * (onTrustSwitchChanged) and Embedded Public Suffix
 * (onEmbeddedSuffixTrustSwitchChanged).  Both depend on Analyzer.gs helpers
 * (_aggregateRisk, _buildSummary), so those tests use createMainContext.
 */

const { createCardsContext } = require('../setup/cards-context');
const { createMainContext }  = require('../setup/main-context');

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function findSection(card, headerText) {
  return (card._sections || []).find(function (s) {
    // Legacy: section has a native setHeader() header string.
    if (s._header === headerText ||
        (s._header && s._header.indexOf(headerText) === 0)) {
      return true;
    }
    // Current: title is a bold TextParagraph prepended as the first widget.
    var firstWidget = (s._widgets || [])[0];
    return firstWidget &&
           firstWidget._type === 'TextParagraph' &&
           firstWidget._text &&
           firstWidget._text.indexOf(headerText) !== -1;
  });
}

function widgetsOfType(section, type) {
  return (section._widgets || []).filter(function (w) {
    return w._type === type;
  });
}

// ---------------------------------------------------------------------------
// buildResultCard
// ---------------------------------------------------------------------------

describe('buildResultCard()', function () {
  test('renders risk rating and summary for LOW risk with no indicators', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'LOW',
      summary:    'No issues detected.',
      indicators: []
    });

    // Card header
    expect(card._header).toBeDefined();
    expect(card._header._title).toBe('Forensic Email');

    // Risk Assessment section
    var riskSection = findSection(card, 'Risk Assessment');
    expect(riskSection).toBeDefined();
    var texts = widgetsOfType(riskSection, 'TextParagraph');
    expect(texts.length).toBeGreaterThanOrEqual(3);
    expect(texts[1]._text).toContain('LOW');
    expect(texts[1]._text).toContain('#2E7D32');   // green — clean bill of health
    expect(texts[1]._text).toContain('<b>');        // bold
    expect(texts[2]._text).toContain('No issues detected.');

    // Threat Indicators section — should say no indicators
    var indSection = findSection(card, 'Threat Indicators');
    expect(indSection).toBeDefined();
    var indTexts = widgetsOfType(indSection, 'TextParagraph');
    expect(indTexts.some(function (t) {
      return t._text.indexOf('No threat indicators') !== -1;
    })).toBe(true);
  });

  test('LOW risk with indicators present uses dark goldenrod, not green', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'LOW',
      summary:    'Minor concerns detected.',
      indicators: [
        { module: 'Email Routing', severity: 'low', category: 'Reply-To Mismatch', description: 'Reply-To differs from sender.' }
      ]
    });

    var riskSection = findSection(card, 'Risk Assessment');
    var texts = widgetsOfType(riskSection, 'TextParagraph');
    expect(texts[1]._text).toContain('LOW');
    expect(texts[1]._text).toContain('#B8860B');   // dark goldenrod — minor concern
    expect(texts[1]._text).not.toContain('#2E7D32'); // not green
  });

  test('renders indicator widgets for MEDIUM risk', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'MEDIUM',
      summary:    '1 issue found.',
      indicators: [
        {
          module:      'Authentication',
          severity:    'medium',
          category:    'SPF Warning',
          description: 'spf=softfail'
        }
      ]
    });

    var indSection = findSection(card, 'Threat Indicators');
    expect(indSection).toBeDefined();

    // Should have at least one DecoratedText with the indicator
    var decorated = widgetsOfType(indSection, 'DecoratedText');
    expect(decorated.length).toBeGreaterThanOrEqual(1);
    expect(decorated[0]._topLabel).toContain('Authentication');
    expect(decorated[0]._text).toContain('spf=softfail');
  });

  test('shows "View Elements" button for HTML Manipulation Hidden Text indicator', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'MEDIUM',
      summary:    '1 issue found.',
      indicators: [
        {
          module:   'HTML Manipulation',
          severity: 'medium',
          category: 'Hidden Text',
          description: '1 hidden element(s) found'
        }
      ]
    });

    var indSection = findSection(card, 'Threat Indicators');
    var buttonSets = widgetsOfType(indSection, 'ButtonSet');
    expect(buttonSets.length).toBeGreaterThanOrEqual(1);

    var button = buttonSets[0]._buttons[0];
    expect(button._text).toBe('View Elements');
    expect(button._onClickAction._functionName).toBe('showHiddenElements');
    expect(button._onClickAction._parameters.type).toBe('suspicious');
  });

  test('shows "View IMG Elements" button for Tracking Pixels indicator', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'LOW',
      summary:    '1 issue found.',
      indicators: [{
        module:      'HTML Manipulation',
        severity:    'low',
        category:    'Tracking Pixels',
        description: '1 1×1 pixel image found.'
      }]
    });

    var indSection = findSection(card, 'Threat Indicators');
    var buttonSets = widgetsOfType(indSection, 'ButtonSet');
    expect(buttonSets.length).toBeGreaterThanOrEqual(1);

    var button = buttonSets[0]._buttons[0];
    expect(button._text).toBe('View IMG Elements');
    expect(button._onClickAction._functionName).toBe('showTrackingPixels');
  });

  test('displays indicators sorted by severity (critical → high → medium → low → info → allowlisted)', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'CRITICAL',
      summary:    'Multiple issues found.',
      indicators: [
        { module: 'Link Analysis',     severity: 'medium',      category: 'URL Shorteners',           description: '1 shortened URL(s)' },
        { module: 'Authentication',    severity: 'critical',    category: 'Complete Auth Failure',     description: 'SPF, DKIM, and DMARC all fail' },
        { module: 'HTML Manipulation', severity: 'low',         category: 'Tracking Pixels',           description: '1 tracking pixel(s)' },
        { module: 'Urgency Language',  severity: 'high',        category: 'Threats',                   description: 'legal action' },
        { module: 'Email Routing',     severity: 'info',        category: 'Return-Path Mismatch',      description: 'bounce address differs from From' },
        { module: 'Email Routing',     severity: 'allowlisted', category: 'Reply-To Mismatch (trusted)', description: 'user-reviewed domain pair' }
      ]
    });

    var indSection = findSection(card, 'Threat Indicators');
    expect(indSection).toBeDefined();

    var decorated = widgetsOfType(indSection, 'DecoratedText');
    expect(decorated.length).toBe(6);

    // Verify sorted order: critical, high, medium, low, info, allowlisted
    expect(decorated[0]._topLabel).toContain('Authentication');
    expect(decorated[0]._text).toContain('CRITICAL');
    expect(decorated[1]._topLabel).toContain('Urgency');
    expect(decorated[1]._text).toContain('HIGH');
    expect(decorated[2]._topLabel).toContain('Link Analysis');
    expect(decorated[2]._text).toContain('MEDIUM');
    expect(decorated[3]._topLabel).toContain('HTML Manipulation');
    expect(decorated[3]._text).toContain('LOW');
    expect(decorated[4]._topLabel).toContain('Email Routing');
    expect(decorated[4]._text).toContain('INFO');
    expect(decorated[5]._topLabel).toContain('Email Routing');
    expect(decorated[5]._text).toContain('ALLOWLISTED');
  });

  test('shows "View Links" button for Link Analysis indicator', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'MEDIUM',
      summary:    '1 issue found.',
      indicators: [
        {
          module:   'Link Analysis',
          severity: 'high',
          category: 'IP Address Links',
          description: '1 link(s) point directly to an IP address'
        }
      ]
    });

    var indSection = findSection(card, 'Threat Indicators');
    var buttonSets = widgetsOfType(indSection, 'ButtonSet');
    expect(buttonSets.length).toBeGreaterThanOrEqual(1);

    var button = buttonSets[0]._buttons[0];
    expect(button._text).toBe('View Links');
    expect(button._onClickAction._functionName).toBe('showFlaggedLinks');
    expect(button._onClickAction._parameters.category).toBe('IP Address Links');
  });

  test('"Invisible Unicode in URL" indicator shows "View Links" button with correct category', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'HIGH',
      summary:    '1 issue found.',
      indicators: [
        {
          module:      'Link Analysis',
          severity:    'high',
          category:    'Invisible Unicode in URL',
          description: '1 link contains invisible Unicode characters'
        }
      ]
    });

    var indSection = findSection(card, 'Threat Indicators');
    var buttonSets = widgetsOfType(indSection, 'ButtonSet');
    expect(buttonSets).toHaveLength(1);
    expect(buttonSets[0]._buttons[0]._text).toBe('View Links');
    expect(buttonSets[0]._buttons[0]._onClickAction._functionName).toBe('showFlaggedLinks');
    expect(buttonSets[0]._buttons[0]._onClickAction._parameters.category).toBe('Invisible Unicode in URL');
  });
});

// ---------------------------------------------------------------------------
// buildHomepageCard
// ---------------------------------------------------------------------------

describe('buildHomepageCard()', function () {
  test('renders card header and instruction text', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildHomepageCard();

    expect(card._header).toBeDefined();
    expect(card._header._title).toBe('Forensic Email');
    expect(card._header._subtitle).toBe('Rule-based email security');

    expect(card._sections).toBeDefined();
    expect(card._sections.length).toBe(3);

    var texts = widgetsOfType(card._sections[0], 'TextParagraph');
    expect(texts.length).toBe(2);
    expect(texts[0]._text).toContain('Open an email');
    expect(texts[1]._text).toContain('Settings');
  });

  test('Statistics section shows "No emails scanned yet" when no data exists', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildHomepageCard();

    var statsSection = findSection(card, 'Statistics');
    expect(statsSection).toBeDefined();

    var texts = widgetsOfType(statsSection, 'TextParagraph');
    expect(texts[1]._text).toContain('No emails scanned yet');
  });

  test('Statistics section shows total scan count', function () {
    var ctx = createCardsContext();
    ctx.PropertiesService.getUserProperties().setProperty('statistics', JSON.stringify({
      lastScanTime:   '2025-06-01T10:00:00-05:00',
      todayScanCount: 3,
      totalScanCount: 42
    }));
    var card = ctx.buildHomepageCard();

    var statsSection = findSection(card, 'Statistics');
    var decorated    = widgetsOfType(statsSection, 'DecoratedText');
    var totalWidget  = decorated.find(function (w) { return w._topLabel === 'Total emails scanned'; });

    expect(totalWidget).toBeDefined();
    expect(totalWidget._text).toBe('42');
  });

  test('Statistics section shows today\'s count when the last scan was today', function () {
    // Override Utilities so formatDate returns '2026-03-07' for yyyy-MM-dd,
    // and lastScanTime also starts with '2026-03-07'.
    var ctx = createCardsContext({
      Utilities: {
        formatDate: function (date, tz, pattern) {
          return pattern === 'yyyy-MM-dd' ? '2026-03-07' : '2026-03-07T14:00:00-0500';
        }
      }
    });
    ctx.PropertiesService.getUserProperties().setProperty('statistics', JSON.stringify({
      lastScanTime:   '2026-03-07T09:00:00-05:00',
      todayScanCount: 5,
      totalScanCount: 20
    }));
    var card = ctx.buildHomepageCard();

    var statsSection = findSection(card, 'Statistics');
    var decorated    = widgetsOfType(statsSection, 'DecoratedText');
    var todayWidget  = decorated.find(function (w) { return w._topLabel === 'Scanned today'; });

    expect(todayWidget).toBeDefined();
    expect(todayWidget._text).toBe('5');
  });

  test('Statistics section omits today\'s count when the last scan was on a prior day', function () {
    // Utilities returns today as '2026-03-07'; lastScanTime is from yesterday.
    var ctx = createCardsContext({
      Utilities: {
        formatDate: function (date, tz, pattern) {
          return pattern === 'yyyy-MM-dd' ? '2026-03-07' : '2026-03-07T14:00:00-0500';
        }
      }
    });
    ctx.PropertiesService.getUserProperties().setProperty('statistics', JSON.stringify({
      lastScanTime:   '2026-03-06T22:00:00-05:00',
      todayScanCount: 3,
      totalScanCount: 15
    }));
    var card = ctx.buildHomepageCard();

    var statsSection = findSection(card, 'Statistics');
    var decorated    = widgetsOfType(statsSection, 'DecoratedText');
    var todayWidget  = decorated.find(function (w) { return w._topLabel === 'Scanned today'; });

    expect(todayWidget).toBeUndefined();
  });

  test('Statistics section header includes the formatted time of the last scan', function () {
    var ctx = createCardsContext({
      Utilities: {
        formatDate: function (date, tz, pattern) {
          if (pattern === 'yyyy-MM-dd') return '2026-03-07';
          if (pattern === 'h:mm a')     return '2:23 PM';
          if (pattern === 'MMM d, h:mm a') return 'Mar 7, 2:23 PM';
          return '2026-03-07T14:23:45-0500';
        }
      }
    });
    ctx.PropertiesService.getUserProperties().setProperty('statistics', JSON.stringify({
      lastScanTime:   '2026-03-07T14:23:45-05:00',
      todayScanCount: 1,
      totalScanCount: 10
    }));
    var card = ctx.buildHomepageCard();

    var statsSection = findSection(card, 'Statistics');
    expect(statsSection._widgets[0]._text).toBe('<b>Statistics as of 2:23 PM</b>');
  });

  test('Statistics section header uses "MMM d, h:mm a" format for a prior-day scan', function () {
    // Uses the default Utilities mock from cards-context (formatDate returns
    // '2026-01-01' for 'yyyy-MM-dd' and 'Jan 1, 12:00 AM' for 'MMM d, h:mm a').
    // Setting lastScanTime to a prior day makes isToday === false, which
    // triggers the 'MMM d, h:mm a' format branch.
    var ctx = createCardsContext();
    ctx.PropertiesService.getUserProperties().setProperty('statistics', JSON.stringify({
      lastScanTime:   '2025-12-31T22:00:00-05:00',
      todayScanCount: 0,
      totalScanCount: 7
    }));
    var card = ctx.buildHomepageCard();

    var statsSection = findSection(card, 'Statistics');
    expect(statsSection._widgets[0]._text).toBe('<b>Statistics as of Jan 1, 12:00 AM</b>');
  });

  test('Statistics section always has a Refresh Statistics button', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildHomepageCard();

    var statsSection = findSection(card, 'Statistics');
    var buttonSets   = widgetsOfType(statsSection, 'ButtonSet');
    expect(buttonSets.length).toBeGreaterThanOrEqual(1);

    var button = buttonSets[0]._buttons[0];
    expect(button._text).toBe('Refresh Statistics');
    expect(button._onClickAction._functionName).toBe('refreshHomepage');
  });

  test('version section has a feedback button with correct mailto URL', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildHomepageCard();

    // Version section is the last section on the card.
    var versionSection = card._sections[card._sections.length - 1];

    var buttonSets = widgetsOfType(versionSection, 'ButtonSet');
    expect(buttonSets.length).toBe(1);

    var button = buttonSets[0]._buttons[0];
    expect(button._text).toBe('Send Comments or Feedback');

    var url = button._openLink._url;
    expect(url).toContain('mailto:');
    expect(url).toContain(encodeURIComponent('Feedback on Version'));
    expect(url).toContain(encodeURIComponent('build ' + ctx.BUILD_NUMBER));
  });
});

// ---------------------------------------------------------------------------
// refreshHomepage
// ---------------------------------------------------------------------------

describe('refreshHomepage()', function () {
  test('returns an action response that replaces the current card with a fresh homepage', function () {
    var ctx      = createCardsContext();
    var response = ctx.refreshHomepage({});

    expect(response._type).toBe('ActionResponseBuilder');
    expect(response._navigation).toBeDefined();
    // updateCard stores its argument under _card (same setter as pushCard)
    expect(response._navigation._card).toBeDefined();
    expect(response._navigation._card._header._title).toBe('Forensic Email');
  });
});

// ---------------------------------------------------------------------------
// buildResultCard — Anchor Text Mismatch trust buttons
// ---------------------------------------------------------------------------

describe('buildResultCard() — Anchor Text Mismatch trust buttons', function () {
  var MISMATCH_IND = {
    module:              'Link Analysis',
    severity:            'high',
    category:            'Anchor Text Mismatch',
    description:         '1 link(s) display a domain name that differs from where the link actually goes.\n\u2022 google.com \u21D2 evil.com',
    trustDomain:         'evil.com',
    allAnchorMismatches: [{ textDomain: 'google.com', urlDomain: 'evil.com' }]
  };
  var TRUSTED_IND = {
    module:              'Link Analysis',
    severity:            'allowlisted',
    category:            'Anchor Text Mismatch (trusted)',
    description:         '1 link(s) display a domain name that differs from where the link actually goes. These mismatches have been marked as trusted by you.\n\u2022 google.com \u21D2 evil.com',
    trustDomain:         'evil.com',
    allAnchorMismatches: [{ textDomain: 'google.com', urlDomain: 'evil.com' }]
  };

  test('HIGH Anchor Text Mismatch indicator shows trust switch (off) and "View Links" button', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({ riskRating: 'HIGH', summary: '1 issue.', indicators: [MISMATCH_IND] });

    var indSection = findSection(card, 'Threat Indicators');

    // Should have a DecoratedText with a switch control
    var decorated = widgetsOfType(indSection, 'DecoratedText');
    var trustWidget = decorated.find(function (w) { return w._text && w._text.indexOf('Trust links actually going to') !== -1; });
    expect(trustWidget).toBeDefined();
    expect(trustWidget._text).toContain('evil.com');
    expect(trustWidget._switchControl).toBeDefined();
    expect(trustWidget._switchControl._selected).toBe(false);
    expect(trustWidget._switchControl._onChangeAction._functionName).toBe('onTrustSwitchChanged');
    expect(trustWidget._switchControl._onChangeAction._parameters.domain).toBe('evil.com');

    // Should have a separate View Links button
    var buttonSets = widgetsOfType(indSection, 'ButtonSet');
    var viewLinksSet = buttonSets.find(function (bs) {
      return bs._buttons && bs._buttons.some(function (b) { return b._text === 'View Links'; });
    });
    expect(viewLinksSet).toBeDefined();
  });

  test('ALLOWLISTED Anchor Text Mismatch (trusted) indicator shows trust switch (on) and "View Links" button', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({ riskRating: 'LOW', summary: 'All allowlisted.', indicators: [TRUSTED_IND] });

    var indSection = findSection(card, 'Threat Indicators');

    // Switch should be selected (trusted)
    var decorated = widgetsOfType(indSection, 'DecoratedText');
    var trustWidget = decorated.find(function (w) { return w._text && w._text.indexOf('Trust links actually going to') !== -1; });
    expect(trustWidget).toBeDefined();
    expect(trustWidget._switchControl._selected).toBe(true);
    expect(trustWidget._switchControl._onChangeAction._parameters.domain).toBe('evil.com');

    // Should have a View Links button
    var buttonSets = widgetsOfType(indSection, 'ButtonSet');
    var viewLinksSet = buttonSets.find(function (bs) {
      return bs._buttons && bs._buttons.some(function (b) { return b._text === 'View Links'; });
    });
    expect(viewLinksSet).toBeDefined();
  });

  test('other Link Analysis indicators show only "View Links" with no trust button', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'HIGH', summary: '1 issue.',
      indicators: [{
        module: 'Link Analysis', severity: 'high',
        category: 'IP Address Links',
        description: '1 link(s) point directly to an IP address rather than a domain.'
      }]
    });

    var indSection = findSection(card, 'Threat Indicators');
    var buttonSets = widgetsOfType(indSection, 'ButtonSet');
    expect(buttonSets[0]._buttons).toHaveLength(1);
    expect(buttonSets[0]._buttons[0]._text).toBe('View Links');
  });

  test('Anchor Text Mismatch HIGH indicator without trustDomain shows only "View Links"', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'HIGH', summary: '1 issue.',
      indicators: [{
        module: 'Link Analysis', severity: 'high',
        category: 'Anchor Text Mismatch',
        description: '1 link(s) display a domain name that differs.'
        // trustDomain intentionally omitted
      }]
    });

    var indSection = findSection(card, 'Threat Indicators');
    var buttonSets = widgetsOfType(indSection, 'ButtonSet');
    expect(buttonSets[0]._buttons).toHaveLength(1);
    expect(buttonSets[0]._buttons[0]._text).toBe('View Links');
  });
});

// ---------------------------------------------------------------------------
// onTrustSwitchChanged
// ---------------------------------------------------------------------------

describe('onTrustSwitchChanged()', function () {
  var ALL_PAIRS = [
    { textDomain: 'google.com', urlDomain: 'evil.com', display: 'google.com', actual: 'https://evil.com/page' }
  ];

  function makeHighResult() {
    return {
      riskRating: 'HIGH', summary: '1 threat found.', wasTruncated: false,
      indicators: [{
        module: 'Link Analysis', severity: 'high',
        category: 'Anchor Text Mismatch',
        description: '1 link(s) display a domain name that differs.',
        trustDomain: 'evil.com',
        allAnchorMismatches: ALL_PAIRS
      }]
    };
  }

  function makeTrustedResult() {
    return {
      riskRating: 'LOW', summary: 'All allowlisted.', wasTruncated: false,
      indicators: [{
        module: 'Link Analysis', severity: 'allowlisted',
        category: 'Anchor Text Mismatch (trusted)',
        description: '1 link(s) display a domain name that differs. These mismatches have been marked as trusted by you.',
        trustDomain: 'evil.com',
        allAnchorMismatches: ALL_PAIRS
      }]
    };
  }

  function makeCtx() {
    return createMainContext({
      Utilities: {
        formatDate: function (date, tz, pattern) {
          if (tz === 'UTC' && pattern === "yyyy-MM-dd'T'HH:mm:ss") return '2026-03-08T12:00:00';
          if (pattern === 'yyyy-MM-dd')    return '2026-03-08';
          if (pattern === 'h:mm a')        return '12:00 PM';
          if (pattern === 'MMM d, h:mm a') return 'Mar 8, 12:00 PM';
          return '2026-03-08T12:00:00-0000';
        }
      }
    });
  }

  // Helper: call the handler with the switch toggled ON (trusting the domain)
  function callTrustOn(ctx, domain) {
    var formInput = {};
    formInput['trust_' + domain] = 'true';
    return ctx.onTrustSwitchChanged({
      commonEventObject: { parameters: { domain: domain } },
      formInput: formInput
    });
  }

  // Helper: call the handler with the switch toggled OFF (revoking trust)
  function callTrustOff(ctx, domain) {
    return ctx.onTrustSwitchChanged({
      commonEventObject: { parameters: { domain: domain } },
      formInput: {}
    });
  }

  // ── Toggling ON (trust) ─────────────────────────────────────────────────

  test('toggle ON stores trustedMismatch.<domain> with a UTC timestamp ending in Z', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    callTrustOn(ctx, 'evil.com');

    var stored = ctx.PropertiesService.getUserProperties().getProperty('trustedMismatch.evil.com');
    expect(stored).toBe('2026-03-08T12:00:00Z');
  });

  test('toggle ON stored timestamp format is YYYY-MM-DDTHH:mm:ssZ', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    callTrustOn(ctx, 'evil.com');

    var stored = ctx.PropertiesService.getUserProperties().getProperty('trustedMismatch.evil.com');
    expect(stored).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
  });

  test('toggle ON rebuilds stored result with an ALLOWLISTED indicator', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    callTrustOn(ctx, 'evil.com');

    var raw     = ctx.PropertiesService.getUserProperties().getProperty('fe_last_result');
    var updated = JSON.parse(raw);

    var highInds  = updated.indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    var allowInds = updated.indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch (trusted)'; });

    expect(highInds).toHaveLength(0);
    expect(allowInds).toHaveLength(1);
    expect(allowInds[0].severity).toBe('allowlisted');
  });

  test('toggle ON returns an ActionResponse with updateCard navigation', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    var response = callTrustOn(ctx, 'evil.com');

    expect(response._type).toBe('ActionResponseBuilder');
    expect(response._navigation._card).toBeDefined();
    expect(response._navigation._card._header._title).toBe('Forensic Email');
  });

  test('toggle ON does not store any property when domain is empty', function () {
    var ctx = makeCtx();
    ctx.onTrustSwitchChanged({ commonEventObject: { parameters: { domain: '' } }, formInput: { 'trust_': 'true' } });

    var props     = ctx.PropertiesService.getUserProperties().getProperties();
    var trustKeys = Object.keys(props).filter(function (k) { return k.indexOf('trustedMismatch.') === 0; });
    expect(trustKeys).toHaveLength(0);
  });

  // ── Toggling OFF (revoke) ───────────────────────────────────────────────

  test('toggle OFF removes the trustedMismatch property for the domain', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedMismatch.evil.com', '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeTrustedResult()));
    callTrustOff(ctx, 'evil.com');

    var stored = ctx.PropertiesService.getUserProperties().getProperty('trustedMismatch.evil.com');
    expect(stored).toBeNull();
  });

  test('toggle OFF rebuilds stored result with a HIGH Anchor Text Mismatch indicator', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedMismatch.evil.com', '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeTrustedResult()));
    callTrustOff(ctx, 'evil.com');

    var raw     = ctx.PropertiesService.getUserProperties().getProperty('fe_last_result');
    var updated = JSON.parse(raw);

    var highInds  = updated.indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch'; });
    var allowInds = updated.indicators.filter(function (i) { return i.category === 'Anchor Text Mismatch (trusted)'; });

    expect(highInds).toHaveLength(1);
    expect(highInds[0].severity).toBe('high');
    expect(allowInds).toHaveLength(0);
  });

  test('toggle OFF recalculated riskRating reflects the restored HIGH indicator', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedMismatch.evil.com', '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeTrustedResult()));
    callTrustOff(ctx, 'evil.com');

    var raw     = ctx.PropertiesService.getUserProperties().getProperty('fe_last_result');
    var updated = JSON.parse(raw);

    expect(updated.riskRating).toBe('HIGH');
  });

  test('toggle OFF returns an ActionResponse with updateCard navigation containing the rebuilt card', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedMismatch.evil.com', '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeTrustedResult()));
    var response = callTrustOff(ctx, 'evil.com');

    expect(response._type).toBe('ActionResponseBuilder');
    expect(response._navigation._card).toBeDefined();
    expect(response._navigation._card._header._title).toBe('Forensic Email');
  });

  test('returns an updateCard response when no stored result exists', function () {
    var ctx      = createMainContext();  // no PROP_LAST_RESULT stored
    var response = callTrustOff(ctx, 'evil.com');

    expect(response._type).toBe('ActionResponseBuilder');
    expect(response._navigation._card).toBeDefined();
  });
});


// ---------------------------------------------------------------------------
// buildResultCard — Embedded Public Suffix trust switch
// ---------------------------------------------------------------------------

describe('buildResultCard() — Embedded Public Suffix trust switch', function () {
  var ALL_SUFFIX_LINKS = [{ url: 'https://amazon.com.evil.net/page', text: '', embeddedDomain: 'amazon.com.evil.net' }];

  var SUFFIX_IND = {
    module:                 'Link Analysis',
    severity:               'high',
    category:               'Embedded Public Suffix',
    description:            '1 link contains a deceptive domain.',
    trustDomain:            'evil.net',
    allEmbeddedSuffixLinks: ALL_SUFFIX_LINKS
  };
  var TRUSTED_SUFFIX_IND = {
    module:                 'Link Analysis',
    severity:               'allowlisted',
    category:               'Embedded Public Suffix (trusted)',
    description:            '1 link contains a deceptive domain. This domain has been marked as trusted by you.',
    trustDomain:            'evil.net',
    allEmbeddedSuffixLinks: ALL_SUFFIX_LINKS
  };

  test('HIGH Embedded Public Suffix indicator shows trust switch (off) and "View Links" button', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({ riskRating: 'HIGH', summary: '1 issue.', indicators: [SUFFIX_IND] });

    var indSection = findSection(card, 'Threat Indicators');

    var decorated   = widgetsOfType(indSection, 'DecoratedText');
    var trustWidget = decorated.find(function (w) { return w._text && w._text.indexOf('Trust links to') !== -1; });
    expect(trustWidget).toBeDefined();
    expect(trustWidget._text).toContain('evil.net');
    expect(trustWidget._switchControl).toBeDefined();
    expect(trustWidget._switchControl._selected).toBe(false);
    expect(trustWidget._switchControl._onChangeAction._functionName).toBe('onEmbeddedSuffixTrustSwitchChanged');
    expect(trustWidget._switchControl._onChangeAction._parameters.domain).toBe('evil.net');

    var buttonSets  = widgetsOfType(indSection, 'ButtonSet');
    var viewLinksSet = buttonSets.find(function (bs) {
      return bs._buttons && bs._buttons.some(function (b) { return b._text === 'View Links'; });
    });
    expect(viewLinksSet).toBeDefined();
  });

  test('ALLOWLISTED Embedded Public Suffix (trusted) indicator shows trust switch (on) and "View Links" button', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({ riskRating: 'LOW', summary: 'All allowlisted.', indicators: [TRUSTED_SUFFIX_IND] });

    var indSection = findSection(card, 'Threat Indicators');

    var decorated   = widgetsOfType(indSection, 'DecoratedText');
    var trustWidget = decorated.find(function (w) { return w._text && w._text.indexOf('Trust links to') !== -1; });
    expect(trustWidget).toBeDefined();
    expect(trustWidget._switchControl._selected).toBe(true);
    expect(trustWidget._switchControl._onChangeAction._parameters.domain).toBe('evil.net');

    var buttonSets   = widgetsOfType(indSection, 'ButtonSet');
    var viewLinksSet = buttonSets.find(function (bs) {
      return bs._buttons && bs._buttons.some(function (b) { return b._text === 'View Links'; });
    });
    expect(viewLinksSet).toBeDefined();
  });

  test('Embedded Public Suffix HIGH indicator without trustDomain shows only "View Links"', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'HIGH', summary: '1 issue.',
      indicators: [{
        module: 'Link Analysis', severity: 'high',
        category: 'Embedded Public Suffix',
        description: '1 link contains a deceptive domain.'
        // trustDomain intentionally omitted
      }]
    });

    var indSection = findSection(card, 'Threat Indicators');
    var buttonSets = widgetsOfType(indSection, 'ButtonSet');
    expect(buttonSets[0]._buttons).toHaveLength(1);
    expect(buttonSets[0]._buttons[0]._text).toBe('View Links');
  });
});

// ---------------------------------------------------------------------------
// onEmbeddedSuffixTrustSwitchChanged
// ---------------------------------------------------------------------------

describe('onEmbeddedSuffixTrustSwitchChanged()', function () {
  var ALL_SUFFIX_LINKS = [{ url: 'https://amazon.com.evil.net/page', text: '', embeddedDomain: 'evil.net' }];

  function makeHighResult() {
    return {
      riskRating: 'HIGH', summary: '1 threat found.', wasTruncated: false,
      indicators: [{
        module: 'Link Analysis', severity: 'high',
        category: 'Embedded Public Suffix',
        description: '1 link contains a deceptive domain.',
        trustDomain: 'evil.net',
        allEmbeddedSuffixLinks: ALL_SUFFIX_LINKS
      }]
    };
  }

  function makeTrustedResult() {
    return {
      riskRating: 'LOW', summary: 'All allowlisted.', wasTruncated: false,
      indicators: [{
        module: 'Link Analysis', severity: 'allowlisted',
        category: 'Embedded Public Suffix (trusted)',
        description: '1 link contains a deceptive domain. This domain has been marked as trusted by you.',
        trustDomain: 'evil.net',
        allEmbeddedSuffixLinks: ALL_SUFFIX_LINKS
      }]
    };
  }

  function makeCtx() {
    return createMainContext({
      Utilities: {
        formatDate: function (date, tz, pattern) {
          if (tz === 'UTC' && pattern === "yyyy-MM-dd'T'HH:mm:ss") return '2026-03-08T12:00:00';
          if (pattern === 'yyyy-MM-dd')    return '2026-03-08';
          if (pattern === 'h:mm a')        return '12:00 PM';
          if (pattern === 'MMM d, h:mm a') return 'Mar 8, 12:00 PM';
          return '2026-03-08T12:00:00-0000';
        }
      }
    });
  }

  function callTrustOn(ctx, domain) {
    var formInput = {};
    formInput['trust_embedded_' + domain] = 'true';
    return ctx.onEmbeddedSuffixTrustSwitchChanged({
      commonEventObject: { parameters: { domain: domain } },
      formInput: formInput
    });
  }

  function callTrustOff(ctx, domain) {
    return ctx.onEmbeddedSuffixTrustSwitchChanged({
      commonEventObject: { parameters: { domain: domain } },
      formInput: {}
    });
  }

  // ── Toggling ON (trust) ─────────────────────────────────────────────────

  test('toggle ON stores trustedEmbeddedSuffix.<domain> with a UTC timestamp ending in Z', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    callTrustOn(ctx, 'evil.net');

    var stored = ctx.PropertiesService.getUserProperties().getProperty('trustedEmbeddedSuffix.evil.net');
    expect(stored).toBe('2026-03-08T12:00:00Z');
  });

  test('toggle ON stored timestamp format is YYYY-MM-DDTHH:mm:ssZ', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    callTrustOn(ctx, 'evil.net');

    var stored = ctx.PropertiesService.getUserProperties().getProperty('trustedEmbeddedSuffix.evil.net');
    expect(stored).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
  });

  test('toggle ON rebuilds stored result with an ALLOWLISTED indicator', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    callTrustOn(ctx, 'evil.net');

    var raw     = ctx.PropertiesService.getUserProperties().getProperty('fe_last_result');
    var updated = JSON.parse(raw);

    var highInds  = updated.indicators.filter(function (i) { return i.category === 'Embedded Public Suffix'; });
    var allowInds = updated.indicators.filter(function (i) { return i.category === 'Embedded Public Suffix (trusted)'; });

    expect(highInds).toHaveLength(0);
    expect(allowInds).toHaveLength(1);
    expect(allowInds[0].severity).toBe('allowlisted');
  });

  test('toggle ON returns an ActionResponse with updateCard navigation', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    var response = callTrustOn(ctx, 'evil.net');

    expect(response._type).toBe('ActionResponseBuilder');
    expect(response._navigation._card).toBeDefined();
    expect(response._navigation._card._header._title).toBe('Forensic Email');
  });

  test('toggle ON does not store any property when domain is empty', function () {
    var ctx = makeCtx();
    ctx.onEmbeddedSuffixTrustSwitchChanged({ commonEventObject: { parameters: { domain: '' } }, formInput: { 'trust_embedded_': 'true' } });

    var props     = ctx.PropertiesService.getUserProperties().getProperties();
    var trustKeys = Object.keys(props).filter(function (k) { return k.indexOf('trustedEmbeddedSuffix.') === 0; });
    expect(trustKeys).toHaveLength(0);
  });

  // ── Toggling OFF (revoke) ───────────────────────────────────────────────

  test('toggle OFF removes the trustedEmbeddedSuffix property for the domain', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedEmbeddedSuffix.evil.net', '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeTrustedResult()));
    callTrustOff(ctx, 'evil.net');

    var stored = ctx.PropertiesService.getUserProperties().getProperty('trustedEmbeddedSuffix.evil.net');
    expect(stored).toBeNull();
  });

  test('toggle OFF rebuilds stored result with a HIGH Embedded Public Suffix indicator', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedEmbeddedSuffix.evil.net', '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeTrustedResult()));
    callTrustOff(ctx, 'evil.net');

    var raw     = ctx.PropertiesService.getUserProperties().getProperty('fe_last_result');
    var updated = JSON.parse(raw);

    var highInds  = updated.indicators.filter(function (i) { return i.category === 'Embedded Public Suffix'; });
    var allowInds = updated.indicators.filter(function (i) { return i.category === 'Embedded Public Suffix (trusted)'; });

    expect(highInds).toHaveLength(1);
    expect(highInds[0].severity).toBe('high');
    expect(allowInds).toHaveLength(0);
  });

  test('toggle OFF recalculated riskRating reflects the restored HIGH indicator', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedEmbeddedSuffix.evil.net', '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeTrustedResult()));
    callTrustOff(ctx, 'evil.net');

    var raw     = ctx.PropertiesService.getUserProperties().getProperty('fe_last_result');
    var updated = JSON.parse(raw);

    expect(updated.riskRating).toBe('HIGH');
  });

  test('toggle OFF returns an ActionResponse with updateCard navigation containing the rebuilt card', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedEmbeddedSuffix.evil.net', '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeTrustedResult()));
    var response = callTrustOff(ctx, 'evil.net');

    expect(response._type).toBe('ActionResponseBuilder');
    expect(response._navigation._card).toBeDefined();
    expect(response._navigation._card._header._title).toBe('Forensic Email');
  });

  test('returns an updateCard response when no stored result exists', function () {
    var ctx      = createMainContext();  // no PROP_LAST_RESULT stored
    var response = callTrustOff(ctx, 'evil.net');

    expect(response._type).toBe('ActionResponseBuilder');
    expect(response._navigation._card).toBeDefined();
  });
});

// ---------------------------------------------------------------------------
// buildResultCard — Image-Heavy Email trust switch
// ---------------------------------------------------------------------------

describe('buildResultCard() — Image-Heavy Email trust switch', function () {
  var IMAGE_HEAVY_IND = {
    module:      'HTML Manipulation',
    severity:    'medium',
    category:    'Image-Heavy Email',
    description: 'This email contains 2 images and only ~0 readable words (including image alt text). Phishing emails often embed text in images to bypass text-based content filters.',
    fromAddress: 'newsletter@image-sender.com'
  };
  var TRUSTED_IND = {
    module:      'HTML Manipulation',
    severity:    'allowlisted',
    category:    'Image-Heavy Email (trusted)',
    description: 'This email contains 2 images and only ~0 readable words (including image alt text). Phishing emails often embed text in images to bypass text-based content filters.',
    fromAddress: 'newsletter@image-sender.com'
  };

  test('MEDIUM Image-Heavy Email indicator shows trust switch in off state', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({ riskRating: 'MEDIUM', summary: '1 issue.', indicators: [IMAGE_HEAVY_IND] });

    var indSection  = findSection(card, 'Threat Indicators');
    var decorated   = widgetsOfType(indSection, 'DecoratedText');
    var trustWidget = decorated.find(function (w) {
      return w._text && w._text.indexOf('Trust image-heavy emails from') !== -1;
    });

    expect(trustWidget).toBeDefined();
    expect(trustWidget._text).toContain('image-sender.com');
    expect(trustWidget._switchControl).toBeDefined();
    expect(trustWidget._switchControl._selected).toBe(false);
    expect(trustWidget._switchControl._onChangeAction._functionName).toBe('onImageHeavyTrustSwitchChanged');
    expect(trustWidget._switchControl._onChangeAction._parameters.fromAddress).toBe('newsletter@image-sender.com');
  });

  test('ALLOWLISTED Image-Heavy Email (trusted) indicator shows trust switch in on state', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({ riskRating: 'LOW', summary: 'All allowlisted.', indicators: [TRUSTED_IND] });

    var indSection  = findSection(card, 'Threat Indicators');
    var decorated   = widgetsOfType(indSection, 'DecoratedText');
    var trustWidget = decorated.find(function (w) {
      return w._text && w._text.indexOf('Trust image-heavy emails from') !== -1;
    });

    expect(trustWidget).toBeDefined();
    expect(trustWidget._switchControl._selected).toBe(true);
    expect(trustWidget._switchControl._onChangeAction._parameters.fromAddress).toBe('newsletter@image-sender.com');
  });

  test('Image-Heavy Email indicator without senderDomain shows no trust switch', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'MEDIUM', summary: '1 issue.',
      indicators: [{
        module:      'HTML Manipulation',
        severity:    'medium',
        category:    'Image-Heavy Email',
        description: 'This email contains 2 images and only ~0 readable words.'
        // fromAddress intentionally omitted
      }]
    });

    var indSection  = findSection(card, 'Threat Indicators');
    var decorated   = widgetsOfType(indSection, 'DecoratedText');
    var trustWidget = decorated.find(function (w) {
      return w._text && w._text.indexOf('Trust image-heavy emails from') !== -1;
    });

    expect(trustWidget).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// onImageHeavyTrustSwitchChanged
// ---------------------------------------------------------------------------

describe('onImageHeavyTrustSwitchChanged()', function () {
  function makeHighResult() {
    return {
      riskRating: 'MEDIUM', summary: '1 threat found.', wasTruncated: false,
      indicators: [{
        module:      'HTML Manipulation',
        severity:    'medium',
        category:    'Image-Heavy Email',
        description: 'This email contains 2 images and only ~0 readable words.',
        fromAddress: 'newsletter@image-sender.com'
      }]
    };
  }

  function makeTrustedResult() {
    return {
      riskRating: 'LOW', summary: 'All allowlisted.', wasTruncated: false,
      indicators: [{
        module:      'HTML Manipulation',
        severity:    'allowlisted',
        category:    'Image-Heavy Email (trusted)',
        description: 'This email contains 2 images and only ~0 readable words.',
        fromAddress: 'newsletter@image-sender.com'
      }]
    };
  }

  function makeCtx() {
    return createMainContext({
      Utilities: {
        formatDate: function (date, tz, pattern) {
          if (tz === 'UTC' && pattern === "yyyy-MM-dd'T'HH:mm:ss") return '2026-03-22T10:00:00';
          return '2026-03-22T10:00:00-0000';
        }
      }
    });
  }

  function callTrustOn(ctx, address) {
    var formInput = {};
    formInput['trust_image_heavy_from_' + address] = 'true';
    return ctx.onImageHeavyTrustSwitchChanged({
      commonEventObject: { parameters: { fromAddress: address } },
      formInput: formInput
    });
  }

  function callTrustOff(ctx, address) {
    return ctx.onImageHeavyTrustSwitchChanged({
      commonEventObject: { parameters: { fromAddress: address } },
      formInput: {}
    });
  }

  // ── Toggling ON (trust) ─────────────────────────────────────────────────

  test('toggle ON stores trustedImageHeavyFrom.<address> with a UTC timestamp ending in Z', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    callTrustOn(ctx, 'newsletter@image-sender.com');

    var stored = ctx.PropertiesService.getUserProperties().getProperty('trustedImageHeavyFrom.newsletter@image-sender.com');
    expect(stored).toBe('2026-03-22T10:00:00Z');
  });

  test('toggle ON stored timestamp matches YYYY-MM-DDTHH:mm:ssZ format', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    callTrustOn(ctx, 'newsletter@image-sender.com');

    var stored = ctx.PropertiesService.getUserProperties().getProperty('trustedImageHeavyFrom.newsletter@image-sender.com');
    expect(stored).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
  });

  test('toggle ON updates stored result to allowlisted/trusted category', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    callTrustOn(ctx, 'newsletter@image-sender.com');

    var updated = JSON.parse(ctx.PropertiesService.getUserProperties().getProperty('fe_last_result'));
    var trusted = updated.indicators.filter(function (i) { return i.category === 'Image-Heavy Email (trusted)'; });
    var untrusted = updated.indicators.filter(function (i) { return i.category === 'Image-Heavy Email'; });

    expect(trusted).toHaveLength(1);
    expect(trusted[0].severity).toBe('allowlisted');
    expect(untrusted).toHaveLength(0);
  });

  test('toggle ON returns an ActionResponse with updateCard navigation', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    var response = callTrustOn(ctx, 'newsletter@image-sender.com');

    expect(response._type).toBe('ActionResponseBuilder');
    expect(response._navigation._card).toBeDefined();
    expect(response._navigation._card._header._title).toBe('Forensic Email');
  });

  test('toggle ON does not store any property when fromAddress is empty', function () {
    var ctx = makeCtx();
    ctx.onImageHeavyTrustSwitchChanged({
      commonEventObject: { parameters: { fromAddress: '' } },
      formInput: { 'trust_image_heavy_from_': 'true' }
    });

    var props     = ctx.PropertiesService.getUserProperties().getProperties();
    var trustKeys = Object.keys(props).filter(function (k) { return k.indexOf('trustedImageHeavyFrom.') === 0; });
    expect(trustKeys).toHaveLength(0);
  });

  // ── Toggling OFF (revoke) ───────────────────────────────────────────────

  test('toggle OFF removes the trustedImageHeavyFrom property for the address', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedImageHeavyFrom.newsletter@image-sender.com', '2026-03-22T10:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeTrustedResult()));
    callTrustOff(ctx, 'newsletter@image-sender.com');

    var stored = ctx.PropertiesService.getUserProperties().getProperty('trustedImageHeavyFrom.newsletter@image-sender.com');
    expect(stored).toBeNull();
  });

  test('toggle OFF updates stored result to medium/untrusted category', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedImageHeavyFrom.newsletter@image-sender.com', '2026-03-22T10:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeTrustedResult()));
    callTrustOff(ctx, 'newsletter@image-sender.com');

    var updated   = JSON.parse(ctx.PropertiesService.getUserProperties().getProperty('fe_last_result'));
    var untrusted = updated.indicators.filter(function (i) { return i.category === 'Image-Heavy Email'; });
    var trusted   = updated.indicators.filter(function (i) { return i.category === 'Image-Heavy Email (trusted)'; });

    expect(untrusted).toHaveLength(1);
    expect(untrusted[0].severity).toBe('medium');
    expect(trusted).toHaveLength(0);
  });

  test('toggle OFF recalculated riskRating reflects the restored MEDIUM indicator', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedImageHeavyFrom.newsletter@image-sender.com', '2026-03-22T10:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeTrustedResult()));
    callTrustOff(ctx, 'newsletter@image-sender.com');

    var updated = JSON.parse(ctx.PropertiesService.getUserProperties().getProperty('fe_last_result'));
    expect(updated.riskRating).toBe('MEDIUM');
  });

  test('toggle OFF returns an ActionResponse with updateCard navigation', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedImageHeavyFrom.newsletter@image-sender.com', '2026-03-22T10:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeTrustedResult()));
    var response = callTrustOff(ctx, 'newsletter@image-sender.com');

    expect(response._type).toBe('ActionResponseBuilder');
    expect(response._navigation._card).toBeDefined();
    expect(response._navigation._card._header._title).toBe('Forensic Email');
  });

  test('returns an updateCard response when no stored result exists', function () {
    var ctx      = createMainContext();
    var response = callTrustOff(ctx, 'newsletter@image-sender.com');

    expect(response._type).toBe('ActionResponseBuilder');
    expect(response._navigation._card).toBeDefined();
  });
});

// ---------------------------------------------------------------------------
// buildSettingsCard
// ---------------------------------------------------------------------------

describe('buildSettingsCard()', function () {
  test('renders 8 toggle switches with correct labels', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildSettingsCard();

    expect(card._header._title).toBe('Settings');

    var section = findSection(card, 'Detection Modules');
    expect(section).toBeDefined();

    var switches = widgetsOfType(section, 'DecoratedText');
    // 8 modules = 8 DecoratedText widgets with switch controls
    expect(switches.length).toBe(8);

    var labels = switches.map(function (s) { return s._text; });
    expect(labels).toContain('Authentication');
    expect(labels).toContain('Email Routing');
    expect(labels).toContain('Typosquatting');
    expect(labels).toContain('Link Analysis');
    expect(labels).toContain('Urgency Language');
    expect(labels).toContain('Credential Harvesting');
    expect(labels).toContain('Attachments');
    expect(labels).toContain('HTML Manipulation');

    // Each should have a switch control
    switches.forEach(function (s) {
      expect(s._switchControl).toBeDefined();
      expect(s._switchControl._value).toBe('true');
    });
  });

  test('shows status message when provided', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildSettingsCard('\u2713 Settings saved.');

    var section = findSection(card, 'Detection Modules');
    var texts = widgetsOfType(section, 'TextParagraph');
    expect(texts.length).toBeGreaterThanOrEqual(2);
    expect(texts.some(function (t) { return t._text.indexOf('Settings saved') !== -1; })).toBe(true);
  });

  test('omits status message when not provided', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildSettingsCard();

    var section = findSection(card, 'Detection Modules');
    var texts = widgetsOfType(section, 'TextParagraph');
    // Only the section title TextParagraph should be present — no status message
    expect(texts.length).toBe(1);
    expect(texts[0]._text).toBe('<b>Detection Modules</b>');
  });

  test('each module switch is wired to onModuleToggleChanged', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildSettingsCard();

    var section  = findSection(card, 'Detection Modules');
    var switches = widgetsOfType(section, 'DecoratedText');

    switches.forEach(function (s) {
      expect(s._switchControl._onChangeAction).toBeDefined();
      expect(s._switchControl._onChangeAction._functionName).toBe('onModuleToggleChanged');
    });
  });

  test('timezone dropdown is wired to onModuleToggleChanged', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildSettingsCard();

    // The timezone section has no section header — locate it by its SelectionInput widget.
    var allWidgets = [].concat.apply([], (card._sections || []).map(function (s) { return s._widgets || []; }));
    var dropdown   = allWidgets.find(function (w) { return w._type === 'SelectionInput'; });
    expect(dropdown).toBeDefined();
    expect(dropdown._onChangeAction).toBeDefined();
    expect(dropdown._onChangeAction._functionName).toBe('onModuleToggleChanged');
  });

  test('no timezone dropdown label exceeds 40 characters', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildSettingsCard();

    var allWidgets = [].concat.apply([], (card._sections || []).map(function (s) { return s._widgets || []; }));
    var dropdown   = allWidgets.find(function (w) { return w._type === 'SelectionInput'; });
    var tooLong    = (dropdown._items || []).filter(function (item) { return item.label.length > 40; });

    expect(tooLong).toEqual([]);
  });

  test('does not render a Save Settings button', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildSettingsCard();

    var section    = findSection(card, 'Detection Modules');
    var buttonSets = widgetsOfType(section, 'ButtonSet');
    var hasSave    = buttonSets.some(function (bs) {
      return (bs._buttons || []).some(function (b) { return b._text === 'Save Settings'; });
    });
    expect(hasSave).toBe(false);
  });
});


// ---------------------------------------------------------------------------
// buildResultCard — Reply-To Mismatch trust switches (domain + address)
// ---------------------------------------------------------------------------

describe('buildResultCard() — Reply-To Mismatch trust switches', function () {
  var REPLY_TO_IND = {
    module:           'Email Routing',
    severity:         'medium',
    category:         'Reply-To Mismatch',
    description:      'From legit.com, reply goes to evil.com.',
    domainPair:       'legit.com evil.com',
    addressPair:      'info@legit.com billing@evil.com',
    isDomainTrusted:  false,
    isAddressTrusted: false
  };

  var REPLY_TO_DOMAIN_TRUSTED_IND = {
    module:           'Email Routing',
    severity:         'allowlisted',
    category:         'Reply-To Mismatch (trusted)',
    description:      'From legit.com, reply goes to evil.com.',
    domainPair:       'legit.com evil.com',
    addressPair:      'info@legit.com billing@evil.com',
    isDomainTrusted:  true,
    isAddressTrusted: true
  };

  var REPLY_TO_ADDR_TRUSTED_IND = {
    module:           'Email Routing',
    severity:         'allowlisted',
    category:         'Reply-To Mismatch (trusted)',
    description:      'From legit.com, reply goes to evil.com.',
    domainPair:       'legit.com evil.com',
    addressPair:      'info@legit.com billing@evil.com',
    isDomainTrusted:  false,
    isAddressTrusted: true
  };

  test('untrusted indicator shows both domain and address trust switches', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({ riskRating: 'MEDIUM', summary: '1 issue.', indicators: [REPLY_TO_IND] });

    var indSection = findSection(card, 'Threat Indicators');
    var decorated  = widgetsOfType(indSection, 'DecoratedText');

    var domainSwitch = decorated.find(function (w) {
      return w._text && w._text.indexOf('Trust email from legit.com with a reply-to of evil.com') !== -1;
    });
    var addrSwitch = decorated.find(function (w) {
      return w._text && w._text.indexOf('Trust email from info@legit.com with a reply-to of billing@evil.com') !== -1;
    });

    expect(domainSwitch).toBeDefined();
    expect(domainSwitch._switchControl).toBeDefined();
    expect(domainSwitch._switchControl._selected).toBe(false);
    expect(domainSwitch._switchControl._onChangeAction._functionName).toBe('onReplyToTrustSwitchChanged');

    expect(addrSwitch).toBeDefined();
    expect(addrSwitch._switchControl).toBeDefined();
    expect(addrSwitch._switchControl._selected).toBe(false);
    expect(addrSwitch._switchControl._onChangeAction._functionName).toBe('onReplyToAddressTrustSwitchChanged');
    expect(addrSwitch._switchControl._onChangeAction._parameters.addressPair).toBe('info@legit.com billing@evil.com');
  });

  test('domain-trusted indicator shows only the domain switch, address switch is hidden', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({ riskRating: 'LOW', summary: 'Trusted.', indicators: [REPLY_TO_DOMAIN_TRUSTED_IND] });

    var indSection = findSection(card, 'Threat Indicators');
    var decorated  = widgetsOfType(indSection, 'DecoratedText');

    var domainSwitch = decorated.find(function (w) {
      return w._text && w._text.indexOf('Trust email from legit.com with a reply-to of evil.com') !== -1;
    });
    var addrSwitch = decorated.find(function (w) {
      return w._text && w._text.indexOf('Trust email from info@legit.com with a reply-to of billing@evil.com') !== -1;
    });

    expect(domainSwitch).toBeDefined();
    expect(domainSwitch._switchControl._selected).toBe(true);
    expect(addrSwitch).toBeUndefined();
  });

  test('address-trusted indicator shows both switches, address switch is selected', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({ riskRating: 'LOW', summary: 'Trusted.', indicators: [REPLY_TO_ADDR_TRUSTED_IND] });

    var indSection = findSection(card, 'Threat Indicators');
    var decorated  = widgetsOfType(indSection, 'DecoratedText');

    var domainSwitch = decorated.find(function (w) {
      return w._text && w._text.indexOf('Trust email from legit.com with a reply-to of evil.com') !== -1;
    });
    var addrSwitch = decorated.find(function (w) {
      return w._text && w._text.indexOf('Trust email from info@legit.com with a reply-to of billing@evil.com') !== -1;
    });

    // Both switches visible (isDomainTrusted is false)
    expect(domainSwitch).toBeDefined();
    expect(domainSwitch._switchControl._selected).toBe(false); // domain not trusted
    expect(addrSwitch).toBeDefined();
    expect(addrSwitch._switchControl._selected).toBe(true);    // address is trusted
  });
});


// ---------------------------------------------------------------------------
// onReplyToTrustSwitchChanged — cascade behavior
// ---------------------------------------------------------------------------

describe('onReplyToTrustSwitchChanged() — cascade', function () {
  var DOMAIN_PAIR = 'legit.com evil.com';
  var ADDR_PAIR   = 'info@legit.com billing@evil.com';

  function makeHighResult() {
    return {
      riskRating: 'MEDIUM', summary: '1 issue.', wasTruncated: false,
      indicators: [{
        module: 'Email Routing', severity: 'medium',
        category: 'Reply-To Mismatch',
        description: 'From legit.com, reply goes to evil.com.',
        domainPair: DOMAIN_PAIR,
        addressPair: ADDR_PAIR,
        isDomainTrusted: false,
        isAddressTrusted: false
      }]
    };
  }

  function makeDomainTrustedResult() {
    return {
      riskRating: 'LOW', summary: 'All trusted.', wasTruncated: false,
      indicators: [{
        module: 'Email Routing', severity: 'allowlisted',
        category: 'Reply-To Mismatch (trusted)',
        description: 'From legit.com, reply goes to evil.com.',
        domainPair: DOMAIN_PAIR,
        addressPair: ADDR_PAIR,
        isDomainTrusted: true,
        isAddressTrusted: true
      }]
    };
  }

  function makeCtx() {
    return createMainContext({
      Utilities: {
        formatDate: function (date, tz, pattern) {
          if (tz === 'UTC' && pattern === "yyyy-MM-dd'T'HH:mm:ss") return '2026-03-08T12:00:00';
          if (pattern === 'yyyy-MM-dd')    return '2026-03-08';
          if (pattern === 'h:mm a')        return '12:00 PM';
          if (pattern === 'MMM d, h:mm a') return 'Mar 8, 12:00 PM';
          return '2026-03-08T12:00:00-0000';
        }
      }
    });
  }

  function callDomainTrustOn(ctx) {
    var formInput = {};
    formInput['trust_reply_to_' + DOMAIN_PAIR] = 'true';
    return ctx.onReplyToTrustSwitchChanged({
      commonEventObject: { parameters: { domainPair: DOMAIN_PAIR } },
      formInput: formInput
    });
  }

  function callDomainTrustOff(ctx) {
    return ctx.onReplyToTrustSwitchChanged({
      commonEventObject: { parameters: { domainPair: DOMAIN_PAIR } },
      formInput: {}
    });
  }

  test('domain ON cascades: also sets address-level trust property', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    callDomainTrustOn(ctx);

    var addrStored = ctx.PropertiesService.getUserProperties().getProperty('trustedReplyToAddr.' + ADDR_PAIR);
    expect(addrStored).toBe('2026-03-08T12:00:00Z');
  });

  test('domain ON sets isDomainTrusted and isAddressTrusted to true in stored result', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    callDomainTrustOn(ctx);

    var raw = ctx.PropertiesService.getUserProperties().getProperty('fe_last_result');
    var ind = JSON.parse(raw).indicators[0];
    expect(ind.isDomainTrusted).toBe(true);
    expect(ind.isAddressTrusted).toBe(true);
  });

  test('domain OFF does not remove address-level trust property', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedReplyTo.' + DOMAIN_PAIR, '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('trustedReplyToAddr.' + ADDR_PAIR, '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeDomainTrustedResult()));
    callDomainTrustOff(ctx);

    var addrStored = ctx.PropertiesService.getUserProperties().getProperty('trustedReplyToAddr.' + ADDR_PAIR);
    expect(addrStored).toBe('2026-03-08T12:00:00Z');
  });

  test('domain OFF keeps indicator trusted when address trust is still active', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedReplyTo.' + DOMAIN_PAIR, '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('trustedReplyToAddr.' + ADDR_PAIR, '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeDomainTrustedResult()));
    callDomainTrustOff(ctx);

    var raw = ctx.PropertiesService.getUserProperties().getProperty('fe_last_result');
    var ind = JSON.parse(raw).indicators[0];
    expect(ind.severity).toBe('allowlisted');
    expect(ind.category).toBe('Reply-To Mismatch (trusted)');
    expect(ind.isDomainTrusted).toBe(false);
  });

  test('domain OFF reverts indicator to medium when no address trust exists', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedReplyTo.' + DOMAIN_PAIR, '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeDomainTrustedResult()));
    callDomainTrustOff(ctx);

    var raw = ctx.PropertiesService.getUserProperties().getProperty('fe_last_result');
    var ind = JSON.parse(raw).indicators[0];
    expect(ind.severity).toBe('medium');
    expect(ind.category).toBe('Reply-To Mismatch');
    expect(ind.isDomainTrusted).toBe(false);
  });

  test('domain OFF returns an ActionResponse with updateCard navigation', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedReplyTo.' + DOMAIN_PAIR, '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeDomainTrustedResult()));
    var response = callDomainTrustOff(ctx);

    expect(response._type).toBe('ActionResponseBuilder');
    expect(response._navigation._card).toBeDefined();
  });

  test('domain OFF returns updateCard response when no stored result exists', function () {
    var ctx = makeCtx();
    var response = callDomainTrustOff(ctx);

    expect(response._type).toBe('ActionResponseBuilder');
    expect(response._navigation._card).toBeDefined();
  });
});


// ---------------------------------------------------------------------------
// onReplyToAddressTrustSwitchChanged
// ---------------------------------------------------------------------------

describe('onReplyToAddressTrustSwitchChanged()', function () {
  var DOMAIN_PAIR = 'legit.com evil.com';
  var ADDR_PAIR   = 'info@legit.com billing@evil.com';

  function makeHighResult() {
    return {
      riskRating: 'MEDIUM', summary: '1 issue.', wasTruncated: false,
      indicators: [{
        module: 'Email Routing', severity: 'medium',
        category: 'Reply-To Mismatch',
        description: 'From legit.com, reply goes to evil.com.',
        domainPair: DOMAIN_PAIR,
        addressPair: ADDR_PAIR,
        isDomainTrusted: false,
        isAddressTrusted: false
      }]
    };
  }

  function makeTrustedResult() {
    return {
      riskRating: 'LOW', summary: 'All trusted.', wasTruncated: false,
      indicators: [{
        module: 'Email Routing', severity: 'allowlisted',
        category: 'Reply-To Mismatch (trusted)',
        description: 'From legit.com, reply goes to evil.com.',
        domainPair: DOMAIN_PAIR,
        addressPair: ADDR_PAIR,
        isDomainTrusted: false,
        isAddressTrusted: true
      }]
    };
  }

  function makeCtx() {
    return createMainContext({
      Utilities: {
        formatDate: function (date, tz, pattern) {
          if (tz === 'UTC' && pattern === "yyyy-MM-dd'T'HH:mm:ss") return '2026-03-08T12:00:00';
          if (pattern === 'yyyy-MM-dd')    return '2026-03-08';
          if (pattern === 'h:mm a')        return '12:00 PM';
          if (pattern === 'MMM d, h:mm a') return 'Mar 8, 12:00 PM';
          return '2026-03-08T12:00:00-0000';
        }
      }
    });
  }

  function callTrustOn(ctx, addressPair) {
    var formInput = {};
    formInput['trust_reply_to_addr_' + addressPair] = 'true';
    return ctx.onReplyToAddressTrustSwitchChanged({
      commonEventObject: { parameters: { addressPair: addressPair } },
      formInput: formInput
    });
  }

  function callTrustOff(ctx, addressPair) {
    return ctx.onReplyToAddressTrustSwitchChanged({
      commonEventObject: { parameters: { addressPair: addressPair } },
      formInput: {}
    });
  }

  test('toggle ON stores trustedReplyToAddr property with a UTC timestamp', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    callTrustOn(ctx, ADDR_PAIR);

    var stored = ctx.PropertiesService.getUserProperties().getProperty('trustedReplyToAddr.' + ADDR_PAIR);
    expect(stored).toBe('2026-03-08T12:00:00Z');
  });

  test('toggle ON sets isAddressTrusted to true in stored result', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    callTrustOn(ctx, ADDR_PAIR);

    var raw = ctx.PropertiesService.getUserProperties().getProperty('fe_last_result');
    var ind = JSON.parse(raw).indicators[0];
    expect(ind.isAddressTrusted).toBe(true);
    expect(ind.isDomainTrusted).toBe(false);
  });

  test('toggle ON does not set domain-level trust property', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    callTrustOn(ctx, ADDR_PAIR);

    var domainStored = ctx.PropertiesService.getUserProperties().getProperty('trustedReplyTo.' + DOMAIN_PAIR);
    expect(domainStored).toBeNull();
  });

  test('toggle ON rebuilds stored result with an ALLOWLISTED indicator', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    callTrustOn(ctx, ADDR_PAIR);

    var raw     = ctx.PropertiesService.getUserProperties().getProperty('fe_last_result');
    var updated = JSON.parse(raw);

    var medInds   = updated.indicators.filter(function (i) { return i.category === 'Reply-To Mismatch'; });
    var allowInds = updated.indicators.filter(function (i) { return i.category === 'Reply-To Mismatch (trusted)'; });

    expect(medInds).toHaveLength(0);
    expect(allowInds).toHaveLength(1);
    expect(allowInds[0].severity).toBe('allowlisted');
  });

  test('toggle ON returns an ActionResponse with updateCard navigation', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeHighResult()));
    var response = callTrustOn(ctx, ADDR_PAIR);

    expect(response._type).toBe('ActionResponseBuilder');
    expect(response._navigation._card).toBeDefined();
  });

  test('toggle OFF removes the trustedReplyToAddr property', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedReplyToAddr.' + ADDR_PAIR, '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeTrustedResult()));
    callTrustOff(ctx, ADDR_PAIR);

    var stored = ctx.PropertiesService.getUserProperties().getProperty('trustedReplyToAddr.' + ADDR_PAIR);
    expect(stored).toBeNull();
  });

  test('toggle OFF cascades: also removes domain-level trust property', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedReplyTo.' + DOMAIN_PAIR, '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('trustedReplyToAddr.' + ADDR_PAIR, '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeTrustedResult()));
    callTrustOff(ctx, ADDR_PAIR);

    var domainStored = ctx.PropertiesService.getUserProperties().getProperty('trustedReplyTo.' + DOMAIN_PAIR);
    expect(domainStored).toBeNull();
  });

  test('toggle OFF sets isDomainTrusted to false in stored result', function () {
    var ctx = makeCtx();
    // Start with both domain and address trusted
    var result = makeTrustedResult();
    result.indicators[0].isDomainTrusted = true;
    ctx.PropertiesService.getUserProperties().setProperty('trustedReplyTo.' + DOMAIN_PAIR, '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('trustedReplyToAddr.' + ADDR_PAIR, '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(result));
    callTrustOff(ctx, ADDR_PAIR);

    var raw = ctx.PropertiesService.getUserProperties().getProperty('fe_last_result');
    var ind = JSON.parse(raw).indicators[0];
    expect(ind.isDomainTrusted).toBe(false);
  });

  test('toggle OFF rebuilds stored result with a MEDIUM Reply-To Mismatch indicator', function () {
    var ctx = makeCtx();
    ctx.PropertiesService.getUserProperties().setProperty('trustedReplyToAddr.' + ADDR_PAIR, '2026-03-08T12:00:00Z');
    ctx.PropertiesService.getUserProperties().setProperty('fe_last_result', JSON.stringify(makeTrustedResult()));
    callTrustOff(ctx, ADDR_PAIR);

    var raw     = ctx.PropertiesService.getUserProperties().getProperty('fe_last_result');
    var updated = JSON.parse(raw);

    var medInds   = updated.indicators.filter(function (i) { return i.category === 'Reply-To Mismatch'; });
    var allowInds = updated.indicators.filter(function (i) { return i.category === 'Reply-To Mismatch (trusted)'; });

    expect(medInds).toHaveLength(1);
    expect(medInds[0].severity).toBe('medium');
    expect(allowInds).toHaveLength(0);
  });

  test('returns an updateCard response when no stored result exists', function () {
    var ctx      = makeCtx();
    var response = callTrustOff(ctx, ADDR_PAIR);

    expect(response._type).toBe('ActionResponseBuilder');
    expect(response._navigation._card).toBeDefined();
  });
});


// ---------------------------------------------------------------------------
// onModuleToggleChanged
// ---------------------------------------------------------------------------

describe('onModuleToggleChanged()', function () {
  var ALL_MODULE_KEYS = [
    'mod_auth', 'mod_routing', 'mod_typosquatting', 'mod_links',
    'mod_urgency', 'mod_credentials', 'mod_attachments', 'mod_html'
  ];

  function makeFormInput(overrides) {
    var input = {};
    ALL_MODULE_KEYS.forEach(function (k) { input[k] = 'true'; });
    input['user_timezone'] = 'America/New_York';
    return Object.assign(input, overrides || {});
  }

  test('saves all enabled modules as true in UserProperties', function () {
    var ctx = createCardsContext();
    ctx.onModuleToggleChanged({ formInput: makeFormInput() });

    var props = ctx.PropertiesService.getUserProperties();
    ALL_MODULE_KEYS.forEach(function (k) {
      expect(props.getProperty(k)).toBe('true');
    });
  });

  test('saves disabled modules as false when absent from formInput', function () {
    var ctx = createCardsContext();
    // Only mod_auth is ON; all others are absent (switch OFF sends no value)
    ctx.onModuleToggleChanged({ formInput: { mod_auth: 'true', user_timezone: '' } });

    var props = ctx.PropertiesService.getUserProperties();
    expect(props.getProperty('mod_auth')).toBe('true');
    ['mod_routing', 'mod_typosquatting', 'mod_links',
     'mod_urgency', 'mod_credentials', 'mod_attachments', 'mod_html'].forEach(function (k) {
      expect(props.getProperty(k)).toBe('false');
    });
  });

  test('saves timezone to UserProperties', function () {
    var ctx = createCardsContext();
    ctx.onModuleToggleChanged({ formInput: makeFormInput({ user_timezone: 'America/Chicago' }) });

    expect(ctx.PropertiesService.getUserProperties().getProperty('user_timezone'))
      .toBe('America/Chicago');
  });

  test('saves empty string when timezone is absent from formInput', function () {
    var ctx   = createCardsContext();
    var input = makeFormInput();
    delete input['user_timezone'];
    ctx.onModuleToggleChanged({ formInput: input });

    expect(ctx.PropertiesService.getUserProperties().getProperty('user_timezone')).toBe('');
  });

  test('returns an ActionResponse with updateCard navigation', function () {
    var ctx      = createCardsContext();
    var response = ctx.onModuleToggleChanged({ formInput: makeFormInput() });

    expect(response._type).toBe('ActionResponseBuilder');
    expect(response._navigation).toBeDefined();
    expect(response._navigation._card).toBeDefined();
    // updateCard is used — settings card stays open, not dismissed
    expect(response._navigation._popCard).toBeUndefined();
  });

  test('updated card is the settings card', function () {
    var ctx      = createCardsContext();
    var response = ctx.onModuleToggleChanged({ formInput: makeFormInput() });

    expect(response._navigation._card._header._title).toBe('Settings');
  });
});

// ---------------------------------------------------------------------------
// buildResultCard — wasTruncated flag
// ---------------------------------------------------------------------------

describe('buildResultCard() — wasTruncated', function () {
  test('shows "Analyze full email" button when wasTruncated is true', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating:   'LOW',
      summary:      '',
      indicators:   [],
      wasTruncated: true
    });

    var riskSection = findSection(card, 'Risk Assessment');
    var buttonSets  = widgetsOfType(riskSection, 'ButtonSet');
    var hasBtn = buttonSets.some(function (bs) {
      return (bs._buttons || []).some(function (b) { return b._text === 'Analyze full email'; });
    });
    expect(hasBtn).toBe(true);
  });

  test('does not show "Analyze full email" button when wasTruncated is false', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({ riskRating: 'LOW', summary: '', indicators: [] });

    var riskSection = findSection(card, 'Risk Assessment');
    var buttonSets  = widgetsOfType(riskSection, 'ButtonSet');
    var hasBtn = buttonSets.some(function (bs) {
      return (bs._buttons || []).some(function (b) { return b._text === 'Analyze full email'; });
    });
    expect(hasBtn).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// buildResultCard — Module Error indicator with errorDetail
// ---------------------------------------------------------------------------

describe('buildResultCard() — Module Error', function () {
  test('shows "Report this error" button when errorDetail is present', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'LOW',
      summary:    '',
      indicators: [{
        module:      'Link Analysis',
        severity:    'low',
        category:    'Module Error',
        description: 'Something went wrong',
        errorDetail: 'Error: stack trace here'
      }]
    });

    var indSection = findSection(card, 'Threat Indicators');
    var buttonSets = widgetsOfType(indSection, 'ButtonSet');
    var hasBtn = buttonSets.some(function (bs) {
      return (bs._buttons || []).some(function (b) { return b._text === 'Report this error'; });
    });
    expect(hasBtn).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// buildResultCard — trust switch textFn coverage for all TRUST_SWITCH_DEFS
// ---------------------------------------------------------------------------

describe('buildResultCard() — trust switch label text', function () {
  test('Sender Header Mismatch trust switch shows correct label', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'LOW', summary: '', indicators: [{
        module: 'Email Routing', severity: 'low',
        category: 'Sender Header Mismatch', description: 'mismatch',
        domainPair: 'legit.com mail.com'
      }]
    });
    var indSection = findSection(card, 'Threat Indicators');
    var switches   = widgetsOfType(indSection, 'DecoratedText')
      .filter(function (w) { return w._switchControl; });
    expect(switches.some(function (w) {
      return w._text.indexOf('Trust email from legit.com submitted via mail.com') !== -1;
    })).toBe(true);
  });

  test('Return-Path Mismatch trust switch shows correct label', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'LOW', summary: '', indicators: [{
        module: 'Email Routing', severity: 'info',
        category: 'Return-Path Mismatch', description: 'bounce mismatch',
        domainPair: 'legit.com bounce.com'
      }]
    });
    var indSection = findSection(card, 'Threat Indicators');
    var switches   = widgetsOfType(indSection, 'DecoratedText')
      .filter(function (w) { return w._switchControl; });
    expect(switches.some(function (w) {
      return w._text.indexOf('Trust email from legit.com with bounces going to bounce.com') !== -1;
    })).toBe(true);
  });

  test('Mass Multi-Domain Recipient List trust switch shows correct label', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'MEDIUM', summary: '', indicators: [{
        module: 'Email Routing', severity: 'medium',
        category: 'Mass Multi-Domain Recipient List', description: 'mass send',
        fromAddress: 'news@bulk.com'
      }]
    });
    var indSection = findSection(card, 'Threat Indicators');
    var switches   = widgetsOfType(indSection, 'DecoratedText')
      .filter(function (w) { return w._switchControl; });
    expect(switches.some(function (w) {
      return w._text.indexOf('Trust mass-recipient emails from news@bulk.com') !== -1;
    })).toBe(true);
  });

  test('Image-Heavy Email trust switch shows correct label', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'MEDIUM', summary: '', indicators: [{
        module: 'HTML Manipulation', severity: 'medium',
        category: 'Image-Heavy Email', description: 'lots of images',
        fromAddress: 'news@newsletter.com'
      }]
    });
    var indSection = findSection(card, 'Threat Indicators');
    var switches   = widgetsOfType(indSection, 'DecoratedText')
      .filter(function (w) { return w._switchControl; });
    expect(switches.some(function (w) {
      return w._text.indexOf('Trust image-heavy emails from news@newsletter.com') !== -1;
    })).toBe(true);
  });

  test('Threats & Intimidation trust switch shows correct label', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'HIGH', summary: '', indicators: [{
        module: 'Urgency Language', severity: 'high',
        category: 'Threats & Intimidation', description: 'threat language',
        senderDomain: 'threatful.com'
      }]
    });
    var indSection = findSection(card, 'Threat Indicators');
    var switches   = widgetsOfType(indSection, 'DecoratedText')
      .filter(function (w) { return w._switchControl; });
    expect(switches.some(function (w) {
      return w._text.indexOf('Trust threat-language emails from threatful.com') !== -1;
    })).toBe(true);
  });

  test('Recipient Address Mismatch trust switch shows correct label', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'MEDIUM', summary: '', indicators: [{
        module: 'Email Routing', severity: 'medium',
        category: 'Recipient Address Mismatch', description: 'forwarding',
        toAddress: 'me@work.com', deliveredToAddress: 'me@alias.com',
        originalSeverity: 'medium',
        toAddresses: ['me@work.com'], ccAddresses: []
      }]
    });
    var indSection = findSection(card, 'Threat Indicators');
    var switches   = widgetsOfType(indSection, 'DecoratedText')
      .filter(function (w) { return w._switchControl; });
    expect(switches.some(function (w) {
      return w._text.indexOf('me@work.com is expected to forward emails to me@alias.com') !== -1;
    })).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// buildResultCard — "View all addressees" button
// ---------------------------------------------------------------------------

describe('buildResultCard() — View all addressees button', function () {
  test('shows "View all addressees" button when To+Cc has more than one recipient', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'MEDIUM', summary: '', indicators: [{
        module: 'Email Routing', severity: 'medium',
        category: 'Recipient Address Mismatch', description: 'forwarding',
        toAddress: 'me@work.com', deliveredToAddress: 'me@alias.com',
        originalSeverity: 'medium',
        toAddresses: ['alice@example.com', 'bob@example.com'],
        ccAddresses: []
      }]
    });
    var indSection = findSection(card, 'Threat Indicators');
    var buttonSets = widgetsOfType(indSection, 'ButtonSet');
    var hasBtn = buttonSets.some(function (bs) {
      return (bs._buttons || []).some(function (b) { return b._text === 'View all addressees'; });
    });
    expect(hasBtn).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// _formatRiskRating — CRITICAL and default branches
// ---------------------------------------------------------------------------

describe('buildResultCard() — risk rating color variants', function () {
  test('CRITICAL risk uses dark red with siren emoji', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'CRITICAL', summary: '', indicators: [
        { module: 'Auth', severity: 'critical', category: 'SPF Fail', description: 'fail' }
      ]
    });
    var riskSection = findSection(card, 'Risk Assessment');
    var texts       = widgetsOfType(riskSection, 'TextParagraph');
    expect(texts[1]._text).toContain('#8B0000');
    expect(texts[1]._text).toContain('CRITICAL');
  });

  test('unknown risk rating falls back to raw string', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({ riskRating: 'WEIRD', summary: '', indicators: [] });
    var riskSection = findSection(card, 'Risk Assessment');
    var texts       = widgetsOfType(riskSection, 'TextParagraph');
    expect(texts[1]._text).toContain('WEIRD');
  });
});

// ---------------------------------------------------------------------------
// _formatSeverityBadge — info and default branches
// ---------------------------------------------------------------------------

describe('buildResultCard() — severity badge variants', function () {
  test('info severity shows blue INFO badge', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'LOW', summary: '', indicators: [
        { module: 'Email Routing', severity: 'info', category: 'Forwarded Email', description: 'info only' }
      ]
    });
    var indSection = findSection(card, 'Threat Indicators');
    var decorated  = widgetsOfType(indSection, 'DecoratedText');
    expect(decorated.some(function (w) {
      return w._text && w._text.indexOf('[INFO]') !== -1;
    })).toBe(true);
  });

  test('unknown severity falls back to uppercase bracket label', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'LOW', summary: '', indicators: [
        { module: 'Auth', severity: 'weird', category: 'Unknown', description: 'test' }
      ]
    });
    var indSection = findSection(card, 'Threat Indicators');
    var decorated  = widgetsOfType(indSection, 'DecoratedText');
    expect(decorated.some(function (w) {
      return w._text && w._text.indexOf('[WEIRD]') !== -1;
    })).toBe(true);
  });
});
