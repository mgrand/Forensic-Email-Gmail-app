'use strict';

/**
 * cards.test.js
 *
 * Tests for Cards.gs card builders: buildResultCard, buildHomepageCard,
 * buildSettingsCard, and their widget structure.
 */

const { createCardsContext } = require('../setup/cards-context');

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function findSection(card, headerText) {
  return (card._sections || []).find(function (s) {
    return s._header === headerText;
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
    expect(texts.length).toBeGreaterThanOrEqual(2);
    expect(texts[0]._text).toContain('LOW');
    expect(texts[1]._text).toContain('No issues detected.');

    // Threat Indicators section — should say no indicators
    var indSection = findSection(card, 'Threat Indicators');
    expect(indSection).toBeDefined();
    var indTexts = widgetsOfType(indSection, 'TextParagraph');
    expect(indTexts.some(function (t) {
      return t._text.indexOf('No threat indicators') !== -1;
    })).toBe(true);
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

  test('displays indicators sorted by severity (critical → high → medium → low)', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'CRITICAL',
      summary:    'Multiple issues found.',
      indicators: [
        { module: 'Link Analysis',     severity: 'medium', category: 'URL Shorteners',    description: '1 shortened URL(s)' },
        { module: 'Authentication',    severity: 'critical', category: 'Complete Auth Failure', description: 'SPF, DKIM, and DMARC all fail' },
        { module: 'HTML Manipulation', severity: 'low',    category: 'Tracking Pixels',   description: '1 tracking pixel(s)' },
        { module: 'Urgency Language',  severity: 'high',   category: 'Threats',           description: 'legal action' }
      ]
    });

    var indSection = findSection(card, 'Threat Indicators');
    expect(indSection).toBeDefined();

    var decorated = widgetsOfType(indSection, 'DecoratedText');
    expect(decorated.length).toBe(4);

    // Verify sorted order: critical, high, medium, low
    expect(decorated[0]._topLabel).toContain('Authentication');
    expect(decorated[0]._text).toContain('CRITICAL');
    expect(decorated[1]._topLabel).toContain('Urgency');
    expect(decorated[1]._text).toContain('HIGH');
    expect(decorated[2]._topLabel).toContain('Link Analysis');
    expect(decorated[2]._text).toContain('MEDIUM');
    expect(decorated[3]._topLabel).toContain('HTML Manipulation');
    expect(decorated[3]._text).toContain('LOW');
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
    expect(card._sections.length).toBe(1);

    var texts = widgetsOfType(card._sections[0], 'TextParagraph');
    expect(texts.length).toBe(2);
    expect(texts[0]._text).toContain('Open an email');
    expect(texts[1]._text).toContain('Settings');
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
    expect(labels).toContain('Email Authentication');
    expect(labels).toContain('Sender Spoofing');
    expect(labels).toContain('Typosquatting');
    expect(labels).toContain('Suspicious Links');
    expect(labels).toContain('Urgency Language');
    expect(labels).toContain('Credential Harvesting');
    expect(labels).toContain('Dangerous Attachments');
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
    expect(texts.length).toBeGreaterThanOrEqual(1);
    expect(texts[0]._text).toContain('Settings saved');
  });

  test('omits status message when not provided', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildSettingsCard();

    var section = findSection(card, 'Detection Modules');
    var texts = widgetsOfType(section, 'TextParagraph');
    // No status TextParagraph — only the switches and the save button
    expect(texts.length).toBe(0);
  });
});
