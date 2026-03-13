'use strict';

/**
 * disclaimer.test.js
 *
 * Verifies that buildResultCard() includes a Disclaimer section and that
 * the correct text variant is shown depending on whether threat indicators
 * are present.
 */

const { createCardsContext } = require('../setup/cards-context');

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Finds the Legal Notice section mock inside a card builder mock.
 * Returns the section object or undefined if not found.
 */
function findDisclaimerSection(card) {
  return (card._sections || []).find(function (s) {
    // Legacy: native section header
    if (s._header === 'LEGAL NOTICE') return true;
    // Current: title is a bold TextParagraph prepended as the first widget
    var firstWidget = (s._widgets || [])[0];
    return firstWidget &&
           firstWidget._type === 'TextParagraph' &&
           firstWidget._text &&
           firstWidget._text.indexOf('LEGAL NOTICE') !== -1;
  });
}

/**
 * Returns the _text value of the first non-title TextParagraph widget in a
 * section, or undefined if none exists.  Skips the section-title paragraph
 * (which is wrapped in <b>...</b> and contains no legal content).
 */
function getTextParagraph(section) {
  var widget = (section._widgets || []).find(function (w) {
    if (w._type !== 'TextParagraph') return false;
    // Skip widgets that are purely a bold section title (<b>TITLE</b> with no other content).
    return !/^<b>[^<]*<\/b>$/.test(w._text || '');
  });
  return widget ? widget._text : undefined;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('Legal Notice section in buildResultCard()', function () {
  test('shows base legal notice when no threat indicators are present', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'LOW',
      summary:    'No issues detected.',
      indicators: []
    });

    var section = findDisclaimerSection(card);
    expect(section).toBeDefined();

    var text = getTextParagraph(section);
    expect(text).toBeDefined();

    // Must contain section titles
    expect(text).toContain('No Professional Advice');
    expect(text).toContain('No Guarantee of Accuracy');
    expect(text).toContain('Data Privacy');
    expect(text).toContain('Limitation of Liability');

    // Must contain core legal language
    expect(text).toContain('informational purposes only');
    expect(text).toContain('does not guarantee');
    expect(text).toContain('sole responsibility');
    expect(text).toContain('"as is" without warranty');
    expect(text).toContain('locally within your Google Workspace environment');

    // Must NOT contain false-positive language
    expect(text).not.toContain('false positive');
    expect(text).not.toContain('heuristic');
  });

  test('includes false-positive language when threat indicators are present', function () {
    var ctx  = createCardsContext();
    var card = ctx.buildResultCard({
      riskRating: 'MEDIUM',
      summary:    '1 issue found.',
      indicators: [
        {
          module:      'Authentication',
          severity:    'medium',
          category:    'SPF Failure',
          description: 'spf=fail'
        }
      ]
    });

    var section = findDisclaimerSection(card);
    expect(section).toBeDefined();

    var text = getTextParagraph(section);
    expect(text).toBeDefined();

    // Must contain section titles
    expect(text).toContain('No Professional Advice');
    expect(text).toContain('No Guarantee of Accuracy');
    expect(text).toContain('Data Privacy');
    expect(text).toContain('Limitation of Liability');

    // Must contain core legal language
    expect(text).toContain('informational purposes only');
    expect(text).toContain('does not guarantee');
    expect(text).toContain('sole responsibility');
    expect(text).toContain('"as is" without warranty');
    expect(text).toContain('locally within your Google Workspace environment');

    // Must contain false-positive language
    expect(text).toContain('false positive');
    expect(text).toContain('heuristic');
  });
});
