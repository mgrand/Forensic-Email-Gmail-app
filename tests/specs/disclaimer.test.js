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
 * Finds the Disclaimer section mock inside a card builder mock.
 * Returns the section object or undefined if not found.
 */
function findDisclaimerSection(card) {
  return (card._sections || []).find(function (s) {
    return s._header === 'Disclaimer';
  });
}

/**
 * Returns the _text value of the first TextParagraph widget in a section,
 * or undefined if none exists.
 */
function getTextParagraph(section) {
  var widget = (section._widgets || []).find(function (w) {
    return w._type === 'TextParagraph';
  });
  return widget ? widget._text : undefined;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('Disclaimer section in buildResultCard()', function () {
  test('shows base disclaimer when no threat indicators are present', function () {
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

    // Must contain core legal language
    expect(text).toContain('informational purposes only');
    expect(text).toContain('does not guarantee');
    expect(text).toContain('sole responsibility');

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

    // Must contain core legal language
    expect(text).toContain('informational purposes only');
    expect(text).toContain('does not guarantee');
    expect(text).toContain('sole responsibility');

    // Must contain false-positive language
    expect(text).toContain('false positive');
    expect(text).toContain('heuristic');
  });
});
