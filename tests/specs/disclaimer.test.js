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
 * Finds the Legal Notice widgets inside the indicators section of a card
 * builder mock.  The disclaimer is appended to the collapsible indicators
 * section (hidden behind "Show more" by default) rather than living in its
 * own section.  Returns an object with `titleWidget` and `textWidget`, or
 * undefined if not found.
 */
function findDisclaimerWidgets(card) {
  for (var si = 0; si < (card._sections || []).length; si++) {
    var widgets = card._sections[si]._widgets || [];
    for (var wi = 0; wi < widgets.length; wi++) {
      var w = widgets[wi];
      if (w._type === 'TextParagraph' && w._text &&
          w._text.indexOf('LEGAL NOTICE') !== -1) {
        return { titleWidget: w, textWidget: widgets[wi + 1] };
      }
    }
  }
  return undefined;
}

/**
 * Returns the disclaimer body text from the widgets object returned by
 * findDisclaimerWidgets, or undefined if not found.
 */
function getDisclaimerText(disclaimerWidgets) {
  if (!disclaimerWidgets || !disclaimerWidgets.textWidget) return undefined;
  return disclaimerWidgets.textWidget._text;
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

    var dw = findDisclaimerWidgets(card);
    expect(dw).toBeDefined();

    var text = getDisclaimerText(dw);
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

    var dw = findDisclaimerWidgets(card);
    expect(dw).toBeDefined();

    var text = getDisclaimerText(dw);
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
