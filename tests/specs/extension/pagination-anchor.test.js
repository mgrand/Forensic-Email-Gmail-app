'use strict';

// Pins the locale-independent "n of m" recognizer that anchors the minimized
// "Risk Analysis" button next to Gmail's pagination indicator. The predicate
// must match Gmail's range/count strings across localizations without keying
// on the English word "of", and must reject ordinary toolbar text.

const {
  looksLikePaginationText,
} = require(
  '../../../apps/chrome-extension/content/risk-button/pagination-anchor.cjs'
);

describe('looksLikePaginationText — matches', () => {
  test.each([
    '1 of 50',
    '1–50 of 200',
    '1-50 of 200',
    '1–50 of 1,234',
    '51–100 of 1,234',
    '1 of 1',
    '1–50 von 200',      // German localization ("of" → "von")
    '1–50 de 200',       // Spanish/French localization
    '1–50 / 200',        // slash separator
    '1–50 of 200',  // non-breaking spaces
  ])('%s → true', (text) => {
    expect(looksLikePaginationText(text)).toBe(true);
  });
});

describe('looksLikePaginationText — rejects', () => {
  test.each([
    '',
    '   ',
    'Inbox',
    'Compose',
    'More',
    'Search mail',
    '50',
    'of',
    '1 message',
    'Showing all conversations in this thread that were sent to you',  // too long
    null,
    undefined,
  ])('%s → false', (text) => {
    expect(looksLikePaginationText(text)).toBe(false);
  });
});
