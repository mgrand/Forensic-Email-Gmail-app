'use strict';

// Pins the sidebar's mode-specific position and max-height CSS. The
// email-open top offset must stay large enough to clear Gmail's per-
// email older/newer navigation arrows — a reversion to 80px would make
// the sidebar cover those controls again.

const {
  computePositionStyle,
  computeMaxHeightStyle,
} = require(
  '../../../apps/chrome-extension/content/sidebar/sidebar-position.cjs'
);

describe('computePositionStyle', () => {
  test('email-open mode anchors 140px from the top on the right edge', () => {
    expect(computePositionStyle({ mode: 'email-open' }))
      .toBe('top:140px;right:8px;left:auto');
  });

  test('inbox-list mode anchors 80px from the top at the given left', () => {
    expect(computePositionStyle({ mode: 'inbox-list', inboxAnchorLeft: 250 }))
      .toBe('top:80px;left:250px;right:auto');
  });

  test('free mode returns an empty string so a dragged position is kept', () => {
    expect(computePositionStyle({ mode: 'free' })).toBe('');
  });
});

describe('computeMaxHeightStyle', () => {
  test('email-open reserves a 20px bottom margin below a 140px top', () => {
    expect(computeMaxHeightStyle('email-open'))
      .toBe('max-height:calc(100vh - 160px)');
  });

  test('inbox-list reserves a 20px bottom margin below the 80px top', () => {
    expect(computeMaxHeightStyle('inbox-list'))
      .toBe('max-height:calc(100vh - 100px)');
  });

  test('free mode returns an empty string so drag height is unaffected', () => {
    expect(computeMaxHeightStyle('free')).toBe('');
  });
});
