'use strict';

// Pins the shared risk palette and the label-contrast helper used by the
// minimized "Risk Analysis" button. The button background is a risk-dot color;
// readableTextColor() must pick a foreground that stays clearly legible on
// every rating (dark text on the light/mid backgrounds, white on crimson).

const {
  RISK_COLOR,
  RISK_COLOR_FALLBACK,
  readableTextColor,
} = require(
  '../../../apps/chrome-extension/content/shared-risk-colors.cjs'
);

describe('RISK_COLOR palette', () => {
  test('matches the inbox risk-dot colors', () => {
    expect(RISK_COLOR).toEqual({
      LOW:      '#4caf50',
      MEDIUM:   '#ffc107',
      HIGH:     '#ff5722',
      CRITICAL: '#dc143c',
    });
  });

  test('has a grey fallback for unknown / pending', () => {
    expect(RISK_COLOR_FALLBACK).toBe('#9e9e9e');
  });
});

describe('readableTextColor', () => {
  test('picks dark text on the green, amber, orange and grey backgrounds', () => {
    expect(readableTextColor(RISK_COLOR.LOW)).toBe('#1a1a1a');
    expect(readableTextColor(RISK_COLOR.MEDIUM)).toBe('#1a1a1a');
    expect(readableTextColor(RISK_COLOR.HIGH)).toBe('#1a1a1a');
    expect(readableTextColor(RISK_COLOR_FALLBACK)).toBe('#1a1a1a');
  });

  test('picks white text on the crimson (critical) background', () => {
    expect(readableTextColor(RISK_COLOR.CRITICAL)).toBe('#ffffff');
  });

  test('white on black, black on white', () => {
    expect(readableTextColor('#000000')).toBe('#ffffff');
    expect(readableTextColor('#ffffff')).toBe('#1a1a1a');
  });

  test('accepts 3-digit shorthand hex', () => {
    expect(readableTextColor('#000')).toBe('#ffffff');
    expect(readableTextColor('#fff')).toBe('#1a1a1a');
  });
});
