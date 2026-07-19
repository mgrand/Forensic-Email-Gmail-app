'use strict';

// Single source of truth for the risk-level color palette, consumed by
// shared-risk-icons.cjs (which builds the color+shape+glyph icons for the
// inbox dots and the minimized "Risk Analysis" button) and by
// content/risk-button/risk-button.js for the button pill itself. Kept in a
// standalone CJS module so Jest can require() it directly and esbuild can
// import it with named specifiers (mirrors sidebar/sidebar-position.cjs).

// Risk level → background color. An unknown/missing rating (e.g. the button's
// PENDING placeholder) falls back to RISK_COLOR_FALLBACK.
const RISK_COLOR = {
  LOW:      '#4caf50',   // green
  MEDIUM:   '#ffc107',   // amber
  HIGH:     '#ff5722',   // deep orange
  CRITICAL: '#dc143c',   // crimson
};

const RISK_COLOR_FALLBACK = '#9e9e9e';   // grey — unknown / pending

// sRGB channel (0–255) → linear light value, per the WCAG relative-luminance
// definition.
function _srgbToLinear(channel) {
  const c = channel / 255;
  return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
}

// WCAG 2.x relative luminance of a #rgb or #rrggbb color, in the range 0–1.
function relativeLuminance(hex) {
  const h = String(hex).replace('#', '');
  const full = h.length === 3 ? h.split('').map(c => c + c).join('') : h;
  const r = parseInt(full.slice(0, 2), 16);
  const g = parseInt(full.slice(2, 4), 16);
  const b = parseInt(full.slice(4, 6), 16);
  return 0.2126 * _srgbToLinear(r)
       + 0.7152 * _srgbToLinear(g)
       + 0.0722 * _srgbToLinear(b);
}

// Returns a near-black or white foreground color — whichever has the higher
// WCAG contrast ratio against the given background — so the button label stays
// easily legible on every rating (dark text on the green/amber/orange/grey
// backgrounds, white on crimson). Near-black (#1a1a1a) rather than pure black
// keeps the label from looking harsh.
function readableTextColor(bgHex) {
  const L = relativeLuminance(bgHex);
  const contrastWhite = (1.0 + 0.05) / (L + 0.05);
  const contrastBlack = (L + 0.05) / (0.0 + 0.05);
  return contrastBlack >= contrastWhite ? '#1a1a1a' : '#ffffff';
}

module.exports = {
  RISK_COLOR,
  RISK_COLOR_FALLBACK,
  relativeLuminance,
  readableTextColor,
};
