'use strict';

// Colorblind-accessible risk icons shared by the inbox risk dots
// (content/inline/inline-icons.js) and the minimized "Risk Analysis" button
// (content/risk-button/risk-button.js).
//
// Risk level is encoded in THREE redundant channels so no user has to rely on
// color alone (WCAG 1.4.1 "Use of Color"):
//   1. color  — the shared RISK_COLOR palette (unchanged for sighted users)
//   2. shape  — circle → triangle → diamond → octagon, borrowing road-sign
//               severity semantics (yield triangle, stop octagon)
//   3. glyph  — check / ! / ! / ✕, the vocabulary antivirus products and
//               browser download warnings have already taught users
//
// Icons are built with document.createElementNS — never innerHTML — to comply
// with the CASA-driven no-innerHTML policy. Kept in a standalone CJS module so
// Jest can require() it directly (tests pass a stub document; the Jest
// environment is plain node) and esbuild can import it with named specifiers
// (mirrors shared-risk-colors.cjs).

const {
  RISK_COLOR,
  RISK_COLOR_FALLBACK,
  readableTextColor,
} = require('./shared-risk-colors.cjs');

const SVG_NS = 'http://www.w3.org/2000/svg';

// All geometry is expressed in a 16×16 viewBox; the caller picks the rendered
// pixel size. Glyph entries are drawn over the shape: mode 'stroke' renders an
// outline (round caps/joins, fill none), mode 'fill' renders a solid dot.
const RISK_ICON = {
  LOW: {
    shape: { el: 'circle', attrs: { cx: '8', cy: '8', r: '8' } },
    glyph: [
      { el: 'path', attrs: { d: 'M4.3 8.4 L7 11 L11.7 5.4' }, mode: 'stroke' },
    ],
  },
  MEDIUM: {
    // Isosceles triangle spanning the full icon height, with its base
    // narrower than its sides so it reads as tall rather than squat — sized
    // to match the visual height of the other three shapes.
    shape: { el: 'polygon', attrs: { points: '8,0.2 14.5,15.8 1.5,15.8' } },
    glyph: [
      { el: 'line', attrs: { x1: '8', y1: '6.4', x2: '8', y2: '11' }, mode: 'stroke' },
      { el: 'circle', attrs: { cx: '8', cy: '13.3', r: '1.15' }, mode: 'fill' },
    ],
  },
  HIGH: {
    shape: { el: 'polygon', attrs: { points: '8,0.4 15.6,8 8,15.6 0.4,8' } },
    glyph: [
      { el: 'line', attrs: { x1: '8', y1: '4.6', x2: '8', y2: '8.8' }, mode: 'stroke' },
      { el: 'circle', attrs: { cx: '8', cy: '11.2', r: '1.15' }, mode: 'fill' },
    ],
  },
  CRITICAL: {
    shape: {
      el: 'polygon',
      attrs: { points: '4.7,0 11.3,0 16,4.7 16,11.3 11.3,16 4.7,16 0,11.3 0,4.7' },
    },
    glyph: [
      { el: 'line', attrs: { x1: '5.4', y1: '5.4', x2: '10.6', y2: '10.6' }, mode: 'stroke' },
      { el: 'line', attrs: { x1: '10.6', y1: '5.4', x2: '5.4', y2: '10.6' }, mode: 'stroke' },
    ],
  },
};

// Fallback for an unknown/missing rating: a plain grey circle, no glyph —
// visually the same "unknown" dot the extension has always shown.
const UNKNOWN_ICON = {
  shape: { el: 'circle', attrs: { cx: '8', cy: '8', r: '8' } },
  glyph: [],
};

// Hover text spelling out what each icon means — where a curious first-time
// user goes to confirm the semantics.
const RISK_TOOLTIP = {
  LOW:      'Forensic Email: LOW risk — no significant risk indicators found',
  MEDIUM:   'Forensic Email: MEDIUM risk — some suspicious indicators found',
  HIGH:     'Forensic Email: HIGH risk — serious risk indicators found',
  CRITICAL: 'Forensic Email: CRITICAL risk — strong indicators of a dangerous email',
};

const RISK_TOOLTIP_FALLBACK = 'Forensic Email: risk analysis unavailable';

function riskTooltip(rating) {
  return RISK_TOOLTIP[rating] || RISK_TOOLTIP_FALLBACK;
}

// Builds the <svg> icon for a rating. `doc` is the Document to create elements
// with (passed in so node-environment tests can supply a stub). By default the
// shape is filled with the rating's palette color and the glyph uses the
// contrast color from readableTextColor(). With `invert: true` the two are
// swapped — used inside the Risk Analysis button, whose pill background is
// already the palette color, so the shape renders in the label color and the
// glyph shows through in the pill color.
function buildRiskIconSvg(doc, rating, sizePx, invert = false) {
  const spec = RISK_ICON[rating] || UNKNOWN_ICON;
  const bg = RISK_COLOR[rating] || RISK_COLOR_FALLBACK;
  const fg = readableTextColor(bg);
  const shapeColor = invert ? fg : bg;
  const glyphColor = invert ? bg : fg;

  const svg = doc.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 16 16');
  svg.setAttribute('width', String(sizePx));
  svg.setAttribute('height', String(sizePx));
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');

  const shape = doc.createElementNS(SVG_NS, spec.shape.el);
  for (const [k, v] of Object.entries(spec.shape.attrs)) shape.setAttribute(k, v);
  shape.setAttribute('fill', shapeColor);
  svg.appendChild(shape);

  for (const g of spec.glyph) {
    const el = doc.createElementNS(SVG_NS, g.el);
    for (const [k, v] of Object.entries(g.attrs)) el.setAttribute(k, v);
    if (g.mode === 'stroke') {
      el.setAttribute('fill', 'none');
      el.setAttribute('stroke', glyphColor);
      el.setAttribute('stroke-width', '2');
      el.setAttribute('stroke-linecap', 'round');
      el.setAttribute('stroke-linejoin', 'round');
    } else {
      el.setAttribute('fill', glyphColor);
    }
    svg.appendChild(el);
  }
  return svg;
}

module.exports = {
  SVG_NS,
  RISK_ICON,
  riskTooltip,
  buildRiskIconSvg,
};
