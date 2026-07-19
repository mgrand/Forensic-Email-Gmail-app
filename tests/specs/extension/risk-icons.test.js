'use strict';

// Pins the shared colorblind-accessible risk icons (color + shape + glyph)
// used by the inbox risk dots and the minimized "Risk Analysis" button.
// The Jest environment is plain node, so buildRiskIconSvg is driven with a
// stub document that records created elements and their attributes.

const {
  SVG_NS,
  RISK_ICON,
  riskTooltip,
  buildRiskIconSvg,
} = require('../../../apps/chrome-extension/content/shared-risk-icons.cjs');

const {
  RISK_COLOR,
  RISK_COLOR_FALLBACK,
  readableTextColor,
} = require('../../../apps/chrome-extension/content/shared-risk-colors.cjs');

function makeStubDoc() {
  return {
    createElementNS(ns, tag) {
      return {
        ns,
        tag,
        attrs: {},
        children: [],
        setAttribute(k, v) { this.attrs[k] = String(v); },
        appendChild(child) { this.children.push(child); return child; },
      };
    },
  };
}

describe('RISK_ICON shape vocabulary', () => {
  test('escalates circle → triangle → diamond → octagon', () => {
    expect(RISK_ICON.LOW.shape.el).toBe('circle');
    expect(RISK_ICON.MEDIUM.shape.el).toBe('polygon');
    expect(RISK_ICON.MEDIUM.shape.attrs.points.split(' ')).toHaveLength(3);
    expect(RISK_ICON.HIGH.shape.el).toBe('polygon');
    expect(RISK_ICON.HIGH.shape.attrs.points.split(' ')).toHaveLength(4);
    expect(RISK_ICON.CRITICAL.shape.el).toBe('polygon');
    expect(RISK_ICON.CRITICAL.shape.attrs.points.split(' ')).toHaveLength(8);
  });

  test('every rating has a glyph except the unknown fallback', () => {
    for (const rating of ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']) {
      expect(RISK_ICON[rating].glyph.length).toBeGreaterThan(0);
    }
  });
});

describe('riskTooltip', () => {
  test('names the rating and spells out its meaning', () => {
    expect(riskTooltip('LOW')).toMatch(/LOW risk — /);
    expect(riskTooltip('MEDIUM')).toMatch(/MEDIUM risk — /);
    expect(riskTooltip('HIGH')).toMatch(/HIGH risk — /);
    expect(riskTooltip('CRITICAL')).toMatch(/CRITICAL risk — /);
  });

  test('falls back to an "unavailable" message for unknown ratings', () => {
    expect(riskTooltip('PENDING')).toMatch(/unavailable/);
    expect(riskTooltip(undefined)).toMatch(/unavailable/);
  });
});

describe('buildRiskIconSvg', () => {
  test('builds an svg in the SVG namespace with the requested size', () => {
    const svg = buildRiskIconSvg(makeStubDoc(), 'LOW', 14);
    expect(svg.tag).toBe('svg');
    expect(svg.ns).toBe(SVG_NS);
    expect(svg.attrs.viewBox).toBe('0 0 16 16');
    expect(svg.attrs.width).toBe('14');
    expect(svg.attrs.height).toBe('14');
    expect(svg.attrs['aria-hidden']).toBe('true');
  });

  test('fills the shape with the palette color and strokes the glyph with the contrast color', () => {
    for (const rating of ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']) {
      const svg = buildRiskIconSvg(makeStubDoc(), rating, 14);
      const [shape, ...glyph] = svg.children;
      expect(shape.attrs.fill).toBe(RISK_COLOR[rating]);
      expect(glyph.length).toBe(RISK_ICON[rating].glyph.length);
      for (const g of glyph) {
        const color = g.attrs.stroke || g.attrs.fill;
        expect(color).toBe(readableTextColor(RISK_COLOR[rating]));
      }
    }
  });

  test('stroke glyphs get round caps and no fill', () => {
    const svg = buildRiskIconSvg(makeStubDoc(), 'CRITICAL', 14);
    const strokes = svg.children.filter(c => c.attrs.stroke);
    expect(strokes.length).toBe(2);
    for (const s of strokes) {
      expect(s.attrs.fill).toBe('none');
      expect(s.attrs['stroke-linecap']).toBe('round');
    }
  });

  test('invert swaps shape and glyph colors (button pill variant)', () => {
    const svg = buildRiskIconSvg(makeStubDoc(), 'HIGH', 14, true);
    const [shape, line] = svg.children;
    expect(shape.attrs.fill).toBe(readableTextColor(RISK_COLOR.HIGH));
    expect(line.attrs.stroke).toBe(RISK_COLOR.HIGH);
  });

  test('unknown rating falls back to a plain grey circle with no glyph', () => {
    for (const rating of ['PENDING', null, undefined]) {
      const svg = buildRiskIconSvg(makeStubDoc(), rating, 14);
      expect(svg.children).toHaveLength(1);
      expect(svg.children[0].tag).toBe('circle');
      expect(svg.children[0].attrs.fill).toBe(RISK_COLOR_FALLBACK);
    }
  });
});
