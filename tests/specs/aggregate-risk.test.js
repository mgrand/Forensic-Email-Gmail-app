'use strict';

/**
 * aggregate-risk.test.js
 *
 * Unit tests for _aggregateRisk() in Analyzer.js.
 *
 * Risk escalation uses a weighted sum: each indicator contributes its
 * INDICATOR_WEIGHTS value (default 1.0) to its severity level's running
 * total.  When a level's weighted sum reaches CONFIG.RISK_ESCALATION_THRESHOLD
 * (3.0) it escalates to the next level.  A single indicator of any severity
 * still immediately produces at least that severity's rating.
 *
 * Covers:
 *   - Baseline behavior (no weak-auth indicators)
 *   - Each weak-auth indicator alone (SPF Warning, DKIM Missing, DMARC Not Configured)
 *   - All three pairs of weak-auth indicators
 *   - All three weak-auth indicators together
 *   - All three + 1 other medium
 *   - All three + 2 other mediums (reaches HIGH via weighted sum)
 *   - Single weak-auth + 2 other mediums (does NOT reach HIGH — sum < 3.0)
 *   - Single weak-auth alone
 *   - Weak-auth mixed with high / critical indicators
 *   - Allowlisted weak-auth indicators (excluded from roll-up)
 *   - Hidden Text / Possible Hidden Text weights (each has its own weight < 1.0)
 */

const { createAnalyzerContext } = require('../setup/context');

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function ind(severity, category) {
  return { severity: severity, category: category };
}

var SPF   = 'SPF Warning';
var DKIM  = 'DKIM Missing';
var DMARC = 'DMARC Not Configured';
var OTHER = 'Urgency Tactics'; // a non-auth medium category

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('_aggregateRisk()', function () {

  var ctx;
  beforeEach(function () { ctx = createAnalyzerContext(); });

  // ── Baseline: no weak-auth involved ─────────────────────────────────────

  describe('baseline (no weak-auth indicators)', function () {

    test('no indicators → LOW', function () {
      expect(ctx._aggregateRisk([])).toBe('LOW');
    });

    test('1 low → LOW', function () {
      expect(ctx._aggregateRisk([ind('low', 'Archive File')])).toBe('LOW');
    });

    test('2 lows → LOW', function () {
      expect(ctx._aggregateRisk([
        ind('low', 'Archive File'),
        ind('low', 'Tracking Pixels'),
      ])).toBe('LOW');
    });

    test('3 lows (weighted sum 1.35) → LOW', function () {
      // Archive File(0.6) + Tracking Pixels(0.25) + Hidden Text(0.5) = 1.35 < 3.0
      expect(ctx._aggregateRisk([
        ind('low', 'Archive File'),
        ind('low', 'Tracking Pixels'),
        ind('low', 'Hidden Text'),
      ])).toBe('LOW');
    });

    test('1 non-auth medium → MEDIUM', function () {
      expect(ctx._aggregateRisk([ind('medium', OTHER)])).toBe('MEDIUM');
    });

    test('2 non-auth mediums → MEDIUM', function () {
      expect(ctx._aggregateRisk([
        ind('medium', OTHER),
        ind('medium', 'URL Shorteners'),
      ])).toBe('MEDIUM');
    });

    test('3 non-auth mediums (weighted sum 2.7) → MEDIUM', function () {
      // Urgency Tactics(1.0) + URL Shorteners(0.7) + Reply-To Mismatch(1.0) = 2.7 < 3.0
      expect(ctx._aggregateRisk([
        ind('medium', OTHER),
        ind('medium', 'URL Shorteners'),
        ind('medium', 'Reply-To Mismatch'),
      ])).toBe('MEDIUM');
    });

    test('1 high → HIGH', function () {
      expect(ctx._aggregateRisk([ind('high', 'Threats & Intimidation')])).toBe('HIGH');
    });

    test('2 highs → HIGH', function () {
      expect(ctx._aggregateRisk([
        ind('high', 'Threats & Intimidation'),
        ind('high', 'Credential Request'),
      ])).toBe('HIGH');
    });

    test('3 highs → CRITICAL', function () {
      expect(ctx._aggregateRisk([
        ind('high', 'Threats & Intimidation'),
        ind('high', 'Credential Request'),
        ind('high', 'DMARC Failure'),
      ])).toBe('CRITICAL');
    });

    test('1 critical → CRITICAL', function () {
      expect(ctx._aggregateRisk([ind('critical', 'Complete Authentication Failure')])).toBe('CRITICAL');
    });

    test('1 critical + 2 highs → CRITICAL', function () {
      expect(ctx._aggregateRisk([
        ind('critical', 'Complete Authentication Failure'),
        ind('high', 'Threats & Intimidation'),
        ind('high', 'Credential Request'),
      ])).toBe('CRITICAL');
    });

  });

  // ── Weak-auth: single indicators (table case 5 and its siblings) ─────────

  describe('single weak-auth indicator', function () {

    test('SPF Warning alone → MEDIUM (table case 5 variant)', function () {
      expect(ctx._aggregateRisk([ind('medium', SPF)])).toBe('MEDIUM');
    });

    test('DKIM Missing alone → MEDIUM (table case 5)', function () {
      expect(ctx._aggregateRisk([ind('medium', DKIM)])).toBe('MEDIUM');
    });

    test('DMARC Not Configured alone → MEDIUM', function () {
      expect(ctx._aggregateRisk([ind('medium', DMARC)])).toBe('MEDIUM');
    });

  });

  // ── Weak-auth: pairs ─────────────────────────────────────────────────────

  describe('pairs of weak-auth indicators', function () {

    test('SPF Warning + DKIM Missing → MEDIUM (not HIGH)', function () {
      expect(ctx._aggregateRisk([
        ind('medium', SPF),
        ind('medium', DKIM),
      ])).toBe('MEDIUM');
    });

    test('SPF Warning + DMARC Not Configured → MEDIUM (not HIGH)', function () {
      expect(ctx._aggregateRisk([
        ind('medium', SPF),
        ind('medium', DMARC),
      ])).toBe('MEDIUM');
    });

    test('DKIM Missing + DMARC Not Configured → MEDIUM (not HIGH)', function () {
      expect(ctx._aggregateRisk([
        ind('medium', DKIM),
        ind('medium', DMARC),
      ])).toBe('MEDIUM');
    });

  });

  // ── Weak-auth: all three ─────────────────────────────────────────────────

  describe('all three weak-auth indicators', function () {

    test('SPF Warning + DKIM Missing + DMARC Not Configured → MEDIUM (table case 1)', function () {
      expect(ctx._aggregateRisk([
        ind('medium', SPF),
        ind('medium', DKIM),
        ind('medium', DMARC),
      ])).toBe('MEDIUM');
    });

  });

  // ── Weak-auth: all three + other mediums ─────────────────────────────────

  describe('all three weak-auth + other medium indicators', function () {

    test('all three + 1 other medium → MEDIUM (weighted sum 2.5)', function () {
      // SPF(0.5) + DKIM(0.5) + DMARC(0.5) + Urgency Tactics(1.0) = 2.5 < 3.0
      expect(ctx._aggregateRisk([
        ind('medium', SPF),
        ind('medium', DKIM),
        ind('medium', DMARC),
        ind('medium', OTHER),
      ])).toBe('MEDIUM');
    });

    test('all three + 2 other mediums → HIGH (weighted sum 3.2)', function () {
      // SPF(0.5) + DKIM(0.5) + DMARC(0.5) + Urgency Tactics(1.0) + URL Shorteners(0.7) = 3.2 ≥ 3.0
      expect(ctx._aggregateRisk([
        ind('medium', SPF),
        ind('medium', DKIM),
        ind('medium', DMARC),
        ind('medium', OTHER),
        ind('medium', 'URL Shorteners'),
      ])).toBe('HIGH');
    });

  });

  // ── Weak-auth: single indicator + other mediums ───────────────────────────

  describe('single weak-auth + other medium indicators', function () {

    test('SPF Warning + 2 other mediums → MEDIUM (weighted sum 2.2)', function () {
      // SPF(0.5) + Urgency Tactics(1.0) + URL Shorteners(0.7) = 2.2 < 3.0
      expect(ctx._aggregateRisk([
        ind('medium', SPF),
        ind('medium', OTHER),
        ind('medium', 'URL Shorteners'),
      ])).toBe('MEDIUM');
    });

    test('DKIM Missing + 2 other mediums → MEDIUM (weighted sum 2.2)', function () {
      // DKIM(0.5) + Urgency Tactics(1.0) + URL Shorteners(0.7) = 2.2 < 3.0
      expect(ctx._aggregateRisk([
        ind('medium', DKIM),
        ind('medium', OTHER),
        ind('medium', 'URL Shorteners'),
      ])).toBe('MEDIUM');
    });

    test('DMARC Not Configured + 2 other mediums → MEDIUM (weighted sum 2.2)', function () {
      // DMARC(0.5) + Urgency Tactics(1.0) + URL Shorteners(0.7) = 2.2 < 3.0
      expect(ctx._aggregateRisk([
        ind('medium', DMARC),
        ind('medium', OTHER),
        ind('medium', 'URL Shorteners'),
      ])).toBe('MEDIUM');
    });

    test('SPF Warning + 1 other medium → MEDIUM (weighted sum 1.5)', function () {
      // SPF(0.5) + Urgency Tactics(1.0) = 1.5; 2 mediums present so mediumCount > 0
      expect(ctx._aggregateRisk([
        ind('medium', SPF),
        ind('medium', OTHER),
      ])).toBe('MEDIUM');
    });

  });

  // ── Weak-auth mixed with high / critical ─────────────────────────────────

  describe('weak-auth mixed with high or critical indicators', function () {

    test('all three weak-auth + 1 high → HIGH (high takes precedence)', function () {
      expect(ctx._aggregateRisk([
        ind('medium', SPF),
        ind('medium', DKIM),
        ind('medium', DMARC),
        ind('high', 'Threats & Intimidation'),
      ])).toBe('HIGH');
    });

    test('all three weak-auth + 1 critical → CRITICAL', function () {
      expect(ctx._aggregateRisk([
        ind('medium', SPF),
        ind('medium', DKIM),
        ind('medium', DMARC),
        ind('critical', 'Complete Authentication Failure'),
      ])).toBe('CRITICAL');
    });

  });

  // ── Hidden Text / Possible Hidden Text weights ────────────────────────────
  //
  // Both categories have reduced weights (Hidden Text: 0.5, Possible Hidden
  // Text: 0.4) because they appear frequently in legitimate commercial email.
  // Even in combination with other common low-weight indicators they rarely
  // reach the 3.0 escalation threshold.

  describe('hidden-text weights (Hidden Text 0.5, Possible Hidden Text 0.4)', function () {

    test('Hidden Text alone → LOW (0.5)', function () {
      expect(ctx._aggregateRisk([ind('low', 'Hidden Text')])).toBe('LOW');
    });

    test('Possible Hidden Text alone → LOW (0.4)', function () {
      expect(ctx._aggregateRisk([ind('low', 'Possible Hidden Text')])).toBe('LOW');
    });

    test('Hidden Text + Possible Hidden Text → LOW (0.9)', function () {
      expect(ctx._aggregateRisk([
        ind('low', 'Hidden Text'),
        ind('low', 'Possible Hidden Text'),
      ])).toBe('LOW');
    });

    test('Hidden Text + Possible Hidden Text + Tracking Pixels → LOW (1.15)', function () {
      // 0.5 + 0.4 + 0.25 = 1.15 < 3.0
      expect(ctx._aggregateRisk([
        ind('low', 'Hidden Text'),
        ind('low', 'Possible Hidden Text'),
        ind('low', 'Tracking Pixels'),
      ])).toBe('LOW');
    });

    test('Hidden Text + Possible Hidden Text + Tracking Pixels + Archive File → LOW (1.75)', function () {
      // 0.5 + 0.4 + 0.25 + 0.6 = 1.75 < 3.0
      expect(ctx._aggregateRisk([
        ind('low', 'Hidden Text'),
        ind('low', 'Possible Hidden Text'),
        ind('low', 'Tracking Pixels'),
        ind('low', 'Archive File'),
      ])).toBe('LOW');
    });

    test('Hidden Text + Tracking Pixels + Archive File → LOW (1.35)', function () {
      // 0.5 + 0.25 + 0.6 = 1.35 < 3.0
      expect(ctx._aggregateRisk([
        ind('low', 'Hidden Text'),
        ind('low', 'Tracking Pixels'),
        ind('low', 'Archive File'),
      ])).toBe('LOW');
    });

    test('Possible Hidden Text + Tracking Pixels + Archive File → LOW (1.25)', function () {
      // 0.4 + 0.25 + 0.6 = 1.25 < 3.0
      expect(ctx._aggregateRisk([
        ind('low', 'Possible Hidden Text'),
        ind('low', 'Tracking Pixels'),
        ind('low', 'Archive File'),
      ])).toBe('LOW');
    });

  });

  // ── Allowlisted weak-auth ─────────────────────────────────────────────────

  describe('allowlisted weak-auth indicators', function () {

    test('all three allowlisted → LOW (allowlisted excluded entirely)', function () {
      expect(ctx._aggregateRisk([
        ind('allowlisted', SPF),
        ind('allowlisted', DKIM),
        ind('allowlisted', DMARC),
      ])).toBe('LOW');
    });

    test('SPF Warning allowlisted + DKIM Missing medium + DMARC Not Configured medium → MEDIUM', function () {
      // Only the two medium weak-auth indicators are grouped; effectiveMedium = 1.
      expect(ctx._aggregateRisk([
        ind('allowlisted', SPF),
        ind('medium', DKIM),
        ind('medium', DMARC),
      ])).toBe('MEDIUM');
    });

    test('all three allowlisted + 3 other mediums → MEDIUM (allowlisted excluded; weighted sum 2.7)', function () {
      // Allowlisted indicators contribute nothing. Urgency Tactics(1.0) + URL Shorteners(0.7)
      // + Reply-To Mismatch(1.0) = 2.7 < 3.0, so result stays MEDIUM.
      expect(ctx._aggregateRisk([
        ind('allowlisted', SPF),
        ind('allowlisted', DKIM),
        ind('allowlisted', DMARC),
        ind('medium', OTHER),
        ind('medium', 'URL Shorteners'),
        ind('medium', 'Reply-To Mismatch'),
      ])).toBe('MEDIUM');
    });

  });

});
