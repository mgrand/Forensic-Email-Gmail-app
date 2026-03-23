'use strict';

/**
 * aggregate-risk.test.js
 *
 * Unit tests for _aggregateRisk() in Analyzer.gs.
 *
 * Covers:
 *   - Baseline behavior (no weak-auth indicators)
 *   - Each weak-auth indicator alone (SPF Warning, DKIM Missing, DMARC Not Configured)
 *   - All three pairs of weak-auth indicators
 *   - All three weak-auth indicators together (table case 1)
 *   - All three + 1 other medium (table case 2)
 *   - All three + 2 other mediums (table case 3)
 *   - Single weak-auth + 2 other mediums (table case 4)
 *   - Single weak-auth alone (table case 5)
 *   - Weak-auth mixed with high / critical indicators
 *   - Allowlisted weak-auth indicators (excluded from roll-up)
 *   - Hidden Text + Possible Hidden Text grouping (counted as 1 low toward threshold)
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

    test('3 lows → MEDIUM', function () {
      expect(ctx._aggregateRisk([
        ind('low', 'Archive File'),
        ind('low', 'Tracking Pixels'),
        ind('low', 'Hidden Text'),
      ])).toBe('MEDIUM');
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

    test('3 non-auth mediums → HIGH', function () {
      expect(ctx._aggregateRisk([
        ind('medium', OTHER),
        ind('medium', 'URL Shorteners'),
        ind('medium', 'Reply-To Mismatch'),
      ])).toBe('HIGH');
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

    test('all three + 1 other medium → MEDIUM (table case 2, effectiveMedium = 2)', function () {
      expect(ctx._aggregateRisk([
        ind('medium', SPF),
        ind('medium', DKIM),
        ind('medium', DMARC),
        ind('medium', OTHER),
      ])).toBe('MEDIUM');
    });

    test('all three + 2 other mediums → HIGH (table case 3, effectiveMedium = 3)', function () {
      expect(ctx._aggregateRisk([
        ind('medium', SPF),
        ind('medium', DKIM),
        ind('medium', DMARC),
        ind('medium', OTHER),
        ind('medium', 'URL Shorteners'),
      ])).toBe('HIGH');
    });

  });

  // ── Weak-auth: single indicator + other mediums (table case 4) ───────────

  describe('single weak-auth + other medium indicators', function () {

    test('SPF Warning + 2 other mediums → HIGH (table case 4, effectiveMedium = 3)', function () {
      expect(ctx._aggregateRisk([
        ind('medium', SPF),
        ind('medium', OTHER),
        ind('medium', 'URL Shorteners'),
      ])).toBe('HIGH');
    });

    test('DKIM Missing + 2 other mediums → HIGH (effectiveMedium = 3)', function () {
      expect(ctx._aggregateRisk([
        ind('medium', DKIM),
        ind('medium', OTHER),
        ind('medium', 'URL Shorteners'),
      ])).toBe('HIGH');
    });

    test('DMARC Not Configured + 2 other mediums → HIGH (effectiveMedium = 3)', function () {
      expect(ctx._aggregateRisk([
        ind('medium', DMARC),
        ind('medium', OTHER),
        ind('medium', 'URL Shorteners'),
      ])).toBe('HIGH');
    });

    test('SPF Warning + 1 other medium → MEDIUM (effectiveMedium = 2)', function () {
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

  // ── Hidden Text / Possible Hidden Text grouping ───────────────────────────
  //
  // Both categories describe the same underlying signal (concealed content).
  // When both are present they count as 1 low indicator, not 2, so they cannot
  // tip a 1-low email to MEDIUM on their own.

  describe('hidden-text grouping (Hidden Text + Possible Hidden Text = 1 low)', function () {

    test('Hidden Text alone → LOW', function () {
      expect(ctx._aggregateRisk([ind('low', 'Hidden Text')])).toBe('LOW');
    });

    test('Possible Hidden Text alone → LOW', function () {
      expect(ctx._aggregateRisk([ind('low', 'Possible Hidden Text')])).toBe('LOW');
    });

    test('Hidden Text + Possible Hidden Text → LOW (group counts as 1, not 2)', function () {
      expect(ctx._aggregateRisk([
        ind('low', 'Hidden Text'),
        ind('low', 'Possible Hidden Text'),
      ])).toBe('LOW');
    });

    test('Hidden Text + Possible Hidden Text + 1 other low → LOW (effectiveLow = 2)', function () {
      expect(ctx._aggregateRisk([
        ind('low', 'Hidden Text'),
        ind('low', 'Possible Hidden Text'),
        ind('low', 'Tracking Pixels'),
      ])).toBe('LOW');
    });

    test('Hidden Text + Possible Hidden Text + 2 other lows → MEDIUM (effectiveLow = 3)', function () {
      expect(ctx._aggregateRisk([
        ind('low', 'Hidden Text'),
        ind('low', 'Possible Hidden Text'),
        ind('low', 'Tracking Pixels'),
        ind('low', 'Archive File'),
      ])).toBe('MEDIUM');
    });

    test('Hidden Text alone + 2 other lows → MEDIUM (single instance counts normally)', function () {
      expect(ctx._aggregateRisk([
        ind('low', 'Hidden Text'),
        ind('low', 'Tracking Pixels'),
        ind('low', 'Archive File'),
      ])).toBe('MEDIUM');
    });

    test('Possible Hidden Text alone + 2 other lows → MEDIUM (single instance counts normally)', function () {
      expect(ctx._aggregateRisk([
        ind('low', 'Possible Hidden Text'),
        ind('low', 'Tracking Pixels'),
        ind('low', 'Archive File'),
      ])).toBe('MEDIUM');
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

    test('all three allowlisted + 3 other mediums → HIGH (allowlisted do not reduce other counts)', function () {
      expect(ctx._aggregateRisk([
        ind('allowlisted', SPF),
        ind('allowlisted', DKIM),
        ind('allowlisted', DMARC),
        ind('medium', OTHER),
        ind('medium', 'URL Shorteners'),
        ind('medium', 'Reply-To Mismatch'),
      ])).toBe('HIGH');
    });

  });

});
