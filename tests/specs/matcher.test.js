'use strict';

/**
 * matcher.test.js
 *
 * Unit tests for tests/lib/matcher.js — covers both failure paths:
 *   - matchIndicators: returns failure messages when no actual indicator matches
 *   - assertAbsentCategories: returns failure messages when a forbidden category
 *     is present in the actual indicators
 */

const { matchIndicators, assertAbsentCategories } = require('../lib/matcher');

// ---------------------------------------------------------------------------
// matchIndicators
// ---------------------------------------------------------------------------

describe('matchIndicators()', function () {
  var actual = [
    { module: 'Authentication', severity: 'high', category: 'SPF Fail', description: 'spf=fail' }
  ];

  test('returns empty array when all expected entries are matched', function () {
    var expected = [{ severity: 'high', description: 'spf=fail' }];
    expect(matchIndicators(expected, actual)).toEqual([]);
  });

  test('returns failure message when no actual indicator matches an expected entry', function () {
    var expected = [{ severity: 'critical', description: 'spf=fail' }];
    var failures  = matchIndicators(expected, actual);
    expect(failures.length).toBe(1);
    expect(failures[0]).toContain('No actual indicator matched');
  });

  test('returns one failure per unmatched expected entry', function () {
    var expected = [
      { severity: 'critical', description: 'missing-one' },
      { severity: 'low',      description: 'missing-two' }
    ];
    var failures = matchIndicators(expected, actual);
    expect(failures.length).toBe(2);
  });

  test('regex description match works', function () {
    var expected = [{ description: '/spf=.+/' }];
    expect(matchIndicators(expected, actual)).toEqual([]);
  });

  test('plain string description match is substring', function () {
    var expected = [{ description: 'spf' }];
    expect(matchIndicators(expected, actual)).toEqual([]);
  });

  test('exact severity match fails when value differs', function () {
    var expected = [{ severity: 'low' }];
    var failures  = matchIndicators(expected, actual);
    expect(failures.length).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// assertAbsentCategories
// ---------------------------------------------------------------------------

describe('assertAbsentCategories()', function () {
  var actual = [
    { module: 'Links', severity: 'medium', category: 'IP Address Link', description: 'http://1.2.3.4' }
  ];

  test('returns empty array when none of the absent categories appear', function () {
    var failures = assertAbsentCategories(['SPF Fail', 'DKIM Fail'], actual);
    expect(failures).toEqual([]);
  });

  test('returns failure message when a forbidden category is present', function () {
    var failures = assertAbsentCategories(['IP Address Link'], actual);
    expect(failures.length).toBe(1);
    expect(failures[0]).toContain('Expected no indicator with category "IP Address Link"');
  });

  test('returns one failure per forbidden category that is present', function () {
    var actual2 = [
      { category: 'Cat A' },
      { category: 'Cat B' }
    ];
    var failures = assertAbsentCategories(['Cat A', 'Cat B', 'Cat C'], actual2);
    expect(failures.length).toBe(2);
  });
});
