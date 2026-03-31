'use strict';

/**
 * Indicator matching logic.
 *
 * Supports two forms for any string field value in an expected indicator entry:
 *
 *   "plain string"
 *     category / severity → exact match
 *     description         → case-sensitive substring match
 *
 *   "/pattern/flags"
 *     Any field → regex test.  The value must start with '/' and end with '/'
 *     optionally followed by flag characters (g, i, m, s, u, y).
 */

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * For each entry in expectedEntries, asserts that actualIndicators contains
 * at least one indicator that satisfies all fields in that entry.
 *
 * Returns an array of human-readable failure messages.  An empty array means
 * every expected entry was matched — the test passes.
 *
 * @param {Object[]} expectedEntries  Entries from the spec's indicators array.
 * @param {Object[]} actualIndicators Indicators returned by a check*() function.
 * @returns {string[]}
 */
function matchIndicators(expectedEntries, actualIndicators) {
  var failures = [];

  expectedEntries.forEach(function (expected) {
    var matched = actualIndicators.some(function (actual) {
      return _indicatorMatches(expected, actual);
    });

    if (!matched) {
      failures.push(
        'No actual indicator matched the expected entry:\n' +
        '  Expected : ' + JSON.stringify(expected) + '\n' +
        '  Actual   : ' + JSON.stringify(actualIndicators, null, 4)
      );
    }
  });

  return failures;
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

/**
 * Returns true when every field present in `expected` matches the
 * corresponding field in `actual` according to the matching rules above.
 */
function _indicatorMatches(expected, actual) {
  return Object.keys(expected).every(function (field) {
    var expectedValue = expected[field];
    var actualValue   = actual[field];
    var matcher       = _buildMatcher(field, expectedValue);
    return matcher(actualValue);
  });
}

/**
 * Parses a spec field value and returns a matcher function (actualValue → bool).
 *
 * Regex form:   value starts with '/' and ends with '/' + optional flags
 * Plain string: exact match for category/severity; substring for description
 */
function _buildMatcher(field, value) {
  // ── Regex form: /pattern/flags ────────────────────────────────────────────
  var reMatch = /^\/(.+)\/([gimsuy]*)$/.exec(value);
  if (reMatch) {
    var re = new RegExp(reMatch[1], reMatch[2]);
    return function (actual) { return re.test(actual == null ? '' : String(actual)); };
  }

  // ── Plain string ──────────────────────────────────────────────────────────
  if (field === 'description') {
    // Substring match — descriptions are long and change frequently; callers
    // should specify only the meaningful fragment.
    return function (actual) { return (actual == null ? '' : String(actual)).indexOf(value) !== -1; };
  }

  // category, severity, module — exact match
  return function (actual) { return actual === value; };
}

/**
 * Asserts that none of the actualIndicators has a category listed in
 * absentCategories.  Returns an array of human-readable failure messages.
 *
 * @param {string[]} absentCategories  Category names that must not be present.
 * @param {Object[]} actualIndicators  Indicators returned by a check*() function.
 * @returns {string[]}
 */
function assertAbsentCategories(absentCategories, actualIndicators) {
  var failures = [];
  absentCategories.forEach(function (category) {
    var found = actualIndicators.some(function (ind) { return ind.category === category; });
    if (found) {
      failures.push(
        'Expected no indicator with category "' + category + '" but one was found.\n' +
        '  Actual: ' + JSON.stringify(actualIndicators, null, 4)
      );
    }
  });
  return failures;
}

module.exports = { matchIndicators: matchIndicators, assertAbsentCategories: assertAbsentCategories };
