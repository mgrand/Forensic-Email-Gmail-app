'use strict';

/**
 * all-specs.test.js -- single-file sequential runner (debug / fallback mode)
 *
 * By default, `npm test` runs specs in parallel via the generated test files
 * in specs/generated/ (one file per spec, distributed across Jest workers).
 *
 * This file is intentionally excluded from the default testMatch so it does
 * not double-run alongside the generated files.  Use it when you want all
 * tests in linear order -- useful for reading a clean failure trace:
 *
 *   npm test -- tests/specs/all-specs.test.js
 *
 * Adding a test still requires no changes here:
 *   1. Place a .eml file under test-emails/.
 *   2. Add a .json spec file under test-specs/.
 *   3. Run `npm test` -- done.
 */

const { loadAllSpecs } = require('../lib/spec-loader');
const runSpec          = require('./run-spec');

var allSpecs = loadAllSpecs();

if (allSpecs.length === 0) {
  describe('Forensic Email module tests', function () {
    test('No spec files found -- add .json files to test-specs/ to begin', function () {});
  });
} else {
  allSpecs.forEach(function (item) {
    runSpec(item.specPath);
  });
}
