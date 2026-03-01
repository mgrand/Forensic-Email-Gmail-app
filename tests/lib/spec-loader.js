'use strict';

const fs   = require('fs');
const path = require('path');

const SPEC_DIR = path.resolve(__dirname, '../../test-specs');

/**
 * Recursively discovers every .json file under test-specs/ and returns an
 * array of { specPath, specName, spec } objects, sorted by specPath so that
 * the Jest output order is deterministic.
 *
 * specPath — absolute path to the .json file
 * specName — path relative to test-specs/ (used as the Jest describe label)
 * spec     — parsed JSON object
 *
 * Returns an empty array if test-specs/ does not exist or contains no .json
 * files — in that case all-specs.test.js emits a placeholder test instead
 * of failing with an error.
 *
 * @returns {{ specPath: string, specName: string, spec: Object }[]}
 */
function loadAllSpecs() {
  return _findJsonFiles(SPEC_DIR)
    .sort()
    .map(function (specPath) {
      return {
        specPath: specPath,
        specName: path.relative(SPEC_DIR, specPath),
        spec:     JSON.parse(fs.readFileSync(specPath, 'utf8')),
      };
    });
}

/**
 * Returns the absolute paths of all .json files found recursively under dir.
 * Returns [] if dir does not exist.
 */
function _findJsonFiles(dir) {
  var results = [];
  if (!fs.existsSync(dir)) return results;

  fs.readdirSync(dir, { withFileTypes: true }).forEach(function (entry) {
    var fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results = results.concat(_findJsonFiles(fullPath));
    } else if (entry.isFile() && entry.name.endsWith('.json')) {
      results.push(fullPath);
    }
  });

  return results;
}

module.exports = { loadAllSpecs: loadAllSpecs };
