'use strict';

const vm   = require('vm');
const fs   = require('fs');
const path = require('path');
const { createInstrumenter } = require('istanbul-lib-instrument');

// One instrumenter instance shared across all createAnalyzerContext() calls.
const instrumenter = createInstrumenter({ esModules: false, compact: false });

const SRC_DIR = path.resolve(__dirname, '../../src');

// Source files loaded in dependency order: Config first (constants), then
// BayesWeights (NB lookup tables), then Analyzer (shared helpers), then all
// Check* modules.
var ANALYZER_FILES = [
  'core/Config.js',
  'core/BayesWeights.js',
  'core/Analyzer.js',
  'core/CheckAuth.js',
  'core/CheckRouting.js',
  'core/CheckTyposquatting.js',
  'core/CheckLinks.js',
  'core/CheckUrgency.js',
  'core/CheckCredentials.js',
  'core/CheckAttachments.js',
  'core/CheckHtml.js'
];

/**
 * Builds a fresh Node.js vm context with all analyzer source files loaded,
 * making all check*() and analyzeEmailLocally() functions available as
 * properties of the returned context object.
 *
 * A new context is created for every call so that module-level state
 * (e.g. constants defined with `var`) is fully isolated between tests.
 * src/core/ no longer references PropertiesService or GmailApp, so neither
 * mock is injected here.  Pass trustState directly to check functions.
 *
 * @param {Object} [overrides] Optional additional globals to inject.
 * @returns {Object} The vm context — call ctx.checkAuthentication(headers, from)
 *   etc. to invoke individual module functions.
 */
function createAnalyzerContext(overrides) {
  var loggerMock = require('../mocks/logger');

  // Share Jest's coverage object with the vm so that instrumented core source
  // files write their hit-counts into the same store Jest reports on.
  global.__coverage__ = global.__coverage__ || {};

  var context = Object.assign(
    {
      Logger:  loggerMock.create(),
      console: console,
      __coverage__: global.__coverage__,
    },
    overrides || {}
  );

  vm.createContext(context);

  ANALYZER_FILES.forEach(function(file) {
    var filePath = path.join(SRC_DIR, file);
    var src      = fs.readFileSync(filePath, 'utf8');
    var instrumented = instrumenter.instrumentSync(src, filePath);
    vm.runInContext(instrumented, context);
  });

  return context;
}

module.exports = { createAnalyzerContext };
