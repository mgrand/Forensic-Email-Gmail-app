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
  'core/Config.gs',
  'core/BayesWeights.gs',
  'core/Analyzer.gs',
  'core/CheckAuth.gs',
  'core/CheckRouting.gs',
  'core/CheckTyposquatting.gs',
  'core/CheckLinks.gs',
  'core/CheckUrgency.gs',
  'core/CheckCredentials.gs',
  'core/CheckAttachments.gs',
  'core/CheckHtml.gs'
];

/**
 * Builds a fresh Node.js vm context that contains Google API mocks and has
 * all analyzer source files executed inside it, making all check*() functions
 * available as properties of the returned context object.
 *
 * A new context is created for every call so that module-level state
 * (e.g. constants defined with `var`) and the PropertiesService in-memory
 * store are fully isolated between module runs.
 *
 * @param {Object} [overrides] Optional additional globals to inject into the
 *   context, e.g. a custom PropertiesService with pre-populated properties.
 * @returns {Object} The vm context — call ctx.checkAuthentication(emailData)
 *   etc. to invoke individual module functions.
 */
function createAnalyzerContext(overrides) {
  var gmailMock  = require('../mocks/gmail-app');
  var propsMock  = require('../mocks/properties-service');
  var loggerMock = require('../mocks/logger');

  // Share Jest's coverage object with the vm so that instrumented .gs source
  // files write their hit-counts into the same store Jest reports on.
  global.__coverage__ = global.__coverage__ || {};

  var context = Object.assign(
    {
      // Google API stubs visible to source files at load time and call time.
      GmailApp:          gmailMock.create(),
      PropertiesService: propsMock.create(),
      Logger:            loggerMock.create(),

      // Make console available in case any debug logging uses it directly.
      console: console,

      // Coverage sink: instrumented .gs files write here via __coverage__[path].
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
