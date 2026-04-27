'use strict';

const vm   = require('vm');
const fs   = require('fs');
const path = require('path');
const { createInstrumenter } = require('istanbul-lib-instrument');

const instrumenter = createInstrumenter({ esModules: false, compact: false });

const SRC_DIR = path.resolve(__dirname, '../../src');

// All source files in dependency order — Config and Settings first, then
// Analyzer + Check modules, then Cards, and finally Main.
var ALL_FILES = [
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
  'core/CheckHtml.gs',
  'gmail-addon/Settings.gs',
  'gmail-addon/Cards.gs',
  'gmail-addon/TrustActions.gs',
  'gmail-addon/TrustState.gs',
  'gmail-addon/Main.gs',
];

/**
 * Builds a fresh vm context with all source files loaded and full mocks,
 * suitable for testing Main.gs trigger functions end-to-end.
 *
 * @param {Object} [overrides] Optional additional globals.
 * @returns {Object} The vm context.
 */
function createMainContext(overrides) {
  var gmailMock  = require('../mocks/gmail-app');
  var cardsMock  = require('../mocks/card-service');
  var propsMock  = require('../mocks/properties-service');
  var loggerMock = require('../mocks/logger');

  global.__coverage__ = global.__coverage__ || {};

  var context = Object.assign(
    {
      GmailApp:          gmailMock.create(),
      CardService:       cardsMock.create(),
      PropertiesService: propsMock.create(),
      Logger:            loggerMock.create(),
      console:           console,
      Session: {
        getScriptTimeZone: function () { return 'America/New_York'; }
      },
      Utilities: {
        formatDate: function (date, tz, pattern) {
          // Return a fixed date/timestamp for tests that don't override Utilities.
          return pattern === 'yyyy-MM-dd'
            ? '2026-01-01'
            : '2026-01-01T00:00:00-0500';
        }
      },
      // Coverage sink: instrumented .gs files write here via __coverage__[path].
      __coverage__: global.__coverage__,
    },
    overrides || {}
  );

  vm.createContext(context);

  ALL_FILES.forEach(function(file) {
    var filePath = path.join(SRC_DIR, file);
    var src      = fs.readFileSync(filePath, 'utf8');
    var instrumented = instrumenter.instrumentSync(src, filePath);
    vm.runInContext(instrumented, context);
  });

  return context;
}

module.exports = { createMainContext };
