'use strict';

const vm   = require('vm');
const fs   = require('fs');
const path = require('path');
const { createInstrumenter } = require('istanbul-lib-instrument');

const instrumenter = createInstrumenter({ esModules: false, compact: false });

const SRC_DIR = path.resolve(__dirname, '../../src');

// Cards.gs depends on Config.gs (for PROP_STATISTICS and CONFIG constants) and
// Settings.gs (for getModuleSettings()).  TrustActions.gs depends on Cards.gs
// (buildResultCard, _formatSeverityBadge) and Analyzer.gs helpers
// (_aggregateRisk, _buildSummary).  Load order: Config → Analyzer → Settings
// → Cards → TrustActions.
var CARDS_FILES = [
  'core/Config.gs',
  'core/Analyzer.gs',
  'gmail-addon/Settings.gs',
  'gmail-addon/Cards.gs',
  'gmail-addon/TrustActions.gs',
];

/**
 * Builds a fresh Node.js vm context that contains Google API mocks and has
 * Cards.gs executed inside it, making all card-building functions available
 * as properties of the returned context object.
 *
 * A new context is created for every call so that module-level state inside
 * Cards.gs (e.g. MODULE_CONFIG, FORENSIC_EMAIL_ICON_URL) and the
 * PropertiesService in-memory store are fully isolated between tests.
 *
 * @param {Object} [overrides] Optional additional globals to inject.
 * @returns {Object} The vm context — call ctx.buildResultCard(result) etc.
 */
function createCardsContext(overrides) {
  var cardsMock  = require('../mocks/card-service');
  var propsMock  = require('../mocks/properties-service');
  var loggerMock = require('../mocks/logger');

  global.__coverage__ = global.__coverage__ || {};

  var context = Object.assign(
    {
      CardService:       cardsMock.create(),
      PropertiesService: propsMock.create(),
      Logger:            loggerMock.create(),
      console:           console,
      // _getUserTimezone is defined in Main.gs, which is not loaded in the cards
      // context. Provide a stub so Cards.gs can call it from _buildStatisticsSection.
      _getUserTimezone: function () { return 'America/New_York'; },
      Utilities: {
        formatDate: function (date, tz, pattern) {
          if (pattern === 'yyyy-MM-dd') return '2026-01-01';
          if (pattern === 'h:mm a')     return '12:00 AM';
          if (pattern === 'MMM d, h:mm a') return 'Jan 1, 12:00 AM';
          return '2026-01-01T00:00:00-0500';
        }
      },
    },
    Object.assign({ __coverage__: global.__coverage__ }, overrides || {})
  );

  vm.createContext(context);

  CARDS_FILES.forEach(function(file) {
    var filePath = path.join(SRC_DIR, file);
    var src      = fs.readFileSync(filePath, 'utf8');
    var instrumented = instrumenter.instrumentSync(src, filePath);
    vm.runInContext(instrumented, context);
  });

  return context;
}

module.exports = { createCardsContext };
