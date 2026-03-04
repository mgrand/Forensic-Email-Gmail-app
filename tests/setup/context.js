'use strict';

const vm   = require('vm');
const fs   = require('fs');
const path = require('path');

const SRC_DIR = path.resolve(__dirname, '../../src');

// Source files loaded in dependency order: Config first (constants), then
// Analyzer (shared helpers), then all Check* modules.
var ANALYZER_FILES = [
  'Config.gs',
  'Analyzer.gs',
  'CheckAuth.gs',
  'CheckSpoofing.gs',
  'CheckTyposquatting.gs',
  'CheckLinks.gs',
  'CheckUrgency.gs',
  'CheckCredentials.gs',
  'CheckAttachments.gs',
  'CheckHtml.gs'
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

  var context = Object.assign(
    {
      // Google API stubs visible to source files at load time and call time.
      GmailApp:          gmailMock.create(),
      PropertiesService: propsMock.create(),
      Logger:            loggerMock.create(),

      // Make console available in case any debug logging uses it directly.
      console: console,
    },
    overrides || {}
  );

  vm.createContext(context);

  ANALYZER_FILES.forEach(function(file) {
    var src = fs.readFileSync(path.join(SRC_DIR, file), 'utf8');
    vm.runInContext(src, context);
  });

  return context;
}

module.exports = { createAnalyzerContext };
