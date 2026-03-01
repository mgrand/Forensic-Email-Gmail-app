'use strict';

const vm   = require('vm');
const fs   = require('fs');
const path = require('path');

const SRC_DIR = path.resolve(__dirname, '../../src');

/**
 * Builds a fresh Node.js vm context that contains Google API mocks and has
 * Analyzer.gs executed inside it, making all check*() functions available
 * as properties of the returned context object.
 *
 * A new context is created for every call so that module-level state inside
 * Analyzer.gs (e.g. constants defined with `var`) and the PropertiesService
 * in-memory store are fully isolated between module runs.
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
      // Google API stubs visible to Analyzer.gs at load time and call time.
      GmailApp:          gmailMock.create(),
      PropertiesService: propsMock.create(),
      Logger:            loggerMock.create(),

      // Make console available in case any debug logging uses it directly.
      console: console,
    },
    overrides || {}
  );

  vm.createContext(context);

  var analyzerSrc = fs.readFileSync(path.join(SRC_DIR, 'Analyzer.gs'), 'utf8');
  vm.runInContext(analyzerSrc, context);

  return context;
}

module.exports = { createAnalyzerContext };
