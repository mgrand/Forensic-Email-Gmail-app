'use strict';

const vm   = require('vm');
const fs   = require('fs');
const path = require('path');

const SRC_DIR = path.resolve(__dirname, '../../src');

// All source files in dependency order — Config and Settings first, then
// Analyzer + Check modules, then Cards, and finally Main.
var ALL_FILES = [
  'Config.gs',
  'Settings.gs',
  'Analyzer.gs',
  'CheckAuth.gs',
  'CheckSpoofing.gs',
  'CheckTyposquatting.gs',
  'CheckLinks.gs',
  'CheckUrgency.gs',
  'CheckCredentials.gs',
  'CheckAttachments.gs',
  'CheckHtml.gs',
  'Cards.gs',
  'Main.gs'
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

  var context = Object.assign(
    {
      GmailApp:          gmailMock.create(),
      CardService:       cardsMock.create(),
      PropertiesService: propsMock.create(),
      Logger:            loggerMock.create(),
      console:           console,
    },
    overrides || {}
  );

  vm.createContext(context);

  ALL_FILES.forEach(function(file) {
    var src = fs.readFileSync(path.join(SRC_DIR, file), 'utf8');
    vm.runInContext(src, context);
  });

  return context;
}

module.exports = { createMainContext };
