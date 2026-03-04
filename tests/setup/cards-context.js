'use strict';

const vm   = require('vm');
const fs   = require('fs');
const path = require('path');

const SRC_DIR = path.resolve(__dirname, '../../src');

// Cards.gs depends on Settings.gs for getModuleSettings() (called by
// buildSettingsCard).  Load order matters: Settings first, then Cards.
var CARDS_FILES = ['Settings.gs', 'Cards.gs'];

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

  var context = Object.assign(
    {
      CardService:       cardsMock.create(),
      PropertiesService: propsMock.create(),
      Logger:            loggerMock.create(),
      console:           console,
    },
    overrides || {}
  );

  vm.createContext(context);

  CARDS_FILES.forEach(function(file) {
    var src = fs.readFileSync(path.join(SRC_DIR, file), 'utf8');
    vm.runInContext(src, context);
  });

  return context;
}

module.exports = { createCardsContext };
