'use strict';

const vm   = require('vm');
const fs   = require('fs');
const path = require('path');

const SRC_DIR = path.resolve(__dirname, '../../src');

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

  var cardsSrc = fs.readFileSync(path.join(SRC_DIR, 'Cards.gs'), 'utf8');
  vm.runInContext(cardsSrc, context);

  return context;
}

module.exports = { createCardsContext };
