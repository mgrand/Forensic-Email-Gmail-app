'use strict';

/**
 * Logger stub.
 *
 * Apps Script's Logger.log() is forwarded to console.log() so that any
 * diagnostic logging inside Analyzer.gs is visible during test runs without
 * causing a ReferenceError.
 */
function create() {
  return {
    log: function () {
      // Forward to console so output is visible with --verbose / --silent flags.
      console.log.apply(console, ['[Logger]'].concat(Array.prototype.slice.call(arguments)));
    },
  };
}

module.exports = { create };
