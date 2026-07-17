'use strict';

/**
 * Logger stub.
 *
 * The core modules call Logger.log() for diagnostics. This stub forwards it to
 * console.log() so that logging inside Analyzer.js is visible during test runs
 * without causing a ReferenceError.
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
