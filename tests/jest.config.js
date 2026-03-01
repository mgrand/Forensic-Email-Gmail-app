'use strict';

module.exports = {
  // Only the single auto-discovering file under specs/ is a Jest entry point.
  testMatch: ['**/specs/**/*.test.js'],

  // Allow up to 30 seconds per test — mailparser can be slow on large .eml files.
  testTimeout: 30000,

  // Always run tests serially within a file; each module gets its own fresh
  // vm context so there is no shared state to worry about between test files.
  testEnvironment: 'node',
};
