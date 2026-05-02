'use strict';

// Generate per-spec test files synchronously before Jest discovers tests.
// This runs at config-load time so the files exist when test discovery begins.
require('./setup/generate-tests')();

module.exports = {
  // Only the generated per-spec files are discovered by default.
  // Run `npm test -- tests/specs/all-specs.test.js` for sequential debug mode.
  testMatch: ['<rootDir>/specs/generated/**/*.test.js'],

  // Allow up to 30 seconds per test — mailparser can be slow on large .eml files.
  testTimeout: 30000,

  testEnvironment: 'node',

  // Use half the available CPU cores so the OS and other tools stay responsive.
  maxWorkers: '50%',
};
