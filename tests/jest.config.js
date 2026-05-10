'use strict';

// Generate per-spec test files synchronously before Jest discovers tests.
// This runs at config-load time so the files exist when test discovery begins.
require('./setup/generate-tests')();

module.exports = {
  // Two groups of tests run by default:
  //   1. The generated per-spec files (one .test.js per JSON spec, distributed
  //      across workers).  These are the data-driven module assertions.
  //   2. Hand-written unit tests directly under tests/specs/ (analyzer
  //      helpers, card builders, mocks, etc.).
  // all-specs.test.js is excluded — it iterates every spec sequentially in a
  // single worker for debug runs and is redundant with the generated files.
  testMatch: [
    '<rootDir>/specs/generated/**/*.test.js',
    '<rootDir>/specs/*.test.js',
    '<rootDir>/specs/extension/**/*.test.js',
  ],
  testPathIgnorePatterns: ['/node_modules/', '/specs/all-specs\\.test\\.js$'],

  // Allow up to 30 seconds per test — mailparser can be slow on large .eml files.
  testTimeout: 30000,

  testEnvironment: 'node',

  // Use half the available CPU cores so the OS and other tools stay responsive.
  maxWorkers: '50%',
};
