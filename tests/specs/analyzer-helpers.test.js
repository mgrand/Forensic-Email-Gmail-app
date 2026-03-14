'use strict';

/**
 * analyzer-helpers.test.js
 *
 * Unit tests for shared helper functions defined in Analyzer.gs.
 */

const { createAnalyzerContext } = require('../setup/context');

describe('_plural', function () {
  var ctx;

  beforeEach(function () {
    ctx = createAnalyzerContext();
  });

  it('returns the word unchanged when n is 1', function () {
    expect(ctx._plural(1, 'link')).toBe('link');
  });

  it('appends s when n is 0', function () {
    expect(ctx._plural(0, 'link')).toBe('links');
  });

  it('appends s when n is 2', function () {
    expect(ctx._plural(2, 'link')).toBe('links');
  });

  it('appends s when n is greater than 2', function () {
    expect(ctx._plural(10, 'element')).toBe('elements');
  });

  it('works with different word stems', function () {
    expect(ctx._plural(1, 'attachment')).toBe('attachment');
    expect(ctx._plural(3, 'attachment')).toBe('attachments');
    expect(ctx._plural(1, 'image')).toBe('image');
    expect(ctx._plural(2, 'image')).toBe('images');
    expect(ctx._plural(1, 'check')).toBe('check');
    expect(ctx._plural(5, 'check')).toBe('checks');
  });
});
