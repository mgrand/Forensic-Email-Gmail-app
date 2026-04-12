'use strict';

/**
 * email-loader.test.js
 *
 * Unit tests for tests/lib/email-loader.js.  Covers the error path when a
 * fixture file does not exist, all msgMock accessor methods, and the attachment
 * mock (getContentType, getSize).
 */

const { loadEmail } = require('../lib/email-loader');

// ---------------------------------------------------------------------------
// Error path — fixture not found
// ---------------------------------------------------------------------------

test('loadEmail throws when the .eml file does not exist', async function () {
  await expect(loadEmail('nonexistent/does-not-exist.eml'))
    .rejects
    .toThrow('Email fixture not found');
});

// ---------------------------------------------------------------------------
// msgMock accessor methods (lines 165-170)
// ---------------------------------------------------------------------------

describe('msgMock accessor methods', function () {
  var loaded;

  beforeAll(async function () {
    loaded = await loadEmail('legitimate/clean-newsletter.eml');
  });

  test('getSubject() returns a string', function () {
    expect(typeof loaded.msgMock.getSubject()).toBe('string');
  });

  test('getFrom() returns a string', function () {
    expect(typeof loaded.msgMock.getFrom()).toBe('string');
  });

  test('getDate() returns a Date', function () {
    expect(loaded.msgMock.getDate()).toBeInstanceOf(Date);
  });

  test('getPlainBody() returns a string', function () {
    expect(typeof loaded.msgMock.getPlainBody()).toBe('string');
  });

  test('getBody() returns a string', function () {
    expect(typeof loaded.msgMock.getBody()).toBe('string');
  });

  test('getHeader() returns a string', function () {
    var result = loaded.msgMock.getHeader('from');
    expect(typeof result).toBe('string');
  });
});

// ---------------------------------------------------------------------------
// Attachment mock methods (lines 181-182)
// ---------------------------------------------------------------------------

describe('attachment mock — getContentType and getSize', function () {
  var attachments;

  beforeAll(async function () {
    var loaded = await loadEmail('edge-cases/double-extension-attachment.eml');
    attachments = loaded.msgMock.getAttachments();
  });

  test('getAttachments() returns at least one attachment', function () {
    expect(attachments.length).toBeGreaterThan(0);
  });

  test('getContentType() returns a string', function () {
    expect(typeof attachments[0].getContentType()).toBe('string');
  });

  test('getSize() returns a number', function () {
    expect(typeof attachments[0].getSize()).toBe('number');
  });
});
