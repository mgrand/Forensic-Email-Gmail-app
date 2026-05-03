'use strict';

/**
 * routing-unit.test.js
 *
 * Unit tests for checkEmailRouting() that require crafted inputs not
 * reproducible from real .eml files — e.g. headers containing raw null
 * bytes, which mailparser sanitizes before they reach the spec-based tests.
 */

const { createAnalyzerContext } = require('../setup/context');

function makeHeaders(overrides) {
  return Object.assign({
    authResults: '', arcAuthResults: '',
    fromValues: [], dateValues: [], messageIdValues: [], subjectValues: [],
    replyTo: '', to: '', cc: '', bcc: '',
    deliveredTo: '', deliveredToCount: 0, deliveredToAll: [],
    sender: '', returnPath: '',
    xYahooForwarded: '', xGoogleOriginalFrom: '', resentFrom: '', resentSender: '',
    receivedCount: 0, xReceivedCount: 0,
    dkimSignature: '', xForwardedTo: '', xOriginalTo: '', xGoogleSmtpSource: ''
  }, overrides);
}

// ─────────────────────────────────────────────────────────────────────────────
// Control Characters in Header
// ─────────────────────────────────────────────────────────────────────────────

describe('checkEmailRouting — Control Characters in Header', function () {
  var ctx;
  beforeAll(function () { ctx = createAnalyzerContext(); });

  test('null byte in To header produces high-severity indicator', function () {
    var headers = makeHeaders({ to: 'victim\x00@victim.com' });
    var indicators = ctx.checkEmailRouting(headers, 'sender@example.com', '', '', '', {});
    var ind = indicators.find(function (i) { return i.category === 'Control Characters in Header'; });
    expect(ind).toBeDefined();
    expect(ind.severity).toBe('high');
    expect(ind.description).toMatch(/To header/);
    expect(ind.description).toMatch(/null byte/);
  });

  test('null byte in From header produces high-severity indicator', function () {
    var headers = makeHeaders({ to: 'victim@victim.com' });
    var from = 'attacker\x00@evil.com';
    var indicators = ctx.checkEmailRouting(headers, from, '', '', '', {});
    var ind = indicators.find(function (i) { return i.category === 'Control Characters in Header'; });
    expect(ind).toBeDefined();
    expect(ind.severity).toBe('high');
    expect(ind.description).toMatch(/From header/);
    expect(ind.description).toMatch(/null byte/);
  });

  test('non-null C0 control character in Subject produces high-severity indicator naming the hex code', function () {
    var headers = makeHeaders({ to: 'victim@victim.com' });
    var indicators = ctx.checkEmailRouting(headers, 'sender@example.com', 'Hello\x01World', '', '', {});
    var ind = indicators.find(function (i) { return i.category === 'Control Characters in Header'; });
    expect(ind).toBeDefined();
    expect(ind.severity).toBe('high');
    expect(ind.description).toMatch(/Subject header/);
    expect(ind.description).toMatch(/\\x01/);
  });

  test('null byte obfuscating onerror produces both control-char and injection indicators', function () {
    var headers = makeHeaders({ to: 'victim<img src=x one\x00rror=alert(1)>@victim.com' });
    var indicators = ctx.checkEmailRouting(headers, 'sender@example.com', '', '', '', {});
    var ctrlInd = indicators.find(function (i) { return i.category === 'Control Characters in Header'; });
    var injInd  = indicators.find(function (i) { return i.category === 'Header Injection Attack'; });
    expect(ctrlInd).toBeDefined();
    expect(injInd).toBeDefined();
  });

  test('clean headers produce no control-character indicator', function () {
    var headers = makeHeaders({ to: 'victim@victim.com' });
    var indicators = ctx.checkEmailRouting(headers, 'sender@example.com', 'Hello', '', '', {});
    var ind = indicators.find(function (i) { return i.category === 'Control Characters in Header'; });
    expect(ind).toBeUndefined();
  });

  test('tab (\\x09) in header does not trigger — it is legal whitespace', function () {
    var headers = makeHeaders({ to: 'victim@victim.com', replyTo: 'reply\x09@example.com' });
    var indicators = ctx.checkEmailRouting(headers, 'sender@example.com', '', '', '', {});
    var ind = indicators.find(function (i) { return i.category === 'Control Characters in Header'; });
    expect(ind).toBeUndefined();
  });
});
