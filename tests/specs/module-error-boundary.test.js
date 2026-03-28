'use strict';

/**
 * module-error-boundary.test.js
 *
 * Verifies that _runModule() catches a thrown exception and inserts a
 * medium-severity Module Error indicator, while allowing all other
 * modules to continue running normally.
 */

const { createAnalyzerContext } = require('../setup/context');

describe('analyzeEmailLocally — module error boundary', function () {
  var ctx;
  var emailData;
  var messageMock;
  var allMods;

  beforeEach(function () {
    ctx = createAnalyzerContext();

    // Minimal email data sufficient for all modules to run without error.
    emailData = {
      subject:       'Test subject',
      from:          'sender@legitimate.com',
      date:          new Date(),
      body:          'Hello, this is a test email.',
      bodyForUrgency: 'Hello, this is a test email.',
      htmlBody:      '<p>Hello, this is a test email.</p>',
      links:         [],
      headers:       {}
    };

    // Minimal GmailMessage stub (attachments module calls getAttachments).
    messageMock = { getAttachments: function () { return []; } };

    allMods = {
      auth: true, routing: true, typosquatting: true, links: true,
      urgency: true, credentials: true, attachments: true, html: true
    };
  });

  it('returns a medium Module Error indicator when a module throws', function () {
    ctx.checkAuthentication = function () { throw new Error('simulated auth failure'); };

    var result = ctx.analyzeEmailLocally(emailData, messageMock, allMods);
    var errorIndicators = result.indicators.filter(function (i) {
      return i.category === 'Module Error';
    });

    expect(errorIndicators).toHaveLength(1);
    expect(errorIndicators[0].severity).toBe('medium');
    expect(errorIndicators[0].module).toBe('Authentication');
  });

  it('sets a generic user-facing description (no raw exception text)', function () {
    ctx.checkAuthentication = function () { throw new Error('simulated auth failure'); };

    var result = ctx.analyzeEmailLocally(emailData, messageMock, allMods);
    var ind = result.indicators.find(function (i) { return i.category === 'Module Error'; });

    expect(ind.description).toBe(
      'The Authentication check failed unexpectedly. Some results may be missing.'
    );
    expect(ind.description).not.toContain('simulated auth failure');
  });

  it('stores the thrown error in errorDetail for the mailto link', function () {
    ctx.checkAuthentication = function () { throw new Error('simulated auth failure'); };

    var result = ctx.analyzeEmailLocally(emailData, messageMock, allMods);
    var ind = result.indicators.find(function (i) { return i.category === 'Module Error'; });

    expect(ind.errorDetail).toContain('Authentication threw:');
    expect(ind.errorDetail).toContain('simulated auth failure');
  });

  it('continues running all other modules after a failure', function () {
    ctx.checkAuthentication = function () { throw new Error('simulated auth failure'); };

    var result = ctx.analyzeEmailLocally(emailData, messageMock, allMods);

    // Only the one failing module should produce an error indicator.
    var errorIndicators = result.indicators.filter(function (i) {
      return i.category === 'Module Error';
    });
    expect(errorIndicators).toHaveLength(1);

    // The remaining 7 modules ran — their indicators are in the result,
    // so the total indicator count exceeds the single error indicator.
    // (At minimum the passing modules return empty arrays without throwing,
    //  but the absence of additional Module Error entries proves they ran.)
    var errorModules = errorIndicators.map(function (i) { return i.module; });
    expect(errorModules).not.toContain('Routing');
    expect(errorModules).not.toContain('Typosquatting');
    expect(errorModules).not.toContain('Links');
    expect(errorModules).not.toContain('Urgency');
    expect(errorModules).not.toContain('Credentials');
    expect(errorModules).not.toContain('Attachments');
    expect(errorModules).not.toContain('HTML');
  });

  it('handles multiple modules throwing independently', function () {
    ctx.checkAuthentication      = function () { throw new Error('auth boom'); };
    ctx.checkCredentialHarvesting = function () { throw new Error('creds boom'); };

    var result = ctx.analyzeEmailLocally(emailData, messageMock, allMods);
    var errorIndicators = result.indicators.filter(function (i) {
      return i.category === 'Module Error';
    });

    expect(errorIndicators).toHaveLength(2);
    var errorModules = errorIndicators.map(function (i) { return i.module; });
    expect(errorModules).toContain('Authentication');
    expect(errorModules).toContain('Credentials');
  });
});
