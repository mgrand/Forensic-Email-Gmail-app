'use strict';

/**
 * urgency-threats-trust.test.js
 *
 * Tests for the Threats & Intimidation sender-domain trust feature:
 *   - checkUrgencyLanguage() produces a HIGH indicator when the sender is
 *     not trusted.
 *   - checkUrgencyLanguage() produces an ALLOWLISTED indicator when the
 *     sender domain has a trustedThreatsFrom.* UserProperties entry.
 *   - The indicator carries senderDomain so the card builder can render
 *     the trust switch.
 */

const { createAnalyzerContext } = require('../setup/context');
const propsMock = require('../mocks/properties-service');

// Body text that reliably triggers Threats & Intimidation (second-person threat
// phrasings from the urgency-threats-fire.eml fixture).
var THREAT_BODY =
  'We will take legal action against you unless payment is received. ' +
  'You will be prosecuted for non-payment.';

var SENDER_DOMAIN = 'debt-recovery-example.com';

/**
 * Returns a PropertiesService mock with the given sender domain pre-trusted
 * for Threats & Intimidation.
 */
function propsWithThreatsTrust(domain) {
  var props = propsMock.create();
  props.getUserProperties().setProperty('trustedThreatsFrom.' + domain, '2026-03-27T12:00:00Z');
  return props;
}

// ---------------------------------------------------------------------------
// checkUrgencyLanguage() — Threats & Intimidation trust awareness
// ---------------------------------------------------------------------------

describe('checkUrgencyLanguage() — Threats & Intimidation trust awareness', function () {

  test('untrusted sender → HIGH indicator with category "Threats & Intimidation"', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkUrgencyLanguage(THREAT_BODY, '', SENDER_DOMAIN);

    var threats = indicators.filter(function (i) {
      return i.category === 'Threats & Intimidation';
    });
    expect(threats).toHaveLength(1);
    expect(threats[0].severity).toBe('high');
  });

  test('trusted sender → ALLOWLISTED indicator with category "Threats & Intimidation (trusted)"', function () {
    var ctx = createAnalyzerContext({
      PropertiesService: propsWithThreatsTrust(SENDER_DOMAIN)
    });
    var indicators = ctx.checkUrgencyLanguage(THREAT_BODY, '', SENDER_DOMAIN);

    var trusted = indicators.filter(function (i) {
      return i.category === 'Threats & Intimidation (trusted)';
    });
    var untrusted = indicators.filter(function (i) {
      return i.category === 'Threats & Intimidation';
    });
    expect(trusted).toHaveLength(1);
    expect(trusted[0].severity).toBe('allowlisted');
    expect(untrusted).toHaveLength(0);
  });

  test('untrusted indicator carries senderDomain for the trust switch', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkUrgencyLanguage(THREAT_BODY, '', SENDER_DOMAIN);

    var threat = indicators.find(function (i) {
      return i.category === 'Threats & Intimidation';
    });
    expect(threat).toBeDefined();
    expect(threat.senderDomain).toBe(SENDER_DOMAIN);
  });

  test('trusted indicator carries senderDomain for the trust switch', function () {
    var ctx = createAnalyzerContext({
      PropertiesService: propsWithThreatsTrust(SENDER_DOMAIN)
    });
    var indicators = ctx.checkUrgencyLanguage(THREAT_BODY, '', SENDER_DOMAIN);

    var trusted = indicators.find(function (i) {
      return i.category === 'Threats & Intimidation (trusted)';
    });
    expect(trusted).toBeDefined();
    expect(trusted.senderDomain).toBe(SENDER_DOMAIN);
  });

  test('no fromDomain → indicator has no senderDomain property', function () {
    var ctx        = createAnalyzerContext();
    var indicators = ctx.checkUrgencyLanguage(THREAT_BODY, '', '');

    var threat = indicators.find(function (i) {
      return i.category === 'Threats & Intimidation';
    });
    expect(threat).toBeDefined();
    expect(threat.senderDomain).toBeUndefined();
  });

  test('different domain trusted → sender with different domain still produces HIGH', function () {
    var ctx = createAnalyzerContext({
      PropertiesService: propsWithThreatsTrust('other-domain.com')
    });
    var indicators = ctx.checkUrgencyLanguage(THREAT_BODY, '', SENDER_DOMAIN);

    var threats = indicators.filter(function (i) {
      return i.category === 'Threats & Intimidation';
    });
    expect(threats).toHaveLength(1);
    expect(threats[0].severity).toBe('high');
  });
});
