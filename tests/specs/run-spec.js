'use strict';

/**
 * run-spec.js
 *
 * Per-spec test runner. Called by each generated test file (one per spec JSON)
 * so Jest can distribute specs across workers and run them in parallel.
 *
 * Also used by all-specs.test.js for single-file sequential mode (debugging).
 *
 * Usage:
 *   require('./run-spec')('/absolute/path/to/test-specs/foo/bar.json');
 */

const path                      = require('path');
const { loadEmail }             = require('../lib/email-loader');
const { createAnalyzerContext } = require('../setup/context');
const { matchIndicators, assertAbsentCategories } = require('../lib/matcher');

// ---------------------------------------------------------------------------
// Convert spec.userProperties flat map to structured trustState object.
// ---------------------------------------------------------------------------

var PROP_PREFIX_TO_TRUST_KEY = {
  'trustedMismatch.':           'mismatch',
  'trustedEmbeddedSuffix.':     'embeddedSuffix',
  'trustedReplyTo.':            'replyTo',
  'trustedReplyToAddr.':        'replyToAddr',
  'trustedSender.':             'sender',
  'trustedReturnPath.':         'returnPath',
  'trustedMassRecipientFrom.':  'massRecipient',
  'trustedThreatsFrom.':        'threats',
  'trustedImageHeavyFrom.':     'imageHeavy',
  'trustedRecipientMismatch.':  'recipientMismatch',
};

function buildTrustState(userProperties) {
  var ts = {};
  Object.keys(userProperties || {}).forEach(function (propKey) {
    Object.keys(PROP_PREFIX_TO_TRUST_KEY).forEach(function (prefix) {
      if (propKey.indexOf(prefix) === 0) {
        var tsKey  = PROP_PREFIX_TO_TRUST_KEY[prefix];
        var suffix = propKey.slice(prefix.length);
        if (!ts[tsKey]) ts[tsKey] = {};
        ts[tsKey][suffix] = userProperties[propKey];
      }
    });
  });
  return ts;
}

// ---------------------------------------------------------------------------
// Module key → Analyzer.js function name mapping
// ---------------------------------------------------------------------------

var MODULE_FUNCTION = {
  auth:          'checkAuthentication',
  routing:       'checkEmailRouting',
  typosquatting: 'checkTyposquatting',
  links:         'checkLinks',
  urgency:       'checkUrgencyLanguage',
  credentials:   'checkCredentialHarvesting',
  attachments:   'checkAttachments',
  html:          'checkHtmlManipulation',
};

// ---------------------------------------------------------------------------
// runSpec — registers describe/test blocks for a single spec file
// ---------------------------------------------------------------------------

module.exports = function runSpec(specFilePath) {
  var spec     = JSON.parse(require('fs').readFileSync(specFilePath, 'utf8'));
  var specName = path.relative(
    path.resolve(__dirname, '../../test-specs'),
    specFilePath
  );

  var describeLabel = spec._description
    ? specName + ' — ' + spec._description
    : specName;

  describe(describeLabel, function () {

    var emailData;
    var msgMock;

    beforeAll(async function () {
      var loaded = await loadEmail(spec.email);
      emailData  = loaded.emailData;
      msgMock    = loaded.msgMock;
    });

    var modules = spec.modules || {};

    Object.keys(modules).forEach(function (moduleKey) {
      var moduleSpec = modules[moduleKey];
      var fnName     = MODULE_FUNCTION[moduleKey];

      if (!fnName) {
        describe('module: ' + moduleKey, function () {
          test('is a recognised module key', function () {
            throw new Error(
              'Unknown module key: "' + moduleKey + '".\n' +
              'Valid keys: ' + Object.keys(MODULE_FUNCTION).join(', ')
            );
          });
        });
        return;
      }

      describe('module: ' + moduleKey, function () {
        var indicators;

        beforeAll(function () {
          var ctx = createAnalyzerContext();

          var trustState = buildTrustState(spec.userProperties);

          var _fromDomainMatch = /<[^@]*@([^>]+)>/.exec(emailData.from || '') ||
                                 /@([^\s>]+)/.exec(emailData.from || '');
          var _fromDomain = _fromDomainMatch ? _fromDomainMatch[1].toLowerCase() : '';

          var result;
          switch (moduleKey) {
            case 'auth':
              result = ctx[fnName](emailData.headers, emailData.from);
              break;
            case 'routing':
              result = ctx[fnName](emailData.headers, emailData.from, emailData.subject, emailData.body, emailData.htmlBody, trustState);
              break;
            case 'typosquatting':
              result = ctx[fnName](emailData.from, _fromDomain);
              break;
            case 'links':
              result = ctx[fnName](emailData.links, trustState, _fromDomain);
              break;
            case 'urgency':
              result = ctx[fnName](emailData.bodyForUrgency || emailData.body, emailData.subject, _fromDomain, trustState, emailData.htmlBody);
              break;
            case 'credentials':
              result = ctx[fnName](emailData.body);
              break;
            case 'attachments':
              result = ctx[fnName](msgMock);
              break;
            case 'html':
              result = ctx[fnName](emailData.htmlBody, emailData.from, emailData.body, trustState);
              break;
            default:
              result = ctx[fnName](emailData);
          }

          indicators = Array.isArray(result) ? result
                     : (result && Array.isArray(result.indicators)) ? result.indicators
                     : [];
        });

        if (moduleSpec.noIndicators) {
          test('produces no indicators', function () {
            if (indicators.length !== 0) {
              throw new Error(
                'Expected no indicators but got ' + indicators.length + ':\n' +
                JSON.stringify(indicators, null, 2)
              );
            }
          });

        } else if (moduleSpec.indicators && moduleSpec.indicators.length > 0) {
          test('produces expected indicators', function () {
            var failures = matchIndicators(moduleSpec.indicators, indicators);
            if (failures.length > 0) {
              throw new Error(failures.join('\n\n'));
            }
          });

        } else {
          test('runs without error', function () {
            expect(Array.isArray(indicators)).toBe(true);
          });
        }

        if (moduleSpec.absentCategories && moduleSpec.absentCategories.length > 0) {
          test('produces no indicators in absent categories', function () {
            var failures = assertAbsentCategories(moduleSpec.absentCategories, indicators);
            if (failures.length > 0) {
              throw new Error(failures.join('\n\n'));
            }
          });
        }
      }); // describe module
    }); // forEach module key

    // Optional top-level risk-rating assertion: runs analyzeEmailLocally with
    // all modules enabled and verifies the aggregated risk rating.
    if (spec.riskRating) {
      test('overall risk rating is ' + spec.riskRating, function () {
        var ctx  = createAnalyzerContext();
        var mods = {
          auth: true, routing: true, typosquatting: true, links: true,
          urgency: true, credentials: true, attachments: true, html: true
        };
        var trustState = buildTrustState(spec.userProperties);
        var result = ctx.analyzeEmailLocally(emailData, msgMock, mods, trustState);
        if (result.riskRating !== spec.riskRating) {
          throw new Error(
            'Expected risk rating "' + spec.riskRating + '" but got "' + result.riskRating + '".\n' +
            'Indicators:\n' + JSON.stringify(result.indicators, null, 2)
          );
        }
      });
    }

  }); // describe spec
};
