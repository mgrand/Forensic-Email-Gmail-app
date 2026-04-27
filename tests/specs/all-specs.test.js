'use strict';

/**
 * all-specs.test.js
 *
 * Single Jest entry point for the Forensic Email module test suite.
 *
 * At load time this file:
 *   1. Discovers every .json file under test-specs/ (via spec-loader).
 *   2. For each spec file, creates a top-level describe block named after the
 *      spec file path.
 *   3. Inside that block, creates a nested describe block for each module key
 *      listed in spec.modules.
 *   4. Each module describe block has a beforeAll that loads the .eml fixture,
 *      builds a fresh vm context with Google API mocks, and calls the relevant
 *      check*() function from Analyzer.gs using that function's exact signature
 *      (each module receives different arguments — headers, body, links, etc.).
 *   5. One or two test() calls assert the output against the expected values
 *      defined in the spec.
 *
 * Adding a test:
 *   1. Place a .eml file under test-emails/.
 *   2. Add a .json spec file under test-specs/.
 *   3. Run `npm test` — no changes to this file are needed.
 */

const path                    = require('path');
const { loadAllSpecs }        = require('../lib/spec-loader');
const { loadEmail }           = require('../lib/email-loader');
const { createAnalyzerContext } = require('../setup/context');
const { matchIndicators, assertAbsentCategories } = require('../lib/matcher');

// ---------------------------------------------------------------------------
// Convert spec.userProperties flat map to structured trustState object.
// Maps each TRUST_KEYS prefix to the corresponding trustState field name so
// specs that previously tested trust via PropertiesService injection work
// unchanged after Check modules are converted to accept trustState directly.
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
// Module key → Analyzer.gs function name mapping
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
// Auto-discover spec files and generate test suites
// ---------------------------------------------------------------------------

var allSpecs = loadAllSpecs();

if (allSpecs.length === 0) {
  // No specs yet — emit a single informational placeholder so Jest does not
  // exit with "no tests found" (which is an error).
  describe('Forensic Email module tests', function () {
    test('No spec files found — add .json files to test-specs/ to begin', function () {
      // Intentionally empty: this test always passes and serves only to
      // prevent the "no tests" error until real specs are added.
    });
  });
} else {
  allSpecs.forEach(function (item) {
    var specName = item.specName;
    var spec     = item.spec;

    var describeLabel = spec._description
      ? specName + ' — ' + spec._description
      : specName;

    describe(describeLabel, function () {

      // emailData and msgMock are populated in the outer beforeAll and shared
      // across all module describe blocks for this spec.
      var emailData;
      var msgMock;

      beforeAll(async function () {
        var loaded  = await loadEmail(spec.email);
        emailData   = loaded.emailData;
        msgMock     = loaded.msgMock;
      });

      var modules = spec.modules || {};

      Object.keys(modules).forEach(function (moduleKey) {
        var moduleSpec = modules[moduleKey];
        var fnName     = MODULE_FUNCTION[moduleKey];

        // Unknown module key — surface it as a failing test rather than
        // silently skipping so the spec author sees the mistake immediately.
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

          // A fresh vm context is created for each module so that Analyzer.gs
          // module-level state and the PropertiesService in-memory store are
          // fully isolated between module runs within the same spec.
          beforeAll(function () {
            var ctx = createAnalyzerContext();

            // Build structured trustState from spec.userProperties. Converted
            // Check modules receive trust decisions via this object directly.
            // Unconverted modules still read from PropertiesService below until
            // they are migrated in a subsequent step.
            var trustState = buildTrustState(spec.userProperties);

            // Pre-populate UserProperties from spec.userProperties for modules
            // not yet converted to accept trustState directly (CheckLinks,
            // CheckHtml, CheckUrgency). Remove each module's entry here as it
            // is converted.
            if (spec.userProperties) {
              var userStore = ctx.PropertiesService.getUserProperties();
              Object.keys(spec.userProperties).forEach(function (key) {
                userStore.setProperty(key, spec.userProperties[key]);
              });
            }

            // Each check*() function in Analyzer.gs has its own signature.
            // Extract the sender domain once for modules that need it.
            var _fromDomainMatch = /<[^@]*@([^>]+)>/.exec(emailData.from || '') ||
                                   /@([^\s>]+)/.exec(emailData.from || '');
            var _fromDomain = _fromDomainMatch ? _fromDomainMatch[1].toLowerCase() : '';

            var result;
            switch (moduleKey) {
              case 'auth':
                result = ctx[fnName](emailData.headers, emailData.from);
                break;
              case 'routing':
                result = ctx[fnName](emailData.headers, emailData.from, emailData.body, trustState);
                break;
              case 'typosquatting':
                result = ctx[fnName](emailData.from, _fromDomain);
                break;
              case 'links':
                result = ctx[fnName](emailData.links, trustState);
                break;
              case 'urgency':
                result = ctx[fnName](emailData.bodyForUrgency || emailData.body, emailData.subject, _fromDomain, trustState);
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

          // ── noIndicators ─────────────────────────────────────────────────
          if (moduleSpec.noIndicators) {
            test('produces no indicators', function () {
              if (indicators.length !== 0) {
                throw new Error(
                  'Expected no indicators but got ' + indicators.length + ':\n' +
                  JSON.stringify(indicators, null, 2)
                );
              }
            });

          // ── indicators ───────────────────────────────────────────────────
          } else if (moduleSpec.indicators && moduleSpec.indicators.length > 0) {
            test('produces expected indicators', function () {
              var failures = matchIndicators(moduleSpec.indicators, indicators);
              if (failures.length > 0) {
                throw new Error(failures.join('\n\n'));
              }
            });

          // ── no assertion ─────────────────────────────────────────────────
          // Module is listed in the spec but neither noIndicators nor
          // indicators is specified — verify only that the function runs
          // without throwing and returns an array.
          } else {
            test('runs without error', function () {
              expect(Array.isArray(indicators)).toBe(true);
            });
          }

          // ── absentCategories ──────────────────────────────────────────────
          // Optional array of indicator category names that must not appear in
          // the actual output.  Can be combined with noIndicators or indicators.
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
    }); // describe spec
  }); // forEach spec
}
