// CheckCredentials.gs — Module 6: Credential Harvesting Language

/**
 * Scans the plain-text body for phrases that indicate the email is soliciting
 * sensitive credentials.
 *
 * Two defences reduce false positives:
 *   1. Patterns require an explicit request verb (enter, provide, share, etc.)
 *      in the same clause as the credential term, so bare mentions in warnings
 *      or informational text do not match.
 *   2. After a pattern match, _isNegatedInContext() checks whether a negation
 *      signal (never, not, won't, etc.) appears within CONFIG.NEGATION_WINDOW
 *      characters before the match.  If so, the match is treated as a protective
 *      mention and suppressed.
 *
 * @param {string} body - Plain-text email body (max CONFIG.BODY_MAX_LENGTH chars).
 * @returns {Array} indicators
 */
function checkCredentialHarvesting(body) {
  var indicators = [];
  if (!body) return indicators;

  CREDENTIAL_CHECKS.forEach(function(check) {
    var found   = false;
    var example = '';
    check.patterns.forEach(function(pattern) {
      if (!found) {
        pattern.lastIndex = 0; // defensive reset: module-level regex, lastIndex leaks if g flag is ever added
        var m = pattern.exec(body);
        if (m && !_isNegatedInContext(body, m.index, CONFIG.NEGATION_WINDOW)) {
          found = true;
          example = m[0];
        }
      }
    });
    if (found) {
      indicators.push({
        module: 'Credential Harvesting', severity: check.severity,
        category: check.category,
        description: 'This email asks for your ' + check.category.toLowerCase() +
                     '. Matched: "' + example + '"'
      });
    }
  });

  return indicators;
}
