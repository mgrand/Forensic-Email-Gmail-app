// CheckCredentials.js — Module 6: Credential Harvesting Language
//
// Detection strategy
// ─────────────────────────────────────────────────────────────────────────────
//
// Primary detection uses the Naive Bayes scorer: _nbTokenize() produces
// unigrams, bigrams, and trigrams from the body text; _nbScore() sums the
// log-likelihood weights from BAYES_CREDENTIAL_WEIGHTS in BayesWeights.js.
//
// Each credential category has its own weight table.  Verb-anchored trigrams
// ("enter_your_password", weight 4.0) fire immediately on a single match.
// Novel phrasing (e.g. "login credentials") is caught by supporting bigrams
// and unigrams that accumulate to the threshold.
//
// Negation suppression is built directly into the weight tables: bigrams such
// as "will_never" (-3.0) and "never_ask" (-3.0) carry large negative weights
// that dominate when protective language surrounds a credential term (e.g.
// "We will never ask for your password"), keeping the score below threshold
// without a separate negation guard pass.
//
// Secondary example extraction: after NB fires for a category, the existing
// CREDENTIAL_CHECKS regex patterns are tried to find a matched phrase for the
// "Matched: '...'" detail in the description.

/**
 * Scans the plain-text body for language requesting sensitive credentials.
 *
 * @param {string} body - Plain-text email body.
 * @returns {Array} indicators
 */
function checkCredentialHarvesting(body) {
  var indicators = [];
  if (!body) return indicators;

  var features = _nbTokenize(body);

  // Metadata that ties each NB weight table to its indicator fields and to the
  // corresponding entry in CREDENTIAL_CHECKS (for example text extraction).
  var categories = [
    { key: 'password',   weights: BAYES_CREDENTIAL_WEIGHTS.password,   severity: 'high',   label: 'Password',              checkIndex: 0, noun: 'your password' },
    { key: 'ssn',        weights: BAYES_CREDENTIAL_WEIGHTS.ssn,        severity: 'high',   label: 'SSN',                   checkIndex: 1, dedup: true, noun: 'your Social Security number' },
    { key: 'creditCard', weights: BAYES_CREDENTIAL_WEIGHTS.creditCard, severity: 'high',   label: 'Credit / Debit Card',   checkIndex: 2, dedup: true, noun: 'your credit or debit card details' },
    { key: 'otp',        weights: BAYES_CREDENTIAL_WEIGHTS.otp,        severity: 'medium', label: 'OTP / Verification Code', checkIndex: 3, noun: 'a one-time passcode or verification code' },
    { key: 'pin',        weights: BAYES_CREDENTIAL_WEIGHTS.pin,        severity: 'medium', label: 'PIN',                   checkIndex: 4, noun: 'your PIN' },
    { key: 'bankAccount',weights: BAYES_CREDENTIAL_WEIGHTS.bankAccount,severity: 'high',   label: 'Bank Account',          checkIndex: 5, noun: 'your bank account details' },
  ];

  categories.forEach(function(cat) {
    var score = _nbScore(features, cat.weights, cat.dedup);
    if (score < CONFIG.CREDENTIAL_NB_THRESHOLD) return;

    // Secondary pass: try regex patterns from CREDENTIAL_CHECKS for example text.
    var exampleMatch = '';
    var check = CREDENTIAL_CHECKS[cat.checkIndex];
    if (check) {
      check.patterns.forEach(function(pattern) {
        if (exampleMatch) return;
        pattern.lastIndex = 0;
        var m = pattern.exec(body);
        if (m) exampleMatch = m[0];
      });
    }

    var description = 'This email asks for ' + cat.noun + ' — a detail no legitimate organization requests by email.';
    if (exampleMatch) description += ' Matched phrase: "' + exampleMatch + '"';

    indicators.push({
      module:      'Credential Harvesting',
      severity:    cat.severity,
      category:    cat.label,
      description: description,
    });
  });

  return indicators;
}
