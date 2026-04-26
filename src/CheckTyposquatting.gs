// CheckTyposquatting.gs — Module 3: Typosquatting / Lookalike Domains

function checkTyposquatting(from, fromDomain) {
  var indicators = [];
  if (!fromDomain) return indicators;

  // If the sender is one of the known legitimate targets, nothing to flag.
  if (PHISHING_TARGET_DOMAINS.indexOf(fromDomain) !== -1) return indicators;

  // Extract the registered domain (e.g. "luma-mail.com" from
  // "user.luma-mail.com") and derive its base label.  This prevents generic
  // subdomain prefixes like "user" or "mail" from being compared against
  // brand names — only the organizational identity matters.
  var registered = _registeredDomain(fromDomain);

  // If the sender's registered domain is itself a known target, it cannot be
  // typosquatting — two legitimate brands may have similar names (e.g. ups /
  // usps) and a subdomain like "email.informeddelivery.usps.com" should not
  // be flagged as a lookalike of "ups.com".
  if (PHISHING_TARGET_DOMAINS.indexOf(registered) !== -1) return indicators;

  // Free email providers are real, known services — not impersonators.
  // Regional variants (e.g. yahoo.co.kr) share a base label with their
  // parent brand (yahoo.com), which would otherwise trigger Trick 4.
  if (FREE_EMAIL_PROVIDERS.indexOf(fromDomain) !== -1) return indicators;

  var senderBase = registered.replace(/\.[^.]+(?:\.[^.]+)?$/, '');

  for (var i = 0; i < PHISHING_TARGET_DOMAINS.length; i++) {
    var target     = PHISHING_TARGET_DOMAINS[i];
    var targetBase = target.replace(/\.[^.]+$/, ''); // strip TLD (e.g. 'paypal')

    // Skip if sender IS the legitimate domain
    if (fromDomain === target || fromDomain.endsWith('.' + target)) continue;

    // Trick 1: legitimate domain embedded as sub-part of sender domain
    // e.g. sender is "paypal.com.evil.com"
    if (fromDomain.indexOf('.' + target + '.') !== -1 ||
        fromDomain.indexOf(target + '.') === 0) {
      indicators.push({
        module: 'Typosquatting', severity: 'high',
        category: 'Domain Embedding Trick',
        description: '"' + fromDomain + '" hides "' + target + '" inside its address — a trick where a fake domain is built to look like it belongs to a well-known site.'
      });
      return indicators;
    }

    // Trick 2: brand name used as prefix or suffix with a hyphen
    // e.g. "paypal-security.com", "secure-microsoft.com"
    if (senderBase !== targetBase &&
        (senderBase.indexOf(targetBase + '-') === 0 ||
         senderBase.indexOf('-' + targetBase) !== -1)) {
      indicators.push({
        module: 'Typosquatting', severity: 'high',
        category: 'Lookalike Domain',
        description: '"' + fromDomain + '" appears to impersonate "' + target + '" by surrounding the brand name with extra words.'
      });
      return indicators;
    }

    // Trick 3: Unicode homoglyph — non-ASCII characters visually identical to
    // their Latin equivalents used to spoof a known brand domain.  Checked
    // before the Levenshtein pass so that homoglyph domains get the more
    // specific category rather than the generic "Lookalike Domain" label.
    var homoglyphNorm = _normalizeForHomoglyph(senderBase);
    if (homoglyphNorm !== senderBase) {  // at least one confusable was substituted
      var normHomoglyph = _normalizeForTypo(homoglyphNorm);
      var normTgt       = _normalizeForTypo(targetBase);
      if (normHomoglyph === normTgt ||
          _isTypoDistance(normHomoglyph, normTgt)) {
        indicators.push({
          module: 'Typosquatting', severity: 'high',
          category: 'Unicode Homoglyph Domain',
          description: 'The sender domain "' + fromDomain + '" uses Unicode lookalike characters ' +
                       '(homoglyphs) to impersonate "' + target + '". The domain appears identical ' +
                       'to the real one in most fonts but is a different string.'
        });
        return indicators;
      }
    }

    // Trick 4: character-substitution lookalike, caught by Damerau-Levenshtein
    // distance scaled by word length so that short words require a closer match.
    // An exact match after normalization (e.g. "paypa1" normalizes to "paypal")
    // is also flagged — the raw bases are already known to differ.
    var normSender = _normalizeForTypo(senderBase);
    var normTarget = _normalizeForTypo(targetBase);
    if (normSender === normTarget || _isTypoDistance(normSender, normTarget)) {
      indicators.push({
        module: 'Typosquatting', severity: 'high',
        category: 'Lookalike Domain',
        description: '"' + fromDomain + '" closely resembles "' + target +
                     '" and may be impersonating it through a slight misspelling or character swap.'
      });
      return indicators;
    }
  }

  return indicators;
}

/**
 * Returns true when two normalized domain bases are close enough to be
 * considered a typosquatting pair.  Enforces three gates:
 *   1. Both strings must meet CONFIG.MIN_TYPO_BASE_LENGTH.
 *   2. Their lengths must not differ by more than CONFIG.MAX_LEVENSHTEIN_LENGTH_DIFF.
 *   3. The Damerau-Levenshtein distance must not exceed the *effective* max,
 *      which is min(CONFIG.MAX_LEVENSHTEIN_DISTANCE,
 *                   floor(maxLen * CONFIG.MAX_TYPO_EDIT_RATIO)).
 *      The ratio gate ensures that short words (4–5 chars) require a tighter
 *      match — humans do not perceive 40–50% character changes as "similar".
 */
function _isTypoDistance(a, b) {
  if (a.length < CONFIG.MIN_TYPO_BASE_LENGTH) return false;
  var maxLen = Math.max(a.length, b.length);
  if (Math.abs(a.length - b.length) > CONFIG.MAX_LEVENSHTEIN_LENGTH_DIFF) return false;
  var effectiveMax = Math.min(
    CONFIG.MAX_LEVENSHTEIN_DISTANCE,
    Math.floor(maxLen * CONFIG.MAX_TYPO_EDIT_RATIO)
  );
  if (effectiveMax < 1) return false;
  return _levenshtein(a, b) <= effectiveMax;
}
