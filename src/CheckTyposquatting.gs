// CheckTyposquatting.gs — Module 3: Typosquatting / Lookalike Domains

function checkTyposquatting(from, fromDomain) {
  var indicators = [];
  if (!fromDomain) return indicators;

  // If the sender is one of the known legitimate targets, nothing to flag.
  if (PHISHING_TARGET_DOMAINS.indexOf(fromDomain) !== -1) return indicators;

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

    var senderBase = fromDomain.split('.')[0];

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
          (normHomoglyph.length >= CONFIG.MIN_TYPO_BASE_LENGTH &&
           Math.abs(normHomoglyph.length - normTgt.length) <= CONFIG.MAX_LEVENSHTEIN_LENGTH_DIFF &&
           _levenshtein(normHomoglyph, normTgt) <= CONFIG.MAX_LEVENSHTEIN_DISTANCE)) {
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

    // Trick 4: character-substitution lookalike, caught by Levenshtein distance
    var normSender = _normalizeForTypo(senderBase);
    var normTarget = _normalizeForTypo(targetBase);
    if (normSender !== normTarget &&
        normSender.length >= CONFIG.MIN_TYPO_BASE_LENGTH &&
        Math.abs(normSender.length - normTarget.length) <= CONFIG.MAX_LEVENSHTEIN_LENGTH_DIFF &&
        _levenshtein(normSender, normTarget) <= CONFIG.MAX_LEVENSHTEIN_DISTANCE) {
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
