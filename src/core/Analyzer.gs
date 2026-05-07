// Analyzer.gs — Orchestrator and shared helpers for the Forensic Email engine.
//
// Constants and pattern groups live in Config.gs.
// Individual detection modules live in Check*.gs files.
// This file provides the entry point (analyzeEmailLocally), risk aggregation,
// summary builder, and utility functions shared across modules.

// ─────────────────────────────────────────────────────────────────────────────
// Entry point
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Runs all enabled detection modules and returns a result object.
 *
 * @param {{ subject, from, date, body, bodyForUrgency, htmlBody, links, headers }} emailData
 * @param {GmailMessage} message - Raw GmailMessage (needed for attachments)
 * @param {{ auth, routing, typosquatting, links, urgency, credentials, attachments, html }} mods
 * @param {{ mismatch, embeddedSuffix, replyTo, replyToAddr, sender, returnPath,
 *           recipientMismatch, massRecipient, threats, imageHeavy }} [trustState]
 *   Pre-loaded trust decisions keyed by suffix. Omit or pass {} for no trusted items.
 * @returns {{ riskRating: string, summary: string, indicators: Array, detailData: Object }}
 */
function analyzeEmailLocally(emailData, message, mods, trustState) {
  trustState = trustState || {};
  var indicators = [];
  var detailData = {};
  var fromDomain = _extractDomain(emailData.from);

  // Normalize body text so that Unicode confusable characters (small capitals,
  // Cyrillic lookalikes, etc.) are mapped to their ASCII equivalents before
  // pattern matching in the urgency and credential modules.
  var normalizedBody           = _normalizeForHomoglyph(emailData.body || '');
  var normalizedBodyForUrgency = _normalizeForHomoglyph(emailData.bodyForUrgency || emailData.body || '');

  if (mods.auth)          _runModule('Authentication',       function() { return checkAuthentication(emailData.headers, emailData.from); },                                              indicators);
  if (mods.routing)       _runModule('Routing',              function() { return checkEmailRouting(emailData.headers, emailData.from, emailData.subject, emailData.body, emailData.htmlBody, trustState); },             indicators);
  if (mods.typosquatting) _runModule('Typosquatting',        function() { return checkTyposquatting(emailData.from, fromDomain); },                                                    indicators);
  if (mods.links)         _runModuleWithDetail('Links',      function() { return checkLinks(emailData.links, trustState); },                                                        indicators, detailData);
  if (mods.urgency)       _runModule('Urgency',              function() { return checkUrgencyLanguage(normalizedBodyForUrgency, emailData.subject, fromDomain, trustState); },     indicators);
  if (mods.credentials)   _runModule('Credentials',          function() { return checkCredentialHarvesting(normalizedBody); },                                                         indicators);
  if (mods.attachments)   _runModule('Attachments',          function() { return checkAttachments(message); },                                                                         indicators);
  if (mods.html)          _runModuleWithDetail('HTML',        function() { return checkHtmlManipulation(emailData.htmlBody, emailData.from, emailData.body, trustState); },             indicators, detailData);

  var riskRating = _aggregateRisk(indicators);
  var summary    = _buildSummary(riskRating, indicators, mods);

  return { riskRating: riskRating, summary: summary, indicators: indicators, detailData: detailData, wasTruncated: !!emailData.wasTruncated };
}

// ─────────────────────────────────────────────────────────────────────────────
// Risk aggregation
// ─────────────────────────────────────────────────────────────────────────────

function _aggregateRisk(indicators) {
  // 'allowlisted' and 'info' are tracked for completeness but intentionally
  // excluded from the roll-up logic. Allowlisted indicators have been reviewed
  // by the user and confirmed as not a threat. Info indicators are purely
  // informational observations that carry no risk signal on their own.
  var counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, allowlisted: 0 };
  indicators.forEach(function(ind) {
    var s = (ind.severity || 'low').toLowerCase();
    if (counts.hasOwnProperty(s)) counts[s]++;
  });

  // SPF Warning, DKIM Missing, and DMARC Not Configured are weak standalone
  // signals that commonly appear together on legitimate but minimally configured
  // domains. Treat the entire group as a single medium indicator toward the HIGH
  // threshold, regardless of how many of the three are present.
  var weakAuthCount = indicators.filter(function(ind) {
    return (ind.severity || 'low').toLowerCase() === 'medium' &&
           WEAK_AUTH_CATEGORIES.indexOf(ind.category) !== -1;
  }).length;
  var effectiveMedium = weakAuthCount > 0
    ? (counts.medium - weakAuthCount) + 1
    : counts.medium;

  // 'Hidden Text' and 'Possible Hidden Text' are two descriptions of the same
  // underlying signal (concealed content). Treat the whole group as a single low
  // indicator so that having both does not double-count toward the low >= 3 threshold.
  var hiddenTextCount = indicators.filter(function(ind) {
    return (ind.severity || 'low').toLowerCase() === 'low' &&
           HIDDEN_TEXT_CATEGORIES.indexOf(ind.category) !== -1;
  }).length;
  var effectiveLow = hiddenTextCount > 1
    ? (counts.low - hiddenTextCount) + 1
    : counts.low;

  if (counts.critical > 0 || counts.high >= 3) return 'CRITICAL';
  if (counts.high > 0 || effectiveMedium >= 3)  return 'HIGH';
  if (counts.medium > 0 || effectiveLow >= 3)   return 'MEDIUM';
  return 'LOW';
}

function _buildSummary(riskRating, indicators, mods) {
  var activeModules = [];
  DETECTION_MODULES.forEach(function(mod) {
    if (mods[mod.modKey]) activeModules.push(mod.summaryLabel);
  });

  if (indicators.length === 0) {
    return 'No security issues detected across ' + activeModules.length + ' active ' + _plural(activeModules.length, 'check') + ': ' +
           activeModules.join(', ') + '.';
  }

  // Allowlisted and info indicators do not contribute to the risk summary lead —
  // allowlisted items have been reviewed by the user; info items are purely
  // informational observations that carry no risk signal.
  var contributing = indicators.filter(function(i) {
    var s = (i.severity || 'low').toLowerCase();
    return s !== 'allowlisted' && s !== 'info';
  });

  if (contributing.length === 0) {
    return 'All detected indicators are allowlisted. None are considered a risk by the user.';
  }

  // Sort by severity so bullet order matches the rendered indicator order in the card.
  var sorted = indicators.slice().sort(function(a, b) {
    var aO = SEVERITY_ORDER.hasOwnProperty(a.severity) ? SEVERITY_ORDER[a.severity] : 3;
    var bO = SEVERITY_ORDER.hasOwnProperty(b.severity) ? SEVERITY_ORDER[b.severity] : 3;
    return aO - bO;
  });

  var categories = sorted.map(function(i) { return i.category; });
  // Deduplicate while preserving sorted order
  var unique = categories.filter(function(c, idx) { return categories.indexOf(c) === idx; });

  var lead;
  if (riskRating === 'CRITICAL') {
    lead = 'This email has very strong signs of being malicious.';
  } else if (riskRating === 'HIGH') {
    lead = 'This email has strong signs of being malicious.';
  } else if (riskRating === 'MEDIUM') {
    lead = 'This email has suspicious characteristics.';
  } else {
    lead = 'This email presents minor concerns.';
  }

  var bullets = unique.map(function(c) { return '\u2022 ' + c; });
  return lead + '\n' + bullets.join('\n');
}

// ─────────────────────────────────────────────────────────────────────────────
// Internal helpers (shared across modules)
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Returns a severity/category pair adjusted for trust state.  When isTrusted
 * is true, severity becomes 'allowlisted' and ' (trusted)' is appended to the
 * category.  Eliminates the repetitive ternary pattern used across Check modules.
 *
 * @param {string}  baseSeverity - Severity when not trusted (e.g. 'medium').
 * @param {string}  baseCategory - Category name (e.g. 'Reply-To Mismatch').
 * @param {boolean} isTrusted    - Whether the user has marked this as trusted.
 * @returns {{ severity: string, category: string }}
 */
function _trustAwareIndicator(baseSeverity, baseCategory, isTrusted) {
  return {
    severity: isTrusted ? 'allowlisted' : baseSeverity,
    category: isTrusted ? baseCategory + ' (trusted)' : baseCategory
  };
}

/**
 * Returns a new array with duplicates removed, preserving first-seen order.
 * keyFn(item) must return a string key; the first item with each key is kept.
 *
 * @param {Array}    items - Input array.
 * @param {Function} keyFn - Function that returns a deduplication key string.
 * @returns {Array} Deduplicated array.
 */
function _deduplicateByKey(items, keyFn) {
  var seen = {};
  var result = [];
  items.forEach(function(item) {
    var k = keyFn(item);
    if (!seen[k]) {
      seen[k] = true;
      result.push(item);
    }
  });
  return result;
}

// Surrogate-pair-safe substring: if the limit falls between the two code
// units of a UTF-16 surrogate pair, back off by one so the pair is not split.
// This prevents orphaned surrogates (displayed as U+FFFD) when truncating
// text that contains emoji or characters outside the Basic Multilingual Plane.
function _safeSubstring(str, maxLen) {
  if (str.length <= maxLen) return str;
  // High surrogate range: 0xD800–0xDBFF.  If the character at maxLen-1 is a
  // high surrogate, its low surrogate partner is at maxLen — cutting here
  // would split the pair.
  var code = str.charCodeAt(maxLen - 1);
  if (code >= 0xD800 && code <= 0xDBFF) maxLen--;
  return str.substring(0, maxLen);
}

function _extractDomain(emailOrFrom) {
  if (!emailOrFrom) return '';
  var atIdx = emailOrFrom.lastIndexOf('@');
  if (atIdx === -1) return '';
  return emailOrFrom.substring(atIdx + 1).split(/[>?\s]/)[0].toLowerCase().trim();
}

// Extracts all plain email addresses from a header value that may contain one
// or more "Display Name <addr>" or bare "addr" entries separated by commas.
// Returns an array of lowercased addresses.
function _extractAddresses(headerValue) {
  if (!headerValue) return [];
  var addresses = [];
  var re = /<([^>]+)>/g, m;
  while ((m = re.exec(headerValue)) !== null) addresses.push(m[1].trim().toLowerCase());
  if (!addresses.length) {
    // No angle-bracketed addresses — split on commas for bare address lists.
    headerValue.split(',').forEach(function(token) {
      var t = token.trim().toLowerCase();
      if (t) addresses.push(t);
    });
  }
  return addresses;
}

// Returns the first brand name found as a whole word in text, or null.
// Whole-word matching prevents substrings like "ssa" inside "melissa" from
// matching the SSA brand keyword.  Use this for free-text fields like display
// names where brand keywords appear as discrete words.
function _findBrand(text) {
  for (var i = 0; i < KNOWN_BRANDS.length; i++) {
    var brand = KNOWN_BRANDS[i];
    var idx = text.indexOf(brand);
    while (idx !== -1) {
      var before = idx === 0 || !/[a-z0-9]/.test(text[idx - 1]);
      var after  = idx + brand.length === text.length || !/[a-z0-9]/.test(text[idx + brand.length]);
      if (before && after) return brand;
      idx = text.indexOf(brand, idx + 1);
    }
  }
  return null;
}

// Returns the first brand name found anywhere in text as a substring, or null.
// Use this for condensed identifiers like stripped email local-parts where
// punctuation has been removed (e.g. "paypalsecurity" → "paypal").
function _findBrandSubstring(text) {
  for (var i = 0; i < KNOWN_BRANDS.length; i++) {
    if (text.indexOf(KNOWN_BRANDS[i]) !== -1) return KNOWN_BRANDS[i];
  }
  return null;
}

// Returns the first brand name that appears as a prefix of text, or null.
// Use this for stripped email local-parts: a brand name at the very start
// strongly implies impersonation (e.g. "paypalsecurity" → "paypal"), whereas
// a brand found mid-string is almost always a coincidental substring of a
// real person's name (e.g. "melissa" happens to contain "ssa").
function _findBrandPrefix(text) {
  for (var i = 0; i < KNOWN_BRANDS.length; i++) {
    if (text.indexOf(KNOWN_BRANDS[i]) === 0) return KNOWN_BRANDS[i];
  }
  return null;
}

function _normalizeForHomoglyph(s) {
  var result = '';
  for (var i = 0; i < s.length; i++) {
    var mapped = UNICODE_CONFUSABLES[s[i]];
    result += mapped !== undefined ? mapped : s[i];
  }
  return result;
}

function _normalizeForTypo(s) {
  return s
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/vv/g, 'w')
    .replace(/rn/g, 'm')
    .replace(/cl/g, 'd')
    .replace(/\|/g, 'l');
}

/**
 * Returns `word` unchanged when n === 1, or `word + 's'` otherwise.
 * Used to produce grammatically correct count phrases in indicator descriptions.
 */
function _plural(n, word) {
  return n === 1 ? word : word + 's';
}

/**
 * Returns `sg` when n === 1, `pl` otherwise.
 * Used for verb agreement and irregular forms that _plural() cannot handle
 * (e.g. "use"/"uses", "have"/"has", "are"/"is a", pronoun/article changes).
 */
function _agree(n, sg, pl) {
  return n === 1 ? sg : pl;
}

/**
 * Optimal String Alignment distance (restricted Damerau-Levenshtein).
 * Counts insertions, deletions, substitutions, and adjacent transpositions
 * each as a single edit. Transpositions matter because humans perceive
 * letter swaps (e.g. "goolge" → "google") as minor misspellings, so they
 * should cost 1 edit rather than the 2 that plain Levenshtein charges.
 */
function _levenshtein(a, b) {
  var m = a.length, n = b.length;
  // Two-row buffer is not enough for transposition lookback; use a full
  // (m+1) × (n+1) matrix.  Domain bases are short (≤ ~15 chars), so
  // memory is negligible.
  var d = [];
  for (var i = 0; i <= m; i++) {
    d[i] = [];
    d[i][0] = i;
  }
  for (var j = 0; j <= n; j++) d[0][j] = j;

  for (var i = 1; i <= m; i++) {
    for (var j = 1; j <= n; j++) {
      var cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(
        d[i - 1][j] + 1,       // deletion
        d[i][j - 1] + 1,       // insertion
        d[i - 1][j - 1] + cost // substitution
      );
      // Adjacent transposition: swap of two consecutive characters
      if (i > 1 && j > 1 &&
          a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + cost);
      }
    }
  }
  return d[m][n];
}

function _concat(target, source) {
  source.forEach(function(item) { target.push(item); });
}

// Runs a single detection module function and appends its results to indicators.
// If the module throws, pushes a synthetic medium-severity Module Error indicator
// whose errorDetail field is used by the card builder to construct a pre-filled
// mailto: link so the user can report the failure.
function _runModule(name, fn, indicators) {
  try {
    _concat(indicators, fn());
  } catch (e) {
    indicators.push({
      module:      name,
      severity:    'medium',
      category:    'Module Error',
      description: 'The ' + name + ' check failed unexpectedly. Some results may be missing.',
      errorDetail: name + ' threw: ' + e.toString()
    });
  }
}

// Like _runModule but for check functions that return { indicators, detailData }.
// Merges the returned detailData keys into the shared detailData accumulator.
function _runModuleWithDetail(name, fn, indicators, detailData) {
  try {
    var result = fn();
    _concat(indicators, result.indicators);
    if (result.detailData) {
      var keys = Object.keys(result.detailData);
      for (var i = 0; i < keys.length; i++) {
        detailData[keys[i]] = result.detailData[keys[i]];
      }
    }
  } catch (e) {
    indicators.push({
      module:      name,
      severity:    'medium',
      category:    'Module Error',
      description: 'The ' + name + ' check failed unexpectedly. Some results may be missing.',
      errorDetail: name + ' threw: ' + e.toString()
    });
  }
}

// Returns true if a negation signal (_NEGATION_RE) appears within windowSize
// characters immediately before matchIndex in body.  A negation signal indicates
// that the matched credential term is being mentioned in a protective or warning
// context rather than as an actual solicitation (e.g. "We will never ask for your
// SSN").  The window is kept short (default CONFIG.NEGATION_WINDOW chars — roughly
// one sentence) to avoid suppressing genuine requests that happen to follow an
// unrelated negation.
function _isNegatedInContext(body, matchIndex, windowSize) {
  var start  = Math.max(0, matchIndex - windowSize);
  var window = body.substring(start, matchIndex);
  return _NEGATION_RE.test(window);
}

// Returns true if an informational or passive-notification framing phrase
// (URGENCY_INFORMATIONAL_RE) appears within windowSize characters on either
// side of, or anywhere inside, the match at [matchIndex, matchIndex + matchLength)
// in body.  Such framing indicates the sender is reporting an event to the user
// rather than coercing them, so the surrounding urgency signal should be suppressed
// (e.g. "We have detected suspicious activity" is a notification, not a threat).
//
// The match text itself is also tested because proximity-based patterns (e.g. the
// law-enforcement threat detector) can span the entire advisory clause — in that
// case the informational framing sits inside the match rather than before it.
function _isInformationalContext(body, matchIndex, matchLength, windowSize) {
  var before    = body.substring(Math.max(0, matchIndex - windowSize), matchIndex);
  var matchText = body.substring(matchIndex, matchIndex + matchLength);
  var after     = body.substring(matchIndex + matchLength,
                                 Math.min(body.length, matchIndex + matchLength + windowSize));
  return URGENCY_INFORMATIONAL_RE.test(before) ||
         URGENCY_INFORMATIONAL_RE.test(matchText) ||
         URGENCY_INFORMATIONAL_RE.test(after);
}

// Returns the true public suffix string for the given hostname labels array,
// preferring the longest match in PUBLIC_SUFFIXES_SET.  Falls back to the
// last label when the TLD is not in the known-suffix list.
function _getTrueSuffix(labels) {
  if (labels.length >= 2) {
    var two = labels[labels.length - 2] + '.' + labels[labels.length - 1];
    if (PUBLIC_SUFFIXES_SET[two]) return two;
  }
  var one = labels[labels.length - 1];
  if (PUBLIC_SUFFIXES_SET[one]) return one;
  return one; // unknown TLD — treat last label as the suffix
}

// Returns true if any 1- or 2-label window in prefixLabels matches a known
// public suffix, indicating that a public suffix has been deliberately embedded
// in the hostname to impersonate a trusted namespace.  The loop starts at i = 1
// so that a public suffix at position 0 (the beginning of the hostname) is not
// flagged — only suffixes with at least one label on each side are embedded.
//
// Two-letter labels (country codes) are handled specially: a bare country-code
// label is NOT flagged on its own because organisations legitimately use country
// codes as geographic subdomains (e.g. www.uk.diplo.de, de.company.com).
// However, when the preceding label and a two-letter label together form a known
// ccSLD (e.g. "co" + "uk" → "co.uk"), that pair IS flagged because it signals
// deliberate impersonation of a ccSLD namespace.
function _hasEmbeddedPublicSuffix(prefixLabels) {
  for (var i = 1; i < prefixLabels.length; i++) {
    var label = prefixLabels[i];
    if (PUBLIC_SUFFIXES_SET[label] && !EMBEDDED_SUFFIX_SKIP_SET[label]) {
      if (label.length > 2) return true;
      if (PUBLIC_SUFFIXES_SET[prefixLabels[i - 1] + '.' + label]) return true;
    }
    if (i + 1 < prefixLabels.length &&
        PUBLIC_SUFFIXES_SET[label + '.' + prefixLabels[i + 1]]) return true;
  }
  return false;
}

// ─────────────────────────────────────────────────────────────────────────────
// Naive Bayes helpers
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Tokenizes text into unigrams, bigrams, and trigrams for Naive Bayes scoring.
 *
 * Processing steps:
 *   1. Apostrophes (', ´, ', `) are stripped so "don't" → "dont" and
 *      "you've" → "youve", matching both ASCII and acute-accent variants.
 *   2. All remaining non-alphanumeric characters are replaced with spaces.
 *   3. Text is lowercased and split on whitespace.
 *   4. Tokens shorter than 2 characters are discarded.
 *   5. Bigrams (adjacent pairs) and trigrams (adjacent triples) are appended,
 *      joined by underscores: "account_suspended", "enter_your_password".
 *
 * @param {string} text
 * @returns {Array<string>} Feature list containing unigrams, bigrams, trigrams.
 */
function _nbTokenize(text) {
  if (!text) return [];
  // Remove apostrophes (joining surrounding letters) before stripping other
  // punctuation, so "don't" → "dont" rather than "don t" → separate tokens.
  var normalized = text.replace(/[´''`]/g, '').toLowerCase();
  var stripped   = normalized.replace(/[^a-z0-9\s]/g, ' ');
  var tokens     = stripped.split(/\s+/).filter(function(t) { return t.length >= 2; });
  var features   = tokens.slice();  // unigrams
  for (var i = 0; i < tokens.length - 1; i++) {
    features.push(tokens[i] + '_' + tokens[i + 1]);
  }
  for (var i = 0; i < tokens.length - 2; i++) {
    features.push(tokens[i] + '_' + tokens[i + 1] + '_' + tokens[i + 2]);
  }
  return features;
}

/**
 * Sums the log-likelihood weights for all features present in the weight table.
 * Tokens not in the table contribute 0.  Repeated tokens accumulate their weight
 * each occurrence unless `dedup` is true, in which case each unique token is
 * counted at most once regardless of how many times it appears in the text.
 *
 * @param {Array<string>} features  Output of _nbTokenize().
 * @param {Object}        weights   Token → weight map (e.g. BAYES_URGENCY_TACTICS_WEIGHTS).
 * @param {boolean=}      dedup     When true, deduplicate features before scoring.
 * @returns {number} Summed log-likelihood ratio score.
 */
function _nbScore(features, weights, dedup) {
  if (dedup) {
    var seen = Object.create(null);
    features = features.filter(function(t) { return seen[t] ? false : (seen[t] = true); });
  }
  var score = 0;
  for (var i = 0; i < features.length; i++) {
    var w = weights[features[i]];
    // typeof w === 'number' (rather than w !== undefined) so that features
    // sharing a name with an inherited Object.prototype property
    // (e.g. "constructor", "toString") do not pull in the prototype function
    // and corrupt the score into a non-numeric string.
    if (typeof w === 'number') score += w;
  }
  return score;
}

/**
 * Returns the registered domain (eTLD+1) for a given hostname, stripping any
 * subdomains. Handles both single-part TLDs (.com, .org) and common two-part
 * public suffixes (.co.uk, .com.au, etc.) so that subdomain siblings of the
 * same organisation are recognised as equivalent.
 *
 * Examples:
 *   capitalone.com          → capitalone.com
 *   adk.capitalone.com      → capitalone.com
 *   divur.capitalone.com    → capitalone.com
 *   house.co.uk             → house.co.uk
 *   dore.house.co.uk        → house.co.uk
 *   okw.house.co.uk         → house.co.uk
 *
 * @param {string} domain
 * @returns {string}
 */
function _registeredDomain(domain) {
  if (!domain) return '';
  var labels = domain.toLowerCase().split('.');
  if (labels.length <= 2) return domain.toLowerCase();

  var lastTwo = labels.slice(-2).join('.');
  if (PUBLIC_SUFFIXES_SET[lastTwo] && labels.length >= 3) {
    // Registered domain = third-from-last + two-part TLD
    return labels.slice(-3).join('.');
  }

  // Default: registered domain = second-from-last label + TLD
  return labels.slice(-2).join('.');
}
