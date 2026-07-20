// CheckUrgency.js — Module 5: Content Analysis
//
// Detection strategy
// ─────────────────────────────────────────────────────────────────────────────
//
// Wording-based categories (Urgency Tactics, Weak Urgency Signals, Prize /
// Lottery Scam, Fear / Security Alert) use the Naive Bayes scorer:
//   _nbTokenize() produces unigrams, bigrams, and trigrams from the body text.
//   _nbScore() sums the log-likelihood weights from BayesWeights.js.
//
// Strong categories fire independently when their NB score meets
// CONFIG.URGENCY_NB_STRONG_THRESHOLD.
//
// Weak categories (Weak Urgency Signals, Fear / Security Alert) fire only when
// the total score across all weak categories meets CONFIG.URGENCY_NB_WEAK_THRESHOLD,
// preventing isolated low-signal phrases from raising indicators.
//
// Informational context suppression: if URGENCY_INFORMATIONAL_RE matches
// anywhere in the body, all NB scores are halved before thresholding.  This
// catches passive-notification framing ("We have detected suspicious activity")
// without requiring per-match position lookups.
//
// Regex-based categories (Threats & Intimidation, Obfuscated Phone Number)
// are kept because they require second-person proximity or structural character
// patterns that a bag-of-words scorer cannot capture precisely.
//
// Structural checks (phone number in subject, vishing, transaction injection,
// fake support hotline) are unchanged — they test non-wording signals.
//
// Word Salad / Bayesian Poisoning detection runs at the end of this function
// so that it is enabled and disabled with the same Content Analysis toggle as
// the other wording-based checks.  Helper functions (_wordSaladSignals,
// _wordSaladVotes) are defined in CheckHtml.js and are in scope by call time.

function checkUrgencyLanguage(body, subject, fromDomain, trustState, htmlBody) {
  trustState = trustState || {};
  var indicators = [];
  if (!body) return indicators;

  // ── Check A: phone number in subject line ──────────────────────────────────
  // Legitimate transactional emails rarely put a support number in the subject;
  // doing so is a vishing technique used to prompt victims into calling an
  // attacker-controlled number.
  //
  // Suppressed when the number is immediately preceded (within
  // CONFIG.PHONE_SUBJECT_LABEL_WINDOW characters) by a non-phone identifier
  // label (e.g. "account", "order", "ref").
  if (subject) {
    PHONE_RE.lastIndex = 0;
    var subjectPhoneM = PHONE_RE.exec(subject);
    if (subjectPhoneM) {
      var lookbackStart   = Math.max(0, subjectPhoneM.index - CONFIG.PHONE_SUBJECT_LABEL_WINDOW);
      var subjectLookback = subject.slice(lookbackStart, subjectPhoneM.index);
      NON_PHONE_LABEL_RE.lastIndex = 0;
      if (!NON_PHONE_LABEL_RE.test(subjectLookback)) {
        indicators.push({
          module: 'Content Analysis', severity: 'high',
          category: 'Phone Number in Subject Line',
          description: 'The subject line contains a phone number (' + subjectPhoneM[0] + '). ' +
                       'Legitimate transactional emails rarely embed support contact numbers ' +
                       'in the subject line — this is a vishing technique used to prompt ' +
                       'victims into calling an attacker-controlled number.'
        });
      }
    }
  }

  // ── Naive Bayes wording detection ─────────────────────────────────────────

  var features = _nbTokenize(body);

  // Halve all NB scores when the body contains informational or passive-
  // notification framing.  A single security-alert phrase in an otherwise
  // routine security notification should not fire.
  var informational = URGENCY_INFORMATIONAL_RE.test(body);
  var multiplier    = informational ? 0.5 : 1.0;

  // Strong categories — fire independently when score ≥ STRONG threshold.
  // Categories with a `scoreText` field tokenize that string instead of body,
  // allowing subject text to be included for categories whose signals span both.
  var strongCategories = [
    {
      weights:  BAYES_URGENCY_TACTICS_WEIGHTS,
      label:    'Urgency Tactics',
      severity: 'medium',
      description: 'High-pressure wording — the language leans on deadlines and act-now demands to rush you into clicking before you have time to think.',
    },
    {
      weights:  BAYES_PRIZE_SCAM_WEIGHTS,
      label:    'Prize / Lottery Scam',
      severity: 'medium',
      description: 'Prize-scam wording — the classic "you have won, act now to claim it" pattern, which typically ends in an advance fee or a request for your personal details.',
      // Deduplicate tokens so that legitimate contest-winner announcements
      // (which may say "congratulations" and "winner" multiple times) cannot
      // reach threshold purely by repetition.  Real scam signals — "you have
      // won", "claim your prize", "sweepstakes winner", etc. — each exceed
      // the threshold on their own, so deduplication does not weaken detection.
      dedup:    true,
    },
    {
      weights:   BAYES_FAKE_ORDER_WEIGHTS,
      label:     'Fake Order Bait',
      severity:  'low',
      description: 'Detected language typical of fake order or transaction confirmation scams designed to prompt a click',
      scoreText: (subject || '') + ' ' + body,
    },
  ];

  strongCategories.forEach(function(cat) {
    var catFeatures = cat.scoreText ? _nbTokenize(cat.scoreText) : features;
    var score = _nbScore(catFeatures, cat.weights, cat.dedup) * multiplier;
    if (score >= CONFIG.URGENCY_NB_STRONG_THRESHOLD) {
      indicators.push({
        module:      'Content Analysis',
        severity:    cat.severity,
        category:    cat.label,
        description: cat.description,
      });
    }
  });

  // ── Threats & Intimidation: regex (second-person proximity required) ───────

  var threatsTrusted = fromDomain
    ? !!(trustState.threats || {})[fromDomain]
    : false;

  var threatsMatched = [];
  THREATS_PATTERNS.forEach(function(pattern) {
    pattern.lastIndex = 0;
    var m = pattern.exec(body);
    if (m && threatsMatched.indexOf(m[0]) === -1) {
      if (!_isInformationalContext(body, m.index, m[0].length, CONFIG.NEGATION_WINDOW)) {
        threatsMatched.push(m[0]);
      }
    }
  });

  if (threatsMatched.length > 0) {
    var trustInd = _trustAwareIndicator('high', 'Threats & Intimidation', threatsTrusted);
    var ind = {
      module:      'Content Analysis',
      severity:    trustInd.severity,
      category:    trustInd.category,
      description: 'Found ' + threatsMatched.length +
                   (threatsMatched.length === 1 ? ' threatening phrase' : ' threatening phrases') +
                   ' — ' + THREATS_CONTEXT + ': "' + threatsMatched.slice(0, 3).join('", "') + '"',
    };
    if (fromDomain) ind.senderDomain = fromDomain;
    indicators.push(ind);
  }

  // ── Obfuscated Phone Number: regex (structural character pattern) ──────────

  var obfuscatedMatched = [];
  OBFUSCATED_PHONE_PATTERNS.forEach(function(pattern) {
    pattern.lastIndex = 0;
    var m = pattern.exec(body);
    if (m && obfuscatedMatched.indexOf(m[0]) === -1) {
      obfuscatedMatched.push(m[0]);
    }
  });

  if (obfuscatedMatched.length > 0) {
    indicators.push({
      module:      'Content Analysis',
      severity:    'high',
      category:    'Obfuscated Phone Number',
      description: 'Found ' + obfuscatedMatched.length +
                   (obfuscatedMatched.length === 1 ? ' number ' : ' numbers ') +
                   'where digits are replaced with visually similar letters: "' +
                   obfuscatedMatched.slice(0, 3).join('", "') + '" — a technique ' +
                   'used to include fake support numbers that bypass automated detection.',
    });
  }

  // ── Weak categories — fire only when total weak score ≥ threshold ─────────

  var weakUrgencyScore = _nbScore(features, BAYES_WEAK_URGENCY_WEIGHTS) * multiplier;
  var fearAlertScore   = _nbScore(features, BAYES_FEAR_ALERT_WEIGHTS)   * multiplier;

  // Clamp each category's contribution to total at 0 so that one category
  // with negative score does not suppress a valid indicator in another.
  var totalWeak = Math.max(0, weakUrgencyScore) + Math.max(0, fearAlertScore);

  if (totalWeak >= CONFIG.URGENCY_NB_WEAK_THRESHOLD) {
    if (weakUrgencyScore > 0) {
      indicators.push({
        module:      'Content Analysis',
        severity:    'low',
        category:    'Weak Urgency Signals',
        description: 'Detected language associated with high-pressure sales or social engineering',
      });
    }
    if (fearAlertScore > 0) {
      indicators.push({
        module:      'Content Analysis',
        severity:    'medium',
        category:    'Fear / Security Alert',
        description: 'Alarming security wording — language crafted to frighten you about a supposed account problem or breach so that you click before thinking.',
      });
    }
  }

  // ── Checks B, C, D: body phone number structural checks ───────────────────
  // All three checks share a single PHONE_RE pass over the whitespace-normalized
  // body.  Whitespace normalization prevents HTML-extracted formatting gaps from
  // inflating the proximity windows.
  var normalizedBody = body.replace(/\s+/g, ' ');
  PHONE_RE.lastIndex = 0;
  var bodyPhoneM = PHONE_RE.exec(normalizedBody);
  if (bodyPhoneM) {
    var phoneNum = bodyPhoneM[0];
    var winStart = Math.max(0, bodyPhoneM.index - CONFIG.PHONE_CONTEXT_WINDOW);
    var winEnd   = Math.min(normalizedBody.length,
                            bodyPhoneM.index + phoneNum.length + CONFIG.PHONE_CONTEXT_WINDOW);
    var phoneWindow = normalizedBody.slice(winStart, winEnd);

    // Check B: phone number alongside fraud/unauthorized-activity language.
    VISHING_FRAUD_CONTEXT_RE.lastIndex = 0;
    var fraudM = VISHING_FRAUD_CONTEXT_RE.exec(phoneWindow);
    if (fraudM) {
      var suppressVishing = false;
      if (/^not\s/i.test(fraudM[0])) {
        var preFraud = phoneWindow.slice(Math.max(0, fraudM.index - 30), fraudM.index);
        suppressVishing = /\bif\b/i.test(preFraud);
      }
      if (!suppressVishing) {
        indicators.push({
          module: 'Content Analysis', severity: 'high',
          category: 'Vishing Phone Number',
          description: 'Found a phone number (' + phoneNum + ') alongside fraud-related ' +
                       'language ("' + fraudM[0] + '") — a technique used to pressure victims ' +
                       'into calling an attacker-controlled call center.'
        });
      }
    }

    // Check C: phone number near a transaction recipient or merchant field label.
    var txWinStart    = Math.max(0, bodyPhoneM.index - CONFIG.TRANSACTION_PHONE_WINDOW);
    var txWinEnd      = Math.min(normalizedBody.length,
                                 bodyPhoneM.index + phoneNum.length + CONFIG.TRANSACTION_PHONE_WINDOW);
    var txPhoneWindow = normalizedBody.slice(txWinStart, txWinEnd);
    TRANSACTION_FIELD_RE.lastIndex = 0;
    var txM = TRANSACTION_FIELD_RE.exec(txPhoneWindow);
    if (txM) {
      var cbWinStart = Math.max(0, bodyPhoneM.index - CONFIG.CONTACT_BLOCK_WINDOW);
      var cbWinEnd   = Math.min(normalizedBody.length,
                                bodyPhoneM.index + phoneNum.length + CONFIG.CONTACT_BLOCK_WINDOW);
      var cbWindow   = normalizedBody.slice(cbWinStart, cbWinEnd);
      var contactSignalCount = CONTACT_BLOCK_SIGNALS.filter(function(re) {
        re.lastIndex = 0;
        return re.test(cbWindow);
      }).length;
      if (contactSignalCount < 2) {
        indicators.push({
          module: 'Content Analysis', severity: 'high',
          category: 'Phone Number in Transaction Details',
          description: 'A phone number (' + phoneNum + ') appears alongside transaction ' +
                       'field language ("' + txM[0] + '"). Attackers sometimes abuse ' +
                       'legitimate payment services by injecting fake support numbers ' +
                       'into merchant or recipient name fields to pressure victims into ' +
                       'calling an attacker-controlled call center.'
        });
      }
    }

    // Check D: phone number labeled as a customer support hotline.
    SUPPORT_HOTLINE_RE.lastIndex = 0;
    var hotlineM = SUPPORT_HOTLINE_RE.exec(phoneWindow);
    if (hotlineM) {
      // Suppress when the hotline label is preceded (within 80 chars) by a passive
      // referral phrase — the sender is providing their own support info, not baiting
      // the reader with a fake call center.
      var hotlineLookback = phoneWindow.slice(Math.max(0, hotlineM.index - 80), hotlineM.index);
      HOTLINE_PASSIVE_RE.lastIndex = 0;
      if (!HOTLINE_PASSIVE_RE.test(hotlineLookback)) {
        indicators.push({
          module: 'Content Analysis', severity: 'high',
          category: 'Fake Customer Support Hotline',
          description: 'A phone number (' + phoneNum + ') appears alongside a customer ' +
                       'support label ("' + hotlineM[0] + '"). Fake support hotline numbers ' +
                       'are a vishing technique — callers are routed to an attacker-controlled ' +
                       'call center to extract personal information or payment.'
        });
      }
    }
  }

  // ── Pharmaceutical Spam: regex (structural character obfuscation) ───────────
  // Drug names with deliberately inserted extra vowels evade content filters by
  // altering the exact spelling.  This is a structural technique (like obfuscated
  // phone numbers) and requires regex rather than NB.
  var pharmaMatched = [];
  PHARMA_SPAM_PATTERNS.forEach(function(pattern) {
    pattern.lastIndex = 0;
    var m = pattern.exec(body);
    if (m && pharmaMatched.indexOf(m[0]) === -1) pharmaMatched.push(m[0]);
  });
  if (pharmaMatched.length > 0) {
    indicators.push({
      module:      'Content Analysis',
      severity:    'medium',
      category:    'Pharmaceutical Spam',
      description: 'Body contains deliberately obfuscated drug names that use extra inserted ' +
                   'characters to evade content filters: "' +
                   pharmaMatched.slice(0, 3).join('", "') + '"',
    });
  }

  // ── Word Salad / Bayesian Poisoning ──────────────────────────────────────
  // Detects text whose vocabulary statistics match Bayesian poisoning: randomly
  // assembled content injected to confuse spam filters.
  //
  // Track 4a: visible paragraph text (HTML-source or plain-text fallback).
  // Track 4b: content hidden inside <textarea> elements.
  //
  // _wordSaladSignals() and _wordSaladVotes() are defined in CheckHtml.js and
  // are in scope by the time this function is called (all source files load
  // into the same context before any analysis runs).

  var _wsRaw;
  if (htmlBody) {
    _wsRaw = htmlBody
      .replace(/<style[\s\S]*?<\/style>/gi, '')
      .replace(/<script[\s\S]*?<\/script>/gi, '')
      .replace(/<!--[\s\S]*?-->/g, ' ')
      .replace(/<\/?textarea\b[^>]*>/gi, '')
      .replace(/<\/(?:p|div|td|th|li|blockquote|h[1-6]|section|article|header|footer|main)\b[^>]*>/gi, '\n\n')
      .replace(
        /(<br\b[^>]*>)(?:[ \t]*(?:>|&gt;)(?:[ \t]*(?:>|&gt;))*[ \t]*<br\b[^>]*>)+/gi,
        '$1<br>'
      )
      .replace(/(?:<br\b[^>]*>\s*){2,}/gi, '\n\n')
      .replace(/<br\b[^>]*>/gi, ' ')
      .replace(/<[^>]+>/g, ' ');
  } else {
    _wsRaw = body || '';
  }
  var _wsSource = _wsRaw
    .replace(/(?:https?|ftp|ftps|mailto|sftp|ssh|tel|sms):\/?\/?[^\s]*/g, ' ');
  _wsSource = _wsSource.replace(/^[ \t]*(?:>|&gt;)(?:[ \t]*(?:>|&gt;))*[ \t]*$/gm, '');

  var _wsParas = _wsSource.split(/\n[ \t]*\n+/);
  for (var _wsPi = 0; _wsPi < _wsParas.length; _wsPi++) {
    if (/^\s*-- /.test(_wsParas[_wsPi])) break;
    var _wsSigs = _wordSaladSignals(_wsParas[_wsPi]);
    if (!_wsSigs || _wsSigs.contentCount < CONFIG.WORD_SALAD_MIN_WORDS) continue;
    if (_wordSaladVotes(_wsSigs) >= CONFIG.WORD_SALAD_MIN_VOTES) {
      indicators.push({
        module:      'Content Analysis',
        severity:    'medium',
        category:    'Word Salad / Bayesian Poisoning',
        description: 'This email body contains ' + _wsSigs.contentCount + ' content words with ' +
          'vocabulary structure consistent with Bayesian poisoning: ' +
          Math.round(_wsSigs.hapaxRatio * 100) + '% of content words appear only once, ' +
          'the ten most common terms account for ' + Math.round(_wsSigs.top10Share * 100) + '% ' +
          'of the text, and ' + Math.round(_wsSigs.stopDensity * 100) + '% of all tokens are ' +
          'common function words. Legitimate prose of this length follows a Zipfian ' +
          'distribution with abundant connective grammar; this pattern suggests randomly-' +
          'assembled text injected to confuse spam filters. The actual content may be ' +
          'hidden in an image or link.'
      });
      break;
    }
  }

  // Track 4b: word salad hidden inside <textarea> elements.
  if (!indicators.some(function(i) { return i.category === 'Word Salad / Bayesian Poisoning'; })) {
    var _wsTaParts = [];
    if (htmlBody) {
      var _wsTaRe = /<textarea\b[^>]*>([\s\S]*?)<\/textarea>/gi;
      var _wsTaM;
      while ((_wsTaM = _wsTaRe.exec(htmlBody)) !== null) {
        _wsTaParts.push(_wsTaM[1]);
      }
    }
    if (_wsTaParts.length > 0) {
      var _wsHidden = _wsTaParts.join(' ')
        .replace(/(?:https?|ftp|ftps|mailto|sftp|ssh|tel|sms):\/?\/?[^\s]*/g, ' ');
      var _wsHSigs = _wordSaladSignals(_wsHidden);
      if (_wsHSigs && _wsHSigs.contentCount >= CONFIG.WORD_SALAD_HIDDEN_MIN_WORDS &&
          _wordSaladVotes(_wsHSigs) >= CONFIG.WORD_SALAD_MIN_VOTES) {
        indicators.push({
          module:      'Content Analysis',
          severity:    'medium',
          category:    'Word Salad / Bayesian Poisoning',
          description: 'This email contains ' + _wsHSigs.contentCount + ' hidden content words ' +
            'with vocabulary structure consistent with Bayesian poisoning: ' +
            Math.round(_wsHSigs.hapaxRatio * 100) + '% of content words appear only once and ' +
            Math.round(_wsHSigs.stopDensity * 100) + '% of tokens are common function words. ' +
            'Legitimate emails do not hide significant amounts of diverse text; this pattern ' +
            'suggests randomly-assembled text injected into invisible elements to confuse ' +
            'spam filters.'
        });
      }
    }
  }

  return indicators;
}
