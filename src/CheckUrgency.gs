// CheckUrgency.gs — Module 5: Urgency & Threat Language
//
// False-positive reduction strategies applied here:
//
//   1. Co-occurrence threshold — check groups with strength: 'weak' only raise
//      an indicator when the total count of unsuppressed weak pattern matches
//      across all weak groups in the email reaches
//      CONFIG.URGENCY_WEAK_COOCCURRENCE_THRESHOLD (default 2).  Strong groups
//      fire on a single match.
//
//   2. Informational-context suppression — each match is tested with
//      _isInformationalContext(); matches preceded or followed by passive-
//      notification framing ("we detected", "we're notifying you", etc.) are
//      excluded because they describe an event rather than coerce the reader.
//
//   3. Severity downgrade — broad phrases common in legitimate marketing or
//      transactional email ("action required", "limited time offer", etc.) are
//      placed in the 'Weak Urgency Signals' group at low severity rather than
//      medium, so they only contribute to the risk rating when co-occurring
//      with another signal.

function checkUrgencyLanguage(body, subject, fromDomain) {
  var indicators = [];
  if (!body) return indicators;

  // Check A: phone number embedded in the subject line. Legitimate transactional
  // emails rarely put a support number in the subject; doing so is a vishing
  // technique used to prompt victims into calling an attacker-controlled number.
  //
  // Suppression: if the number is immediately preceded (within
  // CONFIG.PHONE_SUBJECT_LABEL_WINDOW characters) by a word that labels it as
  // a non-phone identifier (e.g. "account", "order", "ref"), the indicator is
  // suppressed — the sender has explicitly named the number as something other
  // than a contact number.
  if (subject) {
    PHONE_RE.lastIndex = 0; // defensive reset: module-level regex, lastIndex leaks if g flag is ever added
    var subjectPhoneM = PHONE_RE.exec(subject);
    if (subjectPhoneM) {
      var lookbackStart   = Math.max(0, subjectPhoneM.index - CONFIG.PHONE_SUBJECT_LABEL_WINDOW);
      var subjectLookback = subject.slice(lookbackStart, subjectPhoneM.index);
      NON_PHONE_LABEL_RE.lastIndex = 0; // defensive reset: module-level regex, lastIndex leaks if g flag is ever added
      if (!NON_PHONE_LABEL_RE.test(subjectLookback)) {
        indicators.push({
          module: 'Urgency Language', severity: 'high',
          category: 'Phone Number in Subject Line',
          description: 'The subject line contains a phone number (' + subjectPhoneM[0] + '). ' +
                       'Legitimate transactional emails rarely embed support contact numbers ' +
                       'in the subject line — this is a vishing technique used to prompt ' +
                       'victims into calling an attacker-controlled number.'
        });
      }
    }
  }

  // Pass 1 — collect unsuppressed matches per check group and count total
  // weak matches across all weak groups.
  var groupResults = [];
  var totalWeakMatches = 0;

  URGENCY_CHECKS.forEach(function(check) {
    var matched = [];
    check.patterns.forEach(function(pattern) {
      pattern.lastIndex = 0; // defensive reset: module-level regex, lastIndex leaks if g flag is ever added
      var m = pattern.exec(body);
      if (m && matched.indexOf(m[0]) === -1) {
        if (!_isInformationalContext(body, m.index, m[0].length, CONFIG.NEGATION_WINDOW)) {
          matched.push(m[0]);
        }
      }
    });
    groupResults.push({ check: check, matched: matched });
    if (check.strength === 'weak') {
      totalWeakMatches += matched.length;
    }
  });

  // Pass 2 — emit indicators, gating weak groups on the co-occurrence threshold.
  // For the Threats & Intimidation group, apply sender-domain trust: if the
  // user has previously marked this sender as trusted, the indicator is emitted
  // at 'allowlisted' severity so it no longer contributes to the risk rating.
  var threatsTrusted = fromDomain
    ? !!PropertiesService.getUserProperties().getProperty(TRUST_KEYS.THREATS + fromDomain)
    : false;

  groupResults.forEach(function(gr) {
    if (gr.matched.length === 0) return;
    if (gr.check.strength === 'weak' &&
        totalWeakMatches < CONFIG.URGENCY_WEAK_COOCCURRENCE_THRESHOLD) return;

    var isThreats = gr.check.label === 'Threats & Intimidation';
    var trustInd  = isThreats
      ? _trustAwareIndicator(gr.check.severity, gr.check.label, threatsTrusted)
      : { severity: gr.check.severity, category: gr.check.label };

    var ind = {
      module:      'Urgency Language',
      severity:    trustInd.severity,
      category:    trustInd.category,
      description: 'Found ' + gr.matched.length +
                   (gr.matched.length === 1 ? ' phrase ' : ' phrases ') +
                   gr.check.context + ': "' + gr.matched.slice(0, 3).join('", "') + '"'
    };
    if (isThreats && fromDomain) ind.senderDomain = fromDomain;
    indicators.push(ind);
  });

  // Checks B and C: scan the body for a phone number and examine its context.
  // Both checks share a single PHONE_RE pass; the surrounding text window is
  // searched separately for fraud-language and transaction-field signals.
  PHONE_RE.lastIndex = 0; // defensive reset: module-level regex, lastIndex leaks if g flag is ever added
  var bodyPhoneM = PHONE_RE.exec(body);
  if (bodyPhoneM) {
    var phoneNum    = bodyPhoneM[0];
    var winStart    = Math.max(0, bodyPhoneM.index - CONFIG.PHONE_CONTEXT_WINDOW);
    var winEnd      = Math.min(body.length, bodyPhoneM.index + phoneNum.length + CONFIG.PHONE_CONTEXT_WINDOW);
    var phoneWindow = body.slice(winStart, winEnd);

    // Check B: phone number alongside fraud/unauthorized-activity language —
    // a pattern used to pressure victims into calling a fake support number.
    VISHING_FRAUD_CONTEXT_RE.lastIndex = 0; // defensive reset: module-level regex, lastIndex leaks if g flag is ever added
    var fraudM = VISHING_FRAUD_CONTEXT_RE.exec(phoneWindow);
    if (fraudM) {
      // Suppress when the matched phrase begins with "not " (the
      // 'not make/place/initiate this' branch) and is preceded within 30
      // characters by "if". That phrasing — "if you did not initiate this,
      // contact us at [phone]" — is standard in legitimate bank and fintech
      // transaction notifications, not an assertive fraud claim.
      var suppressVishing = false;
      if (/^not\s/i.test(fraudM[0])) {
        var preFraud = phoneWindow.slice(Math.max(0, fraudM.index - 30), fraudM.index);
        suppressVishing = /\bif\b/i.test(preFraud);
      }
      if (!suppressVishing) {
        indicators.push({
          module: 'Urgency Language', severity: 'high',
          category: 'Vishing Phone Number',
          description: 'Found a phone number (' + phoneNum + ') alongside fraud-related ' +
                       'language ("' + fraudM[0] + '") — a technique used to pressure victims ' +
                       'into calling an attacker-controlled call center.'
        });
      }
    }

    // Check C: phone number appearing near a transaction recipient or merchant
    // field label — a sign that an attacker injected a fake support number into
    // the payee name of a legitimate payment-platform receipt.
    TRANSACTION_FIELD_RE.lastIndex = 0; // defensive reset: module-level regex, lastIndex leaks if g flag is ever added
    var txM = TRANSACTION_FIELD_RE.exec(phoneWindow);
    if (txM) {
      indicators.push({
        module: 'Urgency Language', severity: 'high',
        category: 'Phone Number in Transaction Details',
        description: 'A phone number (' + phoneNum + ') appears alongside transaction ' +
                     'field language ("' + txM[0] + '"). Attackers sometimes abuse ' +
                     'legitimate payment services by injecting fake support numbers ' +
                     'into merchant or recipient name fields to pressure victims into ' +
                     'calling an attacker-controlled call center.'
      });
    }

    // Check D: phone number labeled as a customer support hotline. Legitimate
    // transactional emails rarely embed a named support line directly in the
    // body — presenting a phone number this way is a vishing technique used
    // to route victims to an attacker-controlled call center.
    SUPPORT_HOTLINE_RE.lastIndex = 0; // defensive reset: module-level regex, lastIndex leaks if g flag is ever added
    var hotlineM = SUPPORT_HOTLINE_RE.exec(phoneWindow);
    if (hotlineM) {
      indicators.push({
        module: 'Urgency Language', severity: 'high',
        category: 'Fake Customer Support Hotline',
        description: 'A phone number (' + phoneNum + ') appears alongside a customer ' +
                     'support label ("' + hotlineM[0] + '"). Fake support hotline numbers ' +
                     'are a vishing technique — callers are routed to an attacker-controlled ' +
                     'call center to extract personal information or payment.'
      });
    }
  }

  return indicators;
}
