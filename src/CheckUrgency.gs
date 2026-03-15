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

function checkUrgencyLanguage(body) {
  var indicators = [];
  if (!body) return indicators;

  // Pass 1 — collect unsuppressed matches per check group and count total
  // weak matches across all weak groups.
  var groupResults = [];
  var totalWeakMatches = 0;

  URGENCY_CHECKS.forEach(function(check) {
    var matched = [];
    check.patterns.forEach(function(pattern) {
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
  groupResults.forEach(function(gr) {
    if (gr.matched.length === 0) return;
    if (gr.check.strength === 'weak' &&
        totalWeakMatches < CONFIG.URGENCY_WEAK_COOCCURRENCE_THRESHOLD) return;
    indicators.push({
      module: 'Urgency Language',
      severity: gr.check.severity,
      category: gr.check.label,
      description: 'Found ' + gr.matched.length +
                   (gr.matched.length === 1 ? ' phrase ' : ' phrases ') +
                   gr.check.context + ': "' + gr.matched.slice(0, 3).join('", "') + '"'
    });
  });

  return indicators;
}
