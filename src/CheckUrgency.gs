// CheckUrgency.gs — Module 5: Urgency & Threat Language

function checkUrgencyLanguage(body) {
  var indicators = [];
  if (!body) return indicators;

  URGENCY_CHECKS.forEach(function(check) {
    var matched = [];
    check.patterns.forEach(function(pattern) {
      var m = body.match(pattern);
      if (m && matched.indexOf(m[0]) === -1) {
        matched.push(m[0]);
      }
    });
    if (matched.length > 0) {
      indicators.push({
        module: 'Urgency Language', severity: check.severity,
        category: check.label,
        description: 'Found ' + matched.length + (matched.length === 1 ? ' phrase ' : ' phrases ') + check.context + ': "' + matched.slice(0, 3).join('", "') + '"'
      });
    }
  });

  return indicators;
}
