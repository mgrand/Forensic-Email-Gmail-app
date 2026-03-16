// CheckSpoofing.gs — Module 2: Sender Spoofing

function checkSenderSpoofing(headers, from) {
  var indicators = [];

  // Parse "Display Name <email@domain.com>" or bare "email@domain.com"
  var displayNameMatch = from.match(/^"?([^"<]+?)"?\s*<([^>]+)>/);
  var displayName  = displayNameMatch ? displayNameMatch[1].trim().toLowerCase() : '';
  var emailAddress = displayNameMatch ? displayNameMatch[2].trim().toLowerCase() : from.toLowerCase();
  var fromDomain   = _extractDomain(emailAddress);

  // Check 1: display name contains a known brand but email comes from a free provider
  if (displayName) {
    var brandInName = _findBrand(displayName);
    if (brandInName && FREE_EMAIL_PROVIDERS.indexOf(fromDomain) !== -1) {
      indicators.push({
        module: 'Sender Spoofing', severity: 'high',
        category: 'Display Name Spoofing',
        description: 'The sender name "' + displayNameMatch[1].trim() + '" suggests ' + brandInName +
                     ' but the email was sent from ' + fromDomain + ', a free email provider.'
      });
    }
  }

  // Check 2: email local-part contains a brand keyword while domain is a free provider
  var localPart = (emailAddress.split('@')[0] || '').replace(/[.\-_0-9]/g, '');
  var brandInLocal = _findBrand(localPart);
  if (brandInLocal && FREE_EMAIL_PROVIDERS.indexOf(fromDomain) !== -1) {
    var alreadyFlagged = indicators.some(function(i) { return i.category === 'Display Name Spoofing'; });
    if (!alreadyFlagged) {
      indicators.push({
        module: 'Sender Spoofing', severity: 'high',
        category: 'Address Local-Part Spoofing',
        description: 'The email address "' + emailAddress + '" contains the name of ' + brandInLocal +
                     ' but was sent from ' + fromDomain + ', a free email provider — not from ' + brandInLocal + ' itself.'
      });
    }
  }

  // Check 3: From domain ≠ Reply-To domain (compared at registered-domain level so that
  // subdomains of the same organisation — e.g. adk.capitalone.com vs capitalone.com,
  // or dore.house.co.uk vs house.co.uk — are not flagged as mismatches).
  var replyTo = headers.replyTo || '';
  if (replyTo) {
    var replyToEmail = (replyTo.match(/<([^>]+)>/) || [null, replyTo])[1].trim().toLowerCase();
    var replyToDomain = _extractDomain(replyToEmail);
    if (replyToDomain && fromDomain &&
        _registeredDomain(replyToDomain) !== _registeredDomain(fromDomain)) {
      // Trust is keyed on the sender/reply-to domain pair so that the user can
      // approve a specific routing relationship (e.g. "a.com → b.com") without
      // silently trusting all future Reply-To mismatches from either domain.
      var domainPair = fromDomain + ' ' + replyToDomain;
      var isTrusted  = !!PropertiesService.getUserProperties()
                          .getProperty('trustedReplyTo.' + domainPair);
      indicators.push({
        module: 'Sender Spoofing',
        severity:    isTrusted ? 'allowlisted' : 'medium',
        category:    isTrusted ? 'Reply-To Mismatch (trusted)' : 'Reply-To Mismatch',
        description: 'This email is from ' + fromDomain + ', but any reply you send will go to ' +
                     replyToDomain + ' instead — a different organization.',
        domainPair: domainPair
      });
    }
  }

  return indicators;
}
