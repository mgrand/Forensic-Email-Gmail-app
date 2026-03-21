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

  // Check 4: Delivered-To address differs from the To address.
  // Delivered-To is stamped by the receiving mail server and shows who the
  // message was actually delivered to.  If it differs from the To header, the
  // recipient was hidden — a technique used in mass phishing to send one
  // identical message to thousands of targets while making each copy appear
  // addressed to someone else.
  var deliveredTo  = (headers.deliveredTo || '').trim().toLowerCase();
  var toHeader     = (headers.to || '').trim().toLowerCase();
  if (deliveredTo && toHeader) {
    var toEmail = (toHeader.match(/<([^>]+)>/) || [null, toHeader])[1].trim();
    if (toEmail && toEmail !== deliveredTo) {
      var toDomain = toEmail.split('@')[1] || '';
      var recipientSeverity = toDomain.indexOf('group') !== -1 ? 'low' : 'medium';
      var deliveredToCount = headers.deliveredToCount || 1;
      var recipientDesc;
      if (deliveredToCount >= 3) {
        recipientDesc = 'This email was addressed to ' + toEmail +
                        ', forwarded through multiple third parties and ultimately delivered to ' +
                        deliveredTo + '.';
      } else if (deliveredToCount === 2) {
        recipientDesc = 'This email was addressed to ' + toEmail +
                        ', forwarded through a third party and ultimately delivered to ' +
                        deliveredTo + '.';
      } else {
        recipientDesc = 'This email was addressed to ' + toEmail +
                        ' but was delivered to ' + deliveredTo + '.';
      }
      if (recipientSeverity !== 'low') {
        recipientDesc += ' Phishing campaigns often hide the real recipient list ' +
                         'by placing a decoy address in the "To" field.';
      }
      indicators.push({
        module: 'Sender Spoofing', severity: recipientSeverity,
        category: 'Recipient Address Mismatch',
        description: recipientDesc
      });
    }
  }

  // Check 5: Forwarding headers reveal the email passed through a free email
  // provider before reaching the recipient.  X-Yahoo-Forwarded and
  // X-Google-Original-From are proprietary headers stamped when a free-provider
  // account auto-forwards a message.  Resent-From / Resent-Sender are the RFC
  // 5321 equivalents used by standards-compliant forwarders.  When any of these
  // headers contain a free-provider address, the email's true relay origin
  // differs from its claimed sender — a pattern used in phishing campaigns that
  // route messages through compromised or disposable free-provider accounts to
  // obscure the actual source.
  var forwardingHeaderValues = [
    headers.xYahooForwarded     || '',
    headers.xGoogleOriginalFrom || '',
    headers.resentFrom          || '',
    headers.resentSender        || ''
  ];
  for (var fi = 0; fi < forwardingHeaderValues.length; fi++) {
    var fwdVal = forwardingHeaderValues[fi].trim();
    if (!fwdVal) continue;
    // Extract the relay address: try angle-bracket format first, then the first
    // bare email address in the string.  X-Yahoo-Forwarded uses the format
    // "From user@domain To user@domain" with no angle brackets.
    var angleMatch = fwdVal.match(/<([^>]+)>/);
    var bareMatch  = fwdVal.match(/[\w.+\-]+@[\w.\-]+/);
    var fwdEmail   = (angleMatch ? angleMatch[1] : bareMatch ? bareMatch[0] : '').toLowerCase();
    var fwdDomain  = _extractDomain(fwdEmail);
    if (fwdDomain && FREE_EMAIL_PROVIDERS.indexOf(fwdDomain) !== -1) {
      indicators.push({
        module: 'Sender Spoofing', severity: 'low',
        category: 'Forwarded via Free Email Provider',
        description: 'This email was relayed through ' + fwdEmail + ' (a free email account) ' +
                     'before being delivered to you. Phishing campaigns sometimes chain ' +
                     'messages through free accounts to obscure the true origin.'
      });
      break; // one indicator is sufficient; avoid duplicates across headers
    }
  }

  return indicators;
}
