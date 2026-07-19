// CheckRouting.js — Module 2: Email Routing

function checkEmailRouting(headers, from, subject, plainBody, htmlBody, trustState) {
  trustState = trustState || {};
  var indicators = [];

  // Parse "Display Name <email@domain.com>" or bare "email@domain.com"
  var displayNameMatch = from.match(/^"?([^"<]+?)"?\s*<([^>]+)>/);
  var rawDisplayName = displayNameMatch ? displayNameMatch[1].trim() : '';
  var displayName  = displayNameMatch ? displayNameMatch[1].trim().toLowerCase() : '';
  var emailAddress = displayNameMatch ? displayNameMatch[2].trim().toLowerCase() : from.toLowerCase();
  var fromDomain   = _extractDomain(emailAddress);

  // Check 1: display name contains a known brand but email comes from a free provider
  if (displayName) {
    var brandInName = _findBrand(displayName);
    if (brandInName && FREE_EMAIL_PROVIDERS.indexOf(fromDomain) !== -1) {
      indicators.push({
        module: 'Email Routing', severity: 'high',
        category: 'Display Name Spoofing',
        description: 'The sender name "' + displayNameMatch[1].trim() + '" suggests ' + brandInName +
                     ' but the email was sent from ' + fromDomain + ', a free email provider.'
      });
    }
  }

  // Check 2: email local-part starts with a brand keyword while domain is a free provider.
  // Punctuation and digits are stripped so that "paypal.security" → "paypalsecurity"
  // still matches.  Only a brand at the very start of the stripped local-part is
  // flagged — a brand found mid-string is almost always a coincidental substring of a
  // real person's name (e.g. "melissa" contains "ssa") and would produce false positives.
  var localPart = (emailAddress.split('@')[0] || '').replace(/[.\-_0-9]/g, '');
  var brandInLocal = _findBrandPrefix(localPart);
  if (brandInLocal && FREE_EMAIL_PROVIDERS.indexOf(fromDomain) !== -1) {
    var alreadyFlagged = indicators.some(function(i) { return i.category === 'Display Name Spoofing'; });
    if (!alreadyFlagged) {
      indicators.push({
        module: 'Email Routing', severity: 'high',
        category: 'Address Local-Part Spoofing',
        description: 'The email address "' + emailAddress + '" contains the name of ' + brandInLocal +
                     ' but was sent from ' + fromDomain + ', a free email provider — not from ' + brandInLocal + ' itself.'
      });
    }
  }

  // Check 3: sender uses a disposable / temporary email provider (mailinator,
  // guerrillamail, etc.).  Disposable providers exist to enable untraceable
  // messaging and are frequently used for phishing and low-effort scams.
  // Two-tier lookup because DISPOSABLE_EMAIL_PROVIDERS_SET contains a mix of
  // registered domains and specific FQDNs (see the comment above the set in
  // Config.js) — the full hostname is tried first, and only if that misses
  // do we fall back to _registeredDomain() so subdomains of a listed reg
  // domain still match.
  if (fromDomain) {
    var isDisposable = !!DISPOSABLE_EMAIL_PROVIDERS_SET[fromDomain] ||
                       !!DISPOSABLE_EMAIL_PROVIDERS_SET[_registeredDomain(fromDomain)];
    if (isDisposable) {
      indicators.push({
        module: 'Email Routing', severity: 'medium',
        category: 'Disposable Email Sender',
        description: 'This email was sent from ' + fromDomain + ', a disposable ' +
                     'or temporary email service.  Such providers are commonly ' +
                     'used to send untraceable phishing or low-effort scam mail.'
      });
    }
  }

  // Check 4: From domain ≠ Reply-To domain (compared at registered-domain level so that
  // subdomains of the same organisation — e.g. adk.capitalone.com vs capitalone.com,
  // or dore.house.co.uk vs house.co.uk — are not flagged as mismatches).
  var replyTo = headers.replyTo || '';
  if (replyTo) {
    var replyToEmail = (replyTo.match(/<([^>]+)>/) || [null, replyTo])[1].trim().toLowerCase();
    var replyToDomain = _extractDomain(replyToEmail);
    if (replyToDomain && fromDomain &&
        _registeredDomain(replyToDomain) !== _registeredDomain(fromDomain)) {
      // Domain-level trust lets the user approve a routing relationship
      // (e.g. "a.com → b.com") for all addresses on those domains.
      // Address-level trust is more granular — it approves a specific
      // sender/reply-to address pair (e.g. "x@a.com → y@b.com").
      var domainPair  = fromDomain + ' ' + replyToDomain;
      var addressPair = emailAddress + ' ' + replyToEmail;
      var isDomainTrusted  = !!(trustState.replyTo    || {})[domainPair];
      var isAddressTrusted = !!(trustState.replyToAddr || {})[addressPair];
      var isTrusted = isDomainTrusted || isAddressTrusted;
      var trustInd  = _trustAwareIndicator('medium', 'Reply-To Mismatch', isTrusted);
      indicators.push({
        module: 'Email Routing',
        severity:    trustInd.severity,
        category:    trustInd.category,
        description: 'This email is from ' + fromDomain + ', but any reply you send will go to ' +
                     replyToDomain + ' instead — a different organization.',
        domainPair:       domainPair,
        addressPair:      addressPair,
        isDomainTrusted:  isDomainTrusted,
        isAddressTrusted: isAddressTrusted
      });
    }
  }

  // Check 5: Delivered-To address differs from the To address.
  // Delivered-To is stamped by the receiving mail server and shows who the
  // message was actually delivered to.  If it differs from the To header, the
  // recipient was hidden — a technique used in mass phishing to send one
  // identical message to thousands of targets while making each copy appear
  // addressed to someone else.  However, if a Bcc header is present and
  // contains the delivered-to address, the mismatch is expected — the sender
  // intentionally hid the recipient via blind carbon copy.  In that case a
  // low-severity "BCC Recipient" indicator is emitted instead of the
  // medium-severity "Recipient Address Mismatch".
  var deliveredTo  = (headers.deliveredTo || '').trim().toLowerCase();
  var toHeader     = (headers.to || '').trim().toLowerCase();
  if (deliveredTo && toHeader) {
    // Sent-mail suppression: when exactly one Delivered-To header is present
    // and its address matches the From address, this email sits in the
    // sender's own mailbox.  The To header names the external recipient, so
    // Delivered-To will never match it — that is expected and is not a
    // routing anomaly.
    var isSenderOwnMailbox = headers.deliveredToCount === 1 && deliveredTo === emailAddress;
    // Extract all addresses from the To and Cc headers and combine into a
    // deduplicated list. The mismatch is only flagged when the Delivered-To
    // address does not appear in either header.
    var toAddresses = _extractAddresses(toHeader);
    var ccHeader    = (headers.cc || '').toLowerCase();
    var ccAddresses = _extractAddresses(ccHeader);
    var allAddressees = toAddresses.concat(
      ccAddresses.filter(function(a) { return toAddresses.indexOf(a) === -1; })
    );
    if (!isSenderOwnMailbox && toAddresses.length && allAddressees.indexOf(deliveredTo) === -1) {
      // Check whether the recipient appears in the Bcc header. When a Bcc
      // header is present (common in sent-folder copies and some mail
      // servers), a match means the sender intentionally hid the recipient
      // — this is a benign explanation for the To/Delivered-To mismatch.
      var bccHeader    = (headers.bcc || '').toLowerCase();
      var bccAddresses = _extractAddresses(bccHeader);
      if (bccAddresses.indexOf(deliveredTo) !== -1) {
        indicators.push({
          module: 'Email Routing',
          severity: 'info',
          category: 'BCC Recipient',
          description: 'Your address (' + deliveredTo +
            ') appears in this email\'s Bcc header rather than the To or Cc' +
            ' fields. This is normal for messages where the sender' +
            ' intentionally hid the recipient list.'
        });
      } else {
        var primaryTo = toAddresses[0];
        var toDomain = primaryTo.split('@')[1] || '';
        var recipientSeverity = toDomain.indexOf('group') !== -1 ? 'low' : 'medium';
        // deliveredToAll is ordered newest-first (topmost header = final delivery).
        // Slice off the final recipient to get the intermediate forwarders, then
        // reverse so they appear in chronological forwarding order.
        var deliveredToAll = headers.deliveredToAll || [];
        // Normalize each intermediate value to a plain email address, stripping
        // any display-name prefix (e.g. '"mailing list" <addr>' → 'addr').
        var intermediates  = deliveredToAll.slice(1).reverse().map(function (v) {
          var m = v.match(/<([^>]+)>/);
          return (m ? m[1] : v).trim().toLowerCase();
        });
        // When multiple recipients appear across To and Cc, describe the stated
        // audience as "primaryTo and N other email addresses" so the user knows
        // the full list can be viewed via the button below.
        var othersCount = allAddressees.length - 1;
        var toDesc = othersCount > 0
          ? primaryTo + ' and ' + othersCount + ' other email address' + (othersCount === 1 ? '' : 'es')
          : primaryTo;
        var recipientDesc;
        if (intermediates.length >= 2) {
          recipientDesc = 'This email was addressed to ' + toDesc +
                          ' but was ultimately delivered to ' + deliveredTo +
                          ' after being forwarded through the following third parties:\n\u2022 ' +
                          intermediates.join('\n\u2022 ');
        } else if (intermediates.length === 1) {
          recipientDesc = 'This email was addressed to ' + toDesc +
                          ', forwarded through ' + intermediates[0] +
                          ' and ultimately delivered to ' + deliveredTo + '.';
        } else {
          recipientDesc = 'This email was addressed to ' + toDesc +
                          ' but was delivered to ' + deliveredTo + '.';
        }
        if (recipientSeverity !== 'low') {
          // The multi-hop variant ends with a bullet list; start a new line so
          // the explanation does not read as part of the last bullet.
          recipientDesc += (recipientDesc.indexOf('\n') !== -1 ? '\n' : ' ') +
                           'Phishing campaigns often hide the real recipient list ' +
                           'by placing a decoy address in the "To" field.';
        }
        // Trust is keyed on the To address so the user can approve a specific
        // forwarding source (e.g. "alias@work.com is expected to forward here").
        // Only applicable when there is exactly one To address; when multiple To
        // addresses are present there is no single unambiguous forwarding source.
        var toAddress    = toAddresses.length === 1 ? toAddresses[0] : null;
        var isTrustedRAM = toAddress
          ? !!(trustState.recipientMismatch || {})[toAddress]
          : false;
        var ramInd = _trustAwareIndicator(recipientSeverity, 'Recipient Address Mismatch', isTrustedRAM);
        indicators.push({
          module: 'Email Routing',
          severity:    ramInd.severity,
          category:    ramInd.category,
          description: recipientDesc,
          toAddresses:       toAddresses,
          ccAddresses:       ccAddresses,
          // toAddress and deliveredToAddress are set only for single-To messages and
          // are used by the trust switch widget and the trust handler.
          toAddress:          toAddress,
          deliveredToAddress: toAddress ? deliveredTo : null,
          originalSeverity:   recipientSeverity
        });
      }
    }
  }

  // Check 6: Forwarding headers reveal the email passed through a free email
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
        module: 'Email Routing', severity: 'low',
        category: 'Forwarded via Free Email Provider',
        description: 'This email was relayed through ' + fwdEmail + ' (a free email account) ' +
                     'before being delivered to you. Phishing campaigns sometimes chain ' +
                     'messages through free accounts to obscure the true origin.'
      });
      break; // one indicator is sufficient; avoid duplicates across headers
    }
  }

  // Check 7: display name is itself formatted as an email address but differs
  // from the actual From address. Mail clients that show only the display name
  // would present a misleading identity.
  // Both displayName and emailAddress are already lowercased above, so the
  // comparison is inherently case-insensitive.
  // Exception: mailing-list "via" patterns such as
  //   "'sender@x.com' via list@googlegroups.com" <list@googlegroups.com>
  // where the display name ends with the actual address preceded by a separator
  // character (standard whitespace — but NOT zero-width space U+200B, which an
  // attacker could insert — or common punctuation). Requiring a separator
  // prevents a display name like "evil@bad.comreal@domain.com" from bypassing
  // the check.
  // Whitespace characters included explicitly (U+200B zero-width space is
  // intentionally omitted — an attacker could insert it to bypass the check):
  // U+0009 tab, U+000A LF, U+000D CR, U+000C FF, U+000B VT, U+0020 space,
  // U+00A0 NBSP, U+1680, U+2000–U+200A, U+2028 LS, U+2029 PS,
  // U+202F narrow NBSP, U+205F medium math space, U+3000 ideographic space,
  // U+FEFF BOM/ZWNBSP.
  var _sepIdx = displayName.length - emailAddress.length - 1;
  var _endsWithActualAddr = displayName.endsWith(emailAddress) &&
      _sepIdx >= 0 && /[\t\n\r\f\v \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff<(\[|\/\\:;,'"!]/.test(displayName.charAt(_sepIdx));
  // Require a syntactically plausible email address in the display name (no spaces
  // around '@', dot-separated domain) to avoid false positives on decorative uses
  // of '@' such as "community @ Qodo".
  var _emailLikeInName = /[^\s@]+@[^\s@]*\.[^\s@]+/.test(displayName);
  // Mailing-list "via" pattern: "'sender@domain' via listname" <list@listdomain.com>
  // The embedded address is the original sender surfaced by the list software,
  // not an impersonation of the list address — suppress the indicator.
  var _viaPattern = /[^\s@]+@[^\s@]*\.[^\s@]+\s+via\s+\S/i.test(displayName);
  if (displayName && _emailLikeInName && displayName !== emailAddress &&
      !_endsWithActualAddr && !_viaPattern) {
    indicators.push({
      module: 'Email Routing', severity: 'high',
      category: 'Display Name Formatted as Email Address',
      description: 'The sender display name "' + displayNameMatch[1].trim() + '" is formatted as ' +
                   'an email address, but the actual sending address is ' + emailAddress + '. ' +
                   'Mail clients that show only the display name would present a misleading identity.'
    });
  }

  // Check 8: To header is absent or contains the RFC group syntax for undisclosed
  // recipients, meaning the sender hid the full recipient list — a hallmark of
  // mass phishing campaigns.
  var toHeaderRaw = (headers.to || '').trim();
  if (!toHeaderRaw || /undisclosed/i.test(toHeaderRaw)) {
    indicators.push({
      module: 'Email Routing', severity: 'medium',
      category: 'Undisclosed Recipients',
      description: 'This email was sent to an undisclosed recipient list — your address does not ' +
                   'appear in the "To" field. Phishing campaigns routinely hide their target lists this way.'
    });
  }

  // Tracks the first marketing ESP domain found across Checks 8 and 9 so a
  // single Mass Marketing indicator can be emitted after both checks run.
  var marketingEspDomain = null;

  // Check 9: RFC 5322 Sender header identifies who actually submitted the message,
  // distinct from the From author. When present and from a different registered
  // domain, the submission agent is a third party — common with ESPs, but also
  // a spoofing signal worth surfacing.
  var senderHeader = (headers.sender || '').trim();
  if (senderHeader) {
    var senderEmail  = (senderHeader.match(/<([^>]+)>/) || [null, senderHeader])[1].trim().toLowerCase();
    var senderDomain = _extractDomain(senderEmail);
    if (senderDomain && fromDomain &&
        _registeredDomain(senderDomain) !== _registeredDomain(fromDomain)) {
      if (MARKETING_ESPS_SET[_registeredDomain(senderDomain)]) {
        // Known marketing ESP — suppress the mismatch indicator; emit Mass Marketing below.
        if (!marketingEspDomain) marketingEspDomain = senderDomain;
      } else {
        var senderPair    = fromDomain + ' ' + senderDomain;
        var senderTrusted = !!(trustState.sender || {})[senderPair];
        var senderInd     = _trustAwareIndicator('low', 'Sender Header Mismatch', senderTrusted);
        indicators.push({
          module: 'Email Routing',
          severity:    senderInd.severity,
          category:    senderInd.category,
          description: 'The "From" address is ' + emailAddress + ', but the "Sender" header shows ' +
                       senderEmail + ' (' + senderDomain + '), a different organization. ' +
                       'The Sender header identifies who actually submitted the message.',
          domainPair: senderPair
        });
      }
    }
  }

  // Check 10: Return-Path (the envelope bounce address) should generally match the
  // From domain for a legitimate sender. A mismatch means delivery failures go to
  // a different organization — common with bulk ESPs, but also a routing anomaly.
  // Skip the null bounce path (<>) used by auto-generated messages.
  var returnPathHeader = (headers.returnPath || '').trim();
  if (returnPathHeader && returnPathHeader !== '<>') {
    var rpEmail  = (returnPathHeader.match(/<([^>]+)>/) || [null, returnPathHeader])[1].trim().toLowerCase();
    var rpDomain = _extractDomain(rpEmail);
    if (rpDomain && fromDomain &&
        _registeredDomain(rpDomain) !== _registeredDomain(fromDomain)) {
      if (MARKETING_ESPS_SET[_registeredDomain(rpDomain)]) {
        // Known marketing ESP bounce domain — suppress the mismatch; emit Mass Marketing below.
        if (!marketingEspDomain) marketingEspDomain = rpDomain;
      } else {
        var rpPair    = fromDomain + ' ' + rpDomain;
        var rpTrusted = !!(trustState.returnPath || {})[rpPair];
        var rpInd     = _trustAwareIndicator('info', 'Return-Path Mismatch', rpTrusted);
        indicators.push({
          module: 'Email Routing',
          severity:    rpInd.severity,
          category:    rpInd.category,
          description: 'The "From" address is ' + emailAddress + ', but the bounce address ' +
                       '("Return-Path") is ' + rpEmail + ' (' + rpDomain + '). ' +
                       'Replies and delivery failures would go to a different organization.',
          domainPair: rpPair
        });
      }
    }
  }

  // Check 9/10 follow-up: if either the Sender or Return-Path domain belongs to a
  // known marketing ESP, surface a single informational Mass Marketing indicator.
  if (marketingEspDomain) {
    indicators.push({
      module: 'Email Routing',
      severity: 'info',
      category: 'Mass Marketing',
      description: 'This email was submitted through ' + marketingEspDomain +
                   ', a commercial email marketing platform, on behalf of ' +
                   fromDomain + '.'
    });
  }

  // Check 11: Mass multi-domain recipient list. When the To header contains
  // recipients from more than CONFIG.MASS_RECIPIENT_DOMAIN_THRESHOLD distinct
  // registered domains, the email is almost certainly a bulk mailing — a
  // hallmark of phishing campaigns that blast identical messages to harvested
  // contact lists.
  // Trust is keyed on the full From address so the user can approve a specific
  // known bulk sender (e.g. a legitimate mailing-list service) without
  // silently trusting all future mass-recipient emails from any sender.
  var toAddressesForDomainCheck = _extractAddresses((headers.to || '').toLowerCase());
  var recipientDomains = [];
  toAddressesForDomainCheck.forEach(function(addr) {
    var rd = _registeredDomain(_extractDomain(addr));
    if (rd && recipientDomains.indexOf(rd) === -1) recipientDomains.push(rd);
  });
  if (recipientDomains.length > CONFIG.MASS_RECIPIENT_DOMAIN_THRESHOLD) {
    var massRecipientTrusted = emailAddress
      ? !!(trustState.massRecipient || {})[emailAddress]
      : false;
    var massInd = _trustAwareIndicator('medium', 'Mass Multi-Domain Recipient List', massRecipientTrusted);
    indicators.push({
      module: 'Email Routing',
      severity:    massInd.severity,
      category:    massInd.category,
      description: 'This email was sent to ' + toAddressesForDomainCheck.length +
                   ' recipients across ' + recipientDomains.length +
                   ' different organizations. Phishing campaigns frequently blast ' +
                   'identical emails to harvested contact lists — the presence of many ' +
                   'unrelated recipient domains in a single message is a strong indicator ' +
                   'of a bulk mailing campaign.',
      fromAddress: emailAddress || null
    });
  }

  // Check 12: From domain is itself a known marketing ESP. When the From address
  // uses the ESP's own domain (e.g. anytime_...@app.usehatchapp.com) instead of
  // the sender's organization domain, the actual sender is not identifiable from
  // the From address. This is distinct from checks 8/9, which detect ESP routing
  // behind a legitimate organization's From domain (Sender/Return-Path mismatch).
  if (fromDomain && MARKETING_ESPS_SET[_registeredDomain(fromDomain)]) {
    indicators.push({
      module: 'Email Routing',
      severity: 'low',
      category: 'Opaque Marketing Platform Sender',
      description: 'The from address used ' + fromDomain +
                   ', a commercial email-marketing platform, as its domain. ' +
                   'This makes it difficult to identify the actual organization ' +
                   'that sent this email.'
    });
  }

  // Check 13: Local-part of the From address contains a long hexadecimal
  // token (with optional embedded '.' or '-' separators, covering UUIDs and
  // dotted tracking IDs), indicating the address was auto-generated by an
  // email platform (CRM, ESP, or similar) rather than assigned to or chosen
  // by a person.  The scan finds hex runs separated by '.' or '-' and
  // triggers when the total hex character count (separators excluded) reaches
  // CONFIG.MIN_GENERATED_HEX_TOKEN_LENGTH, making the detection independent
  // of prior knowledge about specific ESP domains.
  var fromLocalPart = emailAddress.split('@')[0] || '';
  var hexSegmentRe  = /[0-9a-f]+(?:[.\-][0-9a-f]+)*/gi;
  var hexTokenFound = null;
  var hexMatch;
  while ((hexMatch = hexSegmentRe.exec(fromLocalPart)) !== null) {
    if (hexMatch[0].replace(/[.\-]/g, '').length >= CONFIG.MIN_GENERATED_HEX_TOKEN_LENGTH) {
      hexTokenFound = hexMatch[0];
      break;
    }
  }
  if (hexTokenFound) {
    indicators.push({
      module: 'Email Routing', severity: 'low',
      category: 'Machine-Generated Sender Address',
      description: 'The sender address "' + emailAddress + '" contains a long ' +
                   'hexadecimal token in its local-part ("' + hexTokenFound + '"), ' +
                   'indicating it was auto-generated by an email platform rather than ' +
                   'assigned to or chosen by a person. Auto-generated addresses are ' +
                   'typical of marketing and CRM platforms — the actual sender identity ' +
                   'cannot be determined from this address alone.'
    });
  }

  // Check 14: Signature name in the plain-text body doesn't match the implied
  // sender name.  Skipped when: (a) the local part matches the generic-sender
  // list (noreply, info, support, etc.), or (b) there is no display name and
  // the local part does not look like a person's name (e.g. "thank-you",
  // "opt-in") — in that case there is no identity claim to contradict.
  var GENERIC_SENDER_RE = /^(noreply|no[-.]?reply|donotreply|do[-.]?not[-.]?reply|info|contact|support|help|admin|administrator|notifications?|alerts?|updates?|news|newsletter|bounce|mail|email|postmaster|mailer-daemon|automated?|\w*services?|team|care|office|hello|accounts?|billing|sales|marketing|legal|compliance|ops|operations|helpdesk|feedback|careers?|jobs?|hr|press|media)$/i;
  var senderLocalPart = emailAddress.split('@')[0] || '';
  if (plainBody && !GENERIC_SENDER_RE.test(senderLocalPart)) {
    var signatureName = _extractSignatureName(plainBody, htmlBody);
    if (signatureName) {
      var senderText = (_looksLikePersonNameDisplayName(rawDisplayName) ? displayName : null)
          || (_looksLikePersonNameLocalPart(senderLocalPart) ? senderLocalPart : null);
      if (senderText) {
        var senderTokens = senderText.toLowerCase().split(/[^a-z]+/).filter(function(t) { return t.length >= 2; });
        var sigTokens    = signatureName.toLowerCase().split(/[^a-z]+/).filter(function(t) { return t.length >= 2; });
        var hasOverlap   = sigTokens.some(function(sigTok) {
          return senderTokens.some(function(sendTok) {
            return sendTok.indexOf(sigTok) !== -1 || sigTok.indexOf(sendTok) !== -1;
          });
        });
        if (!hasOverlap && sigTokens.length > 0 && senderTokens.length > 0) {
          indicators.push({
            module:      'Email Routing',
            severity:    'medium',
            category:    'Signature Name Mismatch',
            description: 'The email is signed by "' + signatureName + '" but was sent from ' +
                         emailAddress + ' — the names do not match.',
          });
        }
      }
    }
  }

  // Check 15: HTML/script injection in displayed header values.
  // A mail client that renders header values as HTML (or that passes them
  // to a WebView/browser component) can be exploited if an attacker embeds
  // an HTML tag or event-handler attribute in a header such as To, From,
  // Subject, Reply-To, or Cc.  Null bytes and other C0 control characters
  // are stripped before matching because they are commonly used to split
  // attack strings and evade simple pattern detection (e.g. "one\x00rror=").
  var HEADER_INJECTION_RE = /<\s*(?:script|img|svg|iframe|object|embed|form|video|audio|style|link|meta)\b|\bon\w+\s*=|javascript\s*:/i;
  var injectionHeaders = [
    { name: 'From',     value: from                         },
    { name: 'To',       value: headers.to      || ''        },
    { name: 'Reply-To', value: headers.replyTo || ''        },
    { name: 'Cc',       value: headers.cc      || ''        },
    { name: 'Subject',  value: subject         || ''        }
  ];
  // Check 16: RFC-violating control characters in displayed header values.
  // Null bytes and other C0 control characters are prohibited by RFC 5322.
  // Their presence in a header is a deliberate obfuscation technique: security
  // tools that stop at a null byte see a different value than mail clients that
  // strip it, so different pipeline components disagree about the header's
  // content.  This parser desynchronization allows an attacker to hide a payload
  // from a scanner while still delivering it to a vulnerable client.
  var HEADER_CONTROL_CHAR_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f]/;

  for (var hi = 0; hi < injectionHeaders.length; hi++) {
    var ihdr = injectionHeaders[hi];

    var ctrlMatch = HEADER_CONTROL_CHAR_RE.exec(ihdr.value);
    if (ctrlMatch) {
      var ctrlCode = ctrlMatch[0].charCodeAt(0);
      var ctrlName = ctrlCode === 0
        ? 'a null byte (\\x00)'
        : 'a control character (\\x' + ('0' + ctrlCode.toString(16)).slice(-2) + ')';
      indicators.push({
        module: 'Email Routing', severity: 'high',
        category: 'Control Characters in Header',
        description: 'The ' + ihdr.name + ' header contains ' + ctrlName + ', which is ' +
                     'prohibited by RFC 5322. Control characters in headers are used to ' +
                     'create parser desynchronization — security tools that stop at the ' +
                     'control character see a different value than mail clients that strip ' +
                     'it, allowing the attacker to hide a payload from scanners while ' +
                     'still delivering it to a vulnerable client.'
      });
    }

    var normalized = ihdr.value.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, '');
    var injMatch = HEADER_INJECTION_RE.exec(normalized);
    if (injMatch) {
      indicators.push({
        module: 'Email Routing', severity: 'critical',
        category: 'Header Injection Attack',
        description: 'The ' + ihdr.name + ' header contains what appears to be an HTML or ' +
                     'script injection attack ("' + injMatch[0] + '"). Mail clients that ' +
                     'render header values as HTML could execute arbitrary code or load ' +
                     'attacker-controlled content.'
      });
    }
  }

  // Check 17: Message-ID domain disagrees with the sender's claimed identity
  // on an unauthenticated email.
  //
  // Modern legitimate email almost always routes through a third-party mail
  // service (Microsoft 365, Google Workspace, AWS SES, marketing ESPs, etc.),
  // so a Message-ID host that differs from the From domain is by itself a
  // weak signal — but those legitimate routes always carry Authentication-
  // Results (DKIM/SPF/DMARC).  The combination of (a) Message-ID domain that
  // does not align with From, Sender, or Return-Path AND (b) no
  // Authentication-Results / ARC-Authentication-Results at all is the strong
  // signal: a real MTA in the delivery path would have stamped auth headers,
  // so their absence together with a routing disagreement points at a forged
  // message generated outside any participating mail system.
  var hasAuthResults16 = !!(headers.authResults || headers.arcAuthResults);
  // Mirrors CheckAuth's "sender's own mailbox" suppression: a single
  // Delivered-To matching the From address means the message sits in the
  // sender's own mailbox and was composed locally — Message-ID will reflect
  // the local mail client (e.g. mail.gmail.com), not the user's own domain.
  var deliveredTo16 = (headers.deliveredTo || '').trim().toLowerCase();
  var isSenderOwnMailbox16 = headers.deliveredToCount === 1 && deliveredTo16 === emailAddress;
  // Mirrors CheckAuth's "directly imported" suppression: no Received and no
  // Delivered-To headers means the email was inserted directly into the
  // mailbox by a local app (e.g. SMS backup tool) and never transited an MTA.
  var isDirectlyImported16 = (headers.receivedCount || 0) === 0 &&
                              (headers.deliveredToCount || 0) === 0;
  var messageIdRaw = (headers.messageIdValues && headers.messageIdValues[0]) || '';
  var messageIdHost = '';
  var msgIdAtIdx = messageIdRaw.lastIndexOf('@');
  if (msgIdAtIdx !== -1) {
    messageIdHost = messageIdRaw.substring(msgIdAtIdx + 1)
                                .replace(/^[\s<]+|[\s>].*$/g, '')
                                .toLowerCase()
                                .trim();
  }
  if (!hasAuthResults16 && !isSenderOwnMailbox16 && !isDirectlyImported16 &&
      messageIdHost && fromDomain) {
    var msgIdReg = _registeredDomain(messageIdHost);
    var fromReg  = _registeredDomain(fromDomain);
    var senderRegC16 = '';
    var rpRegC16     = '';
    if (headers.sender) {
      var _senderEmailC16 = (headers.sender.match(/<([^>]+)>/) || [null, headers.sender])[1].trim().toLowerCase();
      senderRegC16 = _registeredDomain(_extractDomain(_senderEmailC16));
    }
    if (headers.returnPath && headers.returnPath.trim() !== '<>') {
      var _rpEmailC16 = (headers.returnPath.match(/<([^>]+)>/) || [null, headers.returnPath])[1].trim().toLowerCase();
      rpRegC16 = _registeredDomain(_extractDomain(_rpEmailC16));
    }
    var explainedByKnownRelay =
      msgIdReg === fromReg ||
      (senderRegC16 && senderRegC16 === msgIdReg) ||
      (rpRegC16     && rpRegC16     === msgIdReg) ||
      MARKETING_ESPS_SET[msgIdReg] ||
      (senderRegC16 && MARKETING_ESPS_SET[senderRegC16]) ||
      (rpRegC16     && MARKETING_ESPS_SET[rpRegC16]);
    if (!explainedByKnownRelay) {
      indicators.push({
        module: 'Email Routing', severity: 'medium',
        category: 'Message-ID Domain Mismatch',
        description: 'The Message-ID for this email originates from ' + messageIdHost +
                     ', but the From address is on ' + fromDomain + '. Legitimate ' +
                     'professional emails typically show alignment between the Message-ID ' +
                     'domain and the From domain — a mismatch suggests the message was ' +
                     'forged or relayed through an unrelated system.'
      });
    }
  }

  // Check 18: Message-ID host reused as the local-part of a contact email in
  // the body.  Legitimate Message-IDs encode the originating mail server's
  // hostname.  When that same identifier turns up as the local-part of a
  // different email address printed in the signature ("Email: xrrdg@walla.com"
  // with Message-ID "<...@xrrdg>"), the message was generated by an authoring
  // tool that reused one throwaway identifier in two unrelated places — a
  // forensic fingerprint of crafted/forged spam.  Independent of Check 16's
  // auth-headers / Received gating, so it still fires on imported .eml files.
  if (messageIdHost && messageIdHost.length >= 4 && plainBody && fromDomain) {
    var fromRegC17 = _registeredDomain(fromDomain);
    var msgIdAlignsWithFrom =
      messageIdHost === fromRegC17 ||
      (fromRegC17 && messageIdHost.lastIndexOf('.' + fromRegC17) ===
                     messageIdHost.length - fromRegC17.length - 1);
    if (!msgIdAlignsWithFrom) {
      var BODY_EMAIL_RE = /[\w.+\-]+@[\w.\-]+\.[a-z]{2,}/gi;
      var bodyEmailMatch;
      var matchedBodyEmail = '';
      while ((bodyEmailMatch = BODY_EMAIL_RE.exec(plainBody)) !== null) {
        var bodyEmail   = bodyEmailMatch[0].toLowerCase();
        var bodyLocal   = bodyEmail.split('@')[0];
        var bodyDomain  = _extractDomain(bodyEmail);
        var bodyRegDom  = _registeredDomain(bodyDomain);
        if (bodyLocal === messageIdHost && bodyRegDom !== fromRegC17) {
          matchedBodyEmail = bodyEmail;
          break;
        }
      }
      if (matchedBodyEmail) {
        indicators.push({
          module: 'Email Routing', severity: 'high',
          category: 'Message-ID Host in Body Email',
          description: 'The Message-ID host (' + messageIdHost + ') is identical to the local ' +
                       'part of a contact email in the body (' + matchedBodyEmail + '), but ' +
                       'neither matches the From domain (' + fromDomain + '). Legitimate email ' +
                       'never reuses the same identifier between the originating hostname and a ' +
                       'different body email address — the pattern is a fingerprint of a crafted ' +
                       'message.'
        });
      }
    }
  }

  return indicators;
}

// Returns the first name-line following a closing salutation in the last 20
// lines of the plain-text body above any detected bottom boilerplate, or null
// when no recognizable signature is found.
//
// Bottom boilerplate (unsubscribe notices, legal disclaimers, CAN-SPAM text,
// etc.) is detected using two signals: small font-size in the HTML body and
// common boilerplate-marker phrases in the plain text. The signature search
// is restricted to the body above that boilerplate boundary so that footer
// "Thank you" phrases cannot be mistaken for closing salutations.
function _extractSignatureName(plainBody, htmlBody) {
  if (!plainBody) return null;
  var lines       = plainBody.split(/\r?\n/);
  var cutoff      = _findBoilerplateStart(lines, htmlBody);
  var searchLines = lines.slice(0, cutoff);
  var last20      = searchLines.slice(Math.max(0, searchLines.length - 20));
  // The salutation must occupy the whole line (optional trailing comma/period
  // allowed). This prevents content lines that merely start with a salutation
  // word — e.g. "Best Seller: $19.99" or "Thanks for your purchase" — from
  // being mistaken for closing salutations.
  var salutationRe = /^\s*(sincerely\s+yours|sincerely|regards|best\s+regards|warm\s+regards|kind\s+regards|best\s+wishes|with\s+best\s+regards|yours(\s+(truly|sincerely|faithfully))?|cordially|faithfully|respectfully|all\s+the\s+best|many\s+thanks|with\s+(?:our|my)(?:\s+\w+)*\s+thanks|thank\s+you|thanks\s+and\s+regards|best|thanks|cheers|take\s+care)\s*[,.]?\s*$/i;
  for (var i = 0; i < last20.length; i++) {
    if (salutationRe.test(last20[i])) {
      for (var j = i + 1; j < last20.length; j++) {
        var candidate = last20[j].trim().replace(/[,.\s]+$/, '').trim();
        if (candidate && _looksLikeSignatureName(candidate)) return candidate;
      }
    }
  }
  return null;
}

// Returns the line index in `lines` where bottom boilerplate begins, or
// lines.length when no boilerplate is detected.
//
// Detection uses two signals:
//   1. HTML elements with font-size ≤ CONFIG.BOILERPLATE_FONT_MAX_PX —
//      their visible text is located in the plain-text body to find where
//      the footer section begins.
//   2. Plain-text boilerplate-marker lines (unsubscribe notices, CAN-SPAM
//      statements, email-subscription headers, etc.) in the lower half of
//      the body.
function _findBoilerplateStart(lines, htmlBody) {
  var result = lines.length;

  // ── HTML path ──────────────────────────────────────────────────────────
  // Only scan the second half of the HTML to avoid mid-email fine print.
  if (htmlBody) {
    var htmlStart  = Math.floor(htmlBody.length / 2);
    var fontSizeRe = /font-size:\s*(\d+)(?:\.\d+)?px/gi;
    fontSizeRe.lastIndex = htmlStart;
    var m;
    while ((m = fontSizeRe.exec(htmlBody)) !== null) {
      if (parseInt(m[1], 10) > CONFIG.BOILERPLATE_FONT_MAX_PX) continue;
      var tagEnd = htmlBody.indexOf('>', m.index);
      if (tagEnd === -1) continue;
      var raw     = htmlBody.slice(tagEnd + 1, tagEnd + 200);
      var snippet = raw.replace(/<[^>]+>/g, ' ')
                       .replace(/&[a-z]+;|&#\d+;/gi, ' ')
                       .replace(/\s+/g, ' ')
                       .trim()
                       .slice(0, 50);
      if (snippet.length < 10) continue;
      var snippetNorm = snippet.toLowerCase().replace(/\s+/g, ' ');
      for (var li = 0; li < lines.length; li++) {
        if (lines[li].toLowerCase().replace(/\s+/g, ' ').indexOf(snippetNorm) !== -1) {
          result = Math.min(result, li);
          break;
        }
      }
    }
  }

  // ── Forwarded-message delimiter path ──────────────────────────────────
  // Searched from line 0 because a short reply can place the delimiter in
  // the first half of the body, before halfIdx.
  var FORWARD_MARKER_RE = /^-{3,}\s*(forwarded message|original message|begin forwarded message)\s*-*\s*$/i;
  for (var i = 0; i < lines.length; i++) {
    if (FORWARD_MARKER_RE.test(lines[i])) {
      result = Math.min(result, i);
      break;
    }
  }

  // ── Plain-text path ────────────────────────────────────────────────────
  // Only scan the lower half of the body to avoid false positives in the
  // main email content.
  var BOILERPLATE_MARKER_RE = /\bunsubscribe\b|\byou are receiving this (?:email|message)\b|\bemail subscription\b|\bmanage your email\b|\bprivacy policy\b|\btax[- ]deductible\b|\bto remove yourself\b|\bthis email was sent to\b|©|\bcopyright\s+\d{4}\b/i;
  var halfIdx = Math.floor(lines.length / 2);
  for (var i = halfIdx; i < lines.length; i++) {
    if (BOILERPLATE_MARKER_RE.test(lines[i])) {
      result = Math.min(result, i);
      break;
    }
  }

  return result;
}

// Returns true when a candidate line looks like a person's name rather than
// prose or boilerplate: at most 5 space-separated words and starts with an
// uppercase letter.
function _looksLikeSignatureName(candidate) {
  return candidate.split(/\s+/).length <= 5 && /^[A-Z]/.test(candidate);
}

// Returns true when a display name plausibly represents a person's name.
// A single all-uppercase word (e.g. "WABE", "NPR") is an org acronym and
// does not qualify as a personal identifier; two or more words, or a single
// mixed-case word, may be a person's name.
function _looksLikePersonNameDisplayName(raw) {
  if (!raw) return false;
  var words = raw.split(/\s+/);
  return words.length >= 2 || !/^[A-Z]+$/.test(words[0]);
}

// Returns true when an email local-part plausibly represents a person's name
// (e.g. "john.doe", "jsmith") rather than a functional service address
// (e.g. "thank-you", "opt-in", "welcome").
//
// Two signals are used:
//   - Hyphens: person-name addresses overwhelmingly use dots or underscores
//     (john.doe, j_smith). Hyphens are characteristic of functional addresses
//     (thank-you, do-not-reply, opt-in) and are treated as a hard disqualifier.
//   - Non-name word stop list: common English words that appear in functional
//     local parts but never in person names, complementing GENERIC_SENDER_RE.
function _looksLikePersonNameLocalPart(localPart) {
  if (localPart.indexOf('-') !== -1) return false;
  var tokens = localPart.toLowerCase().split(/[^a-z]+/).filter(function(t) { return t.length >= 2; });
  if (tokens.length === 0 || tokens.length > 4) return false;
  var NON_NAME_WORDS_RE = /^(thank|thanks|reply|respond|confirm|confirmation|verify|verification|invoice|receipt|order|welcome|notify|greet|greetings|subscribe|unsubscribe|optout|optin|shipping|delivery|tracking|track|bounce|re|fwd|fw|via|by|for)$/;
  return !tokens.some(function(t) { return NON_NAME_WORDS_RE.test(t); });
}
