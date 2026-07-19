// CheckAuth.js — Module 1: Email Authentication (SPF / DKIM / DMARC)

/**
 * @param {{ authResults, arcAuthResults, fromValues, dateValues, messageIdValues, subjectValues }} headers
 * @param {string} from - Raw From header value (e.g. "Name <addr@domain.com>")
 */
function checkAuthentication(headers, from) {
  var indicators = [];

  // Duplicate singleton headers — From, Date, Message-ID, and Subject must each
  // appear exactly once.  More than one copy is a sign of header injection.
  // Identical duplicates (same value repeated) are ignored — they are a benign
  // technical artifact and carry no injection signal.
  var _SINGLETON_HEADERS = [
    { name: 'From',       key: 'fromValues' },
    { name: 'Date',       key: 'dateValues' },
    { name: 'Message-ID', key: 'messageIdValues' },
    { name: 'Subject',    key: 'subjectValues' }
  ];
  var dupes = _SINGLETON_HEADERS.filter(function(h) {
    var vals = headers[h.key] || [];
    return vals.length > 1 && !vals.every(function(v) { return v === vals[0]; });
  });
  if (dupes.length > 0) {
    var description;
    if (dupes.length === 1) {
      var count = (headers[dupes[0].key] || []).length;
      description = 'The "' + dupes[0].name + '" header appears ' + count + ' times in this email. Legitimate email systems always produce exactly one of these headers — duplicates are a sign of header injection, a technique used to forge the sender identity or manipulate how email clients display the message.';
    } else {
      var dupeList = dupes.map(function(d) { return '"' + d.name + '" (\xd7' + (headers[d.key] || []).length + ')'; }).join(', ');
      description = 'The following headers appear more than once: ' + dupeList + '. Legitimate email systems always produce exactly one of each — duplicates are a sign of header injection, a technique used to forge the sender identity or manipulate routing.';
    }
    indicators.push({
      module: 'Authentication', severity: 'high',
      category: 'Duplicate Singleton Headers',
      description: description
    });
  }

  // Multiple email addresses in a single From header — RFC 2822 §3.6.2
  // requires exactly one mailbox. Use a direct token scan rather than
  // _extractAddresses() because that helper skips the comma-split fallback
  // whenever it finds at least one angle-bracket address, so it would miss
  // the non-standard [addr] form used in malformed headers.
  var rawFrom = (headers.fromValues && headers.fromValues[0]) || '';
  // Strip RFC 2822 quoted strings (display-name segments) before scanning.
  // Mailing lists (e.g. Google Groups) embed the original sender's address
  // inside the quoted display-name field — scanning there falsely detects a
  // second From address. Addresses placed outside quotes are still detected.
  var _fromScannable = rawFrom.replace(/"[^"]*"/g, '');
  var _mfRe = /[^\s,<>[\]"']+@[^\s,<>[\]"']+/g;
  var _mfAddrs = [];
  var _mfM;
  while ((_mfM = _mfRe.exec(_fromScannable)) !== null) {
    var _mfCleaned = _mfM[0].replace(/[>\].,;]+$/, '').toLowerCase();
    if (_mfAddrs.indexOf(_mfCleaned) === -1) _mfAddrs.push(_mfCleaned);
  }
  if (_mfAddrs.length > 1) {
    indicators.push({
      module: 'Authentication', severity: 'high',
      category: 'Multiple From Addresses',
      description: 'The From header contains ' + _mfAddrs.length +
                   ' email addresses: ' + _mfAddrs.join(' and ') +
                   '. A legitimate From header contains exactly one sender address' +
                   ' — multiple addresses indicate header manipulation or injection.'
    });
  }

  var arStr  = (headers.authResults    || '').toLowerCase();
  var arcStr = (headers.arcAuthResults || '').toLowerCase();

  // Evaluate the final-hop Authentication-Results and the upstream
  // ARC-Authentication-Results independently. Merging them lets a verdict
  // recorded by an upstream relay (commonly `dkim=none` on outbound mail
  // captured before the sender's MTA signed the message) override a
  // final-hop `dkim=pass`, falsely raising the DKIM Missing indicator on
  // legitimately-signed mail. A `pass` reported in either header is enough
  // to treat the protocol as having passed.
  function _seenInAuth(re) { return re.test(arStr) || re.test(arcStr); }

  if (!headers.authResults && !headers.arcAuthResults) {
    // Suppression case 1 — sender's own mailbox (sent mail).
    // When there is exactly one Delivered-To header and its address matches
    // the From address, the email sits in the sender's own mailbox.  It was
    // composed locally (e.g. via the Gmail web UI) and never transited an
    // external MTA, so no Authentication-Results header is stamped and its
    // absence is not suspicious.  Guard on deliveredToCount === 1 to exclude
    // forwarding chains, where multiple Delivered-To headers are present and
    // auth headers would exist on legitimately forwarded mail.
    var fromAddr = (from || '').replace(/^.*<([^>]+)>.*$/, '$1').trim().toLowerCase();
    var deliveredTo = (headers.deliveredTo || '').trim().toLowerCase();
    if (headers.deliveredToCount === 1 && fromAddr && deliveredTo === fromAddr) {
      return indicators;
    }

    // Suppression case 2 — intra-org direct-send.
    var fromDomain = _registeredDomain(_extractDomain(from || ''));
    var toDomain   = _registeredDomain(_extractDomain(headers.to || ''));
    var sameDomain = fromDomain && toDomain && fromDomain === toDomain;

    if (sameDomain) {
      var hasRoutingHeaders =
        (headers.receivedCount    || 0) > 0 ||
        (headers.xReceivedCount   || 0) > 0 ||
        !!headers.dkimSignature         ||
        !!headers.xForwardedTo          ||
        !!headers.xOriginalTo           ||
        !!headers.xGoogleSmtpSource;

      if (!hasRoutingHeaders) {
        // The From and To addresses share the same registered domain and none
        // of the headers that would be added by an external mail server are
        // present (no Received, X-Received, DKIM-Signature, X-Forwarded-To,
        // X-Original-To, or X-Google-Smtp-Source).  The email was almost
        // certainly composed and delivered entirely within the same mail system
        // and never passed through an external MTA.  In that case, no
        // Authentication-Results header is expected, so the absence of one is
        // not suspicious.
        return indicators;
      }
    }

    // Suppression case 3 — directly imported email (no MTA routing at all).
    // Emails inserted directly into a Gmail mailbox by a local app (e.g. an
    // SMS backup tool or a mail-migration utility) bypass SMTP routing
    // entirely.  They carry no Received headers (never handled by any MTA)
    // and no Delivered-To header (never delivered through a normal relay
    // path).  The absence of Authentication-Results headers is expected for
    // such messages, so the indicator should not fire.
    if ((headers.receivedCount || 0) === 0 && (headers.deliveredToCount || 0) === 0) {
      return indicators;
    }

    indicators.push({
      module: 'Authentication', severity: 'medium',
      category: 'No Authentication Headers',
      description: 'No sender-identity checks recorded — this email carries no record of the standard checks (SPF, DKIM, and DMARC), so there is no way to confirm the sender is who they claim to be.'
    });
    return indicators;
  }

  // SPF
  if (_seenInAuth(/spf=fail/)) {
    indicators.push({
      module: 'Authentication', severity: 'high',
      category: 'SPF Failure',
      description: 'SPF check failed — the server that sent this email is not permitted to send on behalf of this domain. This strongly suggests the sender address is forged.'
    });
  } else if (!_seenInAuth(/spf=pass/) && _seenInAuth(/spf=(softfail|neutral|none)/)) {
    var _spfWarnRe = /spf=(softfail|neutral|none)/;
    var spfResult = ((arStr.match(_spfWarnRe) || arcStr.match(_spfWarnRe)) || [])[1] || '';
    indicators.push({
      module: 'Authentication', severity: 'medium',
      category: 'SPF Warning',
      description: 'SPF check returned "' + spfResult + '" — this domain has not fully defined which servers are allowed to send on its behalf, leaving room for spoofed emails to pass.'
    });
  }

  // DKIM
  if (_seenInAuth(/dkim=fail/)) {
    indicators.push({
      module: 'Authentication', severity: 'high',
      category: 'DKIM Failure',
      description: 'DKIM signature check failed — the digital signature that proves this email came from the claimed domain is invalid. The email may have been altered or sent by an impostor.'
    });
  } else if (!_seenInAuth(/dkim=pass/) && _seenInAuth(/dkim=none/)) {
    indicators.push({
      module: 'Authentication', severity: 'medium',
      category: 'DKIM Missing',
      description: 'No DKIM digital signature — there is no way to confirm this email really came from the sender\'s domain or that its content wasn\'t changed along the way.'
    });
  } else if (_seenInAuth(/dkim=pass/) && !_seenInAuth(/dmarc=pass/)) {
    // One or more DKIM signatures passed, but DMARC did not independently verify
    // alignment.  Check whether any passing signature was issued by the same
    // registered domain as the From address.  If every passing signature comes
    // from an unrelated domain, the email was authenticated by a third-party
    // mail relay — not by the sender's own infrastructure.
    // Suppressed when dmarc=pass because DMARC verifies alignment independently,
    // making the third-party signature benign.
    // The signing-domain scan still runs on the concatenated string because we
    // want to consider any header.d=/header.i= recorded against a passing DKIM
    // signature regardless of which header carried it.
    var fromRegistered = _registeredDomain(_extractDomain(from || ''));
    var dkimPassRe     = /dkim=pass[^;]*?header\.(?:i|d)=@?([\w.\-]+)/gi;
    var dm;
    var signingDomains = [];
    var dkimScanStr    = arStr + ' ' + arcStr;
    while ((dm = dkimPassRe.exec(dkimScanStr)) !== null) {
      var rd = _registeredDomain(dm[1]);
      if (signingDomains.indexOf(rd) === -1) signingDomains.push(rd);
    }
    var aligned = !fromRegistered || signingDomains.some(function(d) { return d === fromRegistered; });
    if (!aligned && signingDomains.length > 0) {
      indicators.push({
        module: 'Authentication', severity: 'medium',
        category: 'DKIM Unaligned Signing Domain',
        description: 'This email has a valid DKIM signature, but it was signed by ' +
                     signingDomains[0] + ', which is unrelated to the claimed sender ' +
                     (_extractDomain(from || '') || 'domain') + '. The email was ' +
                     'authenticated by a third-party mail relay, not by the sender\'s own servers.'
      });
    }
  }

  // DMARC
  if (_seenInAuth(/dmarc=fail/)) {
    indicators.push({
      module: 'Authentication', severity: 'high',
      category: 'DMARC Failure',
      description: 'DMARC check failed — this email violates the sender domain\'s own rules about which emails should be trusted. The domain owner has indicated this type of email should be rejected.'
    });
  } else if (!_seenInAuth(/dmarc=pass/) && _seenInAuth(/dmarc=none/)) {
    indicators.push({
      module: 'Authentication', severity: 'medium',
      category: 'DMARC Not Configured',
      description: 'Sender\'s domain is unprotected against impersonation — it publishes no DMARC policy, the safeguard that tells mail services to discard messages that fake this address.'
    });
  }

  // Complete authentication failure with enforced DMARC policy
  var hasSpfFail = indicators.some(function(i) { return i.category === 'SPF Failure'; });
  var hasDkimFail = indicators.some(function(i) { return i.category === 'DKIM Failure'; });
  var hasDmarcFail = indicators.some(function(i) { return i.category === 'DMARC Failure'; });
  var hasDmarcReject = _seenInAuth(/dmarc=fail\s*\([^)]*p=reject/);

  if (hasSpfFail && hasDkimFail && hasDmarcFail && hasDmarcReject) {
    indicators.push({
      module: 'Authentication', severity: 'critical',
      category: 'Complete Authentication Failure',
      description: 'SPF, DKIM, and DMARC all failed, and the sender domain\'s own policy explicitly declares that emails like this one should be rejected. '
        + 'You should assume this email is not who it appears to be from, and that its contents may not be authentic.'
    });
  }

  return indicators;
}
