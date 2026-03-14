// CheckAuth.gs — Module 1: Email Authentication (SPF / DKIM / DMARC)

function checkAuthentication(headers) {
  var indicators = [];
  var authStr = ((headers.authResults || '') + ' ' + (headers.arcAuthResults || '')).toLowerCase();

  if (!headers.authResults && !headers.arcAuthResults) {
    indicators.push({
      module: 'Authentication', severity: 'medium',
      category: 'No Authentication Headers',
      description: 'No email authentication results were found. The standard checks that verify a sender\'s identity (SPF, DKIM, and DMARC) may have been bypassed.'
    });
    return indicators;
  }

  // SPF
  if (/spf=fail/.test(authStr)) {
    indicators.push({
      module: 'Authentication', severity: 'high',
      category: 'SPF Failure',
      description: 'SPF check failed — the server that sent this email is not permitted to send on behalf of this domain. This strongly suggests the sender address is forged.'
    });
  } else if (/spf=(softfail|neutral|none)/.test(authStr)) {
    var spfResult = (authStr.match(/spf=(softfail|neutral|none)/) || [])[1] || '';
    indicators.push({
      module: 'Authentication', severity: 'medium',
      category: 'SPF Warning',
      description: 'SPF check returned "' + spfResult + '" — this domain has not fully defined which servers are allowed to send on its behalf, leaving room for spoofed emails to pass.'
    });
  }

  // DKIM
  if (/dkim=fail/.test(authStr)) {
    indicators.push({
      module: 'Authentication', severity: 'high',
      category: 'DKIM Failure',
      description: 'DKIM signature check failed — the digital signature that proves this email came from the claimed domain is invalid. The email may have been altered or sent by an impostor.'
    });
  } else if (/dkim=none/.test(authStr)) {
    indicators.push({
      module: 'Authentication', severity: 'medium',
      category: 'DKIM Missing',
      description: 'No DKIM signature was found. The sender\'s domain does not digitally sign its outgoing mail, so there is no way to verify this email came from them and wasn\'t altered.'
    });
  }

  // DMARC
  if (/dmarc=fail/.test(authStr)) {
    indicators.push({
      module: 'Authentication', severity: 'high',
      category: 'DMARC Failure',
      description: 'DMARC check failed — this email violates the sender domain\'s own rules about which emails should be trusted. The domain owner has indicated this type of email should be rejected.'
    });
  } else if (/dmarc=none/.test(authStr)) {
    indicators.push({
      module: 'Authentication', severity: 'medium',
      category: 'DMARC Not Configured',
      description: 'No DMARC policy was found for the sender domain. Without this protection, it is harder to detect emails that falsely claim to come from this address.'
    });
  }

  // Complete authentication failure with enforced DMARC policy
  var hasSpfFail = indicators.some(function(i) { return i.category === 'SPF Failure'; });
  var hasDkimFail = indicators.some(function(i) { return i.category === 'DKIM Failure'; });
  var hasDmarcFail = indicators.some(function(i) { return i.category === 'DMARC Failure'; });
  var hasDmarcReject = /dmarc=fail\s*\([^)]*p=reject/i.test(authStr);

  if (hasSpfFail && hasDkimFail && hasDmarcFail && hasDmarcReject) {
    indicators.push({
      module: 'Authentication', severity: 'critical',
      category: 'Complete Authentication Failure',
      description: 'You should assume this email is not who it appears to be from, and that its contents may not be authentic. '
        + 'SPF, DKIM, and DMARC all failed, and the sender domain\'s own policy explicitly declares that emails like this one should be rejected.'
    });
  }

  return indicators;
}
