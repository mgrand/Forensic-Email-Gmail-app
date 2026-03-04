// CheckAuth.gs — Module 1: Email Authentication (SPF / DKIM / DMARC)

function checkAuthentication(headers) {
  var indicators = [];
  var authStr = ((headers.authResults || '') + ' ' + (headers.arcAuthResults || '')).toLowerCase();

  if (!headers.authResults && !headers.arcAuthResults) {
    indicators.push({
      module: 'Authentication', severity: 'medium',
      category: 'No Authentication Headers',
      description: 'No Authentication-Results header was found. The email may have bypassed standard SPF/DKIM/DMARC checks.'
    });
    return indicators;
  }

  // SPF
  if (/spf=fail/.test(authStr)) {
    indicators.push({
      module: 'Authentication', severity: 'high',
      category: 'SPF Failure',
      description: 'SPF check failed — the sending server is not authorized to send mail for this domain, which is a strong indicator of spoofing.'
    });
  } else if (/spf=(softfail|neutral|none)/.test(authStr)) {
    var spfResult = (authStr.match(/spf=(softfail|neutral|none)/) || [])[1] || '';
    indicators.push({
      module: 'Authentication', severity: 'medium',
      category: 'SPF Warning',
      description: 'SPF check returned "' + spfResult + '" — the domain does not strictly restrict which servers may send on its behalf.'
    });
  }

  // DKIM
  if (/dkim=fail/.test(authStr)) {
    indicators.push({
      module: 'Authentication', severity: 'high',
      category: 'DKIM Failure',
      description: 'DKIM signature failed — the email content may have been tampered with in transit, or it was not sent by the claimed domain.'
    });
  } else if (/dkim=none/.test(authStr)) {
    indicators.push({
      module: 'Authentication', severity: 'medium',
      category: 'DKIM Missing',
      description: 'No DKIM signature was found. The sender\'s domain does not cryptographically sign outgoing mail.'
    });
  }

  // DMARC
  if (/dmarc=fail/.test(authStr)) {
    indicators.push({
      module: 'Authentication', severity: 'high',
      category: 'DMARC Failure',
      description: 'DMARC policy check failed — the email violates the sender domain\'s published authentication policy.'
    });
  } else if (/dmarc=none/.test(authStr)) {
    indicators.push({
      module: 'Authentication', severity: 'medium',
      category: 'DMARC Not Configured',
      description: 'No DMARC policy was found for the sender domain. Without DMARC, spoofed emails from this domain are harder to detect.'
    });
  }

  return indicators;
}
