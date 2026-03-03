// Analyzer.gs — Local rule-based email security engine.
// Replaces the Gemini API with deterministic checks that run entirely in Apps Script.
// No external network calls; no API key required.

// ─────────────────────────────────────────────────────────────────────────────
// Shared constants
// ─────────────────────────────────────────────────────────────────────────────

var KNOWN_BRANDS = [
  'paypal', 'microsoft', 'google', 'apple', 'amazon', 'netflix', 'facebook',
  'instagram', 'twitter', 'linkedin', 'dropbox', 'docusign', 'zoom', 'adobe',
  'ebay', 'walmart', 'fedex', 'ups', 'dhl', 'usps', 'irs', 'ssa',
  'chase', 'citibank', 'wellsfargo', 'bankofamerica', 'barclays', 'hsbc'
];

var FREE_EMAIL_PROVIDERS = [
  'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'aol.com',
  'mail.com', 'protonmail.com', 'icloud.com', 'me.com', 'yandex.com',
  'gmx.com', 'zoho.com', 'live.com', 'msn.com', 'ymail.com'
];

var PHISHING_TARGET_DOMAINS = [
  'paypal.com', 'microsoft.com', 'google.com', 'apple.com', 'amazon.com',
  'facebook.com', 'netflix.com', 'chase.com', 'bankofamerica.com', 'wellsfargo.com',
  'irs.gov', 'linkedin.com', 'dropbox.com', 'docusign.com', 'instagram.com',
  'twitter.com', 'yahoo.com', 'ebay.com', 'fedex.com', 'ups.com',
  'usps.com', 'dhl.com', 'zoom.us', 'adobe.com', 'citibank.com'
];

var URL_SHORTENER_DOMAINS = [
  'bit.ly', 'tinyurl.com', 't.co', 'ow.ly', 'goo.gl', 'buff.ly',
  'rebrand.ly', 'cutt.ly', 'short.io', 'is.gd', 'v.gd',
  'tiny.cc', 'rb.gy', 'shorturl.at', 'lnkd.in', 'smarturl.it'
];

// PUBLIC_SUFFIXES_SET — O(1) lookup set of known public suffixes used by the
// embedded-suffix detector and the true-suffix extractor.  A public suffix is
// a domain under which individual domains can be registered (e.g. .com, .co.uk).
// Keys are dot-joined label strings without a leading dot (e.g. 'com', 'co.uk').
//
// Four groups are maintained:
//   1. Generic TLDs      — global top-level domains open to general registration
//   2. Common ccTLDs     — country-code TLDs commonly seen in links
//   3. Common ccSLDs     — two-label country-code second-level public suffixes
//   4. Hosting platforms — operator-managed effective TLDs (e.g. github.io)
var PUBLIC_SUFFIXES_SET = (function () {
  var s = [
    // ── 1. Generic TLDs ───────────────────────────────────────────────────────
    'com', 'org', 'net', 'edu', 'gov', 'mil', 'int',
    'io',  'ai',  'app', 'dev', 'co',  'info','biz',

    // ── 2. Common ccTLDs ──────────────────────────────────────────────────────
    'us', 'uk', 'ca', 'au', 'de', 'fr', 'it', 'es', 'nl',
    'ch', 'se', 'no', 'dk', 'pl', 'ru', 'cn', 'jp', 'kr',
    'in', 'br', 'mx', 'za', 'nz', 'sg', 'hk', 'tw',

    // ── 3. Common ccSLDs ──────────────────────────────────────────────────────
    'co.uk',  'org.uk', 'me.uk',  'ac.uk',  'gov.uk',
    'com.au', 'org.au', 'net.au', 'edu.au', 'gov.au', 'id.au',
    'co.jp',  'or.jp',  'ne.jp',  'ac.jp',  'go.jp',
    'com.br', 'org.br', 'net.br', 'edu.br', 'gov.br',
    'co.in',  'org.in', 'net.in',
    'com.cn', 'org.cn', 'net.cn', 'edu.cn', 'gov.cn',
    'com.mx', 'org.mx', 'gob.mx',
    'com.ar', 'org.ar', 'gob.ar',
    'co.nz',  'org.nz', 'govt.nz','ac.nz',
    'co.za',  'org.za', 'net.za', 'edu.za', 'gov.za',
    'com.sg', 'edu.sg', 'gov.sg',
    'com.hk', 'edu.hk', 'gov.hk',
    'com.tr', 'org.tr', 'edu.tr', 'gov.tr',

    // ── 4. Hosting-platform effective TLDs ────────────────────────────────────
    'github.io', 'gitlab.io', 'vercel.app', 'netlify.app'
  ];
  var set = {};
  s.forEach(function (v) { set[v] = true; });
  return set;
}());

var HIGH_RISK_EXTENSIONS = [
  '.exe', '.bat', '.cmd', '.vbs', '.vba', '.ps1', '.psm1',
  '.jar', '.msi', '.scr', '.hta', '.ws', '.wsf', '.jse',
  '.vbe', '.pif', '.reg', '.com', '.dll'
];

var MACRO_EXTENSIONS = ['.xlsm', '.docm', '.pptm', '.xlam', '.dotm', '.potm', '.ppam'];

var ARCHIVE_EXTENSIONS = ['.zip', '.rar', '.7z', '.tar', '.gz', '.tgz'];

var URGENCY_CHECKS = [
  {
    label: 'Urgency Tactics',
    severity: 'medium',
    patterns: [
      /act\s+now\b/i, /immediate\s+action\s+required/i, /within\s+24\s+hours?/i,
      /account\s+(has\s+been\s+)?suspended/i, /verify\s+immediately/i,
      /expires?\s+today/i, /respond\s+immediately/i, /\baction\s+required\b/i,
      /urgent\s+notice/i, /\blast\s+chance\b/i, /limited\s+time\s+offer/i,
      /act\s+fast/i, /don'?t\s+delay/i
    ]
  },
  {
    label: 'Threats & Intimidation',
    severity: 'high',
    patterns: [
      /legal\s+action/i, /law\s+enforcement/i, /arrest\s+warrant/i,
      /permanently\s+deleted/i, /account\s+terminated/i, /will\s+be\s+prosecuted/i,
      /criminal\s+charges/i, /your\s+account\s+will\s+be\s+closed/i,
      /face\s+penalties/i, /debt\s+collect/i, /report\s+you\s+to\b/i
    ]
  },
  {
    label: 'Prize / Lottery Scam',
    severity: 'medium',
    patterns: [
      /you\s+have\s+won\b/i, /selected\s+as\s+(a\s+)?winner/i, /claim\s+your\s+prize/i,
      /lottery\s+winner/i, /congratulations.{0,40}prize/i,
      /you('ve| have)\s+been\s+selected/i, /unclaimed\s+(prize|reward|funds)/i,
      /inheritance\s+fund/i, /million\s+dollar/i
    ]
  },
  {
    label: 'Fear / Security Alert',
    severity: 'medium',
    patterns: [
      /unauthorized\s+access\s+detected/i, /suspicious\s+activity\s+detected/i,
      /account.{0,25}compromised/i, /security\s+alert\b/i,
      /unusual\s+(sign.?in|login|activity)/i, /your\s+account\s+has\s+been\s+hacked/i,
      /data\s+breach/i, /intrusion\s+detected/i
    ]
  }
];

// _NEGATION_RE — matches words and phrases that negate an apparent credential
// request, indicating the surrounding text is a warning rather than a solicitation.
// Used by _isNegatedInContext() as a second line of defence after pattern matching.
var _NEGATION_RE = /\b(?:never|not|don't|do\s+not|won't|will\s+not|can't|cannot|shouldn't|should\s+not)\b/i;

// CREDENTIAL_CHECKS — pattern groups for the credential harvesting detection module.
//
// Each entry defines one indicator category.  Patterns in the same entry are tested
// in order; the first match wins.  Two strategies keep false-positive rates low:
//
//   1. Verb-anchored patterns: most patterns require an explicit request verb
//      (enter, provide, send, share, submit, confirm, verify, input, give, supply,
//      update, type) in the same clause as the credential term.  This prevents bare
//      mentions in security-awareness text ("your SSN is protected") from matching.
//
//   2. Negation guard: checkCredentialHarvesting() calls _isNegatedInContext() after
//      every match.  If a negation signal (never, not, won't, …) appears within
//      80 characters before the match the indicator is suppressed, catching
//      protective phrasing such as "We will never ask for your SSN or ATM PIN".
var CREDENTIAL_CHECKS = [
  {
    category: 'Password Request',
    severity: 'high',
    patterns: [
      /enter\s+your\s+password/i, /provide\s+your\s+password/i,
      /confirm\s+your\s+password/i, /verify\s+your\s+password/i,
      /type\s+your\s+password/i, /input\s+your\s+password/i
    ]
  },
  {
    category: 'SSN Request',
    severity: 'high',
    patterns: [
      /(?:enter|provide|send|share|submit|confirm|verify|input|give|supply|update|type)\s+(?:your\s+)?(?:ssn|social\s+security\s+number)/i,
      /(?:enter|provide|send|share|submit|confirm|verify|input|give|supply|update|type)\s+(?:your\s+)?national\s+id(?:\s+number)?/i
    ]
  },
  {
    category: 'Credit / Debit Card Request',
    severity: 'high',
    patterns: [
      /credit\s+card\s+number/i,
      /debit\s+card\s+number/i,
      /payment\s+card\s+number/i,
      /(?:enter|provide|send|share|submit|type)\s+(?:your\s+)?card\s+(?:details|information)/i,
      /(?:enter|provide|send|share|submit|type)\s+(?:your\s+)?cvv\b/i,
      /card\s+verification/i
    ]
  },
  {
    category: 'OTP / Verification Code Request',
    severity: 'medium',
    patterns: [
      /(?:enter|provide|share|send|submit)\s+(?:your\s+)?(?:otp|one.time\s+(?:code|password)|verification\s+code)/i,
      /authentication\s+code/i, /2fa\s+code/i
    ]
  },
  {
    category: 'PIN Request',
    severity: 'medium',
    patterns: [
      /(?:enter|provide|type)\s+your\s+pin\b/i,
      /your\s+\d{4}.digit\s+pin/i,
      /(?:enter|provide|send|share|submit|type)\s+(?:your\s+)?atm\s+pin\b/i
    ]
  },
  {
    category: 'Bank Account Request',
    severity: 'high',
    patterns: [
      /(?:enter|provide|send|share|submit|confirm|verify|input|give|supply|update|type)\s+(?:your\s+)?bank\s+account(?:\s+number)?/i,
      /(?:enter|provide|send|share|submit|confirm|verify|input|give|supply|update|type)\s+(?:your\s+)?routing\s+number/i,
      /account\s+and\s+routing/i,
      /wire\s+transfer\s+(?:details|information)/i
    ]
  }
];

// ─────────────────────────────────────────────────────────────────────────────
// Entry point
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Runs all enabled detection modules and returns a result object.
 *
 * @param {{ subject, from, date, body, htmlBody, links, headers }} emailData
 * @param {GmailMessage} message - Raw GmailMessage (needed for attachments)
 * @param {{ auth, spoofing, typosquatting, links, urgency, credentials, attachments, html }} mods
 * @returns {{ riskRating: string, summary: string, indicators: Array }}
 */
function analyzeEmailLocally(emailData, message, mods) {
  var indicators = [];
  var fromDomain = _extractDomain(emailData.from);

  if (mods.auth)          _concat(indicators, checkAuthentication(emailData.headers));
  if (mods.spoofing)      _concat(indicators, checkSenderSpoofing(emailData.headers, emailData.from));
  if (mods.typosquatting) _concat(indicators, checkTyposquatting(emailData.from, fromDomain));
  if (mods.links)         _concat(indicators, checkLinks(emailData.links));
  if (mods.urgency)       _concat(indicators, checkUrgencyLanguage(emailData.body));
  if (mods.credentials)   _concat(indicators, checkCredentialHarvesting(emailData.body));
  if (mods.attachments)   _concat(indicators, checkAttachments(message));
  if (mods.html)          _concat(indicators, checkHtmlManipulation(emailData.htmlBody));

  var riskRating = _aggregateRisk(indicators);
  var summary    = _buildSummary(riskRating, indicators, mods);

  return { riskRating: riskRating, summary: summary, indicators: indicators };
}

// ─────────────────────────────────────────────────────────────────────────────
// Module 1 — Email Authentication (SPF / DKIM / DMARC)
// ─────────────────────────────────────────────────────────────────────────────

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
      category: 'DMARC Missing',
      description: 'No DMARC policy was found for this sender domain. There is no published rule for how to handle authentication failures.'
    });
  }

  return indicators;
}

// ─────────────────────────────────────────────────────────────────────────────
// Module 2 — Sender Spoofing
// ─────────────────────────────────────────────────────────────────────────────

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
        description: 'Display name "' + displayNameMatch[1].trim() + '" suggests ' + brandInName +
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
        description: 'The email address local-part suggests ' + brandInLocal +
                     ' (e.g. "' + emailAddress + '") but is sent from ' + fromDomain + ', a free email provider.'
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
      indicators.push({
        module: 'Sender Spoofing', severity: 'medium',
        category: 'Reply-To Mismatch',
        description: 'Email is from ' + fromDomain + ' but replies will be sent to ' +
                     replyToDomain + '. This redirects your reply to a different party.'
      });
    }
  }

  return indicators;
}

// ─────────────────────────────────────────────────────────────────────────────
// Module 3 — Typosquatting / Lookalike Domains
// ─────────────────────────────────────────────────────────────────────────────

function checkTyposquatting(from, fromDomain) {
  var indicators = [];
  if (!fromDomain) return indicators;

  for (var i = 0; i < PHISHING_TARGET_DOMAINS.length; i++) {
    var target     = PHISHING_TARGET_DOMAINS[i];
    var targetBase = target.replace(/\.[^.]+$/, ''); // strip TLD (e.g. 'paypal')

    // Skip if sender IS the legitimate domain
    if (fromDomain === target || fromDomain.endsWith('.' + target)) continue;

    // Trick 1: legitimate domain embedded as sub-part of sender domain
    // e.g. sender is "paypal.com.evil.com"
    if (fromDomain.indexOf('.' + target + '.') !== -1 ||
        fromDomain.indexOf(target + '.') === 0) {
      indicators.push({
        module: 'Typosquatting', severity: 'high',
        category: 'Domain Embedding Trick',
        description: '"' + fromDomain + '" embeds "' + target + '" in the domain path — a common trick to appear legitimate while actually pointing to a different domain.'
      });
      return indicators;
    }

    var senderBase = fromDomain.split('.')[0];

    // Trick 2: brand name used as prefix or suffix with a hyphen
    // e.g. "paypal-security.com", "secure-microsoft.com"
    if (senderBase !== targetBase &&
        (senderBase.indexOf(targetBase + '-') === 0 ||
         senderBase.indexOf('-' + targetBase) !== -1)) {
      indicators.push({
        module: 'Typosquatting', severity: 'high',
        category: 'Lookalike Domain',
        description: '"' + fromDomain + '" appears to impersonate "' + target + '" by surrounding the brand name with extra words.'
      });
      return indicators;
    }

    // Trick 3: character-substitution lookalike, caught by Levenshtein distance
    var normSender = _normalizeForTypo(senderBase);
    var normTarget = _normalizeForTypo(targetBase);
    if (normSender !== normTarget &&
        normSender.length >= 4 &&
        Math.abs(normSender.length - normTarget.length) <= 2 &&
        _levenshtein(normSender, normTarget) <= 2) {
      indicators.push({
        module: 'Typosquatting', severity: 'high',
        category: 'Lookalike Domain',
        description: '"' + fromDomain + '" closely resembles "' + target +
                     '" and may be impersonating it using character substitution or minor misspelling.'
      });
      return indicators;
    }
  }

  return indicators;
}

// ─────────────────────────────────────────────────────────────────────────────
// Module 4 — Suspicious Links
// ─────────────────────────────────────────────────────────────────────────────

function checkLinks(links) {
  var indicators = [];
  if (!links || links.length === 0) return indicators;

  var ipLinks              = [];
  var shortenerLinks       = [];
  var punycodeLinks        = [];
  var httpLinks            = [];
  var anchorMismatchLinks  = [];
  var embeddedSuffixLinks    = [];
  var excessiveSubdomainLinks = [];

  links.forEach(function(link) {
    var url  = (link.href || '').trim();
    var text = (link.text || '').trim();
    if (!url) return;

    var urlLower    = url.toLowerCase();
    var domainMatch = urlLower.match(/^https?:\/\/([^/?#:]+)/);
    if (!domainMatch) return;

    var linkDomain = domainMatch[1];

    // 1. IP-address link
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(linkDomain)) {
      ipLinks.push(url);
    }

    // 2. URL shortener
    var isShortener = URL_SHORTENER_DOMAINS.some(function(s) {
      return linkDomain === s || linkDomain.endsWith('.' + s);
    });
    if (isShortener) {
      shortenerLinks.push(url);
    }

    // 3. Punycode / IDN homograph
    if (linkDomain.indexOf('xn--') !== -1) {
      punycodeLinks.push(url);
    }

    // 4. Plain HTTP
    if (urlLower.indexOf('http://') === 0) {
      httpLinks.push(url);
    }

    // 5. Anchor text domain mismatch
    // If the visible text looks like a domain, verify it matches the actual destination
    var textDomainMatch = text.match(/\b([\w-]+\.(?:com|org|net|gov|edu|io|co|uk|au|de|fr))\b/i);
    if (textDomainMatch) {
      var textDomain = textDomainMatch[1].toLowerCase();
      var linkRoot   = linkDomain.split('.').slice(-2).join('.');
      var textRoot   = textDomain.split('.').slice(-2).join('.');
      if (linkRoot !== textRoot) {
        anchorMismatchLinks.push({ display: text, actual: url, textDomain: textDomain, urlDomain: linkDomain });
      }
    }

    // 6a. Embedded public suffix — a known public suffix appears at a non-terminal
    //     position in the domain, used to impersonate a trusted namespace
    //     (e.g. registrar.mit.edu.evil.com embeds .edu before the true suffix .com).
    // 6b. Excessive subdomain nesting — more than three labels precede the true
    //     public suffix (e.g. a.b.c.example.com has four: a, b, c, example).
    var domainLabels = linkDomain.split('.');
    var trueSuffix   = _getTrueSuffix(domainLabels);
    var suffixLabels = trueSuffix.split('.');
    var prefixLabels = domainLabels.slice(0, domainLabels.length - suffixLabels.length);

    if (_hasEmbeddedPublicSuffix(prefixLabels)) {
      embeddedSuffixLinks.push(url);
    }
    if (prefixLabels.length > 3) {
      excessiveSubdomainLinks.push(url);
    }
  });

  // Persist all flagged link arrays so the "View Links" button can display them.
  // Stored as a single JSON object keyed by category name. Overwritten on every
  // analysis; non-fatal if storage fails.
  try {
    var linkData = {};
    if (ipLinks.length > 0)             linkData['IP Address Links']             = ipLinks;
    if (shortenerLinks.length > 0)      linkData['URL Shorteners']               = shortenerLinks;
    if (punycodeLinks.length > 0)       linkData['Homograph / Punycode Domains'] = punycodeLinks;
    if (anchorMismatchLinks.length > 0) linkData['Anchor Text Mismatch']         = anchorMismatchLinks;
    if (embeddedSuffixLinks.length > 0)     linkData['Embedded Public Suffix'] = embeddedSuffixLinks;
    if (excessiveSubdomainLinks.length > 0) linkData['Excessive Subdomains']   = excessiveSubdomainLinks;
    if (httpLinks.length > 0)           linkData['Unencrypted HTTP Links']        = httpLinks;
    PropertiesService.getUserProperties()
      .setProperty('fe_link_indicators', JSON.stringify(linkData));
  } catch (err) { /* non-fatal — detail card shows a "no data" message on read failure */ }

  // Build indicators — one per issue type.
  if (ipLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'high',
      category: 'IP Address Links',
      description: ipLinks.length + ' link(s) point directly to an IP address rather than a domain.'
    });
  }
  if (shortenerLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'medium',
      category: 'URL Shorteners',
      description: shortenerLinks.length + ' link(s) use URL shortening services that hide the real destination.'
    });
  }
  if (punycodeLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'high',
      category: 'Homograph / Punycode Domains',
      description: punycodeLinks.length + ' link(s) use internationalized domain names (xn-- punycode) that can visually impersonate legitimate sites.'
    });
  }
  if (anchorMismatchLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'high',
      category: 'Anchor Text Mismatch',
      description: anchorMismatchLinks.length + ' link(s) display a domain name that differs from where the link actually goes. This is a classic phishing technique.'
    });
  }
  if (embeddedSuffixLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'high',
      category: 'Embedded Public Suffix',
      description: embeddedSuffixLinks.length + ' link(s) embed a public suffix (such as .com, ' +
                   '.edu, or .co.uk) at a non-terminal position in the domain name \u2014 a technique ' +
                   'used to make a malicious domain appear to belong to a trusted namespace.'
    });
  }
  if (excessiveSubdomainLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'low',
      category: 'Excessive Subdomains',
      description: excessiveSubdomainLinks.length + ' link(s) have more than two subdomain ' +
                   'segments before the public suffix, a technique used to bury the real ' +
                   'registered domain at the end of a long hostname.'
    });
  }
  if (httpLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'low',
      category: 'Unencrypted HTTP Links',
      description: httpLinks.length + ' link(s) use plain HTTP instead of HTTPS. Data sent to these addresses is not encrypted.'
    });
  }

  return indicators;
}

// ─────────────────────────────────────────────────────────────────────────────
// Module 5 — Urgency & Threat Language
// ─────────────────────────────────────────────────────────────────────────────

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
        description: 'Found ' + matched.length + ' phrase(s): "' + matched.slice(0, 3).join('", "') + '"'
      });
    }
  });

  return indicators;
}

// ─────────────────────────────────────────────────────────────────────────────
// Module 6 — Credential Harvesting Language
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Scans the plain-text body for phrases that indicate the email is soliciting
 * sensitive credentials.
 *
 * Two defences reduce false positives:
 *   1. Patterns require an explicit request verb (enter, provide, share, etc.)
 *      in the same clause as the credential term, so bare mentions in warnings
 *      or informational text do not match.
 *   2. After a pattern match, _isNegatedInContext() checks whether a negation
 *      signal (never, not, won't, etc.) appears within 80 characters before the
 *      match.  If so, the match is treated as a protective mention and suppressed.
 *
 * @param {string} body - Plain-text email body (max 8 000 chars).
 * @returns {Array} indicators
 */
function checkCredentialHarvesting(body) {
  var indicators = [];
  if (!body) return indicators;

  CREDENTIAL_CHECKS.forEach(function(check) {
    var found   = false;
    var example = '';
    check.patterns.forEach(function(pattern) {
      if (!found) {
        var m = pattern.exec(body);
        if (m && !_isNegatedInContext(body, m.index, 80)) {
          found = true;
          example = m[0];
        }
      }
    });
    if (found) {
      indicators.push({
        module: 'Credential Harvesting', severity: check.severity,
        category: check.category,
        description: 'The email appears to request ' + check.category.toLowerCase() +
                     '. Matched: "' + example + '"'
      });
    }
  });

  return indicators;
}

// ─────────────────────────────────────────────────────────────────────────────
// Module 7 — Dangerous Attachments
// ─────────────────────────────────────────────────────────────────────────────

function checkAttachments(message) {
  var indicators = [];
  var attachments;

  try {
    attachments = message.getAttachments();
  } catch (e) {
    return indicators;
  }
  if (!attachments || attachments.length === 0) return indicators;

  var highRisk  = [];
  var macros    = [];
  var archives  = [];
  var doubleExt = [];

  attachments.forEach(function(att) {
    var name    = att.getName() || '';
    var nameLow = name.toLowerCase();

    // Double extension trick  (e.g. invoice.pdf.exe)
    if (/\.\w{2,4}\.(exe|bat|cmd|vbs|ps1|scr|hta|jar|msi|pif)$/i.test(nameLow)) {
      doubleExt.push(name);
      return; // already flagged at highest severity
    }

    var ext = nameLow.lastIndexOf('.') !== -1 ? nameLow.substring(nameLow.lastIndexOf('.')) : '';

    if (HIGH_RISK_EXTENSIONS.indexOf(ext) !== -1) {
      highRisk.push(name);
    } else if (MACRO_EXTENSIONS.indexOf(ext) !== -1) {
      macros.push(name);
    } else if (ARCHIVE_EXTENSIONS.indexOf(ext) !== -1) {
      archives.push(name);
    }
  });

  if (doubleExt.length > 0) {
    indicators.push({
      module: 'Attachments', severity: 'high',
      category: 'Double Extension Trick',
      description: 'Attachment(s) use a double extension to disguise an executable file: ' + doubleExt.join(', ')
    });
  }
  if (highRisk.length > 0) {
    indicators.push({
      module: 'Attachments', severity: 'high',
      category: 'High-Risk File Type',
      description: 'Attachment(s) with dangerous executable extensions: ' + highRisk.join(', ')
    });
  }
  if (macros.length > 0) {
    indicators.push({
      module: 'Attachments', severity: 'medium',
      category: 'Macro-Enabled Document',
      description: 'Attachment(s) are macro-enabled Office files that can execute arbitrary code when opened: ' + macros.join(', ')
    });
  }
  if (archives.length > 0) {
    indicators.push({
      module: 'Attachments', severity: 'low',
      category: 'Archive File',
      description: 'Attachment(s) are compressed archives whose contents cannot be inspected here: ' + archives.join(', ')
    });
  }

  return indicators;
}

// ─────────────────────────────────────────────────────────────────────────────
// Module 8 — HTML Manipulation
// ─────────────────────────────────────────────────────────────────────────────

function checkHtmlManipulation(htmlBody) {
  var indicators = [];
  if (!htmlBody) return indicators;

  // 1. Hidden text — accessibility-aware detection
  //
  // Three signals separate malicious hidden text from legitimate screen-reader
  // accessibility patterns:
  //
  //  Signal 1 (skip — accessibility): style contains the sr-only combination:
  //    position:absolute  +  (clip:rect | clip-path:inset | width:1px)
  //    No phishing email needs this specific combination.
  //
  //  Signal 2 (skip — accessibility): element has a well-known a11y class name
  //    (.sr-only, .visually-hidden, .screen-reader-text, etc.) AND does NOT
  //    carry aria-hidden="true" (which would hide it from screen readers too,
  //    making it accessibility-defeating rather than accessibility-providing).
  //
  //  Signal 3 (severity): word count of the element's text content.
  //    aria-hidden="true" on a visually-hidden element → MEDIUM (hidden from all)
  //    word count > 10 → MEDIUM (too long to be a button label or skip link)
  //    word count 1–10, no a11y class → LOW  (short, ambiguous; note but don't alarm)
  //    word count 0 (empty / nested-only) → skip (nothing to inject)

  var HIDDEN_STYLE_RE  = /(?:(?<!-)color\s*:\s*(?:#fff(?:fff)?(?![0-9a-fA-F])|white|rgba?\s*\([^)]*,\s*0\s*\))|font-size\s*:\s*0\s*(?:px|pt|em|rem)?|display\s*:\s*none|visibility\s*:\s*hidden)/i;
  var SR_ONLY_STYLE_RE = /position\s*:\s*absolute/i;
  var SR_ONLY_CLIP_RE  = /(?:clip\s*:|clip-path\s*:\s*inset|width\s*:\s*0*1px)/i;
  var A11Y_CLASS_RE    = /\b(?:sr-?only|visually-?hidden|screen-?reader(?:-only|-text)?|a11y-?hidden|offscreen|skip-?link|clipp?ed?)\b/i;

  // [A] Preheader pattern: display:none combined with max-height:0 or overflow:hidden
  // is the canonical way email senders inject inbox-preview text that is not shown
  // in the rendered body. Every commercial and transactional email uses this.
  // No spam injection needs this specific combination of properties.
  var PREHEADER_RE = /(?:max-height\s*:\s*0(?:px)?|overflow\s*:\s*hidden|mso-hide\s*:\s*all)/i;

  // HTML void elements — they can never contain text, so skip them even if
  // they carry a hidden style (e.g. <br style="display:none">).
  var VOID_ELEMENTS = {
    area:1, base:1, br:1, col:1, embed:1, hr:1, img:1, input:1,
    link:1, meta:1, param:1, source:1, track:1, wbr:1
  };

  // [B] Entity-stripping pattern applied before word-splitting.
  // Without this, &nbsp; (6 chars), &#8203; (zero-width space), &zwnj; and
  // similar entities are counted as words, causing false positives on
  // layout-spacer elements that contain nothing but whitespace entities.
  var ENTITY_RE = /&(?:[a-zA-Z]{1,10}|#x?[\da-fA-F]{1,6});/g;

  var suspiciousHidden = 0;  // MEDIUM — likely malicious injection
  var ambiguousHidden  = 0;  // LOW    — short, no a11y class, could go either way
  var hiddenSnippets   = [];  // collected for the "View Elements" detail card

  // Tokenize the HTML once. _tokenizeHtml() scans character-by-character so
  // that '>' inside quoted attribute values (e.g. data-x="a>b") is never
  // mistaken for a tag-end marker. _findMatchingCloseIdx() then uses nesting
  // depth counting so the correct outer </tag> is found even when same-name
  // elements are nested inside the flagged element.
  var tokens = _tokenizeHtml(htmlBody);

  // [C] consumedUntil holds the endIndex of the last matched closing tag.
  // Any token whose opening '<' falls at or before this position is nested
  // inside an already-flagged element and must not be counted again.
  // This prevents a hidden outer <div> and the hidden <span> it wraps from
  // each producing a separate indicator for the same injected content.
  // Note: consumedUntil is only advanced when an element is actually flagged,
  // not when it is skipped (preheader / a11y), so inner suspicious elements
  // inside a legitimately-hidden wrapper are still examined.
  var consumedUntil = -1;

  // [D] darkBgEndIdx tracks the endIndex of the outermost ancestor element
  // that has a non-white background (bgcolor attribute or background-color
  // style).  White text inside such an ancestor is visible, not hidden.
  var darkBgEndIdx = -1;

  for (var ti = 0; ti < tokens.length; ti++) {
    var tok = tokens[ti];

    // [C] Skip tokens nested inside an already-flagged hidden element
    if (tok.index <= consumedUntil) continue;

    if (tok.type !== 'open') continue;        // skip close / selfclose tokens
    if (VOID_ELEMENTS[tok.name]) continue;    // void elements contain no text

    // Only examine tags that carry a hidden-text style
    var attrs    = _parseTagAttrs(tok.attrsStr);
    var styleVal = attrs['style'] || '';

    // [D] Track ancestors with non-white backgrounds so that descendant
    // white-text elements are recognised as visible themed content.
    var bgcAttr = attrs['bgcolor'] || '';
    var hasAncestorBg =
      (bgcAttr && /#[0-9a-fA-F]*[0-9][0-9a-fA-F]*/i.test(bgcAttr)) ||
      /background(?:-color)?\s*:\s*#[0-9a-fA-F]*[0-9][0-9a-fA-F]*/i.test(styleVal);
    if (hasAncestorBg) {
      var bgClose = _findMatchingCloseIdx(tokens, ti);
      if (bgClose !== -1) {
        var bgEnd = tokens[bgClose].endIndex;
        if (bgEnd > darkBgEndIdx) darkBgEndIdx = bgEnd;
      }
    }
    if (!HIDDEN_STYLE_RE.test(styleVal)) continue;

    // ── [A] Preheader skip ────────────────────────────────────────────────────
    // display:none or visibility:hidden combined with overflow:hidden /
    // max-height:0 / mso-hide:all is the standard email preheader pattern —
    // a collapsed invisible container used only for inbox-preview text.
    // Some senders (e.g. LinkedIn) use visibility:hidden instead of
    // display:none; both forms are equally safe to skip.
    var isHiding = /display\s*:\s*none/i.test(styleVal) ||
                   /visibility\s*:\s*hidden/i.test(styleVal);
    if (isHiding && PREHEADER_RE.test(styleVal)) continue;

    // ── [B] Styled button or themed element with a coloured background ───────
    // White text colour is only invisible against a white/transparent
    // background.  Three signals indicate the background is non-white and
    // the element is a visible styled component, not a hidden-text injection:
    //   • cursor:pointer in the style — marks a clickable element
    //   • bgcolor="<non-white-hex>" HTML attribute — legacy table cell colouring
    //   • background(-color):<non-white-hex> in the style — CSS background
    // A non-white hex is identified by containing at least one digit 0–9 (all
    // white/near-white hex values consist entirely of the letters a–f).
    // consumedUntil is advanced to suppress nested label spans (e.g.
    // <span style="color:#fff">) that would otherwise be examined separately.
    if (/(?<!-)color\s*:\s*(?:#fff(?:fff)?(?![0-9a-fA-F])|white\b)/i.test(styleVal)) {
      var bgcolorAttr = attrs['bgcolor'] || '';
      var hasNonWhiteBackground =
        /cursor\s*:\s*pointer/i.test(styleVal) ||
        (bgcolorAttr && /#[0-9a-fA-F]*[0-9][0-9a-fA-F]*/i.test(bgcolorAttr)) ||
        /background(?:-color)?\s*:\s*#[0-9a-fA-F]*[0-9][0-9a-fA-F]*/i.test(styleVal);
      if (hasNonWhiteBackground || tokens[ti].index < darkBgEndIdx) {
        var btnClose = _findMatchingCloseIdx(tokens, ti);
        if (btnClose !== -1) consumedUntil = tokens[btnClose].endIndex;
        continue;
      }
    }

    // ── Signal 1: sr-only CSS combination → accessibility, skip ──────────────
    if (SR_ONLY_STYLE_RE.test(styleVal) && SR_ONLY_CLIP_RE.test(styleVal)) continue;

    // ── Signal 2: a11y class name (not aria-hidden="true") → accessibility ───
    var classVal   = attrs['class'] || '';
    var ariaHidden = (attrs['aria-hidden'] || '').toLowerCase() === 'true';

    if (A11Y_CLASS_RE.test(classVal) && !ariaHidden) continue;

    // ── Signal 3 / Signal 4: classify by aria-hidden and word count ──────────
    // _findMatchingCloseIdx() counts nesting depth so that a hidden <div> that
    // contains inner <div> elements still has its content extracted correctly.
    // _innerHtmlExcludingOverrides() then removes child subtrees that carry an
    // explicit display or visibility override — those children are rendered by
    // the browser and their text is not actually hidden, so including them in
    // the word count would produce false positives.
    var closePos  = _findMatchingCloseIdx(tokens, ti);
    var innerHtml = closePos !== -1
      ? _innerHtmlExcludingOverrides(htmlBody, tokens, ti, closePos, styleVal)
      : htmlBody.substring(tok.endIndex + 1, tok.endIndex + 301); // fallback: 300 chars

    // [B] Strip tags then decode HTML entities before word-splitting so that
    // elements containing only &nbsp; / &#8203; / &zwnj; etc. yield 0 words
    // and are correctly skipped rather than flagged as hidden content.
    var innerText = innerHtml
      .replace(/<[^>]+>/g, ' ')
      .replace(ENTITY_RE, ' ')
      .trim();
    var words = innerText.split(/\s+/).filter(function(w) { return w.length > 1; });

    if (ariaHidden || words.length > 10) {
      // Definitely suspicious: hidden from everyone, or too long to be an a11y label
      suspiciousHidden++;
      hiddenSnippets.push({
        tag:   tok.name,
        style: styleVal.substring(0, 300),
        cls:   classVal ? classVal.substring(0, 100) : '',
        aria:  ariaHidden,
        text:  innerText.substring(0, 250),
        type:  'suspicious'
      });
      // [C] Consume this element's byte range to suppress its nested children
      if (closePos !== -1) consumedUntil = tokens[closePos].endIndex;
    } else if (words.length > 0) {
      // Short hidden text with no a11y class — could be either; flag at LOW
      ambiguousHidden++;
      hiddenSnippets.push({
        tag:   tok.name,
        style: styleVal.substring(0, 300),
        cls:   classVal ? classVal.substring(0, 100) : '',
        aria:  ariaHidden,
        text:  innerText.substring(0, 250),
        type:  'ambiguous'
      });
      // [C] Consume this element's byte range to suppress its nested children
      if (closePos !== -1) consumedUntil = tokens[closePos].endIndex;
    }
    // words.length === 0 → empty element or purely nested markup; skip
  }

  // Persist snippets so the "View Elements" button can display them later.
  // Stored in two separate keys so each button only shows its own elements.
  // Overwritten on every analysis.
  try {
    var props = PropertiesService.getUserProperties();
    props.setProperty('fe_hidden_snippets_suspicious',
      JSON.stringify(hiddenSnippets.filter(function(s) { return s.type === 'suspicious'; })));
    props.setProperty('fe_hidden_snippets_ambiguous',
      JSON.stringify(hiddenSnippets.filter(function(s) { return s.type === 'ambiguous'; })));
  } catch (err) {
    // Non-fatal — the detail card will show a "no data" message if read fails
  }

  if (suspiciousHidden > 0) {
    indicators.push({
      module: 'HTML Manipulation', severity: 'medium',
      category: 'Hidden Text',
      description: suspiciousHidden + ' hidden element(s) found whose style and content are inconsistent with ' +
                   'standard accessibility patterns (sr-only). This technique is typically used to inject ' +
                   'invisible content to manipulate spam filters.'
    });
  }
  if (ambiguousHidden > 0) {
    indicators.push({
      module: 'HTML Manipulation', severity: 'low',
      category: 'Possible Hidden Text',
      description: ambiguousHidden + ' short hidden element(s) found that may be accessibility labels ' +
                   '(e.g. screen-reader button descriptions) or minor invisible content. ' +
                   'No recognised accessibility class was present.'
    });
  }

  // 2 & 3. Tracking pixels [F] and image-heavy check [D] — single pass over
  // the already-computed token list.
  //
  // [F] Pixel detection uses the tokenizer rather than the old /<img[^>]*>/
  // regex so that '>' inside quoted attribute values cannot corrupt the match.
  //
  // [D] Alt-text words are extracted from each <img> token and added to the
  // visible word count. Alt text represents real content (screen readers read
  // it; it often describes the image) and should count against the
  // "image-only" heuristic to avoid false positives on emails that have good
  // image descriptions but little body text.
  var pixelCount = 0;
  var imgCount   = 0;
  var altWords   = 0;

  tokens.forEach(function(tok) {
    if (tok.name !== 'img') return;
    imgCount++;
    var imgAttrs = _parseTagAttrs(tok.attrsStr);

    // [F] Tracking pixel: both width and height HTML attributes equal 1
    var w = (imgAttrs['width']  || '').trim();
    var h = (imgAttrs['height'] || '').trim();
    if (/^0*1$/.test(w) && /^0*1$/.test(h)) pixelCount++;

    // [D] Decode alt-text entities, then count words with length > 2
    var alt = (imgAttrs['alt'] || '').replace(ENTITY_RE, ' ').trim();
    if (alt) {
      altWords += alt.split(/\s+/).filter(function(w) { return w.length > 2; }).length;
    }
  });

  if (pixelCount > 0) {
    indicators.push({
      module: 'HTML Manipulation', severity: 'low',
      category: 'Tracking Pixels',
      description: pixelCount + ' 1\u00D71 pixel image(s) found. These are used to silently notify the sender when you open the email, confirming your address is active.'
    });
  }

  // [D] Visible word count: strip tags, decode entities, then add alt-text
  // words so that emails with meaningful image descriptions are not penalised.
  var stripped  = htmlBody
    .replace(/<[^>]+>/g, ' ')
    .replace(ENTITY_RE, ' ')
    .replace(/\s+/g, ' ').trim();
  var wordCount = stripped.split(' ').filter(function(w) { return w.length > 2; }).length
                + altWords;

  if (imgCount >= 2 && wordCount < 30) {
    indicators.push({
      module: 'HTML Manipulation', severity: 'medium',
      category: 'Image-Heavy Email',
      description: 'This email contains ' + imgCount + ' images and only ~' + wordCount +
                   ' readable words (including image alt text). Phishing emails often embed ' +
                   'text in images to bypass text-based content filters.'
    });
  }

  return indicators;
}

// ─────────────────────────────────────────────────────────────────────────────
// Risk aggregation
// ─────────────────────────────────────────────────────────────────────────────

function _aggregateRisk(indicators) {
  var counts = { critical: 0, high: 0, medium: 0, low: 0 };
  indicators.forEach(function(ind) {
    var s = (ind.severity || 'low').toLowerCase();
    if (counts.hasOwnProperty(s)) counts[s]++;
  });
  if (counts.critical > 0)               return 'CRITICAL';
  if (counts.high > 0 || counts.medium >= 3) return 'HIGH';
  if (counts.medium > 0 || counts.low >= 3)  return 'MEDIUM';
  return 'LOW';
}

function _buildSummary(riskRating, indicators, mods) {
  var activeModules = [];
  var modLabels = {
    auth: 'authentication', spoofing: 'sender spoofing', typosquatting: 'typosquatting',
    links: 'link analysis', urgency: 'urgency language', credentials: 'credential harvesting',
    attachments: 'attachments', html: 'HTML manipulation'
  };
  Object.keys(modLabels).forEach(function(k) {
    if (mods[k]) activeModules.push(modLabels[k]);
  });

  if (indicators.length === 0) {
    return 'No security issues detected across ' + activeModules.length + ' active check(s): ' +
           activeModules.join(', ') + '.';
  }

  var highCount = indicators.filter(function(i) {
    return i.severity === 'high' || i.severity === 'critical';
  }).length;

  var categories = indicators.map(function(i) { return i.category; });
  // Deduplicate
  var unique = categories.filter(function(c, idx) { return categories.indexOf(c) === idx; });

  var lead;
  if (riskRating === 'CRITICAL' || riskRating === 'HIGH') {
    lead = highCount > 1
      ? 'This email shows multiple strong signs of being malicious.'
      : 'This email shows strong signs of being malicious.';
  } else if (riskRating === 'MEDIUM') {
    lead = 'This email has suspicious characteristics that warrant caution.';
  } else {
    lead = 'This email has minor concerns but appears relatively low risk.';
  }

  return lead + ' Found ' + indicators.length + ' indicator(s): ' +
         unique.slice(0, 4).join(', ') + (unique.length > 4 ? ', and more' : '') + '.';
}

// ─────────────────────────────────────────────────────────────────────────────
// Internal helpers
// ─────────────────────────────────────────────────────────────────────────────

function _extractDomain(emailOrFrom) {
  if (!emailOrFrom) return '';
  var atIdx = emailOrFrom.lastIndexOf('@');
  if (atIdx === -1) return '';
  return emailOrFrom.substring(atIdx + 1).split(/[>?\s]/)[0].toLowerCase().trim();
}

function _findBrand(text) {
  for (var i = 0; i < KNOWN_BRANDS.length; i++) {
    if (text.indexOf(KNOWN_BRANDS[i]) !== -1) return KNOWN_BRANDS[i];
  }
  return null;
}

function _normalizeForTypo(s) {
  return s
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/vv/g, 'w')
    .replace(/rn/g, 'm')
    .replace(/cl/g, 'd')
    .replace(/\|/g, 'l');
}

/**
 * Iterative Levenshtein distance.
 */
function _levenshtein(a, b) {
  var m = a.length, n = b.length;
  var prev = [], curr = [];
  for (var j = 0; j <= n; j++) prev[j] = j;
  for (var i = 1; i <= m; i++) {
    curr[0] = i;
    for (var j = 1; j <= n; j++) {
      curr[j] = a[i - 1] === b[j - 1]
        ? prev[j - 1]
        : 1 + Math.min(prev[j], curr[j - 1], prev[j - 1]);
    }
    prev = curr.slice();
  }
  return prev[n];
}

function _concat(target, source) {
  source.forEach(function(item) { target.push(item); });
}

// Returns true if a negation signal (_NEGATION_RE) appears within windowSize
// characters immediately before matchIndex in body.  A negation signal indicates
// that the matched credential term is being mentioned in a protective or warning
// context rather than as an actual solicitation (e.g. "We will never ask for your
// SSN").  The window is kept short (default 80 chars — roughly one sentence) to
// avoid suppressing genuine requests that happen to follow an unrelated negation.
function _isNegatedInContext(body, matchIndex, windowSize) {
  var start  = Math.max(0, matchIndex - windowSize);
  var window = body.substring(start, matchIndex);
  return _NEGATION_RE.test(window);
}

// Returns the true public suffix string for the given hostname labels array,
// preferring the longest match in PUBLIC_SUFFIXES_SET.  Falls back to the
// last label when the TLD is not in the known-suffix list.
function _getTrueSuffix(labels) {
  if (labels.length >= 2) {
    var two = labels[labels.length - 2] + '.' + labels[labels.length - 1];
    if (PUBLIC_SUFFIXES_SET[two]) return two;
  }
  var one = labels[labels.length - 1];
  if (PUBLIC_SUFFIXES_SET[one]) return one;
  return one; // unknown TLD — treat last label as the suffix
}

// Returns true if any 1- or 2-label window in prefixLabels matches a known
// public suffix, indicating that a public suffix has been deliberately embedded
// in the hostname to impersonate a trusted namespace.  The loop starts at i = 1
// so that a public suffix at position 0 (the beginning of the hostname) is not
// flagged — only suffixes with at least one label on each side are embedded.
function _hasEmbeddedPublicSuffix(prefixLabels) {
  for (var i = 1; i < prefixLabels.length; i++) {
    if (PUBLIC_SUFFIXES_SET[prefixLabels[i]]) return true;
    if (i + 1 < prefixLabels.length &&
        PUBLIC_SUFFIXES_SET[prefixLabels[i] + '.' + prefixLabels[i + 1]]) return true;
  }
  return false;
}

/**
 * Returns the registered domain (eTLD+1) for a given hostname, stripping any
 * subdomains. Handles both single-part TLDs (.com, .org) and common two-part
 * public suffixes (.co.uk, .com.au, etc.) so that subdomain siblings of the
 * same organisation are recognised as equivalent.
 *
 * Examples:
 *   capitalone.com          → capitalone.com
 *   adk.capitalone.com      → capitalone.com
 *   divur.capitalone.com    → capitalone.com
 *   house.co.uk             → house.co.uk
 *   dore.house.co.uk        → house.co.uk
 *   okw.house.co.uk         → house.co.uk
 *
 * @param {string} domain
 * @returns {string}
 */
function _registeredDomain(domain) {
  if (!domain) return '';
  var labels = domain.toLowerCase().split('.');
  if (labels.length <= 2) return domain.toLowerCase();

  // Two-part public suffixes where the organisational label is the third-from-last.
  var TWO_PART_TLDS = [
    'co.uk', 'org.uk', 'me.uk', 'net.uk', 'ltd.uk', 'plc.uk', 'gov.uk', 'sch.uk',
    'co.au', 'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'asn.au', 'id.au',
    'co.nz', 'com.nz', 'net.nz', 'org.nz', 'govt.nz', 'school.nz',
    'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'ad.jp', 'ed.jp', 'go.jp',
    'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in', 'res.in',
    'co.za', 'org.za', 'net.za', 'gov.za', 'edu.za',
    'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br',
    'com.mx', 'net.mx', 'org.mx', 'gob.mx',
    'co.kr', 'or.kr', 'ne.kr', 'go.kr', 're.kr',
    'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn',
    'com.hk', 'net.hk', 'org.hk', 'gov.hk', 'edu.hk',
    'com.sg', 'net.sg', 'org.sg', 'edu.sg', 'gov.sg',
    'co.il', 'net.il', 'org.il', 'gov.il', 'ac.il',
    'com.ar', 'net.ar', 'org.ar', 'gov.ar',
    'com.tr', 'net.tr', 'org.tr', 'gov.tr',
    'com.vn', 'net.vn', 'org.vn', 'gov.vn',
    'com.my', 'net.my', 'org.my', 'gov.my', 'edu.my',
    'com.ph', 'net.ph', 'org.ph', 'gov.ph',
    'co.ke', 'or.ke', 'go.ke', 'ac.ke',
    'com.ng', 'org.ng', 'net.ng', 'gov.ng'
  ];

  var lastTwo = labels.slice(-2).join('.');
  if (TWO_PART_TLDS.indexOf(lastTwo) !== -1 && labels.length >= 3) {
    // Registered domain = third-from-last + two-part TLD
    return labels.slice(-3).join('.');
  }

  // Default: registered domain = second-from-last label + TLD
  return labels.slice(-2).join('.');
}

// ─────────────────────────────────────────────────────────────────────────────
// HTML tokenizer helpers  (used by checkHtmlManipulation)
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Tokenizes an HTML string into an array of tag tokens.
 *
 * Unlike a simple /<tag ...>/ regex, this function scans the source
 * character-by-character so that a '>' appearing inside a quoted attribute
 * value — e.g. data-value="a>b" — is never mistaken for the tag-end marker.
 *
 * Each token in the returned array has the shape:
 *   { type: 'open'|'close'|'selfclose',
 *     name: string,       // lower-cased tag name
 *     attrsStr: string,   // raw text after the tag name (for _parseTagAttrs)
 *     raw: string,        // the full tag text including < and >
 *     index: number,      // byte offset of '<' in the source
 *     endIndex: number }  // byte offset of '>' in the source
 *
 * Text nodes, HTML comments (<!-- -->), DOCTYPE declarations, and processing
 * instructions are silently skipped — only element tags are returned.
 */
function _tokenizeHtml(html) {
  var tokens = [];
  var i      = 0;
  var len    = html.length;

  while (i < len) {
    // Advance to the next '<'
    var lt = html.indexOf('<', i);
    if (lt === -1) break;

    // ── Skip HTML comments: <!-- ... --> ──────────────────────────────────────
    if (html.substr(lt, 4) === '<!--') {
      var ce = html.indexOf('-->', lt + 4);
      i = (ce !== -1) ? ce + 3 : len;
      continue;
    }

    // ── Skip DOCTYPE / processing instructions / CDATA ────────────────────────
    var ch1 = html.charAt(lt + 1);
    if (ch1 === '!' || ch1 === '?') {
      var ge = html.indexOf('>', lt + 1);
      i = (ge !== -1) ? ge + 1 : len;
      continue;
    }

    // ── Scan to the real tag-end '>', honouring quoted attribute values ────────
    var j      = lt + 1;
    var inQ    = '';   // current quote character, or '' when not inside a quote
    var tagEnd = -1;

    while (j < len) {
      var ch = html.charAt(j);
      if (inQ) {
        if (ch === inQ) inQ = '';          // closing quote — leave quoted section
      } else {
        if      (ch === '"' || ch === "'") inQ = ch;   // enter quoted section
        else if (ch === '>')               { tagEnd = j; break; }
      }
      j++;
    }

    if (tagEnd === -1) break;  // unclosed tag — malformed HTML, stop scanning

    var raw     = html.substring(lt, tagEnd + 1);  // includes < and >
    var content = raw.slice(1, -1);                 // strips < and >

    var type, name, attrsStr;

    if (content.charAt(0) === '/') {
      // ── Closing tag: </tagname> ───────────────────────────────────────────
      type     = 'close';
      name     = ((content.slice(1).match(/^\s*(\w+)/) || [])[1] || '').toLowerCase();
      attrsStr = '';
    } else {
      // ── Opening or self-closing tag ───────────────────────────────────────
      // A trailing '/' before '>' marks an XHTML self-closing tag (<br/>).
      var selfClose = content.charAt(content.length - 1) === '/';
      var body      = selfClose ? content.slice(0, -1) : content;
      var nmMatch   = body.match(/^\s*(\w+)/);
      if (!nmMatch) { i = tagEnd + 1; continue; }  // not a real element (e.g. <![CDATA[)
      name     = nmMatch[1].toLowerCase();
      attrsStr = body.slice(nmMatch[0].length);     // everything after the tag name
      type     = selfClose ? 'selfclose' : 'open';
    }

    if (name) {
      tokens.push({ type: type, name: name, attrsStr: attrsStr,
                    raw: raw, index: lt, endIndex: tagEnd });
    }
    i = tagEnd + 1;
  }

  return tokens;
}

/**
 * Parses a tag's attribute string (the text that follows the tag name, before
 * the closing '>' or '/>') into a lower-cased key → value plain object.
 *
 * Handles double-quoted, single-quoted, and unquoted attribute values.
 * Attribute names containing hyphens (e.g. aria-hidden, data-value) are
 * preserved in full and lower-cased.
 *
 * Example:
 *   _parseTagAttrs(' class="foo" aria-hidden="true" style=\'display:none\'')
 *   → { class: 'foo', 'aria-hidden': 'true', style: 'display:none' }
 */
function _parseTagAttrs(attrsStr) {
  var attrs = {};
  // Matches: optional-whitespace  attr-name  optional(= value)
  // Value can be "double-quoted", 'single-quoted', or an unquoted token.
  var re = /\s*([\w:.-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]*)))?/g;
  var m;
  while ((m = re.exec(attrsStr)) !== null) {
    if (!m[1]) continue;
    attrs[m[1].toLowerCase()] =
      m[2] !== undefined ? m[2] :
      m[3] !== undefined ? m[3] :
      m[4] !== undefined ? m[4] : '';
  }
  return attrs;
}

/**
 * Returns the index within `tokens` of the closing tag that correctly matches
 * the opening tag at `tokens[openPos]`.
 *
 * Depth counting ensures correctness for nested same-name elements:
 *
 *   <div style="display:none">          ← openPos (depth starts at 1)
 *     <div class="inner">text</div>     ← depth goes to 2 then back to 1
 *   </div>                              ← depth reaches 0 → this index returned
 *
 * Returns -1 if no matching closing tag is found (e.g. malformed HTML).
 */
function _findMatchingCloseIdx(tokens, openPos) {
  var name  = tokens[openPos].name;
  var depth = 1;
  for (var k = openPos + 1; k < tokens.length; k++) {
    if (tokens[k].name !== name) continue;
    if      (tokens[k].type === 'open')  { depth++; }
    else if (tokens[k].type === 'close') { if (--depth === 0) return k; }
  }
  return -1;
}

/**
 * Returns the inner HTML of a hidden element with the byte ranges of any
 * child elements that explicitly override the parent's hiding style removed.
 *
 * Only display:none → display:<non-none> and visibility:hidden →
 * visibility:visible overrides are detected.  These are the CSS properties
 * where a single child attribute reliably overrules the ancestor's value and
 * makes the child's content visible to the user.  color and font-size
 * overrides are not detected — without a full CSS cascade they cannot be
 * determined reliably, and they are far less commonly legitimately overridden.
 *
 * @param {string} html          Full HTML source string.
 * @param {Array}  tokens        Token array produced by _tokenizeHtml().
 * @param {number} openPos       Index in tokens[] of the outer open tag.
 * @param {number} closePos      Index in tokens[] of the matching close tag.
 * @param {string} hidingStyleVal style attribute value of the outer element.
 * @returns {string} Inner HTML with overriding child subtrees excised.
 */
function _innerHtmlExcludingOverrides(html, tokens, openPos, closePos, hidingStyleVal) {
  var isDisplayNone      = /display\s*:\s*none/i.test(hidingStyleVal);
  var isVisibilityHidden = /visibility\s*:\s*hidden/i.test(hidingStyleVal);
  // font-size:0 is used as a whitespace-collapse layout trick in email HTML
  // (prevents gaps between display:inline-block children).  Any child that
  // declares its own non-zero font-size is fully visible, so its subtree must
  // be stripped before the word count is taken to avoid false positives.
  var isFontSizeZero     = /font-size\s*:\s*0\s*(?:px|pt|em|rem)?(?!\d)/i.test(hidingStyleVal);

  // Fast path: none of the properties we can track are hiding this element.
  if (!isDisplayNone && !isVisibilityHidden && !isFontSizeZero) {
    return html.substring(tokens[openPos].endIndex + 1, tokens[closePos].index);
  }

  // A child overrides display:none if it sets display to any value other than
  // none/inherit/initial/unset (all of which continue to hide the element).
  // A child overrides visibility:hidden only if it explicitly sets
  // visibility:visible (visibility:inherit would continue to hide it).
  // A child overrides font-size:0 if it sets any non-zero font-size.
  var OVERRIDE_DISPLAY_RE =
    /display\s*:\s*(?!none\b|inherit\b|initial\b|unset\b)[\w-]+/i;
  var OVERRIDE_VIS_RE  = /visibility\s*:\s*visible/i;
  var OVERRIDE_FONT_RE = /font-size\s*:\s*(?!0\b)\d/i;

  // Walk child tokens and collect byte ranges that belong to overriding subtrees.
  var skipRanges = [];
  var skipUntil  = -1;

  for (var i = openPos + 1; i < closePos; i++) {
    var tok = tokens[i];
    if (tok.index <= skipUntil) continue;  // already inside a skipped subtree
    if (tok.type !== 'open') continue;

    var childStyle = (_parseTagAttrs(tok.attrsStr)['style'] || '');
    var overrides  =
      (isDisplayNone      && OVERRIDE_DISPLAY_RE.test(childStyle)) ||
      (isVisibilityHidden && OVERRIDE_VIS_RE.test(childStyle))     ||
      (isFontSizeZero     && OVERRIDE_FONT_RE.test(childStyle));

    if (overrides) {
      var childClose = _findMatchingCloseIdx(tokens, i);
      var rangeEnd   = childClose !== -1 ? tokens[childClose].endIndex : tok.endIndex;
      skipRanges.push([tok.index, rangeEnd]);
      skipUntil = rangeEnd;
    }
  }

  var startOffset = tokens[openPos].endIndex + 1;
  var endOffset   = tokens[closePos].index;

  if (skipRanges.length === 0) {
    return html.substring(startOffset, endOffset);
  }

  // Stitch together the inner HTML with the overriding child ranges excised.
  var parts = [];
  var pos   = startOffset;
  for (var j = 0; j < skipRanges.length; j++) {
    var skipStart = skipRanges[j][0];
    var skipEnd   = skipRanges[j][1] + 1;  // +1: exclusive upper bound
    if (skipStart > pos) parts.push(html.substring(pos, skipStart));
    pos = skipEnd;
  }
  if (pos < endOffset) parts.push(html.substring(pos, endOffset));

  return parts.join('');
}
