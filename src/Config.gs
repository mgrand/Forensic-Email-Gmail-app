// Config.gs — Shared constants and tunable thresholds for the Forensic Email engine.

// ─────────────────────────────────────────────────────────────────────────────
// Tunable thresholds
// ─────────────────────────────────────────────────────────────────────────────

var CONFIG = {
  // Maximum number of characters to read from the email plain-text body.
  // Longer bodies are truncated to keep analysis fast and within Apps Script
  // execution limits.
  BODY_MAX_LENGTH: 10000,

  // Maximum number of hyperlinks to extract from the HTML body for link
  // analysis. Emails with more links than this are capped to prevent
  // excessive processing time on newsletter-style emails.
  MAX_LINKS: 30,

  // Maximum length of anchor text extracted from each <a> tag. Longer text
  // is truncated to keep link data compact in memory and in the detail card.
  ANCHOR_TEXT_MAX_LENGTH: 100,

  // Number of characters to look back from a credential-pattern match when
  // checking for negation signals ("never", "don't", etc.). Kept short
  // (~one sentence) so that distant negations in unrelated clauses don't
  // accidentally suppress legitimate matches.
  NEGATION_WINDOW: 80,

  // Minimum length of the sender's domain base name (e.g. "paypal" = 6)
  // before typosquatting Levenshtein comparison runs. Very short names
  // produce too many false positives because a 1–2 edit distance covers
  // a large fraction of all short strings.
  MIN_TYPO_BASE_LENGTH: 4,

  // Maximum Levenshtein edit distance between the sender's domain base and
  // a known target domain for the pair to be flagged as a character-
  // substitution lookalike (e.g. "paypa1" vs "paypal" = distance 1).
  MAX_LEVENSHTEIN_DISTANCE: 2,

  // Maximum allowed difference in string length between the sender domain
  // base and the target domain base. Pairs that differ by more than this
  // are skipped before the more expensive Levenshtein calculation runs.
  MAX_LEVENSHTEIN_LENGTH_DIFF: 2,

  // A URL is flagged for excessive subdomains when the number of domain
  // labels before the public suffix exceeds this value (e.g. 4 means
  // "a.b.c.d.example.com" flags but "a.b.c.example.com" does not).
  EXCESSIVE_SUBDOMAIN_THRESHOLD: 4,

  // Word-count threshold for hidden-text classification. Elements with
  // more words than this are promoted to MEDIUM severity because they are
  // too long to be a button label, skip-navigation link, or CSS layout
  // artifact, suggesting intentionally concealed content.
  HIDDEN_TEXT_WORD_THRESHOLD: 10,

  // Minimum number of <img> tags required (combined with a low word count)
  // to flag an email as "image-only" — a technique where the entire message
  // is rendered as images to evade text-based content scanning.
  IMAGE_ONLY_MIN_IMAGES: 2,

  // Maximum visible word count for an email to qualify as "image-only".
  // If the body contains more words than this alongside many images, the
  // email has enough real text that image-only evasion is unlikely.
  IMAGE_ONLY_MAX_WORDS: 30,

  // Maximum characters stored for the style attribute, class attribute,
  // and visible text content of each hidden-element snippet saved for
  // the "View Elements" detail card. Keeps UserProperties storage compact.
  SNIPPET_STYLE_MAX: 300,
  SNIPPET_CLASS_MAX: 100,
  SNIPPET_TEXT_MAX:  250
};

// ─────────────────────────────────────────────────────────────────────────────
// Build metadata
// ─────────────────────────────────────────────────────────────────────────────

// Monotonically increasing build number — auto-incremented by the pre-commit
// hook in hooks/pre-commit on every commit.
var BUILD_NUMBER = 377;

// ─────────────────────────────────────────────────────────────────────────────
// UserProperties keys
// ─────────────────────────────────────────────────────────────────────────────

// Key used to store per-user scan statistics (lastScanTime, todayScanCount,
// totalScanCount) as a JSON string in UserProperties.
var PROP_STATISTICS = 'statistics';

// Key used to store the full result of the most recent email analysis as a
// JSON string.  Read by trust/untrust card actions to rebuild the result card
// without re-running the analysis.
var PROP_LAST_RESULT = 'fe_last_result';

// ─────────────────────────────────────────────────────────────────────────────
// Domain and brand lists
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

// ─────────────────────────────────────────────────────────────────────────────
// File-type extension lists (used by checkAttachments)
// ─────────────────────────────────────────────────────────────────────────────

var HIGH_RISK_EXTENSIONS = [
  '.exe', '.bat', '.cmd', '.vbs', '.vba', '.ps1', '.psm1',
  '.jar', '.msi', '.scr', '.hta', '.ws', '.wsf', '.jse',
  '.vbe', '.pif', '.reg', '.com', '.dll'
];

var MACRO_EXTENSIONS = ['.xlsm', '.docm', '.pptm', '.xlam', '.dotm', '.potm', '.ppam'];

var ARCHIVE_EXTENSIONS = ['.zip', '.rar', '.7z', '.tar', '.gz', '.tgz'];

// ─────────────────────────────────────────────────────────────────────────────
// Urgency and credential pattern groups
// ─────────────────────────────────────────────────────────────────────────────

var URGENCY_CHECKS = [
  {
    label: 'Urgency Tactics',
    severity: 'medium',
    context: 'intended to rush you',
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
    context: 'meant to frighten you into acting quickly',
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
    context: 'typical of prize or lottery scams',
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
    context: 'used to create fear of a security failure',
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
//      CONFIG.NEGATION_WINDOW characters before the match the indicator is suppressed,
//      catching protective phrasing such as "We will never ask for your SSN or ATM PIN".
var CREDENTIAL_CHECKS = [
  {
    category: 'Password',
    severity: 'high',
    patterns: [
      /enter\s+your\s+password/i, /provide\s+your\s+password/i,
      /confirm\s+your\s+password/i, /verify\s+your\s+password/i,
      /type\s+your\s+password/i, /input\s+your\s+password/i
    ]
  },
  {
    category: 'SSN',
    severity: 'high',
    patterns: [
      /(?:enter|provide|send|share|submit|confirm|verify|input|give|supply|update|type)\s+(?:your\s+)?(?:ssn|social\s+security\s+number)/i,
      /(?:enter|provide|send|share|submit|confirm|verify|input|give|supply|update|type)\s+(?:your\s+)?national\s+id(?:\s+number)?/i
    ]
  },
  {
    category: 'Credit / Debit Card',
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
    category: 'OTP / Verification Code',
    severity: 'medium',
    patterns: [
      /(?:enter|provide|share|send|submit)\s+(?:your\s+)?(?:otp|one.time\s+(?:code|password)|verification\s+code)/i,
      /authentication\s+code/i, /2fa\s+code/i
    ]
  },
  {
    category: 'PIN',
    severity: 'medium',
    patterns: [
      /(?:enter|provide|type)\s+your\s+pin\b/i,
      /your\s+\d{4}.digit\s+pin/i,
      /(?:enter|provide|send|share|submit|type)\s+(?:your\s+)?atm\s+pin\b/i
    ]
  },
  {
    category: 'Bank Account',
    severity: 'high',
    patterns: [
      /(?:enter|provide|send|share|submit|confirm|verify|input|give|supply|update|type)\s+(?:your\s+)?bank\s+account(?:\s+number)?/i,
      /(?:enter|provide|send|share|submit|confirm|verify|input|give|supply|update|type)\s+(?:your\s+)?routing\s+number/i,
      /account\s+and\s+routing/i,
      /wire\s+transfer\s+(?:details|information)/i
    ]
  }
];
