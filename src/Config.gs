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

  // Minimum number of unsuppressed weak urgency pattern matches (summed across
  // all weak-strength check groups in a single email) required before any
  // weak-group indicator is raised.  A single weak phrase like "action required"
  // or "limited time offer" is too common in legitimate transactional and
  // marketing email to flag alone; requiring at least two signals prevents
  // false positives while still catching emails that stack multiple soft-pressure
  // phrases.
  URGENCY_WEAK_COOCCURRENCE_THRESHOLD: 2,

  // Minimum length of the sender's domain base name (e.g. "paypal" = 6)
  // before typosquatting Levenshtein comparison runs. Very short names
  // produce too many false positives because a 1–2 edit distance covers
  // a large fraction of all short strings.
  MIN_TYPO_BASE_LENGTH: 4,

  // Maximum Damerau-Levenshtein edit distance between the sender's domain
  // base and a known target domain for the pair to be flagged as a
  // character-substitution lookalike (e.g. "paypa1" vs "paypal" = distance 1).
  // This is an absolute cap; the effective limit may be lower due to
  // MAX_TYPO_EDIT_RATIO (see below).
  MAX_LEVENSHTEIN_DISTANCE: 2,

  // Maximum fraction of the longer string's length that may consist of edits
  // for the pair to be considered a lookalike. The effective max edit distance
  // is min(MAX_LEVENSHTEIN_DISTANCE, floor(maxLen * MAX_TYPO_EDIT_RATIO)).
  // This prevents short words (4–5 chars) from matching with 2 edits, which
  // would mean 40–50% of the word is different — far too dissimilar for a
  // human to perceive as a lookalike.
  MAX_TYPO_EDIT_RATIO: 0.3,

  // Maximum allowed difference in string length between the sender domain
  // base and the target domain base. Pairs that differ by more than this
  // are skipped before the more expensive Levenshtein calculation runs.
  MAX_LEVENSHTEIN_LENGTH_DIFF: 2,

  // A URL is flagged for excessive subdomains when the number of domain
  // labels before the public suffix exceeds this value (e.g. 4 means
  // "a.b.c.d.example.com" flags but "a.b.c.example.com" does not).
  EXCESSIVE_SUBDOMAIN_THRESHOLD: 4,

  // Word-count threshold for hidden-text classification. Elements with
  // more words than this are classified as definitively suspicious (Hidden Text,
  // LOW severity) rather than ambiguous (Possible Hidden Text, LOW severity),
  // because they are too long to be a button label, skip-navigation link, or
  // CSS layout artifact.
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
  SNIPPET_TEXT_MAX:  250,

  // Number of characters to scan on each side of a phone number match when
  // checking for fraud-related language (vishing check) or transaction field
  // labels (transaction-injection check). Large enough to span a typical
  // payment-receipt paragraph without reaching unrelated sections of the body.
  PHONE_CONTEXT_WINDOW: 300,

  // Number of characters to scan immediately before a phone number match in
  // the subject line when checking for a non-phone-number label (e.g.
  // "account", "order", "ref"). A label appearing within this window
  // indicates the number is a non-phone identifier and the indicator is
  // suppressed.
  PHONE_SUBJECT_LABEL_WINDOW: 40,

  // Narrow window (in whitespace-normalized characters) used by Check C to
  // match TRANSACTION_FIELD_RE near a phone number. A genuinely injected phone
  // sits directly inside a field label; keeping this tight avoids bridging the
  // phone across unrelated email sections. Consecutive whitespace is collapsed
  // to one character before measuring, so formatting inflation does not widen
  // the effective distance.
  TRANSACTION_PHONE_WINDOW: 100,

  // Wider window (in whitespace-normalized characters) scanned on each side of
  // a phone number when Check C fires, looking for co-located contact-block
  // signals. Two or more distinct signals indicate the phone is in a
  // contact-information section rather than injected into a transaction field.
  CONTACT_BLOCK_WINDOW: 400,

  // Maximum number of distinct registered domains allowed in the To header
  // before the email is flagged as a mass mailing. Emails with more unique
  // recipient domains than this threshold are unlikely to be legitimate
  // one-to-one or small-group messages.
  MASS_RECIPIENT_DOMAIN_THRESHOLD: 6,

  // Minimum number of hex characters (after stripping embedded '.' and '-'
  // separators) in a token found in an email address local-part for the
  // address to be considered machine-generated. Tokens shorter than this
  // could be coincidental hex substrings in a human-readable local-part
  // (e.g. a short plus-addressing tag such as "billing+cafe"); 16
  // characters is long enough to be unambiguously auto-generated.
  MIN_GENERATED_HEX_TOKEN_LENGTH: 16,

  // Minimum number of Unicode confusable characters (characters mapped in
  // UNICODE_CONFUSABLES) that must appear in the email body before Unicode
  // Text Obfuscation is flagged. The floor prevents single-word false
  // positives (e.g. a name in IPA phonetic notation).
  UNICODE_OBFUSCATION_MIN_CHARS: 10,

  // Minimum fraction of alphabetic characters in the email body that must be
  // Unicode confusables for the obfuscation indicator to fire. A ratio of
  // 0.3 means at least 30% of all letters are look-alike characters —
  // legitimate emails are essentially 0%.
  UNICODE_OBFUSCATION_RATIO: 0.3,

  // Email address to which module error reports are sent when a user clicks
  // the "Report this error" button on a Module Error indicator. Pre-filled
  // into the mailto: link constructed by the card builder.
  SUPPORT_EMAIL: 'forensic-email@markgrand.com'
};

// ─────────────────────────────────────────────────────────────────────────────
// Severity ordering
// ─────────────────────────────────────────────────────────────────────────────

// Canonical severity sort order used by the summary builder and the card
// renderer to present indicators from most to least severe.
var SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4, allowlisted: 5 };

// ─────────────────────────────────────────────────────────────────────────────
// Risk-aggregation category groups
// ─────────────────────────────────────────────────────────────────────────────

// Weak authentication categories that are grouped as a single medium signal
// toward the HIGH threshold in _aggregateRisk().
var WEAK_AUTH_CATEGORIES = ['SPF Warning', 'DKIM Missing', 'DMARC Not Configured'];

// Hidden-text categories that are grouped as a single low signal toward the
// low >= 3 threshold in _aggregateRisk().
var HIDDEN_TEXT_CATEGORIES = ['Hidden Text', 'Possible Hidden Text'];

// ─────────────────────────────────────────────────────────────────────────────
// Trust property key prefixes
// ─────────────────────────────────────────────────────────────────────────────

// All UserProperties key prefixes used for trust-switch state. Centralised
// here so that Check modules, Cards.gs, and TrustActions.gs reference the
// same strings.
var TRUST_KEYS = {
  MISMATCH:           'trustedMismatch.',
  EMBEDDED_SUFFIX:    'trustedEmbeddedSuffix.',
  REPLY_TO:           'trustedReplyTo.',
  REPLY_TO_ADDR:      'trustedReplyToAddr.',
  SENDER:             'trustedSender.',
  RETURN_PATH:        'trustedReturnPath.',
  MASS_RECIPIENT:     'trustedMassRecipientFrom.',
  THREATS:            'trustedThreatsFrom.',
  IMAGE_HEAVY:        'trustedImageHeavyFrom.',
  RECIPIENT_MISMATCH: 'trustedRecipientMismatch.'
};

// ─────────────────────────────────────────────────────────────────────────────
// Detection module registry
// ─────────────────────────────────────────────────────────────────────────────

// Single source of truth for all detection modules.  Used by:
//   - analyzeEmailLocally() — module label for _runModule
//   - getModuleSettings() / saveModuleSettings() — property key
//   - buildSettingsCard() — label and hint text
//   - _buildSummary() — human-readable module names
var DETECTION_MODULES = [
  { key: 'mod_auth',          modKey: 'auth',          label: 'Authentication',        hint: 'SPF, DKIM, and DMARC header checks',                            summaryLabel: 'authentication' },
  { key: 'mod_routing',       modKey: 'routing',       label: 'Email Routing',         hint: 'Display name vs. domain, Reply-To mismatch, recipient address', summaryLabel: 'email routing' },
  { key: 'mod_typosquatting', modKey: 'typosquatting', label: 'Typosquatting',         hint: 'Lookalike sender domains and character substitution tricks',     summaryLabel: 'typosquatting' },
  { key: 'mod_links',         modKey: 'links',         label: 'Link Analysis',         hint: 'IP links, URL shorteners, anchor text mismatch',                summaryLabel: 'link analysis' },
  { key: 'mod_credentials',   modKey: 'credentials',   label: 'Credential Harvesting', hint: 'Requests for passwords, SSN, and card numbers',                 summaryLabel: 'credential harvesting' },
  { key: 'mod_attachments',   modKey: 'attachments',   label: 'Attachments',           hint: 'High-risk file types and double-extension tricks',               summaryLabel: 'attachments' },
  { key: 'mod_html',          modKey: 'html',          label: 'HTML Manipulation',     hint: 'Hidden text, tracking pixels, and image-only emails',            summaryLabel: 'HTML manipulation' },
  { key: 'mod_urgency',       modKey: 'urgency',       label: 'Urgency Language',      hint: 'Pressure tactics, threats, and prize scams',                    summaryLabel: 'urgency language' }
];

// ─────────────────────────────────────────────────────────────────────────────
// Build metadata
// ─────────────────────────────────────────────────────────────────────────────

// Human-readable release version string displayed on the homepage card.
var VERSION = 'Beta 1';

// Monotonically increasing build number — auto-incremented by the pre-commit
// hook in hooks/pre-commit on every commit.
var BUILD_NUMBER = 478;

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

// Key used to store the user's preferred timezone (an IANA timezone string)
// in UserProperties.  Empty string means "use Session.getScriptTimeZone()".
var PROP_USER_TIMEZONE = 'user_timezone';

// Timezone options shown in the Settings card dropdown.
// label — display name shown in the UI
// value — IANA timezone identifier passed to Utilities.formatDate
var TIMEZONE_OPTIONS = [
  { label: 'UTC',                                              value: 'UTC' },

  // Americas — west to east
  { label: 'American Samoa (Pago Pago) UTC−11',               value: 'Pacific/Pago_Pago' },
  { label: 'Niue UTC−11',                                      value: 'Pacific/Niue' },
  { label: 'Cook Islands (Rarotonga) UTC−10',                  value: 'Pacific/Rarotonga' },
  { label: 'Hawaii (Honolulu) UTC−10',                         value: 'Pacific/Honolulu' },
  { label: 'Alaska (Anchorage) UTC−9',                         value: 'America/Anchorage' },
  { label: 'Pitcairn Islands UTC−8',                           value: 'Pacific/Pitcairn' },
  { label: 'Pacific — US & Canada UTC−8',                      value: 'America/Los_Angeles' },
  { label: 'Arizona — no DST (Phoenix) UTC−7',                 value: 'America/Phoenix' },
  { label: 'Mountain — US & Canada UTC−7',                     value: 'America/Denver' },
  { label: 'Central — US & Canada UTC−6',                      value: 'America/Chicago' },
  { label: 'Saskatchewan — no DST UTC−6',                      value: 'America/Regina' },
  { label: 'Belize UTC−6',                                     value: 'America/Belize' },
  { label: 'Eastern — US & Canada UTC−5',                      value: 'America/New_York' },
  { label: 'Bahamas (Nassau) UTC−5',                           value: 'America/Nassau' },
  { label: 'Jamaica & Cayman Islands UTC−5',                   value: 'America/Jamaica' },
  { label: 'Newfoundland (St. John\'s) UTC−3:30',              value: 'America/St_Johns' },
  { label: 'Atlantic Canada (Halifax) UTC−4',                  value: 'America/Halifax' },
  { label: 'Bermuda UTC−4',                                    value: 'Atlantic/Bermuda' },
  { label: 'Puerto Rico & Virgin Islands UTC−4',               value: 'America/Puerto_Rico' },
  { label: 'Eastern Caribbean UTC−4',                          value: 'America/Port_of_Spain' },
  { label: 'Barbados UTC−4',                                   value: 'America/Barbados' },
  { label: 'Guyana UTC−4',                                     value: 'America/Guyana' },
  { label: 'Falkland Islands UTC−3',                           value: 'Atlantic/Stanley' },
  { label: 'Brazil — East (São Paulo) UTC−3',                  value: 'America/Sao_Paulo' },

  // Europe
  { label: 'UK (London) UTC+0',                                value: 'Europe/London' },
  { label: 'Ireland (Dublin) UTC+0',                           value: 'Europe/Dublin' },
  { label: 'Gibraltar UTC+1',                                  value: 'Europe/Gibraltar' },
  { label: 'Malta UTC+1',                                      value: 'Europe/Malta' },
  { label: 'Central Europe (Paris / Berlin) UTC+1',            value: 'Europe/Paris' },
  { label: 'Eastern Europe (Helsinki) UTC+2',                  value: 'Europe/Helsinki' },
  { label: 'Cyprus (Nicosia) UTC+2',                           value: 'Asia/Nicosia' },
  { label: 'Israel (Jerusalem) UTC+2',                         value: 'Asia/Jerusalem' },

  // Africa
  { label: 'West Africa UTC+0',                                value: 'Africa/Accra' },
  { label: 'Nigeria & Cameroon (Lagos) UTC+1',                 value: 'Africa/Lagos' },
  { label: 'Namibia (Windhoek) UTC+2',                         value: 'Africa/Windhoek' },
  { label: 'Southern Africa UTC+2',                            value: 'Africa/Johannesburg' },
  { label: 'East Africa (Nairobi) UTC+3',                      value: 'Africa/Nairobi' },
  { label: 'South Sudan (Juba) UTC+3',                         value: 'Africa/Juba' },

  // Indian Ocean & Gulf
  { label: 'Gulf (Dubai) UTC+4',                               value: 'Asia/Dubai' },
  { label: 'Seychelles (Mahé) UTC+4',                          value: 'Indian/Mahe' },
  { label: 'Mauritius UTC+4',                                  value: 'Indian/Mauritius' },

  // Asia
  { label: 'Pakistan (Karachi) UTC+5',                         value: 'Asia/Karachi' },
  { label: 'India (Kolkata) UTC+5:30',                         value: 'Asia/Kolkata' },
  { label: 'Sri Lanka (Colombo) UTC+5:30',                     value: 'Asia/Colombo' },
  { label: 'China (Shanghai) UTC+8',                           value: 'Asia/Shanghai' },
  { label: 'Singapore & Malaysia UTC+8',                       value: 'Asia/Singapore' },
  { label: 'Philippines (Manila) UTC+8',                       value: 'Asia/Manila' },
  { label: 'Hong Kong UTC+8',                                  value: 'Asia/Hong_Kong' },
  { label: 'Japan & Korea (Tokyo) UTC+9',                      value: 'Asia/Tokyo' },

  // Australia
  { label: 'Australia — Western (Perth) UTC+8',                value: 'Australia/Perth' },
  { label: 'Australia — Central NT (Darwin) UTC+9:30',         value: 'Australia/Darwin' },
  { label: 'Australia — Central (Adelaide) UTC+9:30',          value: 'Australia/Adelaide' },
  { label: 'Australia — Queensland (Brisbane) UTC+10',         value: 'Australia/Brisbane' },
  { label: 'Australia — Eastern (Sydney) UTC+10',              value: 'Australia/Sydney' },

  // Pacific
  { label: 'Palau UTC+9',                                      value: 'Pacific/Palau' },
  { label: 'Guam & N. Mariana Islands UTC+10',                 value: 'Pacific/Guam' },
  { label: 'Papua New Guinea UTC+10',                          value: 'Pacific/Port_Moresby' },
  { label: 'Micronesia (Pohnpei) UTC+11',                      value: 'Pacific/Pohnpei' },
  { label: 'Solomon Islands (Honiara) UTC+11',                 value: 'Pacific/Guadalcanal' },
  { label: 'Fiji UTC+12',                                      value: 'Pacific/Fiji' },
  { label: 'Kiribati — Gilbert Islands UTC+12',                value: 'Pacific/Tarawa' },
  { label: 'Marshall Islands (Majuro) UTC+12',                 value: 'Pacific/Majuro' },
  { label: 'Nauru UTC+12',                                     value: 'Pacific/Nauru' },
  { label: 'Tuvalu (Funafuti) UTC+12',                         value: 'Pacific/Funafuti' },
  { label: 'New Zealand (Auckland) UTC+12',                    value: 'Pacific/Auckland' },
  { label: 'New Zealand — Chatham Islands UTC+12:45',          value: 'Pacific/Chatham' },
  { label: 'Tonga (Tongatapu) UTC+13',                         value: 'Pacific/Tongatapu' },
  { label: 'Samoa (Apia) UTC+13',                              value: 'Pacific/Apia' },
  { label: 'Tokelau (Fakaofo) UTC+13',                         value: 'Pacific/Fakaofo' },
  { label: 'Kiribati — Line Islands UTC+14',                   value: 'Pacific/Kiritimati' }
];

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
  // Google
  'gmail.com', 'googlemail.com',
  // Yahoo
  'yahoo.com', 'myyahoo.com', 'ymail.com', 'rocketmail.com',
  // Microsoft — Hotmail regional variants + Outlook / Live / MSN
  'hotmail.com', 'hotmail.co.uk', 'hotmail.fr', 'hotmail.de',
  'hotmail.it', 'hotmail.es', 'hotmail.com.br', 'hotmail.ca',
  'outlook.com', 'live.com', 'msn.com',
  // AOL / Mail.com
  'aol.com', 'mail.com', 'inbox.com',
  // ProtonMail
  'protonmail.com', 'pm.me',
  // Apple
  'icloud.com', 'me.com', 'mac.com',
  // Russian / Eastern European
  'yandex.com', 'mail.ru',
  // German
  'gmx.com', 'gmx.net', 'gmx.de', 'web.de',
  // Other / Asian
  'zoho.com', 'rediffmail.com', 'qq.com', '163.com', '126.com'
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

// MARKETING_ESPS_SET — O(1) lookup set of registered domains belonging to
// commercial email service providers that send bulk or marketing email on behalf
// of their customers.  Used by checkEmailRouting() to distinguish an expected
// ESP routing arrangement (Sender / Return-Path at an ESP domain) from a
// genuinely anomalous third-party relay.
//
// Keys are registered domains (e.g. 'list-manage.com' covers all Mailchimp
// subdomains such as 'us20.list-manage.com').  The check passes each domain
// through _registeredDomain() before lookup, so all subdomains are matched.
var MARKETING_ESPS_SET = (function () {
  var s = [
    // Mailchimp / Intuit Mailchimp — includes bounce-handling registered domains
    'mailchimp.com', 'list-manage.com', 'mcsv.net',
    // Constant Contact
    'constantcontact.com', 'ctct.net',
    // SendGrid (Twilio SendGrid)
    'sendgrid.com', 'sendgrid.net',
    // Mailgun (Sinch Mailgun)
    'mailgun.org', 'mailgun.info',
    // Brevo (formerly Sendinblue)
    'brevo.com', 'sendinblue.com',
    // Klaviyo
    'klaviyo.com',
    // HubSpot
    'hubspot.com', 'hs-email.com', 'hubspotemail.net',
    // Marketo (Adobe Marketo Engage)
    'marketo.com', 'mktomail.com',
    // Salesforce Marketing Cloud (formerly ExactTarget / Pardot)
    'salesforcemarketingcloud.com', 'exacttarget.com', 'pardot.com',
    // Campaign Monitor / Marigold
    'campaignmonitor.com', 'createsend.com',
    // ActiveCampaign
    'activecampaign.com',
    // GetResponse
    'getresponse.com',
    // AWeber
    'aweber.com',
    // Drip
    'drip.com',
    // Keap (formerly Infusionsoft)
    'keap.com', 'infusionmail.com',
    // MailerLite
    'mailerlite.com',
    // Omnisend
    'omnisend.com',
    // ConvertKit / Kit
    'convertkit.com',
    // SparkPost (Bird / MessageBird)
    'sparkpost.com',
    // Postmark
    'postmarkapp.com',
    // Iterable
    'iterable.com',
    // Amazon Simple Email Service
    'amazonses.com',
    // Hatch
    'usehatchapp.com'
  ];
  var set = {};
  s.forEach(function (v) { set[v] = true; });
  return set;
}());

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
    'io',  'ai',  'app', 'dev', 'co',  'biz',

    // ── 2. Common ccTLDs ──────────────────────────────────────────────────────
    'us', 'uk', 'ca', 'au', 'de', 'fr', 'it', 'es', 'nl',
    'ch', 'se', 'no', 'dk', 'pl', 'ru', 'cn', 'jp', 'kr',
    'in', 'br', 'mx', 'za', 'nz', 'sg', 'hk', 'tw',
    // Additional ccTLDs — countries whose ccSLDs appear in section 3 but whose
    // bare TLD also appears in the wild and must be recognised for anchor-text detection
    'be', 'at', 'fi', 'ie', 'gr', 'pt', 'cz', 'hu', 'ro', 'ua', 'by',
    'tr', 'ae', 'sa', 'il', 'id', 'th', 'vn', 'my', 'ph', 'ar', 'cl', 'ng', 'eu',

    // ── 2b. New generic TLDs ──────────────────────────────────────────────────
    'info', 'mobi', 'name', 'pro', 'jobs', 'tel',
    'tv',   'me',
    'xyz',  'online', 'store', 'tech', 'site',  'club',
    'live', 'news',   'shop',  'cloud', 'email',

    // ── 3. Common ccSLDs ──────────────────────────────────────────────────────
    // UK
    'co.uk',  'org.uk', 'me.uk',  'net.uk', 'ac.uk',  'gov.uk',
    'ltd.uk', 'plc.uk', 'sch.uk',
    // Australia
    'co.au',  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
    'asn.au', 'id.au',
    // New Zealand
    'co.nz',  'com.nz', 'net.nz', 'org.nz', 'govt.nz','school.nz','ac.nz',
    // Japan
    'co.jp',  'ne.jp',  'or.jp',  'ac.jp',  'ad.jp',  'ed.jp',  'go.jp',
    // India
    'co.in',  'net.in', 'org.in', 'gov.in', 'ac.in',  'res.in',
    // South Africa
    'co.za',  'org.za', 'net.za', 'edu.za', 'gov.za',
    // Brazil
    'com.br', 'net.br', 'org.br', 'edu.br', 'gov.br',
    // Mexico
    'com.mx', 'net.mx', 'org.mx', 'gob.mx',
    // South Korea
    'co.kr',  'or.kr',  'ne.kr',  'go.kr',  're.kr',
    // China
    'com.cn', 'net.cn', 'org.cn', 'edu.cn', 'gov.cn',
    // Hong Kong
    'com.hk', 'net.hk', 'org.hk', 'edu.hk', 'gov.hk',
    // Singapore
    'com.sg', 'net.sg', 'org.sg', 'edu.sg', 'gov.sg',
    // Israel
    'co.il',  'net.il', 'org.il', 'gov.il', 'ac.il',
    // Argentina
    'com.ar', 'net.ar', 'org.ar', 'gov.ar', 'gob.ar',
    // Turkey
    'com.tr', 'net.tr', 'org.tr', 'edu.tr', 'gov.tr',
    // Vietnam
    'com.vn', 'net.vn', 'org.vn', 'gov.vn',
    // Malaysia
    'com.my', 'net.my', 'org.my', 'edu.my', 'gov.my',
    // Philippines
    'com.ph', 'net.ph', 'org.ph', 'gov.ph',
    // Kenya
    'co.ke',  'or.ke',  'go.ke',  'ac.ke',
    // Nigeria
    'com.ng', 'net.ng', 'org.ng', 'gov.ng',

    // ── 4. Hosting-platform effective TLDs ────────────────────────────────────
    'github.io', 'gitlab.io', 'vercel.app', 'netlify.app'
  ];
  var set = {};
  s.forEach(function (v) { set[v] = true; });
  return set;
}());

// EMBEDDED_SUFFIX_SKIP_SET — new generic TLDs that are also common English
// words routinely used as hostname labels by legitimate marketing and platform
// infrastructure (e.g. click.email.company.com, cdn.cloud.company.com).
// They carry no brand-trust equity worth impersonating via embedding, so they
// are excluded from the embedded-phishing check in _hasEmbeddedPublicSuffix
// while remaining in PUBLIC_SUFFIXES_SET for suffix recognition.
//
// Inclusion criteria: the label is (a) in the new-gTLD group of
// PUBLIC_SUFFIXES_SET, (b) a common English word used naturally as a hostname
// label, and (c) not observed in real phishing samples as an embedded suffix.
var EMBEDDED_SUFFIX_SKIP_SET = (function () {
  var s = [
    'app',  'dev',  'email', 'live', 'news', 'shop', 'cloud',
    'info', 'name', 'pro',
    'online', 'store', 'tech', 'site', 'club', 'tv'
  ];
  var set = {};
  s.forEach(function (v) { set[v] = true; });
  return set;
}());

// TEXT_DOMAIN_RE — regex that detects a bare domain name in anchor text.
// Built from PUBLIC_SUFFIXES_SET so the two stay in sync automatically.
// Keys are sorted longest-first so multi-label suffixes (e.g. co.uk) are tried
// before their component TLDs (e.g. uk), preventing a partial match that would
// leave the leading label out of the capture group.
// (?<!@) prevents matching the domain portion of an email address (e.g.
// "Unsubscribe user@domain.com") — the @ prefix identifies it as an address,
// not a bare domain the user is expected to navigate to.
var TEXT_DOMAIN_RE = (function () {
  var suffixes = Object.keys(PUBLIC_SUFFIXES_SET)
    .sort(function (a, b) { return b.length - a.length; })
    .map(function (s) { return s.replace(/\./g, '\\.'); });
  return new RegExp('(?<!@)\\b((?:[\\w-]+\\.)+(?:' + suffixes.join('|') + '))\\b', 'i');
}());

// TEXT_EMAIL_RE — matches the domain of an email address appearing in anchor text
// (e.g. captures "paypal.com" from "support@paypal.com").  Used by the mailto:
// anchor-text mismatch check to compare the visible email domain against the
// mailto: destination domain.  Shares the same TLD list as TEXT_DOMAIN_RE so
// both stay in sync automatically.
var TEXT_EMAIL_RE = (function () {
  var suffixes = Object.keys(PUBLIC_SUFFIXES_SET)
    .sort(function (a, b) { return b.length - a.length; })
    .map(function (s) { return s.replace(/\./g, '\\.'); });
  return new RegExp('@((?:[\\w-]+\\.)+(?:' + suffixes.join('|') + '))\\b', 'i');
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

// Each entry carries a strength field:
//   'strong' — fires on a single match; patterns unambiguously indicate
//              coercive intent even in isolation.
//   'weak'   — fires only when the total count of unsuppressed weak matches
//              across all weak groups in the email reaches
//              CONFIG.URGENCY_WEAK_COOCCURRENCE_THRESHOLD.  Patterns in weak
//              groups are too common in legitimate transactional or marketing
//              email to flag on a single occurrence.
var URGENCY_CHECKS = [
  {
    label: 'Urgency Tactics',
    severity: 'medium',
    strength: 'strong',
    context: 'intended to rush you',
    patterns: [
      /immediate\s+action\s+required/i, /within\s+24\s+hours?/i,
      /account\s+(has\s+been\s+)?suspended/i, /verify\s+immediately/i,
      /respond\s+immediately/i, /urgent\s+notice/i
    ]
  },
  {
    // Broad phrases too common in legitimate email to flag alone; require
    // co-occurrence with another weak signal before raising an indicator.
    label: 'Weak Urgency Signals',
    severity: 'low',
    strength: 'weak',
    context: 'associated with high-pressure sales or social engineering',
    patterns: [
      /act\s+now\b/i, /expires?\s+today/i, /\baction\s+required\b/i,
      /limited\s+time\s+offer/i, /act\s+fast/i, /don[´']?t\s+delay/i,
      /\blast\s+chance\b/i
    ]
  },
  {
    label: 'Threats & Intimidation',
    severity: 'high',
    strength: 'strong',
    context: 'meant to frighten you into acting quickly',
    patterns: [
      // Bare "legal action" appears in class-action newsletters, legal journalism,
      // and informational settlement updates.  Require the threat construction:
      // a coercive verb ("take/pursue/file/initiate/bring legal action"), the
      // phrase "face legal action", or explicit targeting ("legal action against
      // you/your") — the forms used in phishing but not in legitimate email.
      /(?:(?:take|pursue|file|initiate|bring)\s+legal\s+action|face\s+legal\s+action|legal\s+action\s+against\s+(?:you|your))/i,
      // Bare "law enforcement" is too common in news and security-awareness text
      // to flag unconditionally.  Require second-person proximity: the phrase must
      // appear within 80 characters of "you" or "your", which is how phishing
      // threats are phrased ("report you to law enforcement", "law enforcement
      // will be contacting you") but not how journalism uses the term.
      /(?:you|your)\b.{0,80}\blaw\s+enforcement\b|\blaw\s+enforcement\b.{0,80}\b(?:you|your)\b/i,
      // "will be permanently deleted" and "has/have been permanently deleted" are
      // the threat forms used in phishing.  The generic "are permanently deleted"
      // (describing a system process with a recovery path) is intentionally excluded
      // so that legitimate service notifications (e.g. GCP project-deletion warnings)
      // are not flagged.  Option B's recovery-framing suppression in
      // URGENCY_INFORMATIONAL_RE provides a second layer of protection.
      /will\s+be\s+permanently\s+deleted/i,
      /(?:has|have)\s+been\s+permanently\s+deleted/i,
      /account\s+terminated/i,
      // Bare "will be prosecuted" appears verbatim in email footers and Terms &
      // Conditions ("Violators will be prosecuted to the full extent of the law").
      // Require second-person targeting so that generic passive-voice legal
      // disclaimers do not fire.
      /(?:you|your)\b.{0,80}\bwill\s+be\s+prosecuted|\bwill\s+be\s+prosecuted.{0,80}\b(?:you|your)\b/i,
      // Bare "criminal charges" appears in news digests and class-action newsletters
      // ("criminal charges were filed against the defendant").  Require second-person
      // proximity to distinguish threats directed at the reader from third-party
      // reporting.
      /(?:you|your)\b.{0,80}\bcriminal\s+charges|\bcriminal\s+charges.{0,80}\b(?:you|your)\b/i,
      /your\s+account\s+will\s+be\s+closed/i,
      /face\s+penalties/i,
      // Bare "arrest warrant" appears in legal news and settlement newsletters
      // ("an arrest warrant was issued for the suspect").  Require second-person
      // proximity to distinguish threats directed at the reader from third-party
      // reporting.
      /(?:you|your)\b.{0,80}\barrest\s+warrant|\barrest\s+warrant.{0,80}\b(?:you|your)\b/i,
      // Bare "debt collect" appears in investigative journalism, class-action
      // newsletters, and consumer-protection content.  Require "you" or "your"
      // to appear within 80 characters BEFORE "debt collect" — the natural
      // threat construction ("your account will be referred to debt collection")
      // — rather than after it, which catches unrelated clauses like "Debt
      // Collection Investigation ... After You Said 'STOP'?".
      /(?:you|your)\b.{0,80}\bdebt\s+collect/i,
      /report\s+you\s+to\b/i
    ]
  },
  {
    label: 'Prize / Lottery Scam',
    severity: 'medium',
    strength: 'strong',
    context: 'typical of prize or lottery scams',
    patterns: [
      /you(?:[´']ve|\s+have)\s+won\b/i, /selected\s+as\s+(a\s+)?winner/i, /claim\s+your\s+prize/i,
      /(?:lottery|sweepstakes)\s+winner/i, /congratulations.{0,40}prize/i,
      /you([´']ve| have)\s+been\s+selected/i, /unclaimed\s+(prize|reward|funds)/i,
      /inheritance\s+fund/i,
      // Require prize/lottery context within 60 chars of "million" so that
      // innocent mentions of large amounts (fundraisers, news stories) don't
      // trigger. Pattern fires in both directions: "jackpot of $1 million" and
      // "million dollar prize".
      /(?:won|win|prize|jackpot|lottery|sweepstakes).{0,60}million/i,
      /million.{0,60}(?:prize|jackpot|lottery|sweepstakes)/i
    ]
  },
  {
    // Legitimate security-notification services commonly use these phrases;
    // require co-occurrence and apply informational-context suppression.
    label: 'Fear / Security Alert',
    severity: 'medium',
    strength: 'weak',
    context: 'used to create fear of a security failure',
    patterns: [
      /unauthorized\s+access\s+detected/i, /suspicious\s+activity\s+detected/i,
      /account.{0,25}compromised/i, /security\s+alert\b/i,
      /unusual\s+(sign.?in|login|activity)/i, /your\s+account\s+has\s+been\s+hacked/i,
      /data\s+breach/i, /intrusion\s+detected/i
    ]
  },
  {
    // Detects phone numbers where digit positions have been replaced with
    // visually similar letters (I/l → 1, O → 0) to evade automated phone-number
    // detectors while remaining readable to humans.  This technique is used in
    // payment-phishing and tech-support scams to embed fake support numbers that
    // route victims to attacker-controlled call centres.
    label: 'Obfuscated Phone Number',
    severity: 'high',
    strength: 'strong',
    context: 'where digits are replaced with visually similar letters — a technique used to include fake support numbers that bypass automated detection',
    patterns: [
      // Letter I or l in place of digit 1 at the start of a US phone number;
      // O optionally used in place of 0 within the remaining digit groups.
      /\b[Il][\s(.]?[\dOo]{3}[\s).\-]\s*[\dOo]{3}[\s.\-]\s*[\dOo]{4}\b/,
      // O used in place of 0 in a toll-free 1-8OO number (e.g. 1-8OO-xxx-xxxx).
      /\b1[\s\-.]?8[Oo]{2}[\s\-.][\dOo]{3}[\s\-.][\dOo]{4}\b/
    ]
  }
];

// PHONE_RE — matches phone numbers in two formats:
//
//   NANP (North American): optional +1 country prefix, three-digit area code
//   (optionally parenthesised), three-digit exchange, four-digit subscriber
//   number, each group separated by a space, hyphen, or dot. The (?<!\d) /
//   (?!\d) boundary assertions prevent the pattern from matching a digit run
//   that is longer than a phone number (e.g. an account number such as
//   "402-880 0248000200" — the "0248" group is followed by more digits and
//   is therefore rejected).
//
//   International (E.164-style): a leading + followed by a 1–3 digit country
//   code and then 2–5 separator-delimited digit groups of 1–8 digits each.
//   The + prefix is the distinguishing feature; without it, international
//   numbers are indistinguishable from arbitrary numeric identifiers and are
//   not matched. The (?!\d) assertion prevents matching a group that continues
//   into a longer numeric string.
var PHONE_RE = /(?<!\d)(?:\+?1[\s\-.]?)?\(?\d{3}\)?[\s\-.](?:\d{3})[\s\-.](?:\d{4})(?!\d)|\+[1-9]\d{0,2}(?:[\s\-.]\d{1,8}){2,5}(?!\d)/;

// NON_PHONE_LABEL_RE — matches a keyword that labels a number as a non-phone
// identifier (e.g. "account", "order", "ref"), followed only by optional
// separator characters up to the end of the string ($). The end-anchor is
// intentional: this pattern is tested against the characters immediately
// before a phone number match (the lookback window), so $ means "immediately
// before the number". Requiring the label to appear at the end of the
// lookback prevents distant occurrences of "account" — such as "your account
// has been compromised, call +44..." — from suppressing the indicator.
// The separators [\s:.\-#]* allow for formats like "Account:", "Order #",
// "Ref. ", and "Invoice No: ".
var NON_PHONE_LABEL_RE = /\b(?:account|acct|order|invoice|inv|ref(?:erence)?|confirmation|tracking|case|ticket|serial|policy|member|transaction|receipt|booking|reservation|claim|record|doc(?:ument)?|no|num(?:ber)?|id)\b[\s:.\-#]*$/i;

// VISHING_FRAUD_CONTEXT_RE — keywords indicating a fraud or unauthorized-
// activity claim near a phone number. A phone number found in this context
// is almost certainly a fake support number placed to route victims to an
// attacker-controlled call center.
var VISHING_FRAUD_CONTEXT_RE = /hacked|unauthorized|did not authorize|didn[´']?t authorize|dispute|report\s+(?:a\s+)?fraud|not\s+(?:make|place|initiate)\s+this/i;

// TRANSACTION_FIELD_RE — labels that introduce a payee or recipient field in
// a payment or donation receipt email. A phone number found near one of these
// labels has likely been injected into a merchant or recipient name field by
// an attacker abusing a legitimate payment platform.
var TRANSACTION_FIELD_RE = /donation\s+to|payment\s+to|paid\s+to|transferred?\s+to|merchant/i;

// CONTACT_BLOCK_SIGNALS — patterns whose co-occurrence (2 or more within
// CONFIG.CONTACT_BLOCK_WINDOW normalized characters of a phone) identifies the
// phone as part of a contact-information block rather than injected into a
// transaction field. Each pattern targets a type of content that appears
// almost exclusively in contact or footer sections: mailing address, fax line,
// contact-section intro phrase, and business-hours line.
var CONTACT_BLOCK_SIGNALS = [
  // Physical mailing address: street number + street-type abbreviation, or
  // US state abbreviation followed by a ZIP code.
  /\d+\s+\w[\w\s]{1,30}(?:St|Ave|Blvd|Rd|Dr|Way|Ln|Ct|Pl|Suite|Ste)\.?\b|[A-Z]{2}\s+\d{5}/,
  // Fax label — appears only in contact or footer sections.
  /\bfax\b/i,
  // Contact-section intro phrases that introduce help or contact information.
  /get\s+in\s+touch|contact\s+us|help\s*(?:&|and)\s*contact/i,
  // Business-hours label.
  /\bhours?\s*:/i,
];

// SUPPORT_HOTLINE_RE — labels that present a phone number as a customer
// support contact. Legitimate transactional emails rarely embed a named
// support hotline directly in the body; doing so is a vishing technique
// used to route victims to an attacker-controlled call center.
// The "call" alternative requires "us" or "now" as a qualifier so that
// "give me a call at" (a personal callback request) does not match.
var SUPPORT_HOTLINE_RE = /customer\s+(?:support|service|care)\s+(?:hotline|line|number|desk)|help\s*line|support\s+line|call\s+(?:us\s+)?now\s+at|toll[.\-\s]?free\s+(?:number|line|at)|helpdesk/i;

// UNICODE_CONFUSABLES — maps Unicode characters commonly used in homoglyph
// phishing attacks to their visually equivalent ASCII characters.  Used by
// _normalizeForHomoglyph() in Analyzer.gs to detect spoofed sender domains.
//
// Characters are encoded as Unicode escapes (\uXXXX) so that the source file
// remains unambiguously ASCII and any character whose glyph is identical to a
// Latin letter is immediately identifiable by its code point.
//
// Blocks covered:
//   Cyrillic (U+0430–U+0458)         — most common source of domain spoofing
//   Greek (U+03B1–U+03C5)            — several letters indistinguishable from Latin
//   IPA Extensions (U+0251–U+029F)   — small-capitals and script letters from phonetics
//   Phonetic Extensions (U+1D00–U+1D22) — additional small-capital set
//   Letterlike Symbols (U+2113–U+2134)  — script ℓ and ℴ
//   Fullwidth Latin (U+FF41–U+FF5A)  — East-Asian width variants of a–z
var UNICODE_CONFUSABLES = {
  // ── Cyrillic ──────────────────────────────────────────────────────────────
  '\u0430': 'a',  // а  CYRILLIC SMALL LETTER A
  '\u0435': 'e',  // е  CYRILLIC SMALL LETTER IE
  '\u043E': 'o',  // о  CYRILLIC SMALL LETTER O
  '\u0440': 'r',  // р  CYRILLIC SMALL LETTER ER
  '\u0441': 'c',  // с  CYRILLIC SMALL LETTER ES
  '\u0445': 'x',  // х  CYRILLIC SMALL LETTER HA
  '\u0443': 'y',  // у  CYRILLIC SMALL LETTER U
  '\u0456': 'i',  // і  CYRILLIC SMALL LETTER BYELORUSSIAN-UKRAINIAN I
  '\u0458': 'j',  // ј  CYRILLIC SMALL LETTER JE
  '\u0455': 's',  // ѕ  CYRILLIC SMALL LETTER DZE
  // ── Greek ─────────────────────────────────────────────────────────────────
  '\u03B1': 'a',  // α  GREEK SMALL LETTER ALPHA
  '\u03BD': 'n',  // ν  GREEK SMALL LETTER NU
  '\u03BF': 'o',  // ο  GREEK SMALL LETTER OMICRON
  '\u03C1': 'r',  // ρ  GREEK SMALL LETTER RHO
  '\u03C5': 'u',  // υ  GREEK SMALL LETTER UPSILON
  '\u03C7': 'x',  // χ  GREEK SMALL LETTER CHI
  // ── IPA Extensions (U+0250–U+02AF) ────────────────────────────────────────
  '\u0251': 'a',  // ɑ  LATIN SMALL LETTER ALPHA
  '\u0261': 'g',  // ɡ  LATIN SMALL LETTER SCRIPT G
  '\u0262': 'g',  // ɢ  LATIN LETTER SMALL CAPITAL G
  '\u026A': 'i',  // ɪ  LATIN LETTER SMALL CAPITAL I
  '\u0274': 'n',  // ɴ  LATIN LETTER SMALL CAPITAL N
  '\u0280': 'r',  // ʀ  LATIN LETTER SMALL CAPITAL R
  '\u0299': 'b',  // ʙ  LATIN LETTER SMALL CAPITAL B
  '\u029C': 'h',  // ʜ  LATIN LETTER SMALL CAPITAL H
  '\u029F': 'l',  // ʟ  LATIN LETTER SMALL CAPITAL L
  '\u028F': 'y',  // ʏ  LATIN LETTER SMALL CAPITAL Y
  // ── Phonetic Extensions (U+1D00–U+1D7F) ───────────────────────────────────
  '\u1D00': 'a',  // ᴀ  LATIN LETTER SMALL CAPITAL A
  '\u1D04': 'c',  // ᴄ  LATIN LETTER SMALL CAPITAL C
  '\u1D05': 'd',  // ᴅ  LATIN LETTER SMALL CAPITAL D
  '\u1D07': 'e',  // ᴇ  LATIN LETTER SMALL CAPITAL E
  '\u1D0A': 'j',  // ᴊ  LATIN LETTER SMALL CAPITAL J
  '\u1D0B': 'k',  // ᴋ  LATIN LETTER SMALL CAPITAL K
  '\u1D0D': 'm',  // ᴍ  LATIN LETTER SMALL CAPITAL M
  '\u1D0F': 'o',  // ᴏ  LATIN LETTER SMALL CAPITAL O
  '\u1D18': 'p',  // ᴘ  LATIN LETTER SMALL CAPITAL P
  '\u1D1B': 't',  // ᴛ  LATIN LETTER SMALL CAPITAL T
  '\u1D1C': 'u',  // ᴜ  LATIN LETTER SMALL CAPITAL U
  '\u1D20': 'v',  // ᴠ  LATIN LETTER SMALL CAPITAL V
  '\u1D21': 'w',  // ᴡ  LATIN LETTER SMALL CAPITAL W
  '\u1D22': 'z',  // ᴢ  LATIN LETTER SMALL CAPITAL Z
  // ── Latin Extended-D (U+A720–U+A7FF) ──────────��───────────────────────────
  '\uA730': 'f',  // ꜰ  LATIN LETTER SMALL CAPITAL F
  '\uA731': 's',  // ꜱ  LATIN LETTER SMALL CAPITAL S
  // ── Letterlike Symbols (U+2100–U+214F) ────────────────────────────────────
  '\u2113': 'l',  // ℓ  SCRIPT SMALL L
  '\u2134': 'o',  // ℴ  SCRIPT SMALL O
  // ── Fullwidth Latin (U+FF41–U+FF5A) ───────────────────────────────────────
  // East-Asian width variants of a–z; visually identical to ASCII in most fonts.
  '\uFF41': 'a',  // ａ  FULLWIDTH LATIN SMALL LETTER A
  '\uFF42': 'b',  // ｂ  FULLWIDTH LATIN SMALL LETTER B
  '\uFF43': 'c',  // ｃ  FULLWIDTH LATIN SMALL LETTER C
  '\uFF44': 'd',  // ｄ  FULLWIDTH LATIN SMALL LETTER D
  '\uFF45': 'e',  // ｅ  FULLWIDTH LATIN SMALL LETTER E
  '\uFF46': 'f',  // ｆ  FULLWIDTH LATIN SMALL LETTER F
  '\uFF47': 'g',  // ｇ  FULLWIDTH LATIN SMALL LETTER G
  '\uFF48': 'h',  // ｈ  FULLWIDTH LATIN SMALL LETTER H
  '\uFF49': 'i',  // ｉ  FULLWIDTH LATIN SMALL LETTER I
  '\uFF4A': 'j',  // ｊ  FULLWIDTH LATIN SMALL LETTER J
  '\uFF4B': 'k',  // ｋ  FULLWIDTH LATIN SMALL LETTER K
  '\uFF4C': 'l',  // ｌ  FULLWIDTH LATIN SMALL LETTER L
  '\uFF4D': 'm',  // ｍ  FULLWIDTH LATIN SMALL LETTER M
  '\uFF4E': 'n',  // ｎ  FULLWIDTH LATIN SMALL LETTER N
  '\uFF4F': 'o',  // ｏ  FULLWIDTH LATIN SMALL LETTER O
  '\uFF50': 'p',  // ｐ  FULLWIDTH LATIN SMALL LETTER P
  '\uFF51': 'q',  // ｑ  FULLWIDTH LATIN SMALL LETTER Q
  '\uFF52': 'r',  // ｒ  FULLWIDTH LATIN SMALL LETTER R
  '\uFF53': 's',  // ｓ  FULLWIDTH LATIN SMALL LETTER S
  '\uFF54': 't',  // ｔ  FULLWIDTH LATIN SMALL LETTER T
  '\uFF55': 'u',  // ｕ  FULLWIDTH LATIN SMALL LETTER U
  '\uFF56': 'v',  // ｖ  FULLWIDTH LATIN SMALL LETTER V
  '\uFF57': 'w',  // ｗ  FULLWIDTH LATIN SMALL LETTER W
  '\uFF58': 'x',  // ｘ  FULLWIDTH LATIN SMALL LETTER X
  '\uFF59': 'y',  // ｙ  FULLWIDTH LATIN SMALL LETTER Y
  '\uFF5A': 'z'   // ｚ  FULLWIDTH LATIN SMALL LETTER Z
};

// _NEGATION_RE — matches words and phrases that negate an apparent credential
// request, indicating the surrounding text is a warning rather than a solicitation.
// Used by _isNegatedInContext() as a second line of defence after pattern matching.
var _NEGATION_RE = /\b(?:never|not|don[´']t|do\s+not|won[´']t|will\s+not|can[´']t|cannot|shouldn[´']t|should\s+not)\b/i;

// URGENCY_INFORMATIONAL_RE — matches passive or notification framing indicating
// that the surrounding urgency phrase describes an event being reported to the
// user, rather than coercing them to act.  Used by _isInformationalContext() to
// suppress false positives in legitimate security-notification emails
// (e.g. "We have detected suspicious activity" from a bank).
//
// Also matches advisory framing where the recipient is empowered to report or
// contact authorities — distinguishing "you may report the incident to your
// local law enforcement" (legitimate guidance) from "we will report you to law
// enforcement" (a threat).  The key signal is the second-person subject ("you")
// paired with a permissive or advisory modal ("may", "can", "should", "could").
//
// Also matches recovery-guidance framing — phrases like "recover your project"
// or "cancel the deletion" indicate that the surrounding deletion/termination
// phrase describes a reversible system process with a recovery path, not a
// coercive threat (e.g. a GCP project-deletion warning email).
//
// Also matches Fair Debt Collection Practices Act (FDCPA) disclosure language —
// phrases like "considered a debt collector", "attempt to collect a debt", and
// "Fair Debt Collection" are legally required boilerplate in mortgage and
// financial services emails, not threats.
var URGENCY_INFORMATIONAL_RE = /\b(?:we\s+(?:have\s+)?detected|we(?:[´']re|\s+are)\s+notifying|we\s+noticed|we\s+identified|we\s+are\s+informing|this\s+is\s+(?:a\s+)?(?:routine|standard|automated)|for\s+your\s+(?:records?|information)|fyi\b|please\s+be\s+(?:advised|informed)|as\s+a\s+(?:reminder|courtesy)|you\s+(?:may|can|should|could)\s+(?:also\s+)?(?:report|contact|notify)|(?:recover|restore)\s+your|cancel\s+the\s+\w*\s*delet|to\s+recover\s+your|considered\s+a\s+debt\s+collector|attempt\s+to\s+collect\s+a\s+debt|Fair\s+Debt\s+Collection)\b/i;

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
      /(?<!-)enter\s+your\s+password/i, /provide\s+your\s+password/i,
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
