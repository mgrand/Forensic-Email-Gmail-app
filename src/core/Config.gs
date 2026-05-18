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

  // Minimum number of content words (length > 3 characters) in a single
  // paragraph before the word-salad three-signal check runs for that
  // paragraph. The length gate is the primary discriminator against legitimate
  // dense newsletters: their per-paragraph content-word statistics can look
  // statistically identical to sentence-style salad — sampled legit fixtures
  // include news-roundup paragraphs reaching 137 content words at 2–3
  // salad-likeness votes, so length is the only reliable separator. 150
  // leaves a margin above the largest observed legitimate paragraph (137)
  // and below the canonical positive fixture (168). Bayesian poisoning is
  // typically a single contiguous wall with no paragraph breaks, so its sole
  // paragraph clears this gate easily.
  WORD_SALAD_MIN_WORDS: 150,

  // Minimum hapax-legomena ratio (content words appearing exactly once /
  // total content words) for the hapax signal to vote "salad-like". The
  // hapax signal alone does not separate sentence-style salad from dense
  // newsletter prose — both can sit at 0.70–0.78 in 150-content-word
  // paragraphs — so this threshold is set just below the positive fixture's
  // observed ratio (0.756) to ensure the hapax vote does fire on canonical
  // poisoning while leaving a small margin for variation.
  WORD_SALAD_HAPAX_RATIO_MIN: 0.70,

  // Maximum top-10 share (fraction of content-word tokens accounted for by
  // the ten most frequent content words) for the top-10 signal to vote
  // "salad-like". Natural prose concentrates 20%+ of its content tokens in
  // its ten most-repeated terms; noun-bag word salad has a near-flat
  // frequency distribution where the top-10 share drops below this value.
  WORD_SALAD_TOP10_SHARE_MAX: 0.20,

  // Maximum stop-word density (fraction of all tokens that are common
  // English function words) for the stop-density signal to vote "salad-like".
  // Natural English prose ranges 40-55% function words; sentence-style
  // poisoning that re-uses real prose excerpts can also fall in this range,
  // so the threshold is set above 0.50 to catch the boundary case where the
  // vocabulary signals are abnormal even though grammar looks normal.
  WORD_SALAD_STOP_DENSITY_MAX: 0.55,

  // Number of three-signal votes (hapax ratio, top-10 share, stop-word
  // density) that must indicate "salad-like" for a paragraph to be flagged.
  // 2-of-3 lets each signal abstain when it doesn't apply to a given attack
  // pattern: noun-bag salads typically trigger all three; sentence-glue
  // salads (excerpts from real prose) usually trigger hapax + one other.
  WORD_SALAD_MIN_VOTES: 2,

  // Minimum content words (length > 3) in the combined hidden-text corpus
  // before the word-salad check runs against it. Legitimate emails never
  // hide significant amounts of diverse prose, so the bar is much lower than
  // the visible-text threshold. Bayesian poisoning injected via CSS-hidden
  // elements or textarea tags is typically 30–60 words.
  WORD_SALAD_HIDDEN_MIN_WORDS: 30,

  // Naive Bayes score threshold for strong urgency categories (Urgency Tactics,
  // Prize / Lottery Scam).  A single email must accumulate at least this score
  // before an indicator is emitted.  A score of 3.0 requires at least one
  // highly diagnostic bigram or a combination of moderate unigrams.
  URGENCY_NB_STRONG_THRESHOLD: 3.0,

  // Minimum total Naive Bayes score across all weak urgency categories (Weak
  // Urgency Signals + Fear / Security Alert) before any weak-category indicator
  // is emitted.  Individual weak-category scores below this combined total are
  // suppressed — a single "security alert" phrase in an otherwise clean email
  // does not fire alone, but two fear phrases or a fear phrase co-occurring with
  // weak urgency signals together meet the threshold.
  URGENCY_NB_WEAK_THRESHOLD: 2.5,

  // Naive Bayes score threshold for credential-harvesting categories.  Matches
  // the strong urgency threshold; a single highly diagnostic trigram (e.g.
  // "enter_your_password" at weight 4.0) easily clears this bar.
  CREDENTIAL_NB_THRESHOLD: 3.0,

  // Maximum inline font-size (in CSS pixels) for an HTML element to be
  // treated as bottom boilerplate when detecting the signature search
  // boundary. Commercial footers typically use 9–13 px; body copy is
  // 14–18 px.
  BOILERPLATE_FONT_MAX_PX: 13,

  // Email address to which module error reports are sent when a user clicks
  // the "Report this error" button on a Module Error indicator. Pre-filled
  // into the mailto: link constructed by the card builder.
  SUPPORT_EMAIL: 'forensic-email@markgrand.com',

  // Weighted-sum threshold for severity escalation in _aggregateRisk().
  // When the sum of INDICATOR_WEIGHTS values for indicators at one severity
  // level reaches this value, the overall risk rating escalates to the next
  // level (low → MEDIUM, medium → HIGH, high → CRITICAL).  With all weights
  // at their default of 1.0 this is equivalent to the old "3 indicators"
  // rule; lower-weight indicators require more occurrences to cross it.
  RISK_ESCALATION_THRESHOLD: 3.0
};

// ─────────────────────────────────────────────────────────────────────────────
// Severity ordering
// ─────────────────────────────────────────────────────────────────────────────

// Canonical severity sort order used by the summary builder and the card
// renderer to present indicators from most to least severe.
var SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4, allowlisted: 5 };

// ─────────────────────────────────────────────────────────────────────────────
// Risk-escalation weights
// ─────────────────────────────────────────────────────────────────────────────

// Per-category weights used by _aggregateRisk() when computing the weighted
// sum that determines whether accumulated indicators of one severity level
// escalate the overall rating to the next level.  A weighted sum ≥
// CONFIG.RISK_ESCALATION_THRESHOLD triggers escalation.
//
// Categories not listed here default to 1.0.  Weights below 1.0 reflect that
// the indicator appears frequently in legitimate email and therefore carries
// less diagnostic weight on its own.
var INDICATOR_WEIGHTS = {
  // ── Low severity ────────────────────────────────────────────────────────────
  // Very common in commercial email; almost every marketing message triggers these.
  'Tracking Pixels':               0.25,
  'Redirect Tracking URLs':        0.30,
  'Opaque Redirect Tracking URL':  0.30,
  'Opaque Marketing Platform Sender': 0.30,
  // Common in legacy or ESP-delivered content; not inherently malicious.
  'Unencrypted HTTP Links':        0.40,
  'Possible Hidden Text':          0.40,  // ambiguous — layout/preheader more likely
  'Mass Marketing':                0.40,
  // Unusual but not rare in legitimate forwarding or bulk-mail setups.
  'Forwarded via Free Email Provider': 0.50,
  'BCC Recipient':                 0.50,
  'Hidden Text':                   0.50,
  'Weak Urgency Signals':          0.50,  // explicitly weak; common in marketing
  // Slightly stronger signals but still common in benign contexts.
  'Archive File':                  0.60,
  'Machine-Generated Sender Address': 0.60,
  'Excessive Subdomains':          0.70,

  // ── Medium severity ──────────────────────────────────────────────────────────
  // Weak standalone auth signals; many legitimate but minimally configured domains lack these.
  'SPF Warning':                   0.50,
  'DKIM Missing':                  0.50,
  'DMARC Not Configured':          0.50,
  // Common in legitimate security-notification and ESP-routed email.
  'Fear / Security Alert':         0.60,
  'Message-ID Domain Mismatch':    0.60,
  // More suspicious, but still plausible in legitimate contexts.
  'DKIM Unaligned Signing Domain': 0.70,
  'Signature Name Mismatch':       0.70,
  'Undisclosed Recipients':        0.70,
  'URL Shorteners':                0.70,
  'No Authentication Headers':     0.80,
  // Highly specific to spam / phishing.
  'Word Salad / Bayesian Poisoning': 0.90,
  'Macro-Enabled Document':        0.90,
  'Homograph / Punycode Domains':  0.90,
  'Pharmaceutical Spam':           0.90,

  // ── High severity ────────────────────────────────────────────────────────────
  // Could appear in legitimate transaction-confirmation email.
  'Phone Number in Subject Line':  0.80
  // All other high-severity indicators default to 1.0.
};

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
var BUILD_NUMBER = 582;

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
// English stop words (function words) for word-salad detection
// ─────────────────────────────────────────────────────────────────────────────

// Common English function words used by the word-salad detector to compute
// stop-word density. Natural English text is roughly 40–50% function words;
// word salad assembled from noun-bag corpora drops sharply below 25%.
//
// Includes contractions in their apostrophe-stripped form ("dont", "isnt",
// "youre") because the tokenizer in _wordSaladSignals() strips apostrophes
// before splitting, mirroring _nbTokenize() in Analyzer.gs.
//
// Stored as an object literal for O(1) hash lookups. Values are 1 — only
// key membership matters.
var STOP_WORDS = {
  // Articles
  a:1, an:1, the:1,
  // Personal and possessive pronouns
  i:1, me:1, my:1, mine:1, myself:1,
  you:1, your:1, yours:1, yourself:1, yourselves:1,
  he:1, him:1, his:1, himself:1,
  she:1, her:1, hers:1, herself:1,
  it:1, its:1, itself:1,
  we:1, us:1, our:1, ours:1, ourselves:1,
  they:1, them:1, their:1, theirs:1, themselves:1,
  // Demonstratives, interrogatives, relatives
  this:1, that:1, these:1, those:1,
  who:1, whom:1, whose:1, which:1, what:1,
  // Prepositions
  of:1, in:1, on:1, at:1, to:1, for:1, with:1, by:1, from:1,
  about:1, as:1, into:1, like:1, through:1, during:1,
  before:1, after:1, above:1, below:1, between:1, against:1,
  among:1, under:1, over:1, until:1, while:1, within:1,
  // Coordinating and subordinating conjunctions
  and:1, or:1, but:1, nor:1, so:1, yet:1, if:1, then:1, than:1,
  because:1, although:1, since:1, unless:1, when:1, where:1, why:1, how:1,
  // Forms of be, have, do, and modal auxiliaries
  am:1, is:1, are:1, was:1, were:1, be:1, been:1, being:1,
  have:1, has:1, had:1, having:1,
  do:1, does:1, did:1, doing:1, done:1,
  will:1, would:1, shall:1, should:1, can:1, could:1, may:1, might:1, must:1,
  // Negation forms
  not:1, no:1, never:1, none:1,
  // Apostrophe-stripped contractions
  dont:1, doesnt:1, didnt:1, isnt:1, arent:1, wasnt:1, werent:1,
  hasnt:1, havent:1, hadnt:1, wont:1, wouldnt:1, shouldnt:1, couldnt:1, cant:1,
  im:1, ive:1, ill:1,
  youre:1, youve:1, youll:1, youd:1,
  hes:1, shes:1, theyre:1, theyve:1, theyll:1, theyd:1,
  weve:1, well:1,
  thats:1, whats:1, hows:1, wheres:1, whens:1, whos:1, whys:1, lets:1,
  // Determiners and quantifiers
  some:1, any:1, all:1, every:1, each:1,
  many:1, much:1, more:1, most:1, less:1, least:1, few:1, several:1,
  other:1, others:1, another:1, such:1, same:1, both:1, either:1, neither:1,
  // Adverbs and discourse markers
  also:1, just:1, only:1, even:1, too:1, very:1, well:1, here:1, there:1,
  now:1, again:1, ever:1, still:1, already:1,
  // High-frequency email connective words
  please:1, thanks:1, thank:1, hi:1, hello:1, dear:1
};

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
  'yahoo.co.jp', 'yahoo.co.uk', 'yahoo.co.kr', 'yahoo.co.in',
  'yahoo.co.id', 'yahoo.co.nz', 'yahoo.co.za',
  'yahoo.fr', 'yahoo.de', 'yahoo.it', 'yahoo.es', 'yahoo.gr',
  'yahoo.pl', 'yahoo.ro', 'yahoo.dk', 'yahoo.se', 'yahoo.no', 'yahoo.fi',
  'yahoo.com.au', 'yahoo.com.br', 'yahoo.com.mx', 'yahoo.com.ar',
  'yahoo.com.sg', 'yahoo.com.hk', 'yahoo.com.ph',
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

// EMAIL_CLICK_TRACKING_DOMAINS_SET — O(1) lookup set of registered domains
// used by commercial email service providers as dedicated click-tracking /
// redirect hosts.  Links from these domains that display a different domain in
// their anchor text are normal ESP behavior (the anchor text shows the final
// destination while the href routes through the tracker first) and must not be
// flagged as Anchor Text Mismatch.  Instead they receive the lower-severity
// "Opaque Redirect Tracking URL" indicator because the click is recorded in the
// sender's database and the redirect path is not visible in the URL.
//
// Keys are registered domains (eTLD+1).  The check uses _registeredDomain()
// before lookup, so all subdomains are matched automatically.
var EMAIL_CLICK_TRACKING_DOMAINS_SET = (function () {
  var s = [
    // ConvertKit / Kit
    'convertkit-mail.com', 'convertkit-mail2.com',
    // Mailchimp (Intuit Mailchimp)
    'list-manage.com',
    // ActiveCampaign
    'activecampaign.com',
    // Klaviyo
    'klaviyoemail.com',
    // Twilio SendGrid
    'sendgrid.net',
    // HubSpot
    'hs-email.com', 'hubspotemail.net',
    // Brevo (formerly Sendinblue)
    'brevo.com', 'sendinblue.com',
    // GetResponse
    'getresponse.com',
    // Drip
    'drip.com',
    // MailerLite
    'mailerlite.com',
    // Omnisend
    'omnisend.com',
    // Iterable
    'iterable.com',
    // Campaign Monitor / Marigold
    'createsend.com',
    // Constant Contact
    'ctct.net',
    // AWeber
    'aweber.com',
    // Salesforce Marketing Cloud (ExactTarget)
    'exacttarget.com',
    // Marketo (Adobe Marketo Engage)
    'mktomail.com',
    // Amazon Simple Email Service
    'amazonses.com',
    // NGP VAN (political / advocacy campaign email platform)
    'ngpvan.com',
    // Action Network (nonprofit / civic advocacy organizing platform)
    'actionnetwork.org',
    // Salesforce Pardot (B2B marketing automation), click-tracking via pi.pardot.com
    'pardot.com',
    // Oracle Eloqua, click-tracking via t.eloqua.com
    'eloqua.com',
    // Mailjet
    'mailjet.com',
    // SAP Emarsys
    'emarsys.net',
    // Salsa Labs (nonprofit / political advocacy platform)
    'salsalabs.org', 'salsalabs.com',
    // NationBuilder (political campaigns and civic organizations)
    'nationbuilder.com',
    // email-messaging.com (ESP click-tracking domain used by Costco and others)
    'email-messaging.com'
  ];
  // Object.create(null) so a registered domain that happens to match an
  // Object.prototype property name (e.g. a hypothetical "constructor.com")
  // cannot resolve to the inherited function via prototype lookup.
  var set = Object.create(null);
  s.forEach(function (v) { set[v] = true; });
  return set;
}());

// BARE_HOST_REDIRECT_TRACKERS — ESP click trackers that embed the destination
// host as a bare path segment (no http(s):// scheme prefix).  Each entry maps a
// full tracker hostname to the 0-indexed position of the destination host within
// the non-empty path segments.  Used by _extractRedirectTarget() so these links
// are flagged as Redirect Tracking URLs (and the anchor-text-mismatch check is
// suppressed) the same way that scheme-prefixed embeds are.
var BARE_HOST_REDIRECT_TRACKERS = [
  // Postmark — /<type>/<dest-host>/.*
  { domain: 'track.pstmrk.it', hostSegment: 1 }
];

// WELL_KNOWN_CONSUMER_DOMAINS_SET — eTLD+1 domains of major consumer-facing
// brands that actively send newsletters.  Used by the mailto: anchor-text
// mismatch check to suppress false positives caused by editorial typos: when
// the displayed email domain and the mailto: destination domain differ by at
// most MAX_LEVENSHTEIN_DISTANCE edits AND the mailto: destination is in this
// table, the mismatch is treated as a newsletter typo rather than a phishing
// indicator.  Only the mailto: destination (the authoritative address) is
// checked against this table — a typosquatter's domain will not match.
var WELL_KNOWN_CONSUMER_DOMAINS_SET = (function () {
  var s = [
    // ── Retail & E-commerce ───────────────────────────────────────────────
    'amazon.com', 'ebay.com', 'etsy.com', 'walmart.com', 'target.com',
    'costco.com', 'samsclub.com', 'bestbuy.com', 'homedepot.com', 'lowes.com',
    'macys.com', 'nordstrom.com', 'kohls.com', 'gap.com', 'oldnavy.com',
    'wayfair.com', 'chewy.com', 'zappos.com', 'newegg.com', 'overstock.com',

    // ── Grocery & Pharmacy ────────────────────────────────────────────────
    'kroger.com', 'safeway.com', 'cvs.com', 'walgreens.com', 'riteaid.com',

    // ── Financial & Payments ──────────────────────────────────────────────
    'paypal.com', 'venmo.com', 'chase.com', 'bankofamerica.com',
    'wellsfargo.com', 'citibank.com', 'americanexpress.com', 'discover.com',
    'capitalone.com', 'ally.com', 'usbank.com',

    // ── Technology & Software ─────────────────────────────────────────────
    'google.com', 'apple.com', 'microsoft.com', 'adobe.com',
    'dropbox.com', 'zoom.us', 'slack.com', 'github.com', 'intuit.com',

    // ── Streaming & Entertainment ─────────────────────────────────────────
    'netflix.com', 'spotify.com', 'hulu.com', 'disney.com', 'disneyplus.com',
    'youtube.com', 'twitch.tv', 'peacocktv.com', 'paramountplus.com',

    // ── Social Media ──────────────────────────────────────────────────────
    'facebook.com', 'instagram.com', 'twitter.com', 'x.com', 'linkedin.com',
    'tiktok.com', 'pinterest.com', 'reddit.com', 'snapchat.com',

    // ── Travel & Hospitality ──────────────────────────────────────────────
    'delta.com', 'united.com', 'southwest.com', 'aa.com',
    'hilton.com', 'marriott.com', 'hyatt.com', 'ihg.com',
    'expedia.com', 'airbnb.com', 'booking.com', 'hotels.com',

    // ── Telecom & Internet ────────────────────────────────────────────────
    'att.com', 'verizon.com', 't-mobile.com', 'comcast.com', 'xfinity.com',
    'spectrum.com', 'cox.com',

    // ── Shipping & Delivery ───────────────────────────────────────────────
    'ups.com', 'fedex.com', 'usps.com', 'dhl.com',

    // ── Food & Beverage ───────────────────────────────────────────────────
    'starbucks.com', 'mcdonalds.com', 'doordash.com', 'grubhub.com',

    // ── Healthcare & Insurance ────────────────────────────────────────────
    'aetna.com', 'humana.com', 'cigna.com', 'anthem.com'
  ];
  // Object.create(null) so prototype property names cannot bleed into lookups.
  var set = Object.create(null);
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
  // Object.create(null) is critical here: PUBLIC_SUFFIXES_SET is queried with
  // single domain labels (e.g. PUBLIC_SUFFIXES_SET[label]), and a label that
  // happens to be an Object.prototype property name (most plausibly the real
  // English word "constructor") would otherwise resolve to the inherited
  // method and be misidentified as a public suffix.
  var set = Object.create(null);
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
  // Object.create(null) — same prototype-property concern as PUBLIC_SUFFIXES_SET.
  var set = Object.create(null);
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
// Urgency: regex-based pattern groups (threats and structural detection)
// ─────────────────────────────────────────────────────────────────────────────
//
// Wording-based urgency categories (Urgency Tactics, Weak Urgency Signals,
// Prize / Lottery Scam, Fear / Security Alert, Fake Order Bait) are detected by
// the Naive Bayes scorer using weight tables in BayesWeights.gs.  The three
// categories below require regex matching because they depend on second-person
// proximity context or structural character patterns that a bag-of-words scorer
// cannot capture.

// THREATS_PATTERNS — regex patterns for the Threats & Intimidation category.
// Each pattern requires second-person targeting or a coercive construction so
// that generic passive-voice legal language (footers, news digests) does not
// fire.  Applied with _isInformationalContext() suppression per match.
//
// Proximity patterns use [^.!?;:\n]{0,80} rather than .{0,80} so that a match
// cannot span sentence-ending or clause-separating punctuation.  Phishing
// threat phrases always place the pronoun and the threat keyword in the same
// clause; legitimate text commonly has the two terms in adjacent sentences
// that happen to fall within 80 characters of each other.
var THREATS_PATTERNS = [
  // Bare "legal action" appears in class-action newsletters and legal journalism.
  // Require a coercive verb ("take/pursue/file/initiate/bring legal action"), the
  // phrase "face legal action", or explicit targeting ("legal action against
  // you/your") — the forms used in phishing but not in legitimate email.
  /(?:(?:take|pursue|file|initiate|bring)\s+legal\s+action|face\s+legal\s+action|legal\s+action\s+against\s+(?:you|your))/i,
  // Bare "law enforcement" is too common in news text.  Require second-person
  // proximity within the same clause (no sentence-ending punctuation in between).
  /(?:you|your)\b[^.!?;:\n]{0,80}\blaw\s+enforcement\b|\blaw\s+enforcement\b[^.!?;:\n]{0,80}\b(?:you|your)\b/i,
  // "will be permanently deleted" and "has/have been permanently deleted" are the
  // threat forms.  "are permanently deleted" (system process) is intentionally
  // excluded; URGENCY_INFORMATIONAL_RE provides a second suppression layer.
  /will\s+be\s+permanently\s+deleted/i,
  /(?:has|have)\s+been\s+permanently\s+deleted/i,
  /account\s+terminated/i,
  // Bare "will be prosecuted" appears in T&C footers.  Require second-person targeting.
  /(?:you|your)\b[^.!?;:\n]{0,80}\bwill\s+be\s+prosecuted|\bwill\s+be\s+prosecuted[^.!?;:\n]{0,80}\b(?:you|your)\b/i,
  // Bare "criminal charges" appears in news.  Require second-person proximity.
  /(?:you|your)\b[^.!?;:\n]{0,80}\bcriminal\s+charges|\bcriminal\s+charges[^.!?;:\n]{0,80}\b(?:you|your)\b/i,
  /your\s+account\s+will\s+be\s+closed/i,
  /face\s+penalties/i,
  // Bare "arrest warrant" appears in legal news.  Require second-person proximity.
  /(?:you|your)\b[^.!?;:\n]{0,80}\barrest\s+warrant|\barrest\s+warrant[^.!?;:\n]{0,80}\b(?:you|your)\b/i,
  // "you/your" must appear BEFORE "debt collect" — the threat construction.
  /(?:you|your)\b[^.!?;:\n]{0,80}\bdebt\s+collect/i,
  /report\s+you\s+to\b/i,
];

// Context string used in the Threats & Intimidation indicator description.
var THREATS_CONTEXT = 'meant to coerce you into acting quickly';

// OBFUSCATED_PHONE_PATTERNS — detects phone numbers where digit positions have
// been replaced with visually similar letters (I/l → 1, O → 0) to evade
// automated phone-number detectors while remaining human-readable.
var OBFUSCATED_PHONE_PATTERNS = [
  // Letter I or l in place of digit 1 at the start of a US phone number.
  /\b[Il][\s(.]?[\dOo]{3}[\s).\-]\s*[\dOo]{3}[\s.\-]\s*[\dOo]{4}\b/,
  // O used in place of 0 in a toll-free 1-8OO number (e.g. 1-8OO-xxx-xxxx).
  /\b1[\s\-.]?8[Oo]{2}[\s\-.][\dOo]{3}[\s\-.][\dOo]{4}\b/,
];

// PHARMA_SPAM_PATTERNS — detects deliberately obfuscated pharmaceutical drug
// names used by spam campaigns to evade content filters.  The technique is to
// insert extra vowels into the spelling (e.g. "Viiagra" for "Viagra"), making
// the word unrecognisable to exact-string filters while still readable by humans.
// Regex is required because the obfuscation is structural (character repetition),
// not lexical — NB cannot reliably distinguish "viiagra" from "viagra".
var PHARMA_SPAM_PATTERNS = [
  /vi{2,}agra/i,     // Viiagra, Viiiagra (Viagra)
  /ci{2,}alis/i,     // Ciialis (Cialis)
  /amb[iy]{2,}en/i,  // Ambiien (Ambien)
  /val[iy]{2,}um/i,  // Valiium (Valium)
  /xana[x]+/i,       // Xanaax (Xanax)
  /levitr[a]{2,}/i,  // Levitraa (Levitra)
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

// HOTLINE_PASSIVE_RE — phrases that, when found within ~80 characters before a
// SUPPORT_HOTLINE_RE match, indicate the email is passively directing the reader
// to the sender's own support resource rather than baiting them with a fake
// hotline.  When this matches the lookbehind window, Check D is suppressed.
// "call our" / "contact our" use the possessive "our" to signal the sender is
// providing their own contact info.  "please call" is a polite offering rather
// than a pressure tactic.
var HOTLINE_PASSIVE_RE = /\bdirected\s+to\b|\bfor\s+(?:your\s+)?(?:questions?|assistance)\b|\bquestions?\s+can\s+be\b|\breach\s+(?:us|our)\b|\bcall\s+our\b|\bplease\s+call\b|\bcontact\s+our\b/i;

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
//
// Also matches eligibility/empowerment framing — phrases like "eligible to
// take legal action" indicate the reader is being informed of their rights
// as a potential victim (e.g. class-action newsletters), not threatened by
// the sender.
var URGENCY_INFORMATIONAL_RE = /\b(?:we\s+(?:have\s+)?detected|we(?:[´']re|\s+are)\s+notifying|we\s+noticed|we\s+identified|we\s+are\s+informing|this\s+is\s+(?:a\s+)?(?:routine|standard|automated)|for\s+your\s+(?:records?|information)|fyi\b|please\s+be\s+(?:advised|informed)|as\s+a\s+(?:reminder|courtesy)|you\s+(?:may|can|should|could)\s+(?:also\s+)?(?:report|contact|notify)|(?:recover|restore)\s+your|cancel\s+the\s+\w*\s*delet|to\s+recover\s+your|considered\s+a\s+debt\s+collector|attempt\s+to\s+collect\s+a\s+debt|Fair\s+Debt\s+Collection|eligible\s+to)\b/i;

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
