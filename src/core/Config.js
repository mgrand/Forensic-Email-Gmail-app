// Config.js — Shared constants and tunable thresholds for the Forensic Email engine.

// ─────────────────────────────────────────────────────────────────────────────
// Tunable thresholds
// ─────────────────────────────────────────────────────────────────────────────

var CONFIG = {
  // Maximum length of anchor text extracted from each <a> tag. Longer text
  // is truncated to keep link data compact in memory and in the detail card.
  ANCHOR_TEXT_MAX_LENGTH: 100,

  // Half-width (in characters) of the window scanned around a threat-pattern
  // match by _isInformationalContext() when suppressing threats that appear in
  // passive-notification or advisory framing. Kept short (~one sentence) so a
  // distant advisory clause cannot suppress a genuinely coercive one nearby.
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
  // the "View Elements" detail card. Keeps the stored snippet compact.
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
  'Redirect Tracking URLs':        0.30,
  'Opaque Redirect Tracking URL':  0.30,
  'Opaque Marketing Platform Sender': 0.30,
  // Common in legacy or ESP-delivered content; not inherently malicious.
  'Unencrypted HTTP Links':        0.40,
  'Possible Hidden Text':          0.40,  // ambiguous — layout/preheader more likely
  // Unusual but not rare in legitimate forwarding or bulk-mail setups.
  'Forwarded via Free Email Provider': 0.50,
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

// All storage key prefixes used for trust-switch state. Centralized here so
// that the Check modules and the extension's trust-state loader reference the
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
//   - the options page — label and hint text
//   - _buildSummary() — human-readable module names
var DETECTION_MODULES = [
  { key: 'mod_auth',          modKey: 'auth',          label: 'Authentication',        hint: 'SPF, DKIM, and DMARC header checks',                              summaryLabel: 'authentication' },
  { key: 'mod_routing',       modKey: 'routing',       label: 'Email Routing',         hint: 'Display name vs. domain, Reply-To mismatch, recipient address',   summaryLabel: 'email routing' },
  { key: 'mod_typosquatting', modKey: 'typosquatting', label: 'Typosquatting',         hint: 'Lookalike sender domains and character substitution tricks',       summaryLabel: 'typosquatting' },
  { key: 'mod_links',         modKey: 'links',         label: 'Link Analysis',         hint: 'IP links, URL shorteners, anchor text mismatch',                  summaryLabel: 'link analysis' },
  { key: 'mod_credentials',   modKey: 'credentials',   label: 'Credential Harvesting', hint: 'Requests for passwords, SSN, and card numbers',                   summaryLabel: 'credential harvesting', defaultOn: false },
  { key: 'mod_attachments',   modKey: 'attachments',   label: 'Attachments',           hint: 'High-risk file types and double-extension tricks',                 summaryLabel: 'attachments' },
  { key: 'mod_html',          modKey: 'html',          label: 'HTML Manipulation',     hint: 'Hidden text, tracking pixels, and image-only emails',              summaryLabel: 'HTML manipulation' },
  { key: 'mod_urgency',       modKey: 'urgency',       label: 'Content Analysis',      hint: 'Urgency tactics, threats, prize scams, and word-salad text',      summaryLabel: 'content analysis', defaultOn: false }
];

// ─────────────────────────────────────────────────────────────────────────────
// Build metadata
// ─────────────────────────────────────────────────────────────────────────────

// Human-readable release version string displayed on the homepage card.
var VERSION = 'Beta 1';

// Monotonically increasing build number — auto-incremented by the pre-commit
// hook in hooks/pre-commit on every commit.
var BUILD_NUMBER = 645;

// ─────────────────────────────────────────────────────────────────────────────
// English stop words (function words) for word-salad detection
// ─────────────────────────────────────────────────────────────────────────────

// Common English function words used by the word-salad detector to compute
// stop-word density. Natural English text is roughly 40–50% function words;
// word salad assembled from noun-bag corpora drops sharply below 25%.
//
// Includes contractions in their apostrophe-stripped form ("dont", "isnt",
// "youre") because the tokenizer in _wordSaladSignals() strips apostrophes
// before splitting, mirroring _nbTokenize() in Analyzer.js.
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

// DISPOSABLE_EMAIL_PROVIDERS_SET — O(1) lookup set of disposable /
// temporary email provider domains.  Entries are a mix of registered
// domains ('mailinator.com') and specific FQDNs
// ('0-mailer.dynv6.net' — where the reg domain 'dynv6.net' is a
// legitimate DDNS provider we do not want to flag).  Consumers must
// therefore try the full sender hostname first, and fall back to
// _registeredDomain(host) only if that misses.
//
// Sourced from github.com/disposable-email-domains/disposable-email-domains
// (MIT), DNS-verified locally.  Refresh procedure:
// data_updates/disposable-email-domains/README.md.
var DISPOSABLE_EMAIL_PROVIDERS_SET = (function () {
  var s = [
    // 0
    '0-mail.com', '0-mailer.dynv6.net', '000000000000000.theworkpc.com',
    '000webmail.ddnss.de', '01022.hk', '01130.hk', '0815.ru', '092088.xyz',
    '0box.eu', '0cd.cn', '0clickemail.com', '0rg.fr', '0w.ro', '0wnd.net',
    '0wnd.org',
    // 1
    '1-mintue-mail.ddnsgeek.com', '1-tm.com', '10inbox.online', '10mail.com',
    '10mail.org', '10mail.xyz', '10minemail.com', '10minmail.de',
    '10minut.com.pl', '10minut.xyz', '10minutemail.com', '10minutemail.de',
    '10minutemail.net', '10minutemail.nl', '10minutemail.pro',
    '10minutenemail.de', '10minutenmail.xyz', '10minutesmail.com',
    '10x9.com', '11163.com', '123456789.life', '123clone.com',
    '12minutemail.net', '12storage.com', '1337.care', '13512863687.store',
    '15963.fr.nf', '15qm.com', '16816889.xyz', '1820mail.vip', '189.email',
    '1ce.us', '1chuan.com', '1nom.org', '1pad.de', '1s.fr', '1secmail.com',
    '1secmail.net', '1secmail.org', '1t-mail.com', '1trick.net',
    '1usemail.com', '1xp.fr', '1zhuan.com',
    // 2
    '2-b.icu', '20030310.com', '2012-2016.ru', '20email.eu', '20mail.it',
    '20minutemail.com', '20minutemail.it', '21cn.com', '21mail.top',
    '2200freefonts.com', '24hinbox.com', '24hourmail.net', '25u.com',
    '2932919455.dynv6.net', '2anom.com', '2chmail.net', '2ether.net',
    '2odem.com', '2prong.com',
    // 3
    '3202.com', '3333366.xyz', '3435637.xyz', '36duongtau.live', '36ru.com',
    '3bbb.cc.cd', '3d-painting.com', '3jf.cn', '3l6.com',
    // 4
    '4057.com', '418.dk', '42o.org', '42web.io', '48hr.email', '4k5.net',
    '4nmv.ru', '4pu.com', '4save.net', '4warding.net', '4warding.org',
    // 5
    '52mails.com', '5july.org', '5minutemail.net', '5oz.ru', '5x25.com',
    '5y.loseyourip.com', '5yaochu.top', '5ymail.com',
    // 6
    '60minutemail.com', '675hosting.com', '67899vip.com', '681mail.com',
    '689345.xyz', '6974.click', '6ip.us', '6paq.com', '6th.pp.ua',
    '6url.com', '6ys.tech',
    // 7
    '709183.freeddns.org', '719182.accesscam.org', '729406.xyz',
    '75hosting.com', '78.school', '794613.accesscam.org',
    '7days-printing.com', '7tags.com',
    // 8
    '80665.com', '816qs.com', '875888.xyz',
    // 9
    '91tanhua.top', '98104.cn', '99.com', '99cows.com', '99experts.com',
    '99mail.us', '9ox.net', '9q.ro',
    // A
    'a--i.top', 'a-bc.net', 'a7996.com', 'aachendate.de', 'abakiss.com',
    'abcmail.email', 'abo-free.fr.nf', 'aboodbab.com', 'abouse.space',
    'abusemail.de', 'abyis.com', 'ac-malin.fr.nf', 'academiccommunity.com',
    'accis.net', 'acgdb.eu.org', 'acgn.click', 'acidservices.xyz',
    'acqq.dev', 'actarus.infos.st', 'acucre.com', 'ad-managment.run.place',
    'adarsa.me', 'add3000.pp.ua', 'addrin.uk', 'adiq.eu', 'adresse.infos.st',
    'adsd.org', 'adult-work.info', 'adv-dep-eng.jo3.org', 'advantimo.com',
    'adwaterandstir.com', 'aegia.net', 'aegiscorp.net', 'aelo.es',
    'aeronyx.cfd', 'aetheron.cfd', 'affecting.org', 'afrobacon.com',
    'afse-gh.top', 'afw.fr.nf', 'agedmail.com', 'aheadwe.us', 'ahem.email',
    'ahk.jp', 'aiapes.publicvm.com', 'aibase.bond', 'aidesign.work.gd',
    'aidesigner.2bd.net', 'aineapi.com', 'aiphotoeditor.io',
    'aiphotoenhancer.me', 'aircourriel.com', 'airmailbox.website',
    'airsworld.net', 'ajaxapp.net', 'ajinimoto.me', 'akapost.com',
    'akbip.com', 'akirapowered.com', 'akmail.in', 'akugu.com',
    'akunlama.com', 'aleh.de', 'aligamel.com', 'alilot.com',
    'alisongamel.com', 'alivance.com', 'alliancewe.us', 'allreview4u.com',
    'alph.wtf', 'alpha-web.net', 'alphax.fr.nf', 'altmails.com',
    'altrans.fr.nf', 'alvaxio.com', 'alves.fr.nf', 'alwayss.uno',
    'ama-trade.de', 'ama-trans.de', 'amail.club', 'amazinggift.life',
    'amelabs.com', 'amilegit.com', 'amiri.net', 'ampsylike.com',
    'anajakstore.site', 'anappfor.com', 'anappthat.com', 'andrewcluh.top',
    'androl.cfd', 'animesos.com', 'annd.us', 'ano-mail.net', 'anogz.com',
    'anon-mail.de', 'anonbox.net', 'anonmails.de', 'anonymbox.com',
    'anonymized.org', 'anonymousness.com', 'antireg.ru', 'antispam.de',
    'antispam.fr.nf', 'antispam24.de', 'antispammail.de', 'any.pink',
    'anyalias.com', 'aoeuhtns.com', 'aokkap.my.id', 'ape-tech.run.place',
    'apedesigns.jo3.org', 'apedesigns.linkpc.net', 'apes-ai.linkpc.net',
    'apimi.icu', 'appmail.uk', 'apps.dj', 'aquaguide.ru', 'arapgege.app',
    'arapps.me', 'arcentra.cfd', 'ardsp.shop', 'arenahiveai.com',
    'ares.edu.pl', 'armyspy.com', 'aron.us', 'arthiq.life', 'arxxwalls.com',
    'asdasd.ru', 'asgzs.top', 'ashleyandrew.com', 'asia-hq.jo3.org',
    'asistx.net', 'ask-mail.com', 'asleepity.com', 'assurmail.net', 'asu.su',
    'atelierdelune.shop', 'atlasimple.com', 'atmemail.top', 'atnextmail.com',
    'atombomb.online', 'attnetwork.com', 'au1688x.us',
    'augmentationtechnology.com', 'auralith.cfd', 'auth2fa.com',
    'automizly.net', 'autotwollow.com', 'autowb.com', 'autoxugiare.com',
    'autre.fr.nf', 'avalentra.cfd', 'avia-tonic.fr', 'avls.pt', 'awa.pics',
    'awatum.de', 'awgarstone.com', 'aws-mailer.dynv6.net', 'axiz.org',
    'azame.pw', 'azcomputerworks.com', 'azeqsd.fr.nf', 'azuretechtalk.net',
    'azurien.cfd',
    // B
    'b1of96u.com', 'b2bx.net', 'b2cmail.de', 'b7s.ru', 'badgerland.eu',
    'badoop.com', 'badopsec.lol', 'baidoxe.com', 'banana.linkpc.net',
    'bangban.uk', 'banit.me', 'bankinnepal.com', 'barooko.com',
    'barryogorman.com', 'bartdevos.be', 'baserda.net', 'basscode.org',
    'batdongsanhatinh.org', 'bauwerke-online.com', 'baybabes.com',
    'baybumutan.shop', 'bb28.dev', 'bbitf.com', 'bbitq.com', 'bbmail.store',
    'bbmailku.com', 'bboys.fr.nf', 'bbroot.com', 'bbwg.one', 'bcb.ro',
    'bccto.me', 'bcm.edu.pl', 'bdm.ovh', 'beddly.com', 'beefmilk.com',
    'beganment.com', 'belamail.org', 'belgianairways.com', 'benphim.net',
    'benshelf.com', 'berwie.com', 'best-hosting.biz', 'best-john-boats.com',
    'best-temp-mail.com', 'bestlistbase.com', 'bestsoundeffects.com',
    'besttempmail.com', 'betacinder.com', 'betatensor.com', 'bgx.ro',
    'bheps.com', 'bigprofessor.so', 'bigstring.com', 'bij.pl', 'bin-ich.com',
    'binich.com', 'binkmail.com', 'binnary.com', 'biojuris.com',
    'birminghamlife.org.uk', 'bishwanathuk.cc', 'biz.st', 'bizisstance.com',
    'blackmarket.to', 'bladesmail.net', 'blenched.com', 'blendlog.com',
    'bletsoetownclosecharity.bio', 'blip.ch', 'blip.ovh',
    'block-this-for-gambling.cloud-ip.cc', 'block521.com', 'blogger.nyc.mn',
    'blogmyway.org', 'blogos.net', 'blondemorkin.com', 'bluedumpling.info',
    'bnote.com', 'bnyhr.us', 'boatmail.us', 'bobmail.info', 'bonobo.email',
    'boom.publicvm.com', 'bootssl.com', 'bootybay.de', 'boranora.com',
    'bored.lol', 'borged.com', 'bosakun.com', 'bot.cd', 'bot.nu',
    'boukshilf.com', 'bouncr.com', 'box-mail.ru', 'boxfi.uk',
    'boxformail.in', 'boxlet.ru', 'boxmail.lol', 'boxmail1.com',
    'boxomail.live', 'brand-app.biz', 'breaite.com', 'breakthru.com',
    'brevionix.cfd', 'brevitron.cfd', 'broadbandninja.com', 'brokenion.com',
    'brownjasen.ccwu.cc', 'btc.email', 'btizet.pl', 'btsblock.com',
    'budaya-tionghoa.com', 'budayationghoa.com', 'bugfoo.com',
    'bugmenever.com', 'bugmenot.com', 'bukhariansiddur.com',
    'bulrushpress.com', 'bum.net', 'bumpymail.com', 'bund.us',
    'burry.eu.org', 'burstmail.info', 'business-degree.live',
    'businessbackend.com', 'businesssuccessislifesuccess.com',
    'bussinesa.app', 'butteiumien.io.vn', 'buy-blog.com', 'buymoreplays.com',
    'buyordie.info', 'buyreview.us', 'buzzcut.ws', 'byom.de', 'bytedigi.com',
    'bytonf.com',
    // C
    'c-eric.fr.nf', 'c-newstv.ru', 'c-pkk.icu', 'c-tta.top', 'c14.mobi',
    'c28.mobi', 'c4.fr', 'cabiste.fr.nf', 'caldrexa.cfd', 'calendro.fr.nf',
    'calima.asso.st', 'calmriver.info', 'calvarystreetisa.org', 'cam4you.cc',
    'camera47.net', 'candassociates.com', 'candymail.de', 'canfga.org',
    'cangcutku.pro', 'caowo.online', 'capct.id', 'capcut.sbs',
    'capcut02.shop', 'capcutmeflo.shop', 'carbtc.net', 'carpin.org',
    'cashflow35.com', 'casualdx.com', 'catgroup.uk', 'catsredeem.com',
    'cbair.com', 'cbdol.mx', 'cbes.net', 'cbsbada.com', 'ccmail.uk',
    'cdpa.cc', 'ceed.se', 'cek.pm', 'cellurl.com', 'centermail.com',
    'centermail.net', 'certexx.fr.nf', 'cetpass.com', 'ch.ma', 'chacuo.net',
    'chaichuang.com', 'chalupaurybnicku.cz', 'chammy.info', 'chaocosen.com',
    'charityrcao.org.uk', 'charl.us', 'chasefreedomactivate.com',
    'chatgptmail.shop', 'chefalicious.com', 'cheminsdevie.ink',
    'chickenkiller.com', 'chielo.com', 'childrenth.com', 'chilkat.com',
    'chitthi.in', 'choco.la', 'choicemail1.com', 'choner.cn',
    'chong-mail.net', 'chongqilai.cc', 'chotgo.com', 'chromentis.cfd',
    'chuan.info', 'chumpstakingdumps.com', 'chundage.help',
    'churchestate.org.uk', 'cigar-auctions.com', 'civx.org', 'ckiso.com',
    'ckvn.edu.vn', 'clandest.in', 'classesmail.com', 'claverfield.org',
    'clearbeam.pro', 'clearhabitpath.com', 'click-email.com', 'clickdeal.co',
    'clonekhoe.com', 'clonemailsieure.com', 'clonetrust.com',
    'cloud-mail.top', 'cloudsign.in', 'cloudwhitespace.cc.cd',
    'cloudwhitezone.cc.cd', 'clousy.site', 'clout.wiki', 'clyvantis.cfd',
    'cmail.com', 'cmail.org', 'cnamed.com', 'cnew.ir', 'cnmsg.net',
    'cnoilpress.com', 'co.cc', 'cobal.infos.st', 'cocoro.uk',
    'code-gmail.com', 'codeguard.net', 'codesuc.top', 'codinggo.cn',
    'codivide.com', 'codywon.top', 'coffeeazzan.com', 'coffeejadore.com',
    'coffeetimer24.com', 'coinlink.club', 'cok.org.uk', 'colabeta.com',
    'colaname.com', 'coldemail.info', 'collegewh.edu.pl', 'cometclear.com',
    'comfythings.com', 'compressjpg.io', 'comwest.de', 'congacone312.shop',
    'connected.linkpc.net', 'connectifyhub.sbs', 'consumerriot.com',
    'contact.infos.st', 'contactbox.work', 'contbay.com',
    'convergenceindia.co.in', 'cookie007.fr.nf', 'coolimpool.org',
    'cooljump.org', 'cosmorph.com', 'courriel.fr.nf', 'cousinment.com',
    'coza.ro', 'cozilla.pw', 'cpc.cx', 'crapmail.org', 'crastination.de',
    'craventry.cfd', 'crazespaces.pw', 'crazymailing.com', 'cream.pink',
    'creative.publicvm.com', 'cresvyn.cfd', 'crossroadsmail.com',
    'crunchcompass.com', 'cryptogmail.com', 'cs.email', 'csh.ro',
    'cszbl.com', 'ctos.ch', 'cubiclink.com', 'cuoly.com',
    'cuongaquarium.com', 'currentmail.com', 'curryworld.de',
    'cursor13402.xyz', 'cust.in', 'cutout.club', 'cutradition.com',
    'cuvox.de', 'cxbl.top', 'cyber-phone.eu', 'cybertemp.cfd',
    'cybertemp.xyz', 'cyclelove.cc', 'cyjd.top', 'cylab.org', 'cypi.fr',
    // D
    'd3p.dk', 'daabox.com', 'dab.ro', 'dacoolest.com', 'daemsteam.com',
    'daerdy.com', 'daily-email.com', 'dailynutria.com', 'daimuedu.com',
    'daintly.com', 'dakaka.org', 'dammexe.net', 'damnthespam.com',
    'dandikmail.com', 'dann.mywire.org', 'dantriviet.shop', 'daouse.com',
    'dapdigital.site', 'darkserver.ru', 'daryxfox.net', 'dataarca.com',
    'datazo.ca', 'datenschutz.ru', 'dautubds.io.vn', 'davidkoh.net',
    'dawin.com', 'dawnwick.org', 'dayizhan.top', 'daymailonline.com',
    'dayrep.com', 'dbmail.one', 'dbunker.com', 'dcemail.com', 'dcpa.net',
    'ddcrew.com', 'de-a.org', 'deadspam.com', 'deagot.com', 'deajeng.store',
    'dealja.com', 'decornido.com', 'dede.infos.st', 'deepconverts.com',
    'deepmails.org', 'deepmaster.fun', 'deepyinc.com', 'degap.fr.nf',
    'degar.xyz', 'deisgn-ai.work.gd', 'delikkt.de', 'deltajohnsons.com',
    'delvionis.cfd', 'denipl.net', 'derkombi.de', 'derluxuswagen.de',
    'desertsundesigns.com', 'desfrenes.fr.nf', 'designhta.work.gd',
    'despammed.com', 'devnullmail.com', 'devthien.io.vn', 'deyom.com',
    'dh372.top', 'dharmatel.net', 'dhm.ro', 'dhy.cc', 'dialogus.com',
    'diapaulpainting.com', 'dichvuxe24h.com', 'diddyricky.com',
    'diddyricky.fr', 'diddyricky.info', 'diddyricky.store', 'diemhenvn.com',
    'digdig.org', 'digi-value.fr', 'digial.jo3.org', 'digibeast.my',
    'digibeast.store', 'diginey.com', 'digitaldesign.run.place',
    'digitalesbusiness.info', 'digitalsanctuary.com', 'dildoe.cfd',
    'dimalk.com', 'dingbone.com', 'dinlaan.site', 'dis.hopto.org',
    'discard.email', 'discardmail.com', 'discardmail.de', 'dishcatfish.com',
    'disign-concept.eu', 'dispo.in', 'disposableaddress.com',
    'disposableemailaddresses.com', 'disposableinbox.com',
    'disposablemails.com', 'dispose.it', 'disposeamail.com',
    'disposemymail.com', 'dispostable.com', 'divermail.com', 'divismail.ru',
    'dixz.net', 'djiv.xyz', 'dkz.opik.net', 'dldweb.info', 'dlemail.ru',
    'dmts.fr.nf', 'dmxs8.com', 'dnses.ro', 'doanart.com', 'dob.jp',
    'docbao7.com', 'dodgeit.com', 'dodgemail.de', 'dodgit.com', 'dodgit.org',
    'dodsi.com', 'doiea.com', 'doj.one', 'dolphinnet.net', 'domforfb1.tk',
    'domforfb2.tk', 'domforfb4.tk', 'domforfb5.tk', 'domozmail.com',
    'don.edu.pl', 'dona.one', 'dona.pw', 'dona.rip', 'donemail.ru',
    'dongqing365.com', 'dontreg.com', 'dontsendmespam.de',
    'dontsleep404.com', 'doszo.qzz.io', 'dotman.de', 'dotmsg.com',
    'dotool8.top', 'dotos.dev', 'dotslashrage.com', 'dotvu.net',
    'doublemail.de', 'dp76.com', 'dpptd.com', 'dr69.site', 'drdrb.com',
    'drdrb.net', 'dreamclarify.org', 'dreamgreen.fr.nf', 'dred.ru',
    'drevo.si', 'driftz.net', 'drimex.cfd', 'drivz.net', 'dropcake.de',
    'droplar.com', 'dropmail.me', 'drovantis.cfd', 'drovenix.cfd',
    'drowblock.com', 'drugsellers.com', 'druzik.pp.ua', 'dsgvo.party',
    'dspwebservices.com', 'duam.net', 'dubokutv.com', 'ducpham.id.vn',
    'dudmail.com', 'dugmail.com', 'dukedish.com', 'dulich84.com',
    'dumbass.nl', 'dump-email.info', 'dumpandjunk.com', 'dumpmail.de',
    'dunkos.xyz', 'durandinterstellar.com', 'duskmail.com', 'dustinry.com',
    'dv2.host', 'dwiworka.pro', 'dwse.edu.pl', 'dwseal.com', 'dyera.studio',
    'dygovil.com', 'dymarent.cfd', 'dynarix.cfd', 'dz17.net', 'dztyhd.cn',
    // E
    'e-mail.com', 'e-mail.org', 'e-postkasten.de', 'e-record.com',
    'e4ward.com', 'ealea.fr.nf', 'eastcombe.org', 'easy-trash-mail.com',
    'easygbd.com', 'easyhomefit.com', 'easymails.cc', 'easynetwork.info',
    'easytrashmail.com', 'eay.jp', 'ecolo-online.fr', 'ecoverseworld.com',
    'edankeunwe.site', 'edgepodlab.com', 'edgetopgrid.com', 'edgex.ru',
    'edmondventures.com', 'edny.net', 'edumaili.com', 'edumaili.edu.pl',
    'edumaill.edu.pl', 'edv.to', 'ee1.pl', 'ee2.pl', 'eeedv.de',
    'eelraodo.com', 'effobe.com', 'efxs.ca', 'egg5233.com', 'egg5233.one',
    'eggur.com', 'egirl.help', 'einmalmail.de', 'einrot.com', 'einrot.de',
    'eintagsmail.de', 'einzieg.site', 'ekot.xyz', 'eldobhato-level.hu',
    'elearningjournal.org', 'elixora.cfd', 'elondonteam.work.gd',
    'elumetra.cfd', 'email-68.com', 'email-fake.com', 'email-jetable.fr',
    'email-lab.com', 'email-temp.com', 'email.net', 'email10p.org',
    'email60.com', 'emailabox.pro', 'emailawb.pro', 'emailbin.net',
    'emailcbox.pro', 'emailcu.icu', 'emaildark.fr.nf', 'emailfake.com',
    'emailfoxi.pro', 'emailgenerator.de', 'emailgo.de', 'emailhook.site',
    'emailias.com', 'emailinfive.com', 'emailisvalid.com', 'emailmiser.com',
    'emailmuaqat.shop', 'emailna.co', 'emailnator.com', 'emailnow.net',
    'emailnow.one', 'emailondeck.com', 'emailresort.com', 'emailsensei.com',
    'emailsy.info', 'emailtech.info', 'emailtemporanea.com',
    'emailtemporanea.net', 'emailto.de', 'emailure.net', 'emailvb.pro',
    'emailviet.com', 'emailwarden.com', 'emailxfer.com', 'emeil.ir',
    'emergentvillage.org', 'eml.pp.ua', 'emlhub.com', 'emlpro.com',
    'emltmp.com', 'empva1.com', 'empva11.io.vn', 'emz.net', 'emziegz.com',
    'enayu.com', 'end.tw', 'endob.com', 'eoutrbl.com', 'epb.ro',
    'ephemeral.email', 'eposta.buzz', 'epsteinisland.click', 'equivara.cfd',
    'erahods.com', 'ereplyzy.com', 'eripo.net', 'esc.la', 'esemay.com',
    'eshimod.com', 'esprity.com', 'etempmail.net', 'eth2btc.info',
    'ethersportz.info', 'etics.us', 'etranquil.com', 'eulercraft.com',
    'eurokool.com', 'evilcomputer.com', 'evomiserver.com', 'evontra.cfd',
    'evopo.com', 'exdonuts.com', 'exelica.com', 'exhaycle.com',
    'exile.my.id', 'existiert.net', 'explodemail.com', 'expltain.com',
    'express.net.ua', 'extracurricularsociety.com', 'extraku.shop',
    'extrset.com', 'eyepaste.com', 'ez.lv', 'ezai.chat', 'ezfill.com',
    'ezua.com',
    // F
    'f4k.es', 'fadingemail.com', 'faithkills.com', 'fake-box.com',
    'fakedemail.com', 'fakeinbox.com', 'fakeinbox.info', 'fakemail.net',
    'fakemailgenerator.com', 'fakemailz.com', 'fammix.com', 'fanclub.pm',
    'fansworldwide.de', 'fantasy139.icu', 'fantasymail.de', 'farah.rip',
    'fast-email.info', 'fastacura.com', 'fastchevy.com', 'fastkawasaki.com',
    'fastmazda.com', 'fastmitsubishi.com', 'fastnissan.com',
    'fastsearcher.com', 'fastsubaru.com', 'fastsuzuki.com', 'fatflap.com',
    'faybetsy.com', 'fazka.ovh', 'fbhotro.com', 'fbi.one',
    'fbins001mail.com', 'fboxmail.com', 'fbviamail.com', 'fdfggh-df5.cc',
    'fdsgsd.org', 'ferngrove.org', 'fettometern.com', 'fexbox.org',
    'fexbox.ru', 'fexpost.com', 'fextemp.com', 'fhpfhp.fr.nf',
    'fiallaspares.com', 'ficken.de', 'fictionsite.com', 'fightallspam.com',
    'figshot.com', 'fiifke.de', 'film-blog.biz', 'filmla.org',
    'filzmail.com', 'finacenter.com', 'findids.net', 'findu.pl',
    'finsmine.info', 'firemail.com.br', 'firerocket.site', 'firstlawyer.org',
    'fisdom.vip', 'fitbloomlab.com', 'fivemail.de', 'fixmail.tk',
    'flaimenet.ir', 'flavourity.com', 'fleckens.hu', 'flemail.ru',
    'fliegender.fish', 'flobo.fr.nf', 'florevia.cfd', 'flowconnect.beer',
    'flowu.com', 'flurred.com', 'fly-ts.de', 'flyhubs.top', 'flyinggeek.net',
    'flywaverun.com', 'fmuss.com', 'fog.one', 'foobarbot.net', 'footard.com',
    'foothilltoy.site', 'forecastertests.com', 'forexzig.com',
    'forgetmail.com', 'forregmail.xyz', 'foxja.com', 'foxnew.info',
    'fr33mail.info', 'frapmail.com', 'frederictonlawyer.com',
    'free-temp-mail.eu.org', 'freecat.net', 'freecustom.email',
    'freeinbox.email', 'freelance-france.eu', 'freeletter.me', 'freemail.ms',
    'freeml.net', 'freesourcecodes.com', 'freetimer.online', 'freundin.ru',
    'frm.ovh', 'front14.org', 'frostmail.fr.nf', 'frostypeak.info',
    'fruitservice.xyz', 'frwdmail.com', 'frza.me', 'fsercure.online',
    'fthcapital.com', 'ftp.sh', 'fuckedupload.com', 'fuckingduh.com',
    'fudgerub.com', 'fuirio.com', 'fukaru.com', 'fukurou.ch',
    'fullangle.org', 'fumemail.com', 'fundproceed.com', 'funnylolcap.com',
    'funnylolcap.fr', 'funnylolcap.org', 'funnylolcap.store',
    'funnymail.abrdns.com', 'funnymail.de', 'furzauflunge.de',
    'fusioninbox.com', 'futuramind.com', 'fuwa.be', 'fuwa.li',
    'fuwamofu.com', 'fuwari.be', 'fux0ringduh.com', 'fviainboxes.com',
    'fviamail.com', 'fxnxs.com', 'fxxf.beer', 'fxzig.com', 'fycloud.online',
    'fyii.de', 'fyronex.cfd',
    // G
    'g-mail.kr', 'gacharevenue.cc', 'gagcalculator.me', 'galaxim.fr.nf',
    'galaxy.tv', 'gally.jp', 'garbagemail.org', 'garizo.com',
    'garliclife.com', 'gasuda.com', 'gav0.com', 'gdcrm.store',
    'gddp2018.edu.vn', 'gdmail.top', 'gebrauchtwarencenter.com',
    'geldwaschmaschine.de', 'gelitik.in', 'gemapan.com', 'genderfuck.net',
    'generator.email', 'generator1email.com', 'genztrang.com',
    'georgefletcher.org.uk', 'gerv.app', 'get.pp.ua', 'get1mail.com',
    'getai-hub.com', 'getbloomdata.com', 'geteit.com', 'getgptcode.com',
    'getmails.eu', 'getmails.top', 'getnada.cc', 'getnada.com',
    'getonemail.com', 'getotp.fun', 'getover.de', 'getsimpleemail.com',
    'gexik.com', 'ghk55.us', 'ghosttexter.de', 'ghvv.click',
    'giacmosuaviet.info', 'giantmail.de', 'gimuemoa.fr.nf', 'giodaingan.com',
    'girlfriend.ru', 'gishpuppy.com', 'givememail.club', 'gkd2323c.in',
    'gladogmi.fr.nf', 'glaventra.cfd', 'glaviu.icu', 'glcspp.top',
    'glubex.com', 'glucosegrin.com', 'gmaiil.top', 'gmaill.click',
    'gmaillive.cloud', 'gmaillk.com', 'gmailot.com', 'gmial.com', 'gni8.com',
    'go2farm.io.vn', 'go2usa.info', 'goatmail.uk', 'gob.re', 'goemailgo.com',
    'goeschman.com', 'gohivezone.com', 'goldenmagpies.com', 'goldinbox.net',
    'goldivis.work.gd', 'goliszek.net', 'gonida.com', 'googl.win',
    'gosuslugi-spravka.ru', 'gotmail.com', 'gotmail.net', 'gowikitravel.com',
    'gowikitv.com', 'gptmail.webredirect.org', 'gptworkone.dev',
    'grandmamail.com', 'grandmasmail.com', 'gravexia.cfd',
    'gravityengine.cc', 'greencafe24.com', 'greenhousemail.com',
    'greensloth.com', 'greggamel.com', 'greggamel.net', 'gregorygamel.com',
    'gregorygamel.net', 'grish.de', 'groupbuff.com', 'grr.la', 'gudri.com',
    'guerillamail.com', 'guerillamail.de', 'guerillamail.net',
    'guerillamail.org', 'guerrillamail.biz', 'guerrillamail.com',
    'guerrillamail.de', 'guerrillamail.info', 'guerrillamail.net',
    'guerrillamail.org', 'guerrillamailblock.com', 'gustr.com', 'gzb.ro',
    // H
    'h0tmaii.com', 'h8s.org', 'ha92.store', 'haben-wir.com', 'habenwir.com',
    'hacccc.com', 'hailu.publicvm.com', 'halcroft.org', 'haleloya.site',
    'halionex.cfd', 'haltospam.com', 'hamham.uk', 'hanghai232.shop',
    'hanha.kozow.com', 'happiseektest.com', 'happy2023year.com',
    'happydomik.ru', 'harakirimail.com', 'haren.uk', 'haribu.com',
    'hartbot.de', 'hat-geld.de', 'hazelnuts4u.com', 'hcap.ai', 'hccmail.win',
    'hdiscord.xyz', 'headstrong.de', 'healxo.org', 'hecat.es', 'heisei.be',
    'heros3.com', 'herp.in', 'herpderp.nl', 'hertz.ltd', 'hesoyam.shop',
    'hethongtudong.store', 'hhan.top', 'hhe.org.uk', 'hi2.in', 'hi5.si',
    'hiddentragedy.com', 'hidebox.org', 'hidemail.de', 'hidemail.pro',
    'hidmail.org', 'hidzz.com', 'hiemail.net', 'hieu.in', 'hieuclone.net',
    'highapes.run.place', 'higher-tech.linkpc.net', 'hightech.jo3.org',
    'hihi.lol', 'himacreative.id', 'himail.infos.st', 'himail.online',
    'hitbase.net', 'hldrive.com', 'hmail.us', 'hmamail.com', 'hmh.ro',
    'hoanggiaanh.com', 'hochsitze.com', 'hola.org', 'holio.day', 'honeys.be',
    'hormails.com', 'hostguru.top', 'hostpapa.dynv6.net', 'hotelpiesi.pro',
    'hotelplazer.com', 'hotelplazer.fr', 'hotelplazer.org',
    'hotelplazer.store', 'hotmial.com', 'hotpop.com', 'hotprice.co',
    'hotrokh.com', 'hotsoup.be', 'housat.com', 'hpc.tw', 'hs.vc',
    'hta.2bd.net', 'hta.publicvm.com', 'hubglee.com', 'hulapla.de',
    'humaility.com', 'hunnur.com', 'huongdanfb.com', 'huoyumars.cc.cd',
    'husng-kang.top',
    // I
    'i-dork.com', 'i-love-you-3000.net', 'i2pmail.org', 'ibande.xyz',
    'ibolinva.com', 'icbr.us', 'ichecker.tech', 'ichigo.me', 'icloudmail.kr',
    'icx.in', 'icx.ro', 'idf.ovh', 'idont.date', 'idx4.com', 'idxue.com',
    'ieatspam.eu', 'ige.es', 'ignoremail.com', 'ihateyoualot.info',
    'ikbenspamvrij.nl', 'ikomail.com', 'illnessth.com', 'illubd.com',
    'iloveion.com', 'ilovespam.com', 'imaanpharmacy.com', 'imagic.wiki',
    'imail.edu.vn', 'imails.asso.st', 'imails.info', 'imailt.com',
    'imap.fr.nf', 'imgof.com', 'imgv.de', 'imranbt.store', 'imstations.com',
    'in-ulm.de', 'inbound.plus', 'inboxalias.com', 'inboxclean.com',
    'inboxclean.org', 'inboxdesign.me', 'inboxkitten.com', 'inboxproxy.com',
    'inboxstore.me', 'inclick.net', 'inclusiveprogress.com',
    'incognitomail.com', 'incognitomail.net', 'incognitomail.org',
    'incq.com', 'ind.st', 'indianahorsecouncil.org', 'indigobook.com',
    'indirect.ws', 'infocom.zp.ua', 'infolinewest.com', 'inggo.org',
    'inilogic.com', 'init.ink', 'inly.vn', 'inoutmail.de', 'inoutmail.info',
    'inpwa.com', 'instaddr.ch', 'instaddr.uk', 'instaddr.win',
    'instantemailaddress.com', 'instantmail.fr', 'instmail.uk',
    'internetkeno.com', 'interstats.org', 'intersteller.com', 'intopwa.com',
    'intopwa.net', 'inversiq.cfd', 'investore.co', 'inwagit.com',
    'ionolenonos.com', 'ionolenonos.fr', 'ionolenonos.info',
    'ionolenonos.store', 'iozak.com', 'ip4.pp.ua', 'ip6.li', 'ipoo.org',
    'ipsur.org', 'irabops.com', 'iralborz.bid', 'irc.so', 'irealiy.cyou',
    'irishspringrealty.com', 'iroid.com', 'ironiebehindert.de', 'isdaq.com',
    'isep.fr.nf', 'ist-hier.com', 'iswin.ccwu.cc', 'italy-mail.com',
    'iuno.fun', 'iwatermail.com', 'iwi.net', 'ixx.io', 'iya.fr.nf',
    'iysqv.com', 'izhowto.com',
    // J
    'j-p.us', 'jabmag.com', 'jafps.com', 'jaga.email',
    'jailbreakeverything.com', 'jakarta.io.vn', 'jakl.li', 'jarszone.com',
    'javadmin.com', 'javaemail.com', 'javaka.live', 'javindra.cfd',
    'jbsze.com', 'jcnorris.com', 'jdmadventures.com', 'jejes.de',
    'jellyrolls.com', 'jeremytunnell.net', 'jet-renovation.fr',
    'jetable.com', 'jetable.fr.nf', 'jetable.net', 'jgkcr.com',
    'jhphoto.top', 'ji-a.cc', 'ji5.de', 'ji6.de', 'ji7.de', 'jiangwy.one',
    'jiaxi.work', 'jieluv.com', 'jinva.fr.nf', 'jjj.ee', 'jjk.app',
    'jkotypc.com', 'jmail.fr.nf', 'jmail.ovh', 'jmail.ro', 'jmods.me',
    'jnxjn.com', 'jobs-to-be-done.net', 'joetestalot.com', 'jonira.sbs',
    'jonsjav.cc', 'jopho.com', 'jourrapide.com', 'joywavepoint.com',
    'jrhmail.com', 'jsrsolutions.com', 'jualakun.com', 'jualakunfb.co',
    'jualfb.co', 'junk.to', 'just-email.com', 'juvanta.cfd', 'juyouxi.com',
    'jwork.ru', 'jxpomup.com',
    // K
    'k-global.dev', 'k4money.com', 'kabarr.com', 'kaengu.ru', 'kagi.be',
    'kaka0.kr', 'kakadua.net', 'kakao-mail.com', 'kakaomail.kr',
    'kakator.com', 'kalquoris.cfd', 'kamen-market.ru', 'kamsg.com',
    'kanlangld.shop', 'kanonmail.com', 'kantclass.com', 'kaovo.com',
    'karenkey.com', 'kartvelo.com', 'kasmail.com', 'kaspop.com',
    'kavio.my.id', 'kaybooks.top', 'kayfilms.top', 'kaygroup.top',
    'kaynlab.com', 'kbishwanathuk.cc', 'kbox.li', 'kcrw.de', 'kd2.org',
    'keepmymail.com', 'kein.date', 'kelimo.sbs', 'kendev.id.vn',
    'kenhbanme.com', 'kenvanharen.com', 'ketua.id', 'khamu.me', 'kia-sdn.me',
    'kiecchn.com', 'kiki287666.xyz', 'killmail.net', 'killyourtime.com',
    'kimora.space', 'kimzavin.shop', 'kinda.email', 'kindamail.com',
    'kingproplan.site', 'kismail.ru', 'kitap.az', 'kkmail.be', 'kksm.be',
    'klassmaster.com', 'kloap.com', 'klovenode.com', 'kludgemush.com',
    'klyverra.cfd', 'klzlk.com', 'kmail.li', 'kmail.live',
    'knickerbockerban.de', 'knmcadibav.com', 'knol-power.nl',
    'knowledgemd.com', 'koletter.com', 'kommunity.biz', 'konterkulo.com',
    'kopagas.com', 'korvanta.cfd', 'kostenlosemailadresse.de', 'koszmail.pl',
    'kpay.be', 'kpost.be', 'kravintis.cfd', 'kreabaka.site', 'krouter.net',
    'krysentra.cfd', 'kuku.lu', 'kulmeo.com', 'kulturbetrieb.info',
    'kurzepost.de', 'kvhrr.com', 'kvhrs.com', 'kyntaris.cfd', 'kyriog.fr',
    'kyuusei.fr.nf', 'kzccv.com',
    // L
    'l33r.eu', 'labetteraverouge.at', 'labforge.freeddns.org',
    'lacedmail.com', 'lackmail.net', 'lackmail.ru', 'lacraffe.fr.nf',
    'lags.us', 'laicai8.sbs', 'lain.ch', 'lakelivingstonrealestate.com',
    'laksamantunggalakma.me', 'lamasticots.com', 'lambsauce.de',
    'landmail.co', 'laptoplonghai.com', 'larisia.com', 'larland.com',
    'lastmail.co', 'lastmail.com', 'lawlita.com', 'lazerbade.com',
    'lazerbade.fr', 'lazerbade.org', 'lazerbade.store', 'lazyinbox.com',
    'ldaho.biz', 'ldkll.cn', 'ldtp.com', 'leadwizzer.com', 'lee.mx',
    'leeching.net', 'legendaryseller.com', 'lellol.dev', 'lerbhe.com',
    'lerch.ovh', 'leruvo.icu', 'lesobprovermail.com', 'lettersboxmail.com',
    'letthemeatspam.com', 'levi.cc.cd', 'lez.se', 'liadhene.com',
    'liang-tts.shop', 'lifetotech.com', 'liggegi.com', 'likeageek.fr.nf',
    'likevip.net', 'lilsuite.id', 'linkcoll.my.id', 'linkedindiscount.com',
    'linkmail.info', 'linshiyou.com', 'linshiyouxiang.net', 'linuxmail.so',
    'liopsacac.shop', 'litedrop.com', 'liuyuyu.space', 'liveforms.org',
    'livinitlarge.net', 'loadby.us', 'loganister.com', 'logicfieldzen.com',
    'logicstreak.com', 'logsmarter.net', 'logular.com', 'loh.pp.ua',
    'loin.in', 'lonaxter.site', 'lookugly.com', 'lordofmysteries.org',
    'lortemail.dk', 'love-your.mom', 'lovecalculatorname.org', 'lovecv.cn',
    'lovemeleaveme.com', 'lovertboy.online', 'lowprizo.com', 'lr78.com',
    'lroid.com', 'lru.me', 'lsyx24.com', 'luckymail.org', 'luffygadgets.com',
    'lukecarriere.com', 'lukemail.info', 'lukop.dk', 'luminexis.cfd',
    'lumyrix.cfd', 'lunetra.shop', 'luxentra.cfd', 'luxovira.cfd',
    'lyxhzz.com.cn',
    // M
    'm21.cc', 'm4ilweb.info', 'ma1l.duckdns.org', 'mabal.fr.nf',
    'maboard.com', 'mac-24.com', 'machen-wir.com', 'macr2.com',
    'magamail.com', 'magim.be', 'magspam.net', 'mail-easy.fr',
    'mail-filter.com', 'mail-mario.fr.nf', 'mail-temporaire.com',
    'mail-temporaire.fr', 'mail-tester.com', 'mail.gw', 'mail.tm',
    'mail.wtf', 'mail101.xyz', 'mail10m.com', 'mail11.xyz', 'mail114.net',
    'mail1a.de', 'mail2rss.org', 'mail4.uk', 'mail4qa.com', 'mail4trash.com',
    'mail7.io', 'mail72.com', 'mailaddress.de', 'mailback.com',
    'mailbidon.com', 'mailbiz.biz', 'mailblocks.com', 'mailbox.in.ua',
    'mailbox.zip', 'mailbox49.com', 'mailbox80.biz', 'mailbox87.de',
    'mailbox92.biz', 'mailboxy.fun', 'mailboxy.ru', 'mailbucket.org',
    'mailcat.biz', 'mailcatch.com', 'mailchannels.de', 'mailchop.com',
    'mailcker.com', 'mailde.de', 'mailde.info', 'maildrop.cc', 'maildu.de',
    'maileater.com', 'mailed.in', 'mailedu.edu.pl', 'maileimer.de',
    'mailer.io.vn', 'mailexpire.com', 'mailf5.com', 'mailfall.com',
    'mailfast.pro', 'mailfirefly.com', 'mailfirst.icu', 'mailforspam.com',
    'mailfreeonline.com', 'mailguard.me', 'mailgutter.com', 'mailhazard.com',
    'mailhex.com', 'mailhub.pro', 'mailhz.me', 'mailin8r.com',
    'mailinatar.com', 'mailinater.com', 'mailinator.co.uk', 'mailinator.com',
    'mailinator.info', 'mailinator.net', 'mailinator.us', 'mailinator2.com',
    'mailincubator.com', 'mailmate.com', 'mailmaxy.one', 'mailmay.org',
    'mailme24.com', 'mailmenot.io', 'mailmetrash.com', 'mailmoat.com',
    'mailms.com', 'mailna.biz', 'mailnada.cc', 'mailnada.com',
    'mailnator.com', 'mailnesia.com', 'mailnull.com', 'mailorc.com',
    'mailorg.org', 'mailosaur.net', 'mailp.org', 'mailpooch.com',
    'mailpoof.com', 'mailpro.lat', 'mailpro.live', 'mailproxsy.com',
    'mailpull.com', 'mailrock.biz', 'mailsac.com', 'mailsafe.fr.nf',
    'mailscrap.com', 'mailseal.de', 'mailshell.com', 'mailsiphon.com',
    'mailslite.com', 'mailslurp.com', 'mailtemp.info', 'mailtemporaire.com',
    'mailtemporaire.fr', 'mailtest.ccwu.cc', 'mailto.plus', 'mailtome.de',
    'mailtothis.com', 'mailtrix.net', 'mailtub.com', 'mailtv.net',
    'mailtv.tv', 'mailvip.net', 'mailzi.ru', 'mailzilla.com',
    'mailzilla.org', 'makemenaughty.club', 'makertrial.com', 'malahov.de',
    'mama3.org', 'mamabood.com', 'marchguidesassociation.org',
    'marhumal.tech', 'mariyaa.pp.ua', 'markableytrust.org.uk',
    'marketlink.info', 'markmurfin.com', 'marrytodo.de', 'maskmy.id',
    'masteryforn.shop', 'matjoa.com', 'matra.site', 'maxresistance.com',
    'maxseeding.com', 'mbox.re', 'mbx.cc', 'mc-fly.be', 'mcache.net',
    'mcdomaine.fr.nf', 'mdz.email', 'mechanicspedia.com', 'meevpo.id',
    'meltmail.com', 'memoniclife.online', 'mengma.eu.cc', 'mepost.pw',
    'merepost.com', 'merry.pink', 'meruado.uk', 'merxo.me',
    'mesemails.fr.nf', 'mess-mails.fr.nf', 'messagebeamer.de',
    'messwiththebestdielikethe.rest', 'metalunits.com', 'metaorbitx.com',
    'mfsa.info', 'mfsa.ru', 'mfxis.com', 'mhzayt.online', 'miaferrari.com',
    'michaeladmin.org', 'mickaben.fr.nf', 'midiharmonica.com',
    'mierdamail.com', 'migmail.net', 'migmail.pl', 'mihep.com',
    'miistermail.fr', 'mijnhva.nl', 'mikrotikvietnam.com', 'mikrotikvn.com',
    'miloras.fr.nf', 'minhquang2000.com', 'minidmx.icu', 'minitts.net',
    'minsmail.com', 'mintemail.com', 'minuteinbox.com', 'mirai.re',
    'misterpinball.de', 'mitico.org', 'mitrabisa.com', 'miucce.com',
    'mji.ro', 'mkpfilm.com', 'mlgmail.top', 'mliok.com', 'mmaily.com',
    'mmcat.icu', 'mmdesign.work.gd', 'moakt.com', 'moburl.com',
    'mockmyid.com', 'mofu.be', 'mohmal.com', 'mohmal.tech', 'moimoi.re',
    'molms.com', 'momoi.uk', 'monchu.fr', 'moncourrier.fr.nf',
    'mondial.asso.st', 'monemail.fr.nf', 'monglung.space', 'monmail.fr.nf',
    'monopacket.com', 'monumentmail.com', 'moonikent.us', 'mooo.com',
    'moot.es', 'moreawesomethanyou.com', 'moreorcs.com', 'moruzza.com',
    'motion.jo3.org', 'moutianwuliu.top', 'mpk.ovh', 'mr-email.fr.nf',
    'mr24.co', 'mriscan.live', 'msgos.com', 'mspeciosa.com', 'mswork.ru',
    'msxd.com', 'mtmdev.com', 'muadaingan.com', 'muareview.com',
    'muathegame.com', 'muchomail.com', 'mucincanon.com', 'mudahmaxwin.com',
    'muell.icu', 'muell.io', 'muell.monster', 'muell.xyz', 'muellemail.com',
    'muellmail.com', 'munik.edu.pl', 'muonwhila.com', 'musiku.studio',
    'mutant.me', 'mutudev.com', 'mvrht.com', 'mvrht.net', 'mwarner.org',
    'mwqj.xyz', 'my10minutemail.com', 'mydefipet.live', 'myemailboxy.com',
    'mygeoweb.info', 'myinfoinc.com', 'mykickassideas.com', 'mymail-in.net',
    'mymail.infos.st', 'mymail90.com', 'mymailoasis.com', 'mynes.com',
    'mynetstore.de', 'myntora.cfd', 'mypacks.net', 'mysamp.de',
    'myself.fr.nf', 'myspaceinc.com', 'myspamless.com', 'mytemp.email',
    'mytempemail.com', 'mytempmail.com', 'mywrld.site', 'mywrld.top',
    'myxentra.cfd', 'myzx.com',
    // N
    'n1nja.org', 'n8.gs', 'na-cat.com', 'nabomail.com', 'nabuma.com',
    'nada.email', 'nagi.be', 'nakedtruth.biz', 'namenan.me', 'naniniva.com',
    'nanonym.ch', 'nanoskin.vn', 'naocan.org', 'narrowment.com',
    'narsub.online', 'narsub.shop', 'nashapoultryshop.com', 'natachai.me',
    'natuanal.com', 'navalcadets.com', 'naverapp.com', 'naverly.com',
    'navermail.kr', 'naxx.dev', 'nbmbb.com', 'necub.com', 'negated.com',
    'neko2.net', 'nekochan.fr', 'nekosan.uk', 'neomailbox.com', 'nepwk.com',
    'neroki.shop', 'nervmich.net', 'nervtmich.net', 'nespressopixie.com',
    'netfusionhub.surf', 'netmails.com', 'netmails.net', 'netricity.nl',
    'netris.net', 'netzidiot.de', 'nevermail.de', 'neverover.life',
    'new-api.cc.cd', 'newaddr.com', 'newbreedapps.com', 'newdelhi.io.vn',
    'newyork.io.vn', 'nexentia.cfd', 'nexosphere.lifestyle', 'next.ovh',
    'nextstopvalhalla.com', 'nezuka.net', 'nezumi.be', 'nghienplus.io.vn',
    'nghienplus.store', 'nguyenlieu24h.com', 'nguyentinhblog.com',
    'nguyenusedcars.com', 'nhmvn.com', 'nhotv.com', 'nhungdang.xyz',
    'niang-sfx.biz', 'nice-4u.com', 'nicemail.cc', 'nichaoxing.cc',
    'nick-ao.com', 'nickmxh.com', 'nicusaurelus.online', 'nightorb.com',
    'nikora.fr.nf', 'nincsmail.com', 'nincsmail.hu', 'ninepacman.com',
    'niseko.be', 'niwave.shop', 'niwave.top', 'niwl.net', 'nm123.com',
    'nnh.com', 'nnot.net', 'no-spam.ws', 'no-ux.com', 'noblepioneer.com',
    'nobulk.com', 'nobuma.com', 'noclickemail.com', 'nodejs.uk',
    'nogmailspam.info', 'noinspect.top', 'nokiamail.com', 'nolettersbox.com',
    'nomail.pw', 'nomes.fr.nf', 'nomorix.cfd', 'nonspam.eu', 'nonspammer.de',
    'nori24.tv', 'norseforce.com', 'northsixty.com', 'norvanta.cfd',
    'noshiper.pro', 'nospam.fr.nf', 'nospam.today', 'nospamthanks.info',
    'nosubcriber.shop', 'notboxletters.com', 'nothingtoseehere.ca',
    'notif.me', 'notlettersmail.com', 'notmailinator.com', 'novaemail.com',
    'novaprime.vip', 'novyrix.cfd', 'now.im', 'nowhere.org', 'nowmymail.com',
    'nowmymail.net', 'nowrouter.store', 'noyp.fr.nf', 'nqmo.com', 'nrbs.me',
    'ns01.biz', 'nthrl.com', 'nucleant.org', 'nullbox.info', 'nuoifb.com',
    'nuox.eu.org', 'nurfuerspam.de', 'nut.cc', 'nvhrw.com', 'nvqt304.xyz',
    'nwldx.com', 'nwytg.com', 'nwytg.net', 'nyasan.com', 'nyxstores.id',
    // O
    'o7i.net', 'oakon.com', 'obelion.cfd', 'objectmail.com',
    'obxpestcontrol.com', 'octovie.com', 'odaymail.com', 'odem.com',
    'odnorazovoe.ru', 'oepia.com', 'oerpub.org', 'officecombine.com',
    'ofisher.net', 'ogoplace.pro', 'ogrencikredisi.org', 'ohaaa.de',
    'oida.icu', 'okinawa.li', 'oku.ovh', 'oky.ovh', 'olisup.cyou',
    'olypmall.ru', 'omail.de', 'omarnasrrr.com', 'omkiujk.ddnsgeek.com',
    'omnilog.space', 'omnisent.cfd', 'omnivex.cfd', 'one-time.email',
    'onekisspresave.com', 'onemail.host', 'onemuou.com', 'oneoffemail.com',
    'oneoffmail.com', 'onetm.jp', 'onewaymail.com', 'onheb.com',
    'oniventa.cfd', 'onlatedotcom.info', 'onldm.net', 'online.ms',
    'onlyapp.net', 'onqin.com', 'oopi.org', 'oosln.com', 'opayq.com',
    'opemails.com', 'openavz.com', 'openclawskill.shop', 'opendns.ro',
    'openedclaw.top', 'opentrash.com', 'opp24.com', 'optimaweb.me',
    'opwebw.com', 'oranek.com', 'oravantis.cfd', 'oravell.cfd',
    'orbitxhive.com', 'orceqjqw.top', 'ordinaryamerican.net', 'oroki.de',
    'oskarstalbergcitygenerator.com', 'ospirun.com', 'otmail.jp',
    'otpku.com', 'ouchcloud.com', 'oupul8b1k.bond', 'oupul8b1k.cyou',
    'ourl.me', 'outlawspam.com', 'outlookapp.tech', 'ovpn.to', 'owleyes.ch',
    'owlpic.com', 'owo-mailteam.bond', 'owo-mailteam.cyou', 'oxopoha.com',
    'ozm.fr', 'ozyl.de',
    // P
    'p-aac.top', 'p-kk2.icu', 'p-ttz.top', 'p-y.cc', 'pa9e.com',
    'packiu.com', 'palaze.cc', 'pamil.fr.nf', 'pancakemail.com',
    'panlix.cloud', 'papierkorb.me', 'paplease.com', 'paratrabajar.xyz',
    'parisdaily.fr', 'passeone.com', 'pastryofistanbul.com', 'patity.com',
    'payspun.com', 'pbhak.dev', 'pcaa.lol', 'pcbb.lol', 'pdood.com',
    'pecinan.net', 'pelviro.sbs', 'pepbot.com', 'pflege-schoene-haut.de',
    'pfui.ru', 'phanmembanhang24h.com', 'philipdowney.com', 'phimib.com',
    'phimteen.net', 'phmail.site', 'photo-impact.eu', 'phucmmo.com',
    'phuongnhicare.com', 'piaa.me', 'pickuplanet.com', 'picturehostel.com',
    'picturehostel.fr', 'picturehostel.org', 'picturehostel.store', 'pii.at',
    'pingddns.net', 'pingir.com', 'pinkgreengenerator.me',
    'pipmmotube.store', 'pivotylabs.pro', 'pixelcroft.org',
    'pixelgagnant.net', 'pizu.ru', 'pizzajunk.com', 'pjjkp.com',
    'placebomail10.com', 'plenoryx.cfd', 'plexolan.de', 'plhk.ru',
    'pliz.fr.nf', 'plw.me', 'pochtac.ru', 'pokemail.net', 'pokemons1.fr.nf',
    'ponp.be', 'poofy.org', 'pookmail.com', 'pooo.ooguy.com',
    'popcornfarm7.com', 'popesodomy.com', 'popgx.com', 'poplk.com',
    'popol.fr.nf', 'porsilapongo.cl', 'portaltrendsarena.com',
    'postonline.me', 'poubelle-du.net', 'poubelle.fr.nf', 'powered.name',
    'powerencry.com', 'powerscrews.com', 'powlearn.com', 'pozima.rest',
    'pp-n6.top', 'ppdf.cc', 'ppetw.com', 'prc.cx', 'premirum.shop',
    'premium-mail.fr', 'premiumonebd.store', 'premsy.net', 'prestore.space',
    'pretreer.com', 'primabananen.net', 'primejetnet.com', 'prin.be',
    'prisonity.com', 'privacy-mail.top', 'privacy.net', 'privatdemail.net',
    'privmail.edu.pl', 'privy-mail.de', 'priyo-mail.com', 'priyo.ovh',
    'priyomail.in', 'priyomail.net', 'priyomail.top', 'priyomail.us',
    'priyp.com', 'pro-tag.org', 'procrackers.com', 'projectcl.com',
    'promyvia.cfd', 'propscore.com', 'protempmail.com', 'prout.be',
    'proveity.com', 'proxy-gateway.net', 'proxymail.eu', 'prtnx.com',
    'prtshr.com', 'prtz.eu', 'psai.run.place', 'psh.me', 'psnator.com',
    'ptct.net', 'ptncereio.com', 'puabook.com', 'puji.pro', 'punkass.com',
    'punkproof.com', 'puppetmail.de', 'purelogistics.org', 'purmuttad.com',
    'pussport.com', 'put2.net', 'putthisinyourspamdatabase.com', 'puxa.top',
    'pvnmax.space', 'pwpwa.com', 'pwrby.com', 'pwx129.love', 'pyrosenex.cfd',
    // Q
    'qabq.com', 'qacmjeq.com', 'qasti.com', 'qc.to', 'qd.je', 'qejjyl.com',
    'qeurtor.com', 'qhgs.com', 'qiott.com', 'qiq.us', 'qiuvision.com',
    'qmrbe.com', 'qsl.ro', 'quadrafit.com', 'quarvex.cfd', 'quentavo.cfd',
    'questtechsystems.com', 'quickinbox.com', 'quickmail.nl', 'quicksend.ch',
    'quillet.eu', 'quinz.me', 'quixentra.cfd', 'quorixia.cfd', 'ququb.com',
    'qvy.me', 'qzueos.com',
    // R
    'ra3.us', 'rabin.ca', 'rackabzar.com', 'racovor.com', 'rael.us',
    'raetp9.com', 'raketenmann.de', 'raleigh-construction.com',
    'ramenmail.de', 'randol.infos.st', 'randomail.net', 'rapidefr.fr.nf',
    'rapt.be', 'raqid.com', 'ravavo.bond', 'raveqxon.blog', 'rax.la',
    'razemail.com', 'rbb.org', 'rbs1.xyz', 'rcpt.at', 're-gister.com',
    'reality-concept.club', 'reallymymail.com', 'realman.mywire.org',
    'realquickemail.com', 'realseek.xyz', 'receiveee.com',
    'reclameaqui.services', 'recode.me', 'reconmail.com',
    'redfeathercrow.com', 'redi.fr.nf', 'rednotecreatoracademy.art',
    'refblogs.com', 'regbypass.com', 'rejectmail.com', 'rejo.technology',
    'reliable-mail.com', 'remai.freeddns.org', 'remarkable.rocks',
    'remote.li', 'rensumo.top', 'renvotra.cfd', 'resumeforest.cn',
    'reusable.email', 'reusecomputers.site', 'reverendneedham.co.uk',
    'revolvingdoorhoax.org', 'rexabot.com', 'rf.gd', 'rgbeastcomputers.site',
    'riazra.bond', 'riddermark.de', 'rikka0612.site', 'risingsuntouch.com',
    'risu.be', 'rklips.com', 'rkomo.com', 'rm2rf.com', 'rmmr.fun',
    'rmqkr.net', 'rnmut8pudgj0ikregqx6.dynv6.net', 'ro.lt', 'rodhazlitt.com',
    'rollindo.agency', 'ronnierage.net', 'rotaniliam.com', 'rouflav.com',
    'route64.de', 'routerboardvietnam.com', 'rover.info', 'rowdydow.com',
    'royal.net', 'royandk.com', 'rppkn.com', 'rsvhr.com', 'rteet.com',
    'rtrtr.com', 'ruinique.tech', 'runi.ca', 'ruru.be', 'rustyload.com',
    'ruu.kr', 'rvb.ro', 'rvneous.com', 'rxs9.cn', 'rygel.infos.st',
    // S
    's-mdg.top', 's0ny.net', 's33db0x.com', 'sabrestlouis.com',
    'sadrain.shop', 'sads-ads-awe.top', 'safetymail.info', 'safetypost.de',
    'sahildash.dev', 'sailmail.io', 'saisonhama.shop', 'sakurapink.top',
    'salakoais.shop', 'sam1.eu.org', 'samsclass.info', 'sandcars.net',
    'sandelf.de', 'sanfnge.run', 'sanfnges.cc', 'sanstr.com',
    'saovangtiles.site', 'sappisi.com', 'sarawakreport.com', 'sasukiez.shop',
    'save4now.com', 'savemydinar.com', 'say0.com', 'scatmail.com',
    'scay.net', 'schafmail.de', 'schrott-email.de', 'scook.cfd',
    'scottni.com', 'scpulse.com', 'sd3.in', 'sdbbs.cc', 'sdj.fr.nf',
    'sdsfre.blog', 'secretemail.de', 'secure-mail.biz', 'secure-mail.cc',
    'secured-link.net', 'seekapps.com', 'sehier.fr',
    'selfdestructingmail.com', 'selltub.com', 'selltub.me', 'send4.uk',
    'sendapp.uk', 'sendfree.org', 'sendnow.win', 'sendo.giize.com',
    'sendos.fr.nf', 'sendos.infos.st', 'sendspamhere.com',
    'sentra-premium.com', 'senvas.me', 'senyan.fun', 'serbaprem.store',
    'serenith.cfd', 'server.ms', 'sevopay.com', 'sexical.com', 'sgm.ovh',
    'shaguaaini.click', 'shanhaijuli.sbs', 'sharebot.net', 'sharklasers.com',
    'shchiba.uk', 'sheerid.top', 'sherazhaider.com', 'shhmail.com',
    'shieldedmail.com', 'shieldemail.com', 'shiftmail.com', 'shiita12.com',
    'shiphazmat.org', 'shiptudo.com', 'shitmail.de', 'shitmail.me',
    'shitmail.org', 'shizuku-lulu.love', 'shkele.cyou', 'shopaccmmo.com',
    'shopbantkclone.com', 'shopcreative.cc', 'shopld.linkpc.net',
    'shopy.club', 'shortweb.live', 'shotmail.ru', 'showslow.de', 'shrib.com',
    'shuelder.com', 'shut.ws', 'shxwonew.xyz', 'sidement.com',
    'siempre.gratis', 'sify.com', 'sika3.com', 'sikux.com', 'silvaron.cfd',
    'silvercoin.life', 'simaenaga.com', 'simoka.sbs', 'sin.cl',
    'sinaite.net', 'sind-hier.com', 'sind-wir.com', 'sindhier.com',
    'sindwir.com', 'sinfiltro.cl', 'singlespride.com', 'sinnlos-mail.de',
    'sino.tw', 'siperer.online', 'siteposter.net', 'sitwelltownlands.org.uk',
    'six25.biz', 'sjuaq.com', 'sjusngde.info', 'skingkong.com', 'sky-ts.de',
    'skyemails.app', 'skyemails.tech', 'skygazer42.cn', 'skynet.infos.st',
    'skyrt.de', 'skytopway.com', 'slaskpost.se', 'slimirin.com',
    'slippery.email', 'slipry.net', 'sliverkeigo.fun', 'slopsbox.com',
    'slushmail.com', 'sly.io', 'smailpro.com', 'smakit.vn', 'smapfree24.com',
    'smartnator.com', 'smashmail.de', 'smellfear.com', 'smeux.com',
    'smkanba.com', 'smtp99.com', 'smykwb.com', 'snakemail.com',
    'snapmail.cc', 'snapwet.com', 'snpmail.fun', 'socialist.sbs',
    'socialpulse.casa', 'socoori.com', 'sofia.re', 'sofimail.com',
    'sofort-mail.de', 'sofortmail.de', 'softbank.id', 'softlitceg.com',
    'sogetthis.com', 'solar-impact.pro', 'solarunited.net',
    'solarunited.org', 'solenox.cfd', 'solquira.cfd', 'solvemail.info',
    'somelora.com', 'somoj.com', 'son2d.site', 'soniot.fr', 'soniot.info',
    'soniot.online', 'soniot.store', 'sonny.tk', 'sonphuongthinh.com',
    'sonrusu.com', 'soodmail.com', 'soodonims.com', 'soombo.com',
    'soscandia.org', 'soson.shop', 'southeastessexanimal.uk',
    'spacehotline.com', 'spacework.top', 'spacezin.space', 'spam.care',
    'spam.ceo', 'spam.la', 'spam.su', 'spam4.me', 'spamail.de',
    'spamarrest.com', 'spamavert.com', 'spambob.com', 'spambob.net',
    'spambog.com', 'spambog.de', 'spambog.ru', 'spambooger.com',
    'spambox.me', 'spambox.org', 'spambox.us', 'spamcero.com',
    'spamcowboy.com', 'spamcowboy.net', 'spamcowboy.org', 'spamday.com',
    'spamdecoy.net', 'spamex.com', 'spamfree.eu', 'spamfree24.com',
    'spamfree24.de', 'spamfree24.net', 'spamfree24.org', 'spamherelots.com',
    'spamhereplease.com', 'spamhole.com', 'spamify.com', 'spaminator.de',
    'spaml.com', 'spaml.de', 'spammotel.com', 'spamoff.de',
    'spamsandwich.com', 'spamspot.com', 'spamthis.co.uk', 'sparkletoc.com',
    'speak2all.com', 'spinly.net', 'splitparents.com', 'spoofmail.de',
    'spr.io', 'spybox.de', 'spymail.com', 'spymail.one', 'squizzy.de',
    'squizzy.net', 'sroff.com', 'ssanphone.me', 'ssi-bsn.infos.st',
    'stacys.mom', 'stanfordujjain.com', 'star-fish.org.uk', 'starcheck.in',
    'starlight-breaker.net', 'starmail.net', 'starnlink.com',
    'starpower.space', 'startfu.com', 'startkeys.com', 'stayhome.li',
    'steam-area.ru', 'steambot.net', 'stop-my-spam.com', 'storebanme.com',
    'storegmail.net', 'stravico.cfd', 'streamingku.live', 'streamtv.biz.id',
    'streetwisemail.com', 'studio.jo3.org', 'studio.publicvm.com',
    'suarj.com', 'submitreports.com', 'sudern.de', 'suftwari.com',
    'sugarloafstudios.net', 'suioe.com', 'sumberakun.com', 'suntuy.com',
    'superblohey.com', 'superbowlstarttime.org', 'superplatyna.com',
    'superrito.com', 'supersave.net', 'superstachel.de',
    'supplementsdiary.com', 'supportorganization.online', 'suremail.info',
    'sute.jp', 'svk.jp', 'swap.name.ng', 'sweetxxx.de', 'swiftcroft.org',
    'sx227.top', 'sx235.top', 'sx697.top', 'sx856.top', 'sx872.top',
    'sx882.top', 'sx992.top', 'sylentha.cfd', 'sylvannet.com',
    'synovaris.cfd', 'sysout.cloud', 'sytchamptoncc.co.uk', 'szerz.com',
    // T
    'tacomail.de', 'tafoi.gr', 'tagara.infos.st', 'taglead.com',
    'tagmymedia.com', 'tagyourself.com', 'talemarketing.com',
    'talkmatrix.study', 'talkup.sbs', 'tandlplith.se', 'tanvo.online',
    'tapchicuoihoi.com', 'tapi.re', 'tartinemoi.com', 'taseek.cc.cd',
    'taseek.top', 'tastrg.com', 'tatadidi.com', 'tatsu.uk', 'taxibmt.com',
    'taxibmt.net', 'tcwlm.com', 'teamtitan.co', 'tech69.com',
    'techemail.com', 'teerest.com', 'teewars.org', 'teihu.com',
    'telecomix.pl', 'teleg.eu', 'telegmail.com', 'teleworm.com',
    'teleworm.us', 'teliedge.com', 'tellos.xyz', 'temp-mail-free.dynv6.net',
    'temp-mail.best', 'temp-mail.com', 'temp-mail.de',
    'temp-mail.freeddns.org', 'temp-mail.gg', 'temp-mail.lol',
    'temp-mail.now', 'temp-mail.org', 'temp-mail.pp.ua', 'temp-mail.ru',
    'temp-mailer.dynv6.net', 'temp-mails.com', 'tempail.com',
    'tempalias.com', 'tempe-mail.com', 'tempemail.com', 'tempemail.de',
    'tempemail.net', 'tempemailgen.com', 'tempemailo.org', 'tempinbox.co.uk',
    'tempmail.at', 'tempmail.best', 'tempmail.cc', 'tempmail.cn',
    'tempmail.co', 'tempmail.de', 'tempmail.email', 'tempmail.id.vn',
    'tempmail.ing', 'tempmail.io.vn', 'tempmail.it', 'tempmail.ninja',
    'tempmail.plus', 'tempmail.pp.ua', 'tempmail.us', 'tempmail.vip',
    'tempmail.world', 'tempmail.ws', 'tempmail101.com', 'tempmail5.com',
    'tempmailer.com', 'tempmailer.de', 'tempmailer.net', 'tempmailfree.net',
    'tempmailo.com', 'tempmailr.com', 'tempmails.net', 'tempmailto.com',
    'tempomail.org', 'temporam.com', 'temporarily.de', 'temporarly.com',
    'temporary-mail.net', 'temporaryemail.net', 'temporaryforwarding.com',
    'temporaryinbox.com', 'tempp-mails.com', 'tempr.email', 'tempsky.com',
    'tempthe.net', 'tensi.org', 'terre.infos.st', 'test-infos.fr.nf',
    'test1byali.cfd', 'thalarex.cfd', 'thameschamberorchestra.co.uk',
    'thanhnhontienbao.com', 'thaotri.com', 'thatim.info', 'thc.st',
    'thebest73.shop', 'thecity.biz', 'thecloudindex.com',
    'theeyeoftruth.com', 'thegrampians.net', 'thehjhvj.ink', 'thejoker5.com',
    'theking.id', 'thelimestones.com', 'themailer.de', 'thereddoors.online',
    'theteastory.info', 'thetechnext.net', 'theweifamily.icu', 'thex.ro',
    'thiefness.com', 'thisisnotmyrealemail.com', 'thraml.com', 'thrma.com',
    'throam.com', 'thrott.com', 'throwam.com', 'throya.com', 'thrubay.com',
    'thulinh.net', 'thunkinator.org', 'tianmi.me', 'tic.ec', 'tidewick.org',
    'tidylifehub.com', 'tiffincrane.com', 'tilien.com', 'tilumo.cfd',
    'tilvex.click', 'tirasya.pro', 'titenpa.com', 'tivendra.cfd',
    'tivertonhospitalleagueoffriends.co.uk', 'tivo.camdvr.org', 'tkitc.de',
    'tlpn.org', 'tmail.gg', 'tmail.io', 'tmail.link', 'tmail6.com',
    'tmail9.com', 'tmailinator.com', 'tmailor.com', 'tmailor.net',
    'tmpemails.com', 'tmpjr.me', 'tmpnator.live', 'tmpx.sa.com',
    'tofeat.com', 'tohru.org', 'token.ro', 'tokenmail.de', 'tokobibit.co',
    'tokyo112.top', 'toni.io.vn', 'tonne.to', 'tonymanso.com', 'too.li',
    'top101.de', 'top1post.ru', 'topranklist.de', 'topren.top',
    'toprumours.com', 'tormail.org', 'torrent411.fr.nf', 'torvila.sbs',
    'tosunkaya.com', 'totococo.fr.nf', 'tp-qa-mail.com', 'tppp.one',
    'tppp.online', 'trackden.com', 'tradermail.info', 'trandigabapoe.shop',
    'translateid.com', 'traodoinick.com', 'trap-mail.de', 'trash-mail.at',
    'trash-mail.com', 'trash-mail.de', 'trash2010.com', 'trashcanmail.com',
    'trashdevil.com', 'trashdevil.de', 'trashmail.at', 'trashmail.com',
    'trashmail.de', 'trashmail.fr', 'trashmail.hu', 'trashmail.io',
    'trashmail.me', 'trashmail.net', 'trashmail.org', 'trashmail.se',
    'trashmail.ws', 'trashmailer.com', 'trashmailgenerator.de',
    'trashmails.com', 'trasz.com', 'travelistaworld.com', 'travionex.cfd',
    'trayna.com', 'trbvm.com', 'trbvn.com', 'trbvo.com', 'trend-maker.ru',
    'trevourus.com', 'trialmail.de', 'trickmail.net', 'trillianpro.com',
    'trinovia.cfd', 'triots.com', 'trollproject.com', 'trovantis.cfd',
    'troveniq.cfd', 'trustguru.vip', 'truthfinderlogin.com', 'tryalert.com',
    'tryninja.io', 'trythe.net', 'tryzoe.com', 'tsdpt.co.uk',
    'tshirtsavvy.com', 'ttirv.org', 'ttszuo.xyz', 'tualias.com',
    'tuamaeaquelaursa.com', 'turkeyth.com', 'turnimon.com', 'turoid.com',
    'tutuapp.bid', 'tweet.fr.nf', 'twitchythoughtcreations.in',
    'twocowmail.net', 'twoweirdtricks.com', 'twzhhq.online', 'txen.de',
    'txtadvertise.com', 'tyhe.ro', 'tyldd.com', 'tympe.net', 'tzrj.pro',
    // U
    'uacro.com', 'uber-mail.com', 'ubm.md', 'udingclin.com', 'uemail99.com',
    'ug.wtf', 'uggsrock.com', 'uhhu.ru', 'uiemail.com', 'uiu.us', 'uk.to',
    'uki.io.vn', 'ukm.ovh', 'ulm-dsl.de', 'ulteriq.cfd', 'ultra.fyi',
    'ultravex.cfd', 'uma3.be', 'umil.net', 'umiudi.cn', 'undeadbank.com',
    'unfairship.com', 'unids.com', 'unimark.org', 'uniromax.com',
    'unlikeyth.com', 'unmail.ru', 'unratito.com', 'uorak.com',
    'upc.infos.st', 'upliftnow.com', 'uplipht.com', 'urfunktion.se',
    'urhen.com', 'uroid.com', 'us.af', 'us.to', 'usaishop.shop', 'usako.net',
    'usbc.be', 'usdtbeta.com', 'used-product.fr', 'uselesswebsites.net',
    'usm.ovh', 'uu.gl', 'uuf.me', 'uuii.in', 'uwork4.us', 'uyhip.com',
    // V
    'v-mail.xyz', 'vafyxh.com', 'valanides.com', 'valemail.net',
    'valhalladev.com', 'vankin.de', 'vasteron.com', 'vatos.gg', 'vaupk.org',
    'vbgvd.com', 'vbv.cards', 'vctel.com', 'vda.ro', 'vdig.com',
    'veanlo.com', 'vectorbrasil.app', 'velatrix.cfd', 'veletis.bond',
    'velmoor.org', 'venariq.cfd', 'venompen.com', 'ventrovia.cfd', 'veo.kr',
    'verdejo.com', 'vermutlich.net', 'vernonbourne.uk', 'veronicamira.info',
    'vertexinbox.com', 'veryrealemail.com', 'ves.ink', 'vevs.de',
    'vexalor.cfd', 'vexaluno.xyz', 'vextora.click', 'via.tokyo.jp',
    'viavuive.net', 'vibertees.com', 'vidchart.com', 'viditag.com',
    'viewbuster.ru', 'vigilantkeep.net', 'vigoneo.com', 'vikingsonly.com',
    'vinernet.com', 'vinhdo.shop', 'violet0923.online', 'viralplays.com',
    'virelio.cfd', 'virgilian.com', 'virginsrus.xyz', 'visualdep.run.place',
    'visuals.linkpc.net', 'vitahicks.com', 'vitaspherelife.com', 'vkcode.ru',
    'vmani.com', 'vmpanda.com', 'vncctv.org', 'vnvmail.com', 'volaj.com',
    'voltaer.com', 'voltravia.cfd', 'vortalis.cfd', 'vothanhtuan.shop',
    'voxelcore.com', 'voxinh.net', 'vpn.st', 'vpn64.de', 'vpnseat.com',
    'vps79.com', 'vrmtr.com', 'vsdsd23gsdf.shop', 'vsimcard.com',
    'vssms.com', 'vtmpj.net', 'vuatrochoi.nl', 'vupn.me', 'vusra.com',
    'vwhins.com', 'vystella.cfd',
    // W
    'w3internet.co.uk', 'waitbeqa.com', 'walala.org', 'walkmail.net',
    'walkmail.ru', 'wallm.com', 'wanko.be', 'warlus.asso.st',
    'waroengkuy.com', 'waroengmail.com', 'warunkto.com', 'waterisgone.com',
    'waterpalace.pro', 'watrf.com', 'waventra.cfd', 'wbml.net',
    'web-contact.info', 'web-ideal.fr', 'web-library.net', 'web2mailco.com',
    'webcamness.com', 'webclub.infos.st', 'webcontact-france.eu',
    'webhook.site', 'webinarmoa.com', 'webm4il.info', 'webstore.fr.nf',
    'webuser.in', 'wee.my', 'wegwerf-email.at', 'wegwerf-email.de',
    'wegwerf-email.net', 'wegwerf-emails.de', 'wegwerfemail.com',
    'wegwerfemail.de', 'wegwerfemail.info', 'wegwerfemailadresse.com',
    'wegwerfmail.de', 'wegwerfmail.info', 'wegwerfmail.net',
    'wegwerfmail.org', 'wegwerpmailadres.nl', 'wep.email', 'wh4f.org',
    'whatagarbage.com', 'whatiaas.com', 'whatifanalytics.com',
    'whatpaas.com', 'whatsaas.com', 'whispermail.org',
    'whitehousecalculator.com', 'whitemistral.pro', 'whopy.com',
    'whyspam.me', 'widget.gg', 'wifimaple.com', 'wifioak.com', 'wildan.tech',
    'wilemail.com', 'willselfdestruct.com', 'wimsg.com', 'windsurfcom.shop',
    'wintersmail.site', 'wir-sind.com', 'wireconnected.com', 'wishy.fr',
    'wmct.info', 'wokcy.com', 'wollan.info', 'woofidog.fr.nf',
    'workingtall.com', 'worldcoins.top', 'writeme.us', 'wronghead.com',
    'ws.gy', 'wshu.net', 'wsym.de', 'wsypc.com', 'wtjinkintrust.co.uk',
    'wuuvo.com', 'wuzup.net', 'wwefd.top', 'wwjmp.com', 'wxcv.fr.nf',
    'wxnw.net', 'wyoxafp.com', 'wywnxa.com', 'wzjpj.com', 'wzjyyds.com',
    'wzofit.com',
    // X
    'x-clone.asia', 'x0q.net', 'x24.com', 'xagloo.com', 'xandoria.cfd',
    'xcf.pet', 'xclone.asia', 'xcode.ro', 'xcodes.net', 'xcompress.com',
    'xcpy.com', 'xcucngon.site', 'xdnss.cc', 'xemaps.com', 'xemne.com',
    'xenloria.cfd', 'xents.com', 'xepa.ru', 'xiaoting.cc', 'xib.icu',
    'xikemail.com', 'xingmeisofa.com', 'xirentha.cfd', 'xitler.top',
    'xiwinnie.icu', 'xjoi.com', 'xkx.me', 'xmailer.be', 'xmaily.com',
    'xmlab.icu', 'xn--ihq4pool8g32cwxiiqcovaa9159jhvah03g.top',
    'xn--yaho-sqa.com', 'xost.us', 'xoxo3.website', 'xoxox.cc', 'xrap.de',
    'xshop.bond', 'xstyled.net', 'xvx.us', 'xxi2.com', 'xxl.st', 'xxvd.net',
    'xxxhi.cc', 'xylanta.cfd', 'xyxy.app', 'xyzfree.net',
    // Y
    'yabes.ovh', 'yaloo.fr.nf', 'yanet.me', 'yaqp.com', 'ycare.de',
    'ydns.eu', 'ye.vc', 'yedi.org', 'yep.it', 'yihacihuy.top', 'ying-ge.com',
    'ymonthl.com', 'ynagjie-66.cc', 'yodwg.sbs', 'yodx.ro', 'yogamaven.com',
    'yoggm.com', 'yogirt.com', 'yomail.info', 'yondrix.cfd', 'yoo.ro',
    'yopmail.com', 'yopmail.fr', 'yopmail.net', 'yopmail.pp.ua',
    'yoptruc.fr.nf', 'yotmail.fr.nf', 'you-spam.com', 'yougotgoated.com',
    'youmailr.com', 'yourdomain.com', 'yours.tools',
    'youtube-com-watch-jtpdc8khnpi.accesscam.org',
    'youtube-com-watch-jtpdc8khnpi.bond',
    'youtube-com-watch-jtpdc8khnpi.cyou',
    'youtube-com-watch-jtpdc8khnpi.dedyn.io',
    'youtube-com-watch-jtpdc8khnpi.freeddns.org',
    'youtube-com-watch-jtpdc8khnpi.gleeze.com',
    'youtube-com-watch-jtpdc8khnpi.loseyourip.com',
    'youtube-com-watch-jtpdc8khnpi.mywire.org',
    'youtube-com-watch-jtpdc8khnpi.ooguy.com',
    'youtube-com-watch-jtpdc8khnpi.theworkpc.com',
    'youtube-com-watch-jtpdc8khnpi.webredirect.org', 'youxiang.dev',
    'yshdnhh.click', 'yspend.com', 'ysuhd.art', 'ytnhy.com', 'ytoof.app',
    'ytpayy.com', 'yui.it', 'yujiehanjiao.cc', 'yummymeow.org', 'yun.pics',
    'yurevia.cfd', 'ywzmb.top', 'yxxawa.top', 'yxzx.net', 'yzm.de',
    // Z
    'z0d.eu', 'z86.ru', 'zain.com.co', 'zain.site', 'zainmax.net',
    'zaktouni.fr', 'zalesie.net.pl', 'zdenka.net', 'zehnminuten.de',
    'zehnminutenmail.de', 'zellatrix.cfd', 'zellio.yachts', 'zemzar.net',
    'zenbada.com', 'zenbyul.com', 'zenthara.cfd', 'zenthira.cfd',
    'zenthranet.com', 'zephyros.cfd', 'zepp.dk', 'zeronerbacomail.com',
    'zeropolly.com', 'zhaji.eu.org', 'zhanhuokma2.wang', 'zhaoyuanedu.cn',
    'zhcne.com', 'zhizhiwei.fun', 'zhjjq.tech', 'zipcatfish.com',
    'ziping.me', 'zippymail.info', 'zmail.cam', 'zoemail.com', 'zoemail.net',
    'zolmiu.cfd', 'zomg.info', 'zoomintens.com', 'zorg.fr.nf', 'zouz.fr.nf',
    'zovion.com', 'zozozo123.com', 'zsero.com', 'zsts.top', 'zuldev.live',
    'zumnime.me', 'zumpul.com', 'zv68.com', 'zvvzuv.com', 'zx81.ovh',
    'zxcv.com', 'zxcvbnm.com', 'zymuying.com', 'zyns.com', 'zypherin.cfd',
    'zyranova.cfd', 'zyvenix.cfd', 'zzi.us', 'zzz.com'
  ];
  // Object.create(null) so a listed domain that matches an
  // Object.prototype property name cannot resolve to the inherited
  // function via prototype lookup.
  var set = Object.create(null);
  s.forEach(function (v) { set[v] = true; });
  return set;
}());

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

// BRAND_CLICK_TRACKING_HOSTS_SET — O(1) lookup set of full hostnames that
// serve as dedicated click-tracking / redirect infrastructure for a
// specific brand whose main website lives on a sibling subdomain of the
// same registered domain.  Unlike EMAIL_CLICK_TRACKING_DOMAINS_SET (which
// matches whole ESP-owned registered domains), entries here are matched
// against the link's full lowercase hostname, so www.delta.com and
// delta.com remain untouched while click.t.delta.com is flagged as an
// Opaque Redirect Tracking URL.
//
// Invariant: never add a brand's bare registered domain (e.g. delta.com)
// here — doing so would flag every link to the brand's main website.
var BRAND_CLICK_TRACKING_HOSTS_SET = (function () {
  var s = [
    // Delta Airlines click-tracking subdomain used by their marketing email
    'click.t.delta.com'
  ];
  // Object.create(null) so a hostname whose label sequence happens to
  // match an Object.prototype property name cannot resolve to the
  // inherited function via prototype lookup.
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

// TEXT_DOMAIN_RE — detects a bare domain name in anchor text.
// TEXT_EMAIL_RE  — captures the domain of an email address in anchor text
//                  (e.g. "paypal.com" from "support@paypal.com").
//
// Both are built from PUBLIC_SUFFIXES_SET so the TLD list stays in sync.
// Suffixes are sorted longest-first so multi-label suffixes (e.g. co.uk) are
// tried before their component TLDs (e.g. uk), preventing a partial match that
// would leave the leading label out of the capture group.
// TEXT_DOMAIN_RE's leading (?<!@) prevents matching the domain portion of an
// email address; TEXT_EMAIL_RE's leading @ requires one.
var TEXT_DOMAIN_RE, TEXT_EMAIL_RE;
(function () {
  var suffixes = Object.keys(PUBLIC_SUFFIXES_SET)
    .sort(function (a, b) { return b.length - a.length; })
    .map(function (s) { return s.replace(/\./g, '\\.'); });
  var body = '((?:[\\w-]+\\.)+(?:' + suffixes.join('|') + '))\\b';
  TEXT_DOMAIN_RE = new RegExp('(?<!@)\\b' + body, 'i');
  TEXT_EMAIL_RE  = new RegExp('@'          + body, 'i');
}());

// ─────────────────────────────────────────────────────────────────────────────
// File-type extension lists (used by checkAttachments)
// ─────────────────────────────────────────────────────────────────────────────

var HIGH_RISK_EXTENSIONS = [
  '.exe', '.bat', '.cmd', '.vbs', '.vba', '.ps1', '.psm1',
  '.jar', '.msi', '.scr', '.hta', '.ws', '.wsf', '.jse',
  '.vbe', '.pif', '.reg', '.com', '.dll',
  // Script hosts and Windows-executable formats heavily used in phishing
  // campaigns (.lnk shortcuts became the dominant vector after Office
  // macros were blocked by default; .js runs under Windows Script Host).
  '.js', '.lnk', '.vb', '.wsh', '.wsc', '.sct', '.cpl', '.msc',
  '.chm', '.scf', '.application', '.jnlp', '.msp', '.mst', '.gadget',
  // Container and package formats used to smuggle executables past mail
  // filters (disk images bypass Mark-of-the-Web on Windows).
  '.iso', '.img', '.vhd', '.msix', '.appx', '.dmg', '.apk'
];

var MACRO_EXTENSIONS = ['.xlsm', '.docm', '.pptm', '.xlam', '.dotm', '.potm', '.ppam'];

var ARCHIVE_EXTENSIONS = ['.zip', '.rar', '.7z', '.tar', '.gz', '.tgz'];

// ─────────────────────────────────────────────────────────────────────────────
// Urgency: regex-based pattern groups (threats and structural detection)
// ─────────────────────────────────────────────────────────────────────────────
//
// Wording-based urgency categories (Urgency Tactics, Weak Urgency Signals,
// Prize / Lottery Scam, Fear / Security Alert, Fake Order Bait) are detected by
// the Naive Bayes scorer using weight tables in BayesWeights.js.  The three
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
var THREATS_CONTEXT = 'wording that warns of consequences such as account closure, legal trouble, or exposure to force quick compliance';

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
// _normalizeForHomoglyph() in Analyzer.js to detect spoofed sender domains.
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
// Detection is Naive-Bayes based (see BAYES_CREDENTIAL_WEIGHTS in BayesWeights.js);
// these regexes are used only by checkCredentialHarvesting() to pull a matched
// example phrase into the indicator description after NB fires.  Patterns are
// verb-anchored (enter, provide, send, share, submit, confirm, verify, input,
// give, supply, update, type) so that bare mentions in security-awareness text
// ("your SSN is protected") do not surface as example matches.  Negation
// suppression is handled inside the NB weight tables via large negative
// bigrams such as "will_never" and "never_ask", not by a separate lookback.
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
