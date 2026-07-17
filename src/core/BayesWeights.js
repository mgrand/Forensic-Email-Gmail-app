// BayesWeights.js — Naive Bayes log-likelihood ratio tables for urgency and
// credential detection.
//
// Each entry maps a token (unigram, bigram, or trigram) to a log-likelihood
// ratio: positive values are more common in phishing email, negative values
// are more common in legitimate email.  At runtime, _nbTokenize() produces
// the feature list and _nbScore() sums matched weights.
//
// These initial weights are hand-curated from known phishing vocabulary and
// informational suppression patterns.  Run tools/train_bayes.py against a
// growing labeled corpus of .eml files to replace them with statistically
// derived values.
//
// Token format
// ─────────────────────────────────────────────────────────────────────────────
//   Unigram:  single lowercase word            e.g. 'suspended'
//   Bigram:   two adjacent words joined by _   e.g. 'account_suspended'
//   Trigram:  three adjacent words joined by _ e.g. 'enter_your_password'
//
// Apostrophes (', ´, ', `) are stripped before tokenization so that
// "don't" and "don´t" both produce the token "dont", and the bigram
// "dont_delay" matches both spelling variants.

// ─────────────────────────────────────────────────────────────────────────────
// Urgency Tactics (strong category — fires independently)
// ─────────────────────────────────────────────────────────────────────────────

var BAYES_URGENCY_TACTICS_WEIGHTS = {
  // Diagnostic bigrams / trigrams — each can reach the strong threshold alone
  'account_suspended':         3.5,
  'verify_immediately':        3.5,
  'within_24_hours':           3.5,
  'respond_immediately':       3.0,
  'urgent_notice':             3.0,
  'immediate_action_required': 4.0,
  'will_be_suspended':         3.0,
  'be_suspended':              2.0,
  'account_terminated':        3.5,
  'access_revoked':            3.0,
  'account_disabled':          3.0,
  'account_deactivated':       3.0,

  // Supporting unigrams — accumulate to reach threshold
  'suspended':      1.5,
  'immediately':    1.0,
  'reactivate':     1.5,
  'deactivated':    2.0,
  'reactivation':   2.0,

  // Legitimate-email negative signals
  'unsubscribe':  -1.5,
  'newsletter':   -1.2,
  'receipt':      -0.8,
  'sincerely':    -0.5,
  'regards':      -0.3,
  // "within 24 hours prior to" is scheduling language in booking/appointment
  // confirmations (e.g. "access instructions sent within 24 hours prior to your
  // stay"), not urgency language.  The negative trigram cancels the positive
  // within_24_hours weight so the indicator only fires when a plain deadline
  // framing ("verify within 24 hours") appears without a preceding qualifier.
  '24_hours_prior': -2.5,
};

// ─────────────────────────────────────────────────────────────────────────────
// Weak Urgency Signals (weak category — fires only when total weak score
// across all weak categories meets CONFIG.URGENCY_NB_WEAK_THRESHOLD)
// ─────────────────────────────────────────────────────────────────────────────

var BAYES_WEAK_URGENCY_WEIGHTS = {
  'act_now':           1.5,
  'expires_today':     1.5,
  'action_required':   1.5,
  'limited_time_offer':1.5,  // trigram
  'limited_time':      1.0,  // bigram fallback
  'act_fast':          1.5,
  'dont_delay':        1.5,
  'last_chance':       1.5,
};

// ─────────────────────────────────────────────────────────────────────────────
// Prize / Lottery Scam (strong category — fires independently)
// ─────────────────────────────────────────────────────────────────────────────

var BAYES_PRIZE_SCAM_WEIGHTS = {
  // Diagnostic trigrams
  'you_have_won':       3.5,
  'claim_your_prize':   4.0,
  'selected_as_winner': 4.0,
  'youve_been_selected':3.5,  // matches both "you've" and "you´ve"

  // Diagnostic bigrams
  'youve_won':          3.5,
  'lottery_winner':     3.5,
  'sweepstakes_winner': 3.5,
  'prize_draw':         2.5,
  'grand_prize':        2.5,
  // Kept below the strong threshold so "prize winner" alone (e.g. in a news
  // headline about a Nobel Prize winner) cannot fire — a second signal is required.
  'prize_winner':       2.5,
  'inheritance_fund':   4.0,
  'unclaimed_prize':    3.5,
  'unclaimed_reward':   3.5,
  'unclaimed_funds':    3.5,
  'million_prize':      2.5,
  'million_jackpot':    2.5,
  'prize_money':        2.0,
  // "have won" without "you" is too ambiguous ("would have won", "could have won")
  'have_won':           1.0,

  // Supporting unigrams — accumulate to reach threshold
  'prize':          2.0,
  'jackpot':        2.5,
  'lottery':        2.5,
  'sweepstakes':    2.5,
  'winner':         1.5,
  'inheritance':    2.0,
  'beneficiary':    2.0,
  'winnings':       2.5,
  'congratulations':1.0,
  'selected':       1.0,
  'reward':         1.0,

  // Legitimate-email negative signals
  'paid_survey':    -3.0,  // survey-invitation language — not prize/lottery scam

  // Award / journalism contexts — "Nobel Peace Prize winner" or "Nobel Prize winner"
  // in news digests triggers prize_winner (2.5) + prize (2.0) + winner (1.5) = 6.0;
  // these suppressors bring the score below the strong threshold.
  'peace_prize':    -4.0,  // Nobel Peace Prize — award context, never scam language
  'nobel_prize':    -4.0,  // Nobel Prize — award context, never scam language
  'pulitzer_prize': -4.0,  // Pulitzer Prize — journalism award, never scam language
  // Sports / news-digest context — "NBA draft lottery" triggers lottery (2.5) +
  // winner (1.5) = 4.0 when a separate sports item mentions a pick or game winner.
  'draft_lottery':  -3.0,  // sports draft context — never prize/lottery scam language

  // Legitimate-sweepstakes regulatory disclosures (FTC-required) — scammers
  // omit these because they undermine the "you've already won" deception
  'no_purchase_necessary': -4.0,  // legally required for all US sweepstakes
  'purchase_necessary_to': -3.5,  // covers "no purchase necessary to enter or win"
  'void_where_prohibited': -3.0,  // standard legal disclaimer in legitimate contests
  'odds_of_winning':       -3.0,  // legally required odds disclosure
  'chance_to_win':         -2.0,  // invitation framing vs scam's "you have won" framing
  'enter_daily':           -2.0,  // invitation to enter, not to claim an already-won prize
  'official_rules':        -2.0,  // legitimate sweepstakes cite their official rules

  // Poll / survey invitation suppressors — "you've been selected" to participate
  // in a poll is invitation framing, not prize-scam language.  Prize scammers
  // never ask recipients to "please participate" in anything.
  'please_participate': -2.5,
  'national_poll':      -2.0,
};

// ─────────────────────────────────────────────────────────────────────────────
// Fear / Security Alert (weak category — fires only with co-occurrence)
// ─────────────────────────────────────────────────────────────────────────────

var BAYES_FEAR_ALERT_WEIGHTS = {
  // Diagnostic bigrams
  'unauthorized_access': 1.5,
  'suspicious_activity': 1.5,
  'account_compromised': 1.5,
  'security_alert':      1.5,
  'unusual_signin':      1.5,
  'unusual_login':       1.5,
  'unusual_activity':    1.5,
  'account_hacked':      1.5,
  'data_breach':         1.5,
  'intrusion_detected':  1.5,

  // Supporting unigrams (smaller weight — prevent single-word false positives)
  'activity_detected': 0.5,
  'access_detected':   0.5,

  // Legal / journalistic context suppressors — "data breach lawsuit" refers to
  // class-action litigation reporting, not a threat against the recipient.
  'breach_lawsuit':  -2.0,
  'breach_lawsuits': -2.0,
  'class_action':    -1.5,

  // Newsletter / article-roundup suppressors — security journalism covers
  // breaches and unauthorized-access incidents as reported events, not as
  // threats directed at the recipient.  These tokens are exclusive to
  // newsletter-style emails and never appear in phishing.
  'minute_read':  -1.5,  // "(2 MINUTE READ)", "(8 MINUTE READ)", etc.
  'unsubscribe':  -1.5,  // email-list footer present in all legitimate newsletters
};

// ─────────────────────────────────────────────────────────────────────────────
// Fake Order / Transaction Bait (strong category — fires independently)
// ─────────────────────────────────────────────────────────────────────────────
//
// Targets emails that fake an order confirmation in the subject to trick the
// recipient into clicking a link.  Scored against subject + body combined so
// that the subject phrase accumulates with corroborating body signals.
//
// Weight calibration: no single token exceeds 1.5, so subject-line tokens alone
// cannot reach the 3.0 strong threshold — body language is required.  Suppressors
// for real order confirmations (shipping, tracking, delivery) prevent false
// positives on legitimate transactional email.

var BAYES_FAKE_ORDER_WEIGHTS = {
  // Pharmacy-specific subject phrases
  'your_pharmacy_order':   1.5,  // trigram from "your Pharmacy order" in subject
  'pharmacy_order':        0.8,  // bigram backup

  // Generic fake-order subject phrases (accumulate with body signals)
  'for_your_order':        0.5,
  'thanks_for_your':       0.3,

  // Commercial pharmacy body language
  'online_pharmacy':       1.0,
  'pharmacy_store':        1.0,
  'huge_discounts':        1.0,
  'discounts_everyday':    1.0,
  'lowest':                0.5,  // "lowest $X.XX" price-list pattern

  // Suppressors for legitimate pharmacy / e-commerce order confirmations
  'track_your_order':     -2.0,
  'has_been_shipped':     -2.0,
  'your_order_has':       -1.5,
  'expected_delivery':    -2.0,
  'order_shipped':        -1.5,
  'shipping_confirmation':-1.5,
};

// ─────────────────────────────────────────────────────────────────────────────
// Credential Harvesting — one weight table per credential category
// ─────────────────────────────────────────────────────────────────────────────
//
// Each category also carries negation bigrams/trigrams with large negative
// weights ("will_never", "never_ask", "not_ask", "will_not").  These fire
// when a phishing-adjacent word appears in a protective statement ("We will
// never ask for your password"), suppressing the indicator without a
// separate negation guard pass.
//
// CREDENTIAL_CHECKS regex patterns are preserved in Config.js and used as a
// secondary pass after NB fires: the first matching regex provides the
// "Matched: '...'" example text in the indicator description.

var BAYES_CREDENTIAL_WEIGHTS = {

  password: {
    // Verb-anchored trigrams
    'enter_your_password':   4.0,
    'provide_your_password': 4.0,
    'confirm_your_password': 3.5,
    'verify_your_password':  3.5,
    'type_your_password':    3.5,
    'input_your_password':   3.5,
    'share_your_password':   4.0,
    'send_your_password':    4.0,
    'submit_your_password':  4.0,
    'supply_your_password':  4.0,
    // Novel phrasing
    'login_credentials':    2.5,  // lowered from 3.0 — bare bigram must not fire alone
    'account_credentials':  2.5,
    'your_credentials':     2.0,
    // Re-entry flows are security confirmations, not credential harvesting
    're_enter_your':       -5.0,
    // Negation suppressors
    'will_never':          -3.0,
    'never_ask':           -3.0,
    'will_not_ask':        -3.0,  // trigram
    'wont_ask':            -3.0,  // contracted form of "will not ask" after apostrophe stripping
    'not_ask_you':         -2.5,  // trigram
    'do_not_ask':          -2.5,
    'not_ask':             -2.0,
    'will_not':            -1.5,
  },

  // SSN scoring uses dedup=true in CheckCredentials.js so each unique token counts
  // at most once, regardless of how many times the phrase appears in the email.
  ssn: {
    // Verb-anchored trigrams using SSN abbreviation
    'enter_your_ssn':         4.0,
    'provide_your_ssn':       4.0,
    'share_your_ssn':         4.0,
    'verify_your_ssn':        3.5,
    'confirm_your_ssn':       3.5,
    'submit_your_ssn':        3.5,
    // Verb-anchored trigrams using full form — "your Social Security number"
    'enter_your_social':      4.0,
    'provide_your_social':    4.0,
    'share_your_social':      4.0,
    'verify_your_social':     3.5,
    'enter_your_national':    3.5,
    'provide_your_national':  3.5,
    // Possessive bigram — fires when "your" immediately precedes "Social Security"
    // e.g. "your Social Security number is required", "we need your Social Security number"
    'your_social_security':   3.5,
    // Supporting bigrams/trigrams — bare term mentions (news, legal, protective notices)
    // must not fire alone; they need a verb-anchored token to cross the threshold.
    'social_security_number': 1.5,
    'national_id_number':     1.5,
    'social_security':        1.0,
    'national_id':            1.0,
    'your_ssn':               2.0,
    // Negation suppressors
    'will_never':            -3.0,
    'never_ask':             -3.0,
    'will_not_ask':          -3.0,
    'wont_ask':              -3.0,  // contracted form after apostrophe stripping
    'not_ask_you':           -2.5,
    'do_not_ask':            -2.5,
    'not_ask':               -2.0,
    'will_not':              -1.5,
  },

  creditCard: {
    // Diagnostic trigrams
    'credit_card_number':  4.0,
    'debit_card_number':   4.0,
    'payment_card_number': 4.0,
    // Diagnostic bigrams
    'card_details':        3.5,
    'card_information':    2.0,  // reduced: bare mention in legal/news context must not fire alone
    'card_verification':   3.5,
    'credit_card':         2.0,
    'debit_card':          2.0,
    'payment_card':        2.0,
    // Unigrams
    'cvv':                 4.0,
    // Negation suppressors
    'will_never':         -3.0,
    'never_ask':          -3.0,
    'wont_ask':           -3.0,  // contracted form after apostrophe stripping
    'do_not_ask':         -2.5,
    'not_ask':            -2.0,
    'will_not':           -1.5,
    // Receipt / billing-notification suppressors — "credit card" appears naturally
    // in receipts (e.g. "charged to your credit card", "credit card statement")
    // but never as the sole signal in a real phishing credential request.
    'card_statement':     -2.0,  // "credit card statement" — billing-notification phrase
    'will_be_charged':    -1.5,  // future-charge notification, not a credential request
    'receipt':            -1.0,  // email identifies itself as a receipt
  },

  otp: {
    // Diagnostic trigrams
    'one_time_code':      4.0,
    'one_time_password':  4.0,
    'one_time_passcode':  4.0,
    'enter_your_otp':     4.0,
    'provide_your_otp':   4.0,
    'share_your_otp':     4.0,
    // Diagnostic bigrams
    'verification_code':  3.0,
    'authentication_code':3.5,
    'one_time':           1.5,
    // Unigrams
    'otp':                4.0,
    '2fa_code':           4.0,
    // Negation suppressors
    'will_never':        -3.0,
    'never_ask':         -3.0,
    'wont_ask':          -3.0,  // contracted form after apostrophe stripping
    'do_not_ask':        -2.5,
    'not_ask':           -2.0,
  },

  pin: {
    // Diagnostic trigrams
    'enter_your_pin':    4.0,
    'provide_your_pin':  4.0,
    'type_your_pin':     4.0,
    'share_your_pin':    4.0,
    'send_your_pin':     4.0,
    // Diagnostic bigrams
    'atm_pin':           4.0,
    'your_pin':          3.5,
    'digit_pin':         3.5,
    // Negation suppressors
    'will_never':       -3.0,
    'never_ask':        -3.0,
    'wont_ask':         -3.0,  // contracted form after apostrophe stripping
    'do_not_ask':       -2.5,
    'not_ask':          -2.0,
    'will_not':         -1.5,
  },

  bankAccount: {
    // Diagnostic trigrams
    'bank_account_number':   4.0,
    'provide_your_bank':     3.0,
    'supply_your_routing':   3.5,
    'account_and_routing':   4.0,
    'wire_transfer_details': 4.0,
    // Diagnostic bigrams
    'routing_number':        4.0,
    'wire_transfer':         3.0,
    // Bare-term bigrams — neither the possessive nor the bare term alone can
    // reach the threshold; a verb-anchored token is required (e.g. `provide_your_bank`).
    // Keeping `your_bank_account` at 1.5 prevents Q&A / editorial mentions such as
    // "your bank account has a large balance" from accumulating to threshold.
    'your_bank_account':     1.5,
    'bank_account':          1.0,
    // Negation suppressors
    'will_never':           -3.0,
    'never_ask':            -3.0,
    'wont_ask':             -3.0,  // contracted form after apostrophe stripping
    'do_not_ask':           -2.5,
    'not_ask':              -2.0,
    'will_not':             -1.5,
  },
};
