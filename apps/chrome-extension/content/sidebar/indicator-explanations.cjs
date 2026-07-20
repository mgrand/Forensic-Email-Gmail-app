'use strict';

// "What this means" explanation texts for every indicator category the
// analysis engine can emit, plus the description-splitting heuristic used
// by the sidebar's compact mode. Kept in a standalone CJS module (like
// sidebar-position.cjs) so Jest can require() it without pulling in the
// ES-module sidebar.js.
//
// Explanations are keyed by category alone — category names are unique
// across all modules. The ' (trusted)' suffix that _trustAwareIndicator
// appends is stripped by getIndicatorExplanation() before lookup.
//
// Writing style: 1-3 plain-English sentences telling a non-technical
// reader what the detected pattern is and why it matters. These texts are
// generic per category; the per-email specifics stay in each indicator's
// description field.

const INDICATOR_EXPLANATIONS = {

  // ── Authentication ────────────────────────────────────────────────────────

  'No Authentication Headers':
    'Legitimate mail services stamp every message with the results of ' +
    'identity checks (SPF, DKIM, and DMARC) that verify it really came ' +
    'from the address shown. This message has none of those stamps. That ' +
    'can happen with mail from small or misconfigured servers, but it ' +
    'also means a forged sender address would go undetected. Treat the ' +
    'sender\'s identity as unverified.',

  'SPF Failure':
    'SPF (Sender Policy Framework) is a public list, published by each ' +
    'domain owner, of the servers allowed to send mail for that domain. ' +
    'A failure means this message came from a server the domain owner ' +
    'never authorized — a strong sign the sender address is forged.',

  'SPF Warning':
    'SPF (Sender Policy Framework) lets a domain owner publish which ' +
    'servers may send mail in the domain\'s name. This domain\'s policy ' +
    'is incomplete or missing, so a forged sender address cannot be ' +
    'ruled out.',

  'DKIM Failure':
    'DKIM (DomainKeys Identified Mail) is a digital signature the sending ' +
    'domain applies so receivers can verify the message was not altered ' +
    'in transit. An invalid signature means the message was changed after ' +
    'it was sent, or was never signed by the real domain.',

  'DKIM Missing':
    'DKIM (DomainKeys Identified Mail) works like a tamper-evident seal: ' +
    'the sender\'s mail service signs each outgoing message, proving it ' +
    'came from that domain and arrived unchanged. This message has no ' +
    'seal. Some smaller senders still don\'t sign their mail, but without ' +
    'a signature a forged or altered message would look no different from ' +
    'a real one.',

  'DKIM Unaligned Signing Domain':
    'The message carries a valid digital signature, but it was applied by ' +
    'a different domain than the one shown in the From address. A third ' +
    'party vouched for this email — not the sender it claims to come from.',

  'DMARC Failure':
    'DMARC is a policy each domain owner can publish telling receivers ' +
    'what to do with mail that fails identity checks. This message ' +
    'violates the claimed sender\'s own published policy.',

  'DMARC Not Configured':
    'DMARC is like a lock a domain owner puts on their own name: it tells ' +
    'receiving mail services to throw away messages that pretend to come ' +
    'from the domain but fail identity checks. This domain has no lock — ' +
    'common among smaller organizations, but it means anyone can send ' +
    'mail in its name with a better chance of reaching an inbox.',

  'Complete Authentication Failure':
    'Every standard identity check failed at once: the sending server ' +
    'isn\'t authorized for this domain (SPF), the message\'s ' +
    'tamper-evident seal is invalid (DKIM), and the domain\'s own rules ' +
    'say mail like this should be rejected (DMARC). Legitimate mail ' +
    'almost never fails all three. Do not trust the sender, the links, ' +
    'or the attachments in this message.',

  'Multiple From Addresses':
    'A legitimate email has exactly one address in its From header. More ' +
    'than one is a sign of header manipulation — a trick sometimes used ' +
    'to show you one sender while a different one passes the automated ' +
    'checks.',

  'Duplicate Singleton Headers':
    'Certain headers, such as From and Subject, are allowed to appear ' +
    'only once per message. Duplicates suggest tampering, often intended ' +
    'to show one value to security software and a different one to you.',

  // ── Email Routing ─────────────────────────────────────────────────────────

  'Display Name Spoofing':
    'The sender\'s display name suggests a well-known company, but the ' +
    'message was actually sent from a free email account. Anyone can set ' +
    'any display name, so scammers use familiar brand names to earn ' +
    'unwarranted trust.',

  'Address Local-Part Spoofing':
    'The part of the sender\'s address before the @ contains a well-known ' +
    'brand name, but the domain after the @ is a free email provider. ' +
    'The real company would send from its own domain.',

  'Disposable Email Sender':
    'The sender used a disposable (temporary) email service. These ' +
    'addresses vanish after use, making them attractive for untraceable ' +
    'phishing and scam mail; legitimate organizations do not use them.',

  'Reply-To Mismatch':
    'The Reply-To header silently redirects your replies to a different ' +
    'organization than the one that appears to have sent the message. ' +
    'Scammers use this to receive responses at an address they control ' +
    'while displaying a trustworthy sender.',

  'Return-Path Mismatch':
    'The bounce address (Return-Path) belongs to a different organization ' +
    'than the From address. This is routine for newsletters sent through ' +
    'mailing services, but it also appears when a sender address is ' +
    'forged.',

  'Sender Header Mismatch':
    'The Sender header — which records who actually submitted the message ' +
    '— names a different organization than the From address. Common for ' +
    'mail sent "on behalf of" someone, but worth noting when unexpected.',

  'BCC Recipient':
    'Your address appears in the message\'s Bcc (blind carbon copy) field ' +
    'rather than To or Cc. This is a normal way to hide a recipient list ' +
    'and is only mildly noteworthy on its own.',

  'Recipient Address Mismatch':
    'The mailbox this message was actually delivered to is not any of the ' +
    'addresses listed in To or Cc. Mass phishing campaigns often put a ' +
    'decoy address in To and blind-deliver the real copies, though mail ' +
    'forwarding can also cause this.',

  'Forwarded via Free Email Provider':
    'Before reaching you, this message passed through a personal ' +
    'free-email account. Phishing campaigns sometimes chain mail through ' +
    'such accounts to obscure where it really came from.',

  'Display Name Formatted as Email Address':
    'The sender\'s display name is itself written to look like an email ' +
    'address — one different from the real sending address. Mail apps ' +
    'that show only the display name would present a false identity.',

  'Undisclosed Recipients':
    'Your address does not appear in the To field; the message was sent ' +
    'to a hidden list. Legitimate bulk mail sometimes does this, but ' +
    'phishing campaigns routinely hide their target lists the same way.',

  'Mass Marketing':
    'This message was sent through a commercial bulk-mailing platform on ' +
    'behalf of the sender. That is common for newsletters and promotions ' +
    '— it mainly means this is mass mail rather than a personal message.',

  'Mass Multi-Domain Recipient List':
    'The visible recipient list spans many unrelated organizations. ' +
    'Legitimate mail rarely addresses strangers at many different ' +
    'companies at once; blasts to harvested contact lists look exactly ' +
    'like this.',

  'Opaque Marketing Platform Sender':
    'The From address uses a bulk-mailing platform\'s own domain instead ' +
    'of the sending organization\'s domain. That hides which organization ' +
    'actually sent the message.',

  'Machine-Generated Sender Address':
    'The sender\'s address contains a long random-looking code, ' +
    'indicating it was generated by a mailing platform rather than chosen ' +
    'by a person. Replies to it may go nowhere identifiable.',

  'Signature Name Mismatch':
    'The name signed at the bottom of the message does not match the name ' +
    'in the sender\'s address. That can be innocent (shared mailboxes), ' +
    'but it is also common in impersonation attempts.',

  'Control Characters in Header':
    'Email headers must be plain printable text; invisible control ' +
    'characters are prohibited. Their presence indicates deliberate ' +
    'malformation designed to make security software read the message ' +
    'differently than your mail program displays it.',

  'Header Injection Attack':
    'A header of this message contains HTML or script code. Headers ' +
    'should be plain text — embedded code is an attack aimed at mail ' +
    'programs that render header values, and marks the message as ' +
    'hostile.',

  'Message-ID Domain Mismatch':
    'Every email carries a hidden serial number (the Message-ID) normally ' +
    'created by the sender\'s own mail system. This one was created by a ' +
    'different domain than the From address, which often means bulk ' +
    'phishing tooling sent the message.',

  'Message-ID Host in Body Email':
    'The internal serial number of this message shares its name with a ' +
    'contact address in the body text, yet neither matches the sender\'s ' +
    'domain. Legitimate mail systems do not reuse names this way; ' +
    'phishing kits sometimes do.',

  // ── Typosquatting ─────────────────────────────────────────────────────────

  'Lookalike Domain':
    'The sender\'s domain is nearly identical to a well-known domain — ' +
    'differing by a small misspelling, character swap, or extra words. ' +
    'Scammers register such lookalike domains hoping you will not notice ' +
    'the difference.',

  'Domain Embedding Trick':
    'The sender\'s domain contains a well-known site\'s full name inside ' +
    'a longer address (like paypal.com-security.example). Only the last ' +
    'part determines who owns the domain; the familiar name at the front ' +
    'is bait.',

  'Unicode Homoglyph Domain':
    'The sender\'s domain uses international characters that look ' +
    'identical to ordinary letters (for example, a Cyrillic "а" in place ' +
    'of a Latin "a"). It displays like the real domain but is a ' +
    'completely different one.',

  // ── Link Analysis ─────────────────────────────────────────────────────────

  'IP Address Links':
    'Every legitimate website has a name, like amazon.com. A link that ' +
    'goes straight to the underlying numbers — for example ' +
    'http://203.0.113.5 — skips the naming system entirely. Attackers do ' +
    'this to avoid registering a traceable website name and to slip past ' +
    'blocklists. Treat these links as dangerous and do not click them.',

  'URL Shorteners':
    'Shortened links (bit.ly and similar) hide their true destination ' +
    'until clicked. That is convenient for legitimate senders but is also ' +
    'a standard way to disguise a malicious address.',

  'Homograph / Punycode Domains':
    'Some letters from other alphabets look exactly like ordinary ones. ' +
    'The Cyrillic \'а\' in \'аpple.com\' is a different letter from the ' +
    'Latin \'a\' — and a completely different website. These links use ' +
    'such characters, a classic trick for imitating well-known ' +
    'addresses. Don\'t trust your eyes here: the link may not go where ' +
    'it appears to go.',

  'Excessive Subdomains':
    'One or more links bury the real destination under a long chain of ' +
    'dot-separated prefixes (like paypal.com.secure.login.example.net). ' +
    'Only the end of the chain determines the actual site; the ' +
    'familiar-looking front is decoration.',

  'Redirect Tracking URLs':
    'Instead of leading directly to a page, these links first pass ' +
    'through a service that records that you clicked and then sends your ' +
    'browser on. Email marketers do this routinely to count clicks, so ' +
    'by itself it is only a mild warning sign — but the detour also ' +
    'hides the true destination from a casual glance. Check the ' +
    'destination shown in the link details before trusting it.',

  'Opaque Redirect Tracking URL':
    'One or more links route through a bulk-email click-tracking domain ' +
    'that gives no visible hint of the final destination. You cannot tell ' +
    'where the link goes without clicking it.',

  'Unencrypted HTTP Links':
    'One or more links use plain http:// instead of encrypted https://. ' +
    'Anything you enter on such a page travels unencrypted, and modern ' +
    'legitimate sites virtually always use HTTPS.',

  'Invisible Unicode in URL':
    'One or more links contain invisible characters (zero-width spaces or ' +
    'soft hyphens) inside the address. These serve no legitimate purpose ' +
    'in a URL — they exist to sneak a malicious address past security ' +
    'filters.',

  'Percent-Encoded Hostname':
    'One or more links disguise their domain name using percent-codes ' +
    '(like %70 for the letter p). Legitimate links have no reason to ' +
    'encode the domain itself; it is a filter-evasion trick.',

  'Deceptive Mailto Link':
    'One or more email-composing (mailto:) links are crafted so the first ' +
    'half of the address looks like a website\'s domain name. The goal is ' +
    'to make an attacker\'s mailbox look like a legitimate destination.',

  // ── Content Analysis ──────────────────────────────────────────────────────

  'Urgency Tactics':
    'The wording pressures you to act immediately — deadlines, "act now", ' +
    'threats of missed opportunity. Manufactured time pressure is the ' +
    'most common social-engineering technique, because rushed people skip ' +
    'verification.',

  'Prize / Lottery Scam':
    'The wording follows the pattern of prize and lottery scams — you ' +
    'have won something and must act to claim it. The eventual goal is an ' +
    'advance "fee" or your personal information.',

  'Fake Order Bait':
    'The message resembles an order or transaction confirmation for ' +
    'something you did not buy. The goal is to alarm you into clicking ' +
    '"dispute" links or calling a fake support number.',

  'Weak Urgency Signals':
    'The message contains several mild pressure phrases that individually ' +
    'are harmless but together resemble high-pressure sales or ' +
    'social-engineering language.',

  'Fear / Security Alert':
    'The wording is designed to frighten you about an account problem or ' +
    'a security failure. Fear, like urgency, pushes people to click first ' +
    'and think later; real providers rarely write this way.',

  'Threats & Intimidation':
    'The message threatens you directly — account termination, legal ' +
    'action, exposure, or harm — to force quick compliance. Legitimate ' +
    'organizations do not conduct business through threats.',

  'Obfuscated Phone Number':
    'A phone number is written with lookalike letters or symbols in place ' +
    'of digits (like 1-8OO-...) so automated scanners will not recognize ' +
    'it as a phone number. Only someone hiding a number from security ' +
    'tools does this.',

  'Vishing Phone Number':
    'A phone number appears next to fraud-alert language. This is the ' +
    'setup for voice phishing ("vishing"): the alarming text motivates a ' +
    'call, and the number connects to the attacker\'s call center, not ' +
    'the real company.',

  'Phone Number in Subject Line':
    'The subject line itself contains a phone number. Legitimate ' +
    'businesses put contact numbers in the message body or signature — a ' +
    'subject-line number is a vishing tactic designed to prompt an ' +
    'immediate call.',

  'Phone Number in Transaction Details':
    'A phone number is embedded in what looks like transaction data ' +
    '(merchant name, payment fields). Scammers inject fake "support" ' +
    'numbers into invoices from real payment services, so the email ' +
    'itself can be genuine while the number is the trap.',

  'Fake Customer Support Hotline':
    'A phone number is presented as a customer-support hotline. Attackers ' +
    'plant fake support numbers so victims call them directly and hand ' +
    'over account details to the "agent".',

  'Pharmaceutical Spam':
    'Drug names in the body are spelled with deliberate distortions ' +
    '(extra or swapped characters) to slip past spam filters. This ' +
    'pattern is characteristic of illegal-pharmacy spam.',

  'Word Salad / Bayesian Poisoning':
    'The message contains a large block of essentially random text. ' +
    'Spammers pad messages with word salad to dilute the suspicious ' +
    'content and confuse statistical spam filters — sometimes hiding it ' +
    'invisibly.',

  // ── Credential Harvesting ─────────────────────────────────────────────────

  'Password':
    'The message asks you to supply a password. Legitimate services never ' +
    'ask for your password by email — any such request should be treated ' +
    'as a phishing attempt.',

  'SSN':
    'The message asks for a Social Security number. Email is not a secure ' +
    'channel and legitimate institutions do not request SSNs this way; ' +
    'this is the raw material of identity theft.',

  'Credit / Debit Card':
    'The message asks for credit or debit card details. No legitimate ' +
    'merchant or bank collects card numbers by email reply or through ' +
    'emailed forms.',

  'OTP / Verification Code':
    'The message asks you to share a one-time passcode or verification ' +
    'code. These codes exist precisely so that only you can use them — ' +
    'anyone asking you to reveal one is defeating your account\'s ' +
    'protection, usually to break into it.',

  'PIN':
    'The message asks for a PIN. Banks and card issuers never request ' +
    'PINs by email; a PIN plus a card number is everything a thief needs.',

  'Bank Account':
    'The message asks for bank account details. Requests for account or ' +
    'routing numbers by email are a classic setup for fraudulent ' +
    'withdrawals.',

  // ── Attachments ───────────────────────────────────────────────────────────

  'High-Risk File Type':
    'An attachment has a file extension that Windows or macOS will run as ' +
    'a program (like .exe, .js, or .scr). Opening it runs the sender\'s ' +
    'code on your computer; legitimate correspondents essentially never ' +
    'email such files.',

  'Double Extension Trick':
    'An attachment uses two extensions (like invoice.pdf.exe) so the ' +
    'visible name suggests a harmless document while the real, final ' +
    'extension makes it an executable program.',

  'Macro-Enabled Document':
    'An attachment is an Office document with macros — embedded programs ' +
    'that run when you enable content. Macro documents are among the most ' +
    'common malware delivery vehicles in email.',

  'Archive File':
    'An attachment is a compressed archive (like .zip), whose contents ' +
    'cannot be inspected without opening it. Archives are how attackers ' +
    'smuggle executable files past scanners — treat unexpected ones with ' +
    'caution.',

  // ── HTML Manipulation ─────────────────────────────────────────────────────

  'Hidden Text':
    'The message contains text deliberately made invisible (white-on-' +
    'white, zero size, or hidden elements). Invisible text exists to be ' +
    'read by spam filters, not by you — usually to disguise the ' +
    'message\'s real content.',

  'Possible Hidden Text':
    'The message contains short pieces of invisible text. This can be a ' +
    'filter-evasion trick, but short hidden snippets are also used ' +
    'legitimately for screen-reader labels and email preview text, so ' +
    'this is only a weak signal by itself.',

  'Tracking Pixels':
    'The message contains invisible 1×1 images that load from the ' +
    'sender\'s server when you open the email, reporting back that your ' +
    'address is active and when you read the message.',

  'Unicode Text Obfuscation':
    'The visible text is written with lookalike Unicode characters (small ' +
    'capitals, Cyrillic letters) in place of normal letters. It reads ' +
    'normally to you but appears as gibberish to security filters — ' +
    'which is the point of the trick.',

  'Image-Heavy Email':
    'The message is almost entirely images with very little readable ' +
    'text. Phishing emails often render their text as pictures so ' +
    'content-based filters cannot read what you see.',

  // ── Any module ────────────────────────────────────────────────────────────

  'Module Error':
    'One of the analysis modules crashed while examining this email, so ' +
    'its checks did not run. The risk rating may be incomplete; the error ' +
    'itself says nothing about whether the email is dangerous.',
};

// Returns the "What this means" text for an indicator category, or null
// when no explanation exists. Strips the ' (trusted)' suffix that
// _trustAwareIndicator appends to trusted-variant categories.
function getIndicatorExplanation(category) {
  if (!category) return null;
  const base = String(category).replace(/ \(trusted\)$/, '');
  return Object.prototype.hasOwnProperty.call(INDICATOR_EXPLANATIONS, base)
    ? INDICATOR_EXPLANATIONS[base]
    : null;
}

// Splits an indicator description into the short finding clause shown in
// compact mode and the remainder shown inside the explanation popover.
//
// The break point is the earliest of:
//   - a newline (multi-line descriptions put details on later lines),
//   - ' — ' (em-dash — descriptions use it to append explanation to a
//     finding clause); the remainder keeps a leading '— ' so it reads as
//     a continuation of the truncated finding line,
//   - a sentence boundary: a period followed by whitespace and a capital
//     letter, digit, or quote. Periods inside domains and addresses are
//     not followed by whitespace, so they do not match; periods after a
//     single-letter word (initials like "J. Smith", the "g" in "e.g.")
//     are excluded by the lookbehind.
//
// Returns { finding, remainder }; remainder is '' when the description
// has no break point (the whole description is shown in compact mode).
function splitIndicatorFinding(description) {
  const desc = String(description || '').trim();

  const newlineIdx  = desc.indexOf('\n');
  const emDashMatch = desc.match(/ — /);
  const sentenceMatch = desc.match(/(?<!\b[A-Za-z])\.\s+(?=["'“0-9A-Z])/);

  const candidates = [];
  if (newlineIdx !== -1) {
    candidates.push({
      idx: newlineIdx,
      finding:   desc.slice(0, newlineIdx).trim(),
      remainder: desc.slice(newlineIdx + 1).trim(),
    });
  }
  if (emDashMatch) {
    candidates.push({
      idx: emDashMatch.index,
      finding:   desc.slice(0, emDashMatch.index).trim(),
      remainder: '— ' + desc.slice(emDashMatch.index + emDashMatch[0].length).trim(),
    });
  }
  if (sentenceMatch) {
    candidates.push({
      idx: sentenceMatch.index,
      finding:   desc.slice(0, sentenceMatch.index + 1).trim(),
      remainder: desc.slice(sentenceMatch.index + sentenceMatch[0].length).trim(),
    });
  }

  if (candidates.length === 0) {
    return { finding: desc, remainder: '' };
  }
  candidates.sort((a, b) => a.idx - b.idx);
  return { finding: candidates[0].finding, remainder: candidates[0].remainder };
}

module.exports = {
  INDICATOR_EXPLANATIONS,
  getIndicatorExplanation,
  splitIndicatorFinding,
};
