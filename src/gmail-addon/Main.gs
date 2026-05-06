// Main.gs — Trigger entry points for the Forensic Email Workspace Add-on.
//
// Trigger functions referenced in appsscript.json:
//   onGmailMessage — contextual trigger (gmail), fires when user opens an email;
//                    runs analysis immediately and returns the result card
//   onHomepage     — common homepage trigger, fires when the add-on panel is
//                    opened outside of an email context
//   onSettings     — universal action, opens the settings card
//
// homepageTrigger is registered under addOns.common (not addOns.gmail) so that
// Gmail uses a single navigation stack for both the homepage card and the
// contextual result card.  With addOns.gmail the two card types use independent
// stacks and Gmail injects Cancel/View stack-switching buttons on the homepage
// card that cannot be removed or styled through the Card API.

/**
 * Gmail contextual trigger — called whenever the user opens an email.
 * Reads the email, runs all enabled detection modules, and returns the
 * result card directly so analysis starts the moment the email is opened.
 *
 * @param {Object} e - Add-on event object; e.gmail.messageId and
 *                     e.gmail.accessToken are required.
 * @returns {CardService.Card}
 */
function onGmailMessage(e) {
  var messageId   = e.gmail.messageId;
  var accessToken = e.gmail.accessToken;

  // The access token is scoped to this specific message — must be set first.
  GmailApp.setCurrentMessageAccessToken(accessToken);
  var msg = GmailApp.getMessageById(messageId);

  var emailData  = _buildEmailData(msg, true);
  var mods       = getModuleSettings();
  var trustState = loadTrustState();
  var result     = analyzeEmailLocally(emailData, msg, mods, trustState);

  recordScanStatistics();
  persistDetailData(result.detailData);

  try {
    PropertiesService.getUserProperties()
      .setProperty(PROP_LAST_RESULT, JSON.stringify(result));
  } catch (err) { /* non-fatal */ }

  return buildResultCard(result).build();
}

/**
 * Gmail-specific homepage trigger — shown when the add-on panel is opened
 * in Gmail outside of an email context (no email selected).
 *
 * @param {Object} e
 * @returns {CardService.Card}
 */
function onHomepage(e) {
  return buildHomepageCard().build();
}

/**
 * Universal action — always accessible from the ⋮ menu of any card.
 * Pushes the settings card onto the navigation stack.
 *
 * @param {Object} e
 * @returns {Object} renderActions navigation response
 */
function onSettings(e) {
  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().pushCard(buildSettingsCard().build())
    )
    .build();
}

/**
 * Gmail action callback — re-analyzes the current email with the full
 * untruncated plain-text body.  Called when the user clicks the
 * "Analyze full email" button on a truncated-analysis card.
 *
 * @param {Object} e - Add-on event object; e.gmail.messageId and
 *                     e.gmail.accessToken are required.
 * @returns {ActionResponse} Updates the current card with the full result.
 */
function onAnalyzeFullEmail(e) {
  var messageId   = e.gmail.messageId;
  var accessToken = e.gmail.accessToken;

  GmailApp.setCurrentMessageAccessToken(accessToken);
  var msg = GmailApp.getMessageById(messageId);

  var emailData  = _buildEmailData(msg, false);
  var mods       = getModuleSettings();
  var trustState = loadTrustState();
  var result     = analyzeEmailLocally(emailData, msg, mods, trustState);

  persistDetailData(result.detailData);

  try {
    PropertiesService.getUserProperties()
      .setProperty(PROP_LAST_RESULT, JSON.stringify(result));
  } catch (err) { /* non-fatal */ }

  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().updateCard(buildResultCard(result).build())
    )
    .build();
}

/**
 * Formats a Date as an ISO 8601 timestamp with timezone offset.
 * Example: "2026-03-07T14:23:45-05:00"
 *
 * @param {Date}   date
 * @param {string} tz - IANA timezone name (e.g. "America/New_York")
 * @returns {string}
 */
function _formatIso8601(date, tz) {
  // Utilities.formatDate with the "Z" pattern produces an offset like "-0500".
  // Insert a colon to conform to ISO 8601: "-05:00".
  var raw = Utilities.formatDate(date, tz, "yyyy-MM-dd'T'HH:mm:ssZ");
  return raw.slice(0, -2) + ':' + raw.slice(-2);
}

/**
 * Returns the IANA timezone string to use for statistics timestamps.
 * Reads the user's stored preference from UserProperties; falls back to
 * Session.getScriptTimeZone() if no preference has been set.
 *
 * @returns {string} IANA timezone identifier (e.g. "America/New_York")
 */
function _getUserTimezone() {
  var stored = PropertiesService.getUserProperties().getProperty(PROP_USER_TIMEZONE);
  return (stored && stored !== '') ? stored : Session.getScriptTimeZone();
}

/**
 * Increments scan statistics stored in UserProperties under the key
 * "statistics".  The value is a JSON object with three fields:
 *   - lastScanTime   {string}  ISO 8601 timestamp of the most recent scan
 *   - todayScanCount {number}  scans performed today (resets at local midnight)
 *   - totalScanCount {number}  all-time scan count for this user
 *
 * "Today" is determined by the user's configured timezone (or the script
 * timezone if none has been set), so the daily counter resets at their
 * chosen local midnight.
 *
 * @returns {{ lastScanTime: string, todayScanCount: number, totalScanCount: number }}
 */
function recordScanStatistics() {
  var tz  = _getUserTimezone();
  var now = new Date();
  var todayStr = Utilities.formatDate(now, tz, 'yyyy-MM-dd');

  var props = PropertiesService.getUserProperties();
  var raw   = props.getProperty(PROP_STATISTICS);
  var stats = raw
    ? JSON.parse(raw)
    : { lastScanTime: null, todayScanCount: 0, totalScanCount: 0 };

  // lastScanTime is stored in the user's timezone, so the first 10 characters
  // are the scan date in that timezone — compare directly to todayStr.
  var lastScanDate = stats.lastScanTime ? stats.lastScanTime.slice(0, 10) : null;
  var isToday      = lastScanDate === todayStr;

  stats.todayScanCount = isToday ? stats.todayScanCount + 1 : 1;
  stats.totalScanCount = stats.totalScanCount + 1;
  stats.lastScanTime   = _formatIso8601(now, tz);

  props.setProperty(PROP_STATISTICS, JSON.stringify(stats));
  return stats;
}

/**
 * Extracts plain text from an HTML body with all <img> tags removed.
 * Alt attribute values on images are therefore excluded from the result,
 * preventing image alt text from triggering urgency-language indicators.
 * All other HTML tags are stripped and whitespace is collapsed.
 *
 * @param {string} html
 * @returns {string}
 */
/**
 * Returns the value of the first occurrence of a named header from the raw
 * RFC 2822 message.  GmailMessage.getHeader() does not document which
 * occurrence it returns when a header appears more than once (e.g.
 * Delivered-To).  This helper is deterministic: it always returns the
 * topmost (first) occurrence, with folded continuation lines joined.
 *
 * @param {string} rawContent  Full raw message from msg.getRawContent().
 * @param {string} name        Header name (case-insensitive).
 * @returns {string} Trimmed header value, or '' if not found.
 */
function _countHeaders(rawContent, name) {
  var re = new RegExp('^' + name + ':', 'gmi');
  return (rawContent.match(re) || []).length;
}

function _getFirstHeader(rawContent, name) {
  var re = new RegExp('^' + name + ':[ \\t]*(.*(?:\\r?\\n[ \\t]+.*)*)', 'mi');
  var m = re.exec(rawContent);
  if (!m) return '';
  return m[1].replace(/\r?\n[ \t]+/g, ' ').trim();
}

function _getAllHeaders(rawContent, name) {
  var re = new RegExp('^' + name + ':[ \\t]*(.*(?:\\r?\\n[ \\t]+.*)*)', 'gmi');
  var results = [];
  var m;
  while ((m = re.exec(rawContent)) !== null) {
    results.push(m[1].replace(/\r?\n[ \t]+/g, ' ').trim());
  }
  return results;
}

/**
 * Returns the RFC 2822 header block of a raw message — everything before the
 * first blank line that separates headers from body.  Scanning only this slice
 * prevents body text that happens to start with "From:", "Subject:", etc. from
 * being mistaken for real message headers.
 *
 * @param {string} rawContent  Full raw message from msg.getRawContent().
 * @returns {string} The header-only portion of the message.
 */
function _headerSection(rawContent) {
  var idx = rawContent.search(/\r?\n\r?\n/);
  return idx === -1 ? rawContent : rawContent.substring(0, idx);
}

/**
 * Builds the complete emailData object from a GmailMessage for use by all
 * analysis entry points.  Centralising construction here ensures that every
 * caller provides the same set of fields, preventing partial re-scans.
 *
 * @param {GmailMessage} msg      - The message to read.  The caller must have
 *   already called GmailApp.setCurrentMessageAccessToken() before invoking
 *   this function.
 * @param {boolean}      truncate - When true, body and bodyForUrgency are
 *   capped at CONFIG.BODY_MAX_LENGTH characters (initial scan and settings-
 *   change re-scan).  When false the full untruncated text is returned
 *   (onAnalyzeFullEmail).
 * @returns {Object} emailData ready to pass to analyzeEmailLocally().
 */
function _buildEmailData(msg, truncate) {
  var htmlBody      = msg.getBody() || '';
  var fullBody      = msg.getPlainBody() || '';
  var rawContent    = msg.getRawContent();
  var headerSection = _headerSection(rawContent);
  var wasTruncated  = truncate && fullBody.length > CONFIG.BODY_MAX_LENGTH;

  return {
    subject:        msg.getSubject(),
    from:           msg.getFrom(),
    date:           msg.getDate().toDateString(),
    body:           _normalizeQuoteChars(truncate ? _safeSubstring(fullBody, CONFIG.BODY_MAX_LENGTH) : fullBody),
    bodyForUrgency: truncate
      ? _safeSubstring(_plainBodyWithoutAltText(htmlBody), CONFIG.BODY_MAX_LENGTH)
      : _plainBodyWithoutAltText(htmlBody),
    htmlBody:       htmlBody,
    links:          _extractLinks(htmlBody),
    wasTruncated:   wasTruncated,
    headers: {
      authResults:         msg.getHeader('Authentication-Results') || '',
      arcAuthResults:      msg.getHeader('ARC-Authentication-Results') || '',
      fromValues:          _getAllHeaders(headerSection, 'From'),
      dateValues:          _getAllHeaders(headerSection, 'Date'),
      messageIdValues:     _getAllHeaders(headerSection, 'Message-ID'),
      subjectValues:       _getAllHeaders(headerSection, 'Subject'),
      replyTo:             msg.getHeader('Reply-To') || '',
      deliveredTo:         _getFirstHeader(headerSection, 'Delivered-To'),
      deliveredToCount:    _countHeaders(headerSection, 'Delivered-To'),
      deliveredToAll:      _getAllHeaders(headerSection, 'Delivered-To'),
      to:                  _getFirstHeader(headerSection, 'To'),
      cc:                  _getFirstHeader(headerSection, 'Cc'),
      bcc:                 _getFirstHeader(headerSection, 'Bcc'),
      sender:              msg.getHeader('Sender') || '',
      returnPath:          msg.getHeader('Return-Path') || '',
      xYahooForwarded:     msg.getHeader('X-Yahoo-Forwarded') || '',
      xGoogleOriginalFrom: msg.getHeader('X-Google-Original-From') || '',
      resentFrom:          msg.getHeader('Resent-From') || '',
      resentSender:        msg.getHeader('Resent-Sender') || '',
      // Routing-indicator headers — used by checkAuthentication() to determine
      // whether an email with no Authentication-Results passed through any
      // external mail server.
      receivedCount:     _countHeaders(headerSection, 'Received'),
      receivedAll:       _getAllHeaders(headerSection, 'Received'),
      xReceivedCount:    _countHeaders(headerSection, 'X-Received'),
      dkimSignature:     _getFirstHeader(headerSection, 'DKIM-Signature'),
      xForwardedTo:      _getFirstHeader(headerSection, 'X-Forwarded-To'),
      xOriginalTo:       _getFirstHeader(headerSection, 'X-Original-To'),
      xGoogleSmtpSource: msg.getHeader('X-Google-Smtp-Source') || ''
    }
  };
}

function _plainBodyWithoutAltText(html) {
  if (!html) return '';
  var result = [];
  var i      = 0;
  var len    = html.length;

  while (i < len) {
    var lt = html.indexOf('<', i);
    if (lt === -1) { result.push(html.slice(i)); break; }

    // Collect text before this tag.
    if (lt > i) result.push(html.slice(i, lt));

    // Scan to the real tag-end '>', honouring quoted attribute values so that
    // a '>' inside an attribute (e.g. data-x="a>b") does not end the tag early.
    var j      = lt + 1;
    var inQ    = '';
    var tagEnd = -1;
    while (j < len) {
      var ch = html.charAt(j);
      if (inQ) {
        if (ch === inQ) inQ = '';
      } else {
        if      (ch === '"' || ch === "'") inQ = ch;
        else if (ch === '>')              { tagEnd = j; break; }
      }
      j++;
    }

    if (tagEnd === -1) { result.push(html.slice(lt)); break; } // unclosed tag

    // <img> tags are dropped entirely; all other tags become a single space.
    var tagName = (html.substring(lt + 1, tagEnd).match(/^\/?(\w+)/) || [])[1] || '';
    if (tagName.toLowerCase() !== 'img') result.push(' ');

    i = tagEnd + 1;
  }

  return _normalizeQuoteChars(result.join('').replace(/\s+/g, ' ').trim());
}

// Normalizes apostrophe-like characters and acute accent HTML entities so that
// indicator patterns can use a simple character class ([´']) rather than
// enumerating every Unicode variant.
//
// Apostrophe normalization — the following are all folded to a plain ASCII
// apostrophe (U+0027) because they are typographic or encoding variants of
// the same punctuation mark:
//   &apos; &#39; &#x27;            — HTML/XML entities
//   U+2018 ' U+2019 ' U+02BC ʼ    — common Unicode quotation marks and
//   U+02BB ʻ U+201B ‛              — modifier-letter apostrophes
//
// Acute accent normalization — the HTML entities &acute; &#180; &#xB4; are
// decoded to the actual acute accent character (U+00B4, ´) rather than being
// folded into the apostrophe.  Because ´ can visually resemble an apostrophe
// in many fonts, indicator patterns use [´'] to match either.
function _normalizeQuoteChars(text) {
  if (!text) return text;
  return text
    .replace(/&apos;/gi,  "'")
    .replace(/&#39;/g,    "'")
    .replace(/&#x27;/gi,  "'")
    .replace(/[\u2018\u2019\u02BC\u02BB\u201B]/g, "'")
    .replace(/&acute;/gi, '\u00B4')
    .replace(/&#180;/g,   '\u00B4')
    .replace(/&#xB4;/gi,  '\u00B4');
}

/**
 * Extracts href + anchor text from an HTML email body.
 * Skips javascript: and anchor-only (#) links. mailto: links are included
 * for anchor-text mismatch analysis in checkLinks().
 * Capped at CONFIG.MAX_LINKS links to keep processing manageable.
 *
 * @param {string} html
 * @returns {{ href: string, text: string }[]}
 */
function _extractLinks(html) {
  var links = [];
  var re = /<a(?:[^>"']|"[^"]*"|'[^']*')+href=(?:"([^"#][^"]*)"|'([^'#][^']*)')(?:[^>"']|"[^"]*"|'[^']*')*>([\s\S]*?)<\/a>/gi;
  var m;
  while ((m = re.exec(html)) !== null && links.length < CONFIG.MAX_LINKS) {
    var href = m[1] || m[2];
    if (href.indexOf('javascript:') === 0) continue;
    var text = m[3]
      .replace(/<\/?(div|p|li|br|tr|td|th|h[1-6]|ol|ul|table|blockquote|hr|dt|dd|dl|pre|section|article|header|footer|nav|aside|figcaption|figure|main|details|summary)\b[^>]*\/?>/gi, ' ')
      .replace(/<[^>]+>/g, '')
      .replace(/\s+/g, ' ')
      .trim()
    text = _safeSubstring(text, CONFIG.ANCHOR_TEXT_MAX_LENGTH);
    links.push({ href: href, text: text });
  }
  return links;
}
