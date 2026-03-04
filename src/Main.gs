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

  var htmlBody  = msg.getBody();
  var fullBody  = msg.getPlainBody();
  var wasTruncated = fullBody.length > CONFIG.BODY_MAX_LENGTH;

  var emailData = {
    subject:      msg.getSubject(),
    from:         msg.getFrom(),
    date:         msg.getDate().toDateString(),
    body:         fullBody.substring(0, CONFIG.BODY_MAX_LENGTH),
    htmlBody:     htmlBody,
    links:        _extractLinks(htmlBody),
    wasTruncated: wasTruncated,
    headers: {
      authResults:    msg.getHeader('Authentication-Results') || '',
      arcAuthResults: msg.getHeader('ARC-Authentication-Results') || '',
      replyTo:        msg.getHeader('Reply-To') || ''
    }
  };

  var mods   = getModuleSettings();
  var result = analyzeEmailLocally(emailData, msg, mods);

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

  var htmlBody = msg.getBody();

  var emailData = {
    subject:      msg.getSubject(),
    from:         msg.getFrom(),
    date:         msg.getDate().toDateString(),
    body:         msg.getPlainBody(),
    htmlBody:     htmlBody,
    links:        _extractLinks(htmlBody),
    wasTruncated: false,
    headers: {
      authResults:    msg.getHeader('Authentication-Results') || '',
      arcAuthResults: msg.getHeader('ARC-Authentication-Results') || '',
      replyTo:        msg.getHeader('Reply-To') || ''
    }
  };

  var mods   = getModuleSettings();
  var result = analyzeEmailLocally(emailData, msg, mods);

  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().updateCard(buildResultCard(result).build())
    )
    .build();
}

/**
 * Extracts href + anchor text from an HTML email body.
 * Skips mailto:, javascript:, and anchor-only (#) links.
 * Capped at CONFIG.MAX_LINKS links to keep processing manageable.
 *
 * @param {string} html
 * @returns {{ href: string, text: string }[]}
 */
function _extractLinks(html) {
  var links = [];
  var re = /<a[^>]+href=["']([^"'#][^"']*)["'][^>]*>([\s\S]*?)<\/a>/gi;
  var m;
  while ((m = re.exec(html)) !== null && links.length < CONFIG.MAX_LINKS) {
    var href = m[1];
    if (href.indexOf('mailto:') === 0 || href.indexOf('javascript:') === 0) continue;
    var text = m[2].replace(/<[^>]+>/g, '').trim().substring(0, CONFIG.ANCHOR_TEXT_MAX_LENGTH);
    links.push({ href: href, text: text });
  }
  return links;
}
