// Main.gs — Trigger entry points for the Forensic Email Workspace Add-on.
//
// Trigger functions referenced in appsscript.json:
//   onGmailMessage  — contextual trigger, fires when user opens an email
//   onHomepage      — homepage trigger, fires when add-on opened outside email
//   onSettings      — universal action, opens the settings card
//   analyzeEmail    — button action, reads the email and runs local analysis

/**
 * Gmail contextual trigger — called whenever the user opens an email.
 *
 * @param {Object} e - Add-on event object
 * @returns {CardService.Card}
 */
function onGmailMessage(e) {
  return buildReadyCard(e).build();
}

/**
 * Homepage trigger — shown when the add-on panel is opened outside an email.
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
 * Button action — triggered when the user clicks "Analyze This Email".
 * Reads the email, runs all enabled local detection modules, and returns
 * an ActionResponse that replaces the current card with the result card.
 *
 * @param {Object} e - Event object; e.gmail.messageId and e.gmail.accessToken required.
 * @returns {CardService.ActionResponse}
 */
function analyzeEmail(e) {
  var messageId   = e.gmail.messageId;
  var accessToken = e.gmail.accessToken;

  // The access token is scoped to this specific message — must be set first.
  GmailApp.setCurrentMessageAccessToken(accessToken);
  var msg = GmailApp.getMessageById(messageId);

  var htmlBody = msg.getBody();

  var emailData = {
    subject:  msg.getSubject(),
    from:     msg.getFrom(),
    date:     msg.getDate().toDateString(),
    body:     msg.getPlainBody().substring(0, 8000),
    htmlBody: htmlBody,
    links:    _extractLinks(htmlBody),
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
      CardService.newNavigation()
        .updateCard(buildResultCard(result).build())
    )
    .build();
}

/**
 * Extracts href + anchor text from an HTML email body.
 * Skips mailto:, javascript:, and anchor-only (#) links.
 * Capped at 30 links to keep processing manageable.
 *
 * @param {string} html
 * @returns {{ href: string, text: string }[]}
 */
function _extractLinks(html) {
  var links = [];
  var re = /<a[^>]+href=["']([^"'#][^"']*)["'][^>]*>([\s\S]*?)<\/a>/gi;
  var m;
  while ((m = re.exec(html)) !== null && links.length < 30) {
    var href = m[1];
    if (href.indexOf('mailto:') === 0 || href.indexOf('javascript:') === 0) continue;
    var text = m[2].replace(/<[^>]+>/g, '').trim().substring(0, 100);
    links.push({ href: href, text: text });
  }
  return links;
}
