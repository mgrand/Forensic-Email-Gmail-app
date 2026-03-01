// Main.gs — Trigger entry points for the Forensic Email Workspace Add-on.
//
// Trigger functions referenced in appsscript.json:
//   onGmailMessage  — contextual trigger (gmail), fires when user opens an email;
//                     runs analysis immediately and returns the result card
//   onHomepage      — gmail-specific homepage trigger, fires when the add-on
//                     panel is opened outside of an email context
//   onSettings      — universal action, opens the settings card
//   onViewAnalysis  — button action on the homepage card's "View Analysis" button;
//                     pops the homepage card so Gmail re-activates the contextual
//                     result card (the email is still open)
//
// homepageTrigger is defined under addOns.gmail (not addOns.common) so that
// Gmail can manage homepage and contextual card stacks independently.  If they
// share a stack the contextual result card is pushed on top of the homepage
// card, which creates a back arrow; keeping them gmail-scoped avoids this.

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
 * Button action for the homepage card's "View Analysis" fixed footer button.
 * Pops the homepage card from the navigation stack; Gmail then re-activates
 * the contextual result card because the email is still open.
 *
 * @returns {Object} ActionResponse
 */
function onViewAnalysis() {
  return CardService.newActionResponseBuilder()
    .setNavigation(CardService.newNavigation().popCard())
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
