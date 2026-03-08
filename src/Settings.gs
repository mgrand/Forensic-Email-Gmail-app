// Settings.gs — Per-user module toggle settings via UserProperties.
// UserProperties persist across sessions and survive redeployments.
// No API key is required; all analysis runs locally in Apps Script.

// Module keys stored in UserProperties. Default is enabled (true) when absent.
var MODULE_KEYS = {
  auth:          'mod_auth',
  spoofing:      'mod_spoofing',
  typosquatting: 'mod_typosquatting',
  links:         'mod_links',
  urgency:       'mod_urgency',
  credentials:   'mod_credentials',
  attachments:   'mod_attachments',
  html:          'mod_html'
};

/**
 * Returns the current module enable/disable settings for the active user.
 * Modules default to enabled (true) when no setting has been stored yet.
 *
 * @returns {{ auth, spoofing, typosquatting, links, urgency, credentials, attachments, html }}
 */
function getModuleSettings() {
  var props = PropertiesService.getUserProperties();
  var mods  = {};
  Object.keys(MODULE_KEYS).forEach(function(mod) {
    var stored = props.getProperty(MODULE_KEYS[mod]);
    mods[mod] = stored !== 'false'; // true when 'true' or when not yet set
  });
  return mods;
}

/**
 * Form action called by the Save Settings button on the settings card.
 * Reads switch values from e.formInput and persists them to UserProperties.
 * A switch that is ON passes its value ('true'); an OFF switch is absent.
 * Pops the settings card and refreshes the result card beneath it.
 *
 * If any module toggle changed and the action has an email context (e.gmail),
 * re-analyzes the current email immediately so the result card reflects the
 * new settings.  If opened from the homepage (no e.gmail), discards the
 * cached result and just pops.  If nothing changed, rebuilds from cache.
 */
function saveModuleSettings(e) {
  var props = PropertiesService.getUserProperties();
  var input = e.formInput || {};

  // Capture the current settings before overwriting them so we can detect changes.
  var oldMods = getModuleSettings();

  Object.keys(MODULE_KEYS).forEach(function(mod) {
    var propKey = MODULE_KEYS[mod];
    props.setProperty(propKey, input[propKey] === 'true' ? 'true' : 'false');
  });

  var newMods = getModuleSettings();
  var settingsChanged = Object.keys(MODULE_KEYS).some(function(mod) {
    return oldMods[mod] !== newMods[mod];
  });

  // Settings changed and we have an email context — re-scan immediately so
  // the result card shows indicators produced with the new module settings.
  if (settingsChanged && e.gmail && e.gmail.messageId) {
    var messageId   = e.gmail.messageId;
    var accessToken = e.gmail.accessToken;

    GmailApp.setCurrentMessageAccessToken(accessToken);
    var msg      = GmailApp.getMessageById(messageId);
    var htmlBody = msg.getBody();
    var fullBody = msg.getPlainBody();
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

    var result = analyzeEmailLocally(emailData, msg, newMods);
    try {
      props.setProperty(PROP_LAST_RESULT, JSON.stringify(result));
    } catch (err) { /* non-fatal */ }

    return CardService.newActionResponseBuilder()
      .setNavigation(
        CardService.newNavigation().popCard().updateCard(buildResultCard(result).build())
      )
      .build();
  }

  // Settings changed but no email context (opened from homepage) — discard
  // the stale cached result and just pop the settings card.
  if (settingsChanged) {
    props.deleteProperty(PROP_LAST_RESULT);
    return CardService.newActionResponseBuilder()
      .setNavigation(CardService.newNavigation().popCard())
      .build();
  }

  // Settings unchanged — rebuild the result card from the stored last result.
  // If no result is stored (e.g. settings opened from the homepage), just pop.
  var raw = props.getProperty(PROP_LAST_RESULT);
  if (!raw) {
    return CardService.newActionResponseBuilder()
      .setNavigation(CardService.newNavigation().popCard())
      .build();
  }

  var result = JSON.parse(raw);
  result.summary = _buildSummary(result.riskRating, result.indicators, newMods);

  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().popCard().updateCard(buildResultCard(result).build())
    )
    .build();
}
