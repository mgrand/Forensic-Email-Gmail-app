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
 * Pops the settings card and refreshes the result card beneath it so the
 * display reflects any module-toggle changes without requiring a re-open.
 */
function saveModuleSettings(e) {
  var props = PropertiesService.getUserProperties();
  var input = e.formInput || {};

  Object.keys(MODULE_KEYS).forEach(function(mod) {
    var propKey = MODULE_KEYS[mod];
    props.setProperty(propKey, input[propKey] === 'true' ? 'true' : 'false');
  });

  // Rebuild the result card from the stored last result so the display is
  // refreshed immediately.  If no result is stored (e.g. settings opened from
  // the homepage), just pop the settings card.
  var raw = props.getProperty(PROP_LAST_RESULT);
  if (!raw) {
    return CardService.newActionResponseBuilder()
      .setNavigation(CardService.newNavigation().popCard())
      .build();
  }

  var result = JSON.parse(raw);

  // Recalculate summary with the new module settings.
  var mods = getModuleSettings();
  result.summary = _buildSummary(result.riskRating, result.indicators, mods);

  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().popCard().updateCard(buildResultCard(result).build())
    )
    .build();
}
