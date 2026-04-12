// Settings.gs — Per-user module toggle settings via UserProperties.
// UserProperties persist across sessions and survive redeployments.
// No API key is required; all analysis runs locally in Apps Script.

/**
 * Returns the current module enable/disable settings for the active user.
 * Modules default to enabled (true) when no setting has been stored yet.
 * Module keys are sourced from the DETECTION_MODULES registry in Config.gs.
 *
 * @returns {{ auth, routing, typosquatting, links, urgency, credentials, attachments, html }}
 */
function getModuleSettings() {
  var props = PropertiesService.getUserProperties();
  var mods  = {};
  DETECTION_MODULES.forEach(function(mod) {
    var stored = props.getProperty(mod.key);
    mods[mod.modKey] = stored !== 'false'; // true when 'true' or when not yet set
  });
  return mods;
}

/**
 * onChange action fired whenever any module toggle switch or timezone dropdown
 * changes on the settings card.  Reads all current form values from e.formInput
 * and persists them to UserProperties immediately, then refreshes the settings
 * card in place so the user can continue adjusting other settings.
 *
 * A switch that is ON passes its value ('true'); an OFF switch is absent from
 * e.formInput.  The timezone dropdown always passes its current selection.
 */
function onModuleToggleChanged(e) {
  var props = PropertiesService.getUserProperties();
  var input = e.formInput || {};

  DETECTION_MODULES.forEach(function(mod) {
    props.setProperty(mod.key, input[mod.key] === 'true' ? 'true' : 'false');
  });

  props.setProperty(PROP_USER_TIMEZONE, input[PROP_USER_TIMEZONE] || '');

  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().updateCard(buildSettingsCard().build())
    )
    .build();
}
