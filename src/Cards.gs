// Cards.gs — All CardService card builders for the Forensic Email add-on.

// Module configuration used by the settings card.
// Kept here so both Cards.gs (display) and Settings.gs (save) reference the same shape.
var MODULE_CONFIG = [
  { key: 'mod_auth',          modKey: 'auth',          label: 'Email Authentication',  hint: 'SPF, DKIM, and DMARC header checks' },
  { key: 'mod_spoofing',      modKey: 'spoofing',      label: 'Sender Spoofing',       hint: 'Display name vs. domain, Reply-To mismatch' },
  { key: 'mod_typosquatting', modKey: 'typosquatting', label: 'Typosquatting',         hint: 'Lookalike sender domains and character substitution tricks' },
  { key: 'mod_links',         modKey: 'links',         label: 'Suspicious Links',      hint: 'IP links, URL shorteners, anchor text mismatch' },
  { key: 'mod_urgency',       modKey: 'urgency',       label: 'Urgency Language',      hint: 'Pressure tactics, threats, and prize scams' },
  { key: 'mod_credentials',   modKey: 'credentials',   label: 'Credential Harvesting', hint: 'Requests for passwords, SSN, and card numbers' },
  { key: 'mod_attachments',   modKey: 'attachments',   label: 'Dangerous Attachments', hint: 'High-risk file types and double-extension tricks' },
  { key: 'mod_html',          modKey: 'html',          label: 'HTML Manipulation',     hint: 'Hidden text, tracking pixels, and image-only emails' }
];

// ---------------------------------------------------------------------------
// buildResultCard — the main analysis output
// ---------------------------------------------------------------------------

/**
 * Builds the analysis result card.
 *
 * Display mode is read from UserProperties ('fe_display_mode'):
 *   side (default) — standard narrow panel; Threat Indicators section is
 *                    collapsible with the first 3 indicators always visible.
 *   wide           — all indicators expanded and always visible, matching
 *                    the wider-panel style toggled by the Side/Wide buttons.
 */
function buildResultCard(result) {
  var riskRating  = result.riskRating || 'UNKNOWN';
  var summary     = result.summary    || '';
  var displayMode = PropertiesService.getUserProperties()
                      .getProperty('fe_display_mode') || 'side';
  var isWide      = (displayMode === 'wide');

  // ── Side / Wide mode toggle ───────────────────────────────────────────────
  // Appears directly below the card header, mimicking the top-bar toggle
  // found in other Gmail add-ons.  FILLED style = currently active mode.
  var toggleAction = CardService.newAction().setFunctionName('toggleDisplayMode');

  var modeToggleSection = CardService.newCardSection()
    .addWidget(
      CardService.newButtonSet()
        .addButton(
          CardService.newTextButton()
            .setText('Side')
            .setOnClickAction(toggleAction)
            .setTextButtonStyle(isWide
              ? CardService.TextButtonStyle.TEXT
              : CardService.TextButtonStyle.FILLED)
        )
        .addButton(
          CardService.newTextButton()
            .setText('Wide')
            .setOnClickAction(toggleAction)
            .setTextButtonStyle(isWide
              ? CardService.TextButtonStyle.FILLED
              : CardService.TextButtonStyle.TEXT)
        )
    );

  // ── Risk + Summary ────────────────────────────────────────────────────────
  var riskSection = CardService.newCardSection()
    .setHeader('Risk Assessment')
    .addWidget(
      CardService.newTextParagraph()
        .setText('Risk Rating:  ' + _formatRiskRating(riskRating))
    )
    .addWidget(
      CardService.newTextParagraph().setText(summary)
    );

  // ── Threat Indicators ─────────────────────────────────────────────────────
  // In side mode the section is collapsible so the card stays compact.
  // In wide mode all indicators are always visible.
  var indicatorsSection = CardService.newCardSection()
    .setHeader('Threat Indicators');

  if (!isWide) {
    indicatorsSection
      .setCollapsible(true)
      .setNumUncollapsibleWidgets(3);
  }

  var indicators = result.indicators || [];
  if (indicators.length === 0) {
    indicatorsSection.addWidget(
      CardService.newTextParagraph()
        .setText('No threat indicators detected. This email passed all active checks.')
    );
  } else {
    indicators.forEach(function(ind) {
      // Label: [Module] Category
      var moduleTag = ind.module ? '[' + ind.module + '] ' : '';
      var label = moduleTag + _formatCategory(ind.category);

      indicatorsSection.addWidget(
        CardService.newDecoratedText()
          .setTopLabel(label)
          .setText(_formatSeverityBadge(ind.severity) + '  ' + (ind.description || ''))
          .setWrapText(true)
      );

      // Hidden-text indicators get a "View Elements" button below the description.
      // Added as a separate ButtonSet so it sits at the bottom rather than inline.
      // The 'type' parameter tells showHiddenElements which snippet bucket to load.
      if (ind.module === 'HTML Manipulation' &&
          (ind.category === 'Hidden Text' || ind.category === 'Possible Hidden Text')) {
        var snippetType = (ind.category === 'Hidden Text') ? 'suspicious' : 'ambiguous';
        indicatorsSection.addWidget(
          CardService.newButtonSet()
            .addButton(
              CardService.newTextButton()
                .setText('View Elements')
                .setOnClickAction(
                  CardService.newAction()
                    .setFunctionName('showHiddenElements')
                    .setParameters({ type: snippetType })
                )
            )
        );
      }
    });
  }

  return CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle('Forensic Email')
        .setSubtitle('Analysis complete')
    )
    .addSection(modeToggleSection)
    .addSection(riskSection)
    .addSection(indicatorsSection);
}

// ---------------------------------------------------------------------------
// buildSettingsCard — module toggle switches, shown via ⚙ Settings
// ---------------------------------------------------------------------------
function buildSettingsCard(statusMessage) {
  var mods       = getModuleSettings();
  var saveAction = CardService.newAction().setFunctionName('saveModuleSettings');

  var section = CardService.newCardSection()
    .setHeader('Detection Modules');

  if (statusMessage) {
    section.addWidget(
      CardService.newTextParagraph().setText(statusMessage)
    );
  }

  MODULE_CONFIG.forEach(function(config) {
    var sw = CardService.newSwitch()
      .setFieldName(config.key)
      .setValue('true')
      .setSelected(mods[config.modKey]);

    section.addWidget(
      CardService.newDecoratedText()
        .setText(config.label)
        .setBottomLabel(config.hint)
        .setSwitchControl(sw)
        .setWrapText(true)
    );
  });

  var saveButton = CardService.newTextButton()
    .setText('Save Settings')
    .setOnClickAction(saveAction)
    .setTextButtonStyle(CardService.TextButtonStyle.FILLED);

  section.addWidget(CardService.newButtonSet().addButton(saveButton));

  return CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle('Settings')
        .setSubtitle('Forensic Email')
    )
    .addSection(section);
}

// ---------------------------------------------------------------------------
// buildHomepageCard — shown when add-on is opened outside an email context
// ---------------------------------------------------------------------------
function buildHomepageCard() {
  // The icon URL is the same 128×128 PNG already referenced by logoUrl in
  // appsscript.json, so it is guaranteed to be accessible from Apps Script.
  var ICON_URL = 'https://drive.google.com/uc?export=view&id=1dd9l8CZUZfGswYvRIZJvDQpRHelenHJS';

  var section = CardService.newCardSection()
    .addWidget(
      CardService.newTextParagraph()
        .setText('Open an email in Gmail, then click <b>Analyze This Email</b> to scan it for phishing, spoofing, suspicious links, and other security threats.')
    )
    .addWidget(
      CardService.newTextParagraph()
        .setText('Use <b>\u2699 Settings</b> to enable or disable individual detection modules.')
    )
    .addWidget(
      CardService.newImage()
        .setImageUrl(ICON_URL)
        .setAltText('Forensic Email icon')
    );

  return CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle('Forensic Email')
        .setSubtitle('Rule-based email security')
    )
    .addSection(section);
}

// ---------------------------------------------------------------------------
// showHiddenElements — detail card pushed by the "View Elements" button
// ---------------------------------------------------------------------------

/**
 * Button action handler. Reads the hidden-element snippets stored during
 * the most recent analysis and pushes a card that shows, for each element:
 * its tag name, the full style attribute, the class attribute (if any),
 * whether aria-hidden="true" was set, and its visible text content.
 */
function showHiddenElements(e) {
  // Determine which bucket to display based on the button's 'type' parameter.
  // 'suspicious' → Hidden Text (MEDIUM); 'ambiguous' → Possible Hidden Text (LOW).
  var snippetType = ((e.commonEventObject || {}).parameters || {}).type || 'suspicious';
  var propKey = snippetType === 'ambiguous'
    ? 'fe_hidden_snippets_ambiguous'
    : 'fe_hidden_snippets_suspicious';

  var cardTitle = snippetType === 'ambiguous' ? 'Possible Hidden Elements' : 'Hidden Elements';
  var cardBuilder = CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle(cardTitle)
        .setSubtitle('Detected during last analysis')
    );

  var raw;
  try {
    raw = PropertiesService.getUserProperties().getProperty(propKey);
  } catch (err) {
    raw = null;
  }

  var snippets = raw ? JSON.parse(raw) : [];

  if (snippets.length === 0) {
    cardBuilder.addSection(
      CardService.newCardSection()
        .addWidget(
          CardService.newTextParagraph()
            .setText('No element data available. Re-open the email to refresh the analysis.')
        )
    );
  } else {
    snippets.forEach(function(s, idx) {
      var severityLabel = s.type === 'suspicious'
        ? _formatSeverityBadge('medium')
        : _formatSeverityBadge('low');

      var section = CardService.newCardSection()
        .setHeader('Element ' + (idx + 1) + ' \u00B7 <' + s.tag + '>  ' + severityLabel)
        .setCollapsible(idx > 0)   // first element open, rest collapsed
        .setNumUncollapsibleWidgets(0);

      section.addWidget(
        CardService.newDecoratedText()
          .setTopLabel('style')
          .setText(s.style || '(none)')
          .setWrapText(true)
      );

      if (s.cls) {
        section.addWidget(
          CardService.newDecoratedText()
            .setTopLabel('class')
            .setText(s.cls)
            .setWrapText(true)
        );
      }

      if (s.aria) {
        section.addWidget(
          CardService.newDecoratedText()
            .setTopLabel('aria-hidden')
            .setText('<font color="#CC0000"><b>true</b></font>  \u2014 hidden from screen readers too')
            .setWrapText(true)
        );
      }

      section.addWidget(
        CardService.newDecoratedText()
          .setTopLabel('text content')
          .setText(s.text ? s.text : '(empty)')
          .setWrapText(true)
      );

      cardBuilder.addSection(section);
    });
  }

  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().pushCard(cardBuilder.build())
    )
    .build();
}

// ---------------------------------------------------------------------------
// toggleDisplayMode — handler for the Side / Wide button bar
// ---------------------------------------------------------------------------

/**
 * Flips the stored display mode between 'side' and 'wide', then rebuilds
 * the result card from the cached last-analysis result so the user sees the
 * new layout without waiting for the email to be re-analysed.
 *
 * If no cached result is available (e.g. first run after an install), the
 * card is rebuilt with a placeholder result that prompts the user to re-open
 * their email.
 */
function toggleDisplayMode(e) {
  var props   = PropertiesService.getUserProperties();
  var current = props.getProperty('fe_display_mode') || 'side';
  props.setProperty('fe_display_mode', current === 'wide' ? 'side' : 'wide');

  var raw    = props.getProperty('fe_last_result');
  var result = raw
    ? JSON.parse(raw)
    : { riskRating: 'UNKNOWN', summary: 'No cached result — please re-open the email.', indicators: [] };

  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().updateCard(buildResultCard(result).build())
    )
    .build();
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
function _formatCategory(cat) {
  if (!cat) return 'Unknown';
  return cat.replace(/_/g, ' ').replace(/\b\w/g, function(c) { return c.toUpperCase(); });
}

/**
 * Returns an HTML-formatted risk rating string with color coding.
 * CardService TextParagraph supports <b>, <i>, <font color="...">.
 * Background colors and animations are not supported by the platform.
 */
function _formatRiskRating(rating) {
  switch ((rating || '').toUpperCase()) {
    case 'LOW':      return '<font color="#B8860B">LOW</font>';
    case 'MEDIUM':   return '<font color="#CC6600"><b>\u26A0\uFE0F MEDIUM</b></font>';
    case 'HIGH':     return '<font color="#CC0000"><b>\u26A0\uFE0F HIGH \u26A0\uFE0F</b></font>';
    case 'CRITICAL': return '<font color="#8B0000"><b>\uD83D\uDEA8 CRITICAL \uD83D\uDEA8</b></font>';
    default:         return rating || 'UNKNOWN';
  }
}

/**
 * Returns a colored severity badge for use inside indicator widget text.
 */
function _formatSeverityBadge(severity) {
  switch ((severity || '').toLowerCase()) {
    case 'low':      return '<font color="#B8860B">[LOW]</font>';
    case 'medium':   return '<font color="#CC6600"><b>[\u26A0\uFE0F MEDIUM]</b></font>';
    case 'high':     return '<font color="#CC0000"><b>[\u26A0\uFE0F HIGH \u26A0\uFE0F]</b></font>';
    case 'critical': return '<font color="#8B0000"><b>[\uD83D\uDEA8 CRITICAL \uD83D\uDEA8]</b></font>';
    default:         return '[' + (severity || '?').toUpperCase() + ']';
  }
}
