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
// buildReadyCard — shown when an email is open
// ---------------------------------------------------------------------------
function buildReadyCard(e) {
  var messageId   = e.gmail && e.gmail.messageId;
  var accessToken = e.gmail && e.gmail.accessToken;

  var sender  = '';
  var subject = '';
  if (messageId && accessToken) {
    try {
      GmailApp.setCurrentMessageAccessToken(accessToken);
      var msg = GmailApp.getMessageById(messageId);
      sender  = msg.getFrom();
      subject = msg.getSubject();
    } catch (err) {
      // Non-fatal — we'll still show the Analyze button
    }
  }

  var analyzeAction = CardService.newAction()
    .setFunctionName('analyzeEmail');

  var analyzeButton = CardService.newTextButton()
    .setText('Analyze This Email')
    .setOnClickAction(analyzeAction)
    .setTextButtonStyle(CardService.TextButtonStyle.FILLED);

  var section = CardService.newCardSection();

  if (subject) {
    section.addWidget(
      CardService.newDecoratedText()
        .setTopLabel('Subject')
        .setText(subject)
        .setWrapText(true)
    );
  }
  if (sender) {
    section.addWidget(
      CardService.newDecoratedText()
        .setTopLabel('From')
        .setText(sender)
        .setWrapText(true)
    );
  }

  section.addWidget(CardService.newButtonSet().addButton(analyzeButton));

  return CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle('Forensic Email')
        .setSubtitle('Ready to analyze')
    )
    .addSection(section);
}

// ---------------------------------------------------------------------------
// buildResultCard — the main analysis output
// ---------------------------------------------------------------------------
function buildResultCard(result) {
  var riskRating = result.riskRating || 'UNKNOWN';
  var summary    = result.summary    || '';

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
  var indicatorsSection = CardService.newCardSection()
    .setHeader('Threat Indicators')
    .setCollapsible(true)
    .setNumUncollapsibleWidgets(3);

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
    });
  }

  return CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle('Forensic Email')
        .setSubtitle('Analysis complete')
    )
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
  var section = CardService.newCardSection()
    .addWidget(
      CardService.newTextParagraph()
        .setText('Open an email in Gmail, then click <b>Analyze This Email</b> to scan it for phishing, spoofing, suspicious links, and other security threats.')
    )
    .addWidget(
      CardService.newTextParagraph()
        .setText('Use <b>\u2699 Settings</b> to enable or disable individual detection modules.')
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
