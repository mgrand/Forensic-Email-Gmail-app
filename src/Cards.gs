// Cards.gs — All CardService card builders for the Forensic Email add-on.

// Module configuration used by the settings card.
// Kept here so both Cards.gs (display) and Settings.gs (save) reference the same shape.
var MODULE_CONFIG = [
  { key: 'mod_auth',          modKey: 'auth',          label: 'Authentication',        hint: 'SPF, DKIM, and DMARC header checks' },
  { key: 'mod_routing',       modKey: 'routing',       label: 'Email Routing',         hint: 'Display name vs. domain, Reply-To mismatch, recipient address' },
  { key: 'mod_typosquatting', modKey: 'typosquatting', label: 'Typosquatting',         hint: 'Lookalike sender domains and character substitution tricks' },
  { key: 'mod_links',         modKey: 'links',         label: 'Link Analysis',         hint: 'IP links, URL shorteners, anchor text mismatch' },
  { key: 'mod_urgency',       modKey: 'urgency',       label: 'Urgency Language',      hint: 'Pressure tactics, threats, and prize scams' },
  { key: 'mod_credentials',   modKey: 'credentials',   label: 'Credential Harvesting', hint: 'Requests for passwords, SSN, and card numbers' },
  { key: 'mod_attachments',   modKey: 'attachments',   label: 'Attachments',           hint: 'High-risk file types and double-extension tricks' },
  { key: 'mod_html',          modKey: 'html',          label: 'HTML Manipulation',     hint: 'Hidden text, tracking pixels, and image-only emails' }
];

// ---------------------------------------------------------------------------
// buildResultCard — the main analysis output
// ---------------------------------------------------------------------------

// Icon served from the public artifacts GitHub repo.
var FORENSIC_EMAIL_ICON_URL =
  'https://raw.githubusercontent.com/mgrand/forensic-email-public-artifacts/master/icons/icon128.png';

// Icon for Anchor Text Mismatch indicators; served from the public artifacts GitHub repo.
var ANCHOR_MISMATCH_ICON_URL =
  'https://raw.githubusercontent.com/mgrand/forensic-email-public-artifacts/master/icons/icon48.png';

/**
 * Builds the analysis result card.
 */
function buildResultCard(result) {
  var riskRating = result.riskRating || 'UNKNOWN';
  var summary    = result.summary    || '';

  // ── Risk + Summary ────────────────────────────────────────────────────────
  // The Divider widget at the end combines with the framework's section
  // separator above Threat Indicators to produce a double line at the bottom.
  var riskSection = CardService.newCardSection()
    .addWidget(
      CardService.newTextParagraph().setText('<b>Risk Assessment</b>')
    )
    .addWidget(
      CardService.newTextParagraph()
        .setText(_formatRiskRating(riskRating, result.indicators) + ' risk')
    )
    .addWidget(
      CardService.newTextParagraph().setText(summary)
    );

  if (result.wasTruncated) {
    riskSection.addWidget(
      CardService.newButtonSet()
        .addButton(
          CardService.newTextButton()
            .setText('Analyze full email')
            .setOnClickAction(
              CardService.newAction().setFunctionName('onAnalyzeFullEmail')
            )
        )
    );
  }

  riskSection.addWidget(CardService.newDivider());

  // ── Threat Indicators ─────────────────────────────────────────────────────
  // Collapsible so that the Legal Notice (appended at the end) is hidden
  // behind "Show more" by default.  All indicator widgets are uncollapsible
  // so they remain visible; only the legal notice is behind "Show more".
  var indicatorsSection = CardService.newCardSection()
    .setCollapsible(true);
  var _indicatorWidgetCount = 0;
  function _addIndicatorWidget(widget) {
    indicatorsSection.addWidget(widget);
    _indicatorWidgetCount++;
  }
  _addIndicatorWidget(
    CardService.newTextParagraph().setText('<b>Threat Indicators</b>')
  );

  var indicators = result.indicators || [];
  var _severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4, allowlisted: 5 };
  indicators.sort(function(a, b) {
    var aOrder = _severityOrder.hasOwnProperty(a.severity) ? _severityOrder[a.severity] : 3;
    var bOrder = _severityOrder.hasOwnProperty(b.severity) ? _severityOrder[b.severity] : 3;
    return aOrder - bOrder;
  });
  if (indicators.length === 0) {
    _addIndicatorWidget(
      CardService.newTextParagraph()
        .setText('No threat indicators detected. This email passed all active checks.')
    );
  } else {
    indicators.forEach(function(ind, idx) {
      // Separator between indicators; the closing divider at the section
      // bottom handles the line after the last one.
      if (idx > 0) {
        _addIndicatorWidget(CardService.newDivider());
      }

      // Label: [Module] Category
      var moduleTag = ind.module ? '[' + ind.module + '] ' : '';
      var label = moduleTag + _formatCategory(ind.category);

      _addIndicatorWidget(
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
        _addIndicatorWidget(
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

      // Module Error indicators get a "Report this error" button that opens the
      // user's mail client with the error details pre-filled in the body.
      if (ind.category === 'Module Error' && ind.errorDetail) {
        var mailtoUrl = 'mailto:' + CONFIG.SUPPORT_EMAIL
          + '?subject=' + encodeURIComponent('Forensic Email \u2013 Module Error: ' + ind.module)
          + '&body='    + encodeURIComponent(ind.errorDetail);
        _addIndicatorWidget(
          CardService.newButtonSet().addButton(
            CardService.newTextButton()
              .setText('Report this error')
              .setOpenLink(CardService.newOpenLink().setUrl(mailtoUrl))
          )
        );
      }

      // Link Analysis indicators get a "View Links" button that pushes a card
      // listing every flagged URL for this category, separated by dividers.
      // Anchor Text Mismatch indicators additionally show a trust management button:
      //   HIGH severity        → "I trust this"       (opens a confirmation card)
      //   ALLOWLISTED severity → "I don't trust this" (removes trust and rebuilds card)
      if (ind.module === 'Link Analysis') {
        var viewLinksButtonSet = CardService.newButtonSet()
          .addButton(
            CardService.newTextButton()
              .setText('View Links')
              .setOnClickAction(
                CardService.newAction()
                  .setFunctionName('showFlaggedLinks')
                  .setParameters({ category: ind.category })
              )
          );

        if ((ind.category === 'Anchor Text Mismatch' ||
             ind.category === 'Anchor Text Mismatch (trusted)') && ind.trustDomain) {
          var isTrusted = ind.category === 'Anchor Text Mismatch (trusted)';
          var trustSwitch = CardService.newSwitch()
            .setFieldName('trust_' + ind.trustDomain)
            .setValue('true')
            .setSelected(isTrusted)
            .setOnChangeAction(
              CardService.newAction()
                .setFunctionName('onTrustSwitchChanged')
                .setParameters({ domain: ind.trustDomain })
            );
          _addIndicatorWidget(
            CardService.newDecoratedText()
              .setText('Trust links actually going to ' + ind.trustDomain)
              .setSwitchControl(trustSwitch)
              .setStartIcon(CardService.newIconImage().setIconUrl(ANCHOR_MISMATCH_ICON_URL))
              .setWrapText(true)
          );
          _addIndicatorWidget(viewLinksButtonSet);
        } else if ((ind.category === 'Embedded Public Suffix' ||
                    ind.category === 'Embedded Public Suffix (trusted)') && ind.trustDomain) {
          var embIsTrusted = ind.category === 'Embedded Public Suffix (trusted)';
          var embTrustSwitch = CardService.newSwitch()
            .setFieldName('trust_embedded_' + ind.trustDomain)
            .setValue('true')
            .setSelected(embIsTrusted)
            .setOnChangeAction(
              CardService.newAction()
                .setFunctionName('onEmbeddedSuffixTrustSwitchChanged')
                .setParameters({ domain: ind.trustDomain })
            );
          _addIndicatorWidget(
            CardService.newDecoratedText()
              .setText('Trust links to ' + ind.trustDomain)
              .setSwitchControl(embTrustSwitch)
              .setStartIcon(CardService.newIconImage().setIconUrl(ANCHOR_MISMATCH_ICON_URL))
              .setWrapText(true)
          );
          _addIndicatorWidget(viewLinksButtonSet);
        } else {
          _addIndicatorWidget(viewLinksButtonSet);
        }
      }

      if (ind.module === 'Email Routing' &&
          (ind.category === 'Reply-To Mismatch' ||
           ind.category === 'Reply-To Mismatch (trusted)') &&
          ind.domainPair) {
        var rtIsTrusted  = ind.category === 'Reply-To Mismatch (trusted)';
        // domainPair is "fromDomain replyToDomain", e.g. "a.com b.com"
        var domainParts  = ind.domainPair.split(' ');
        var rtSwitch = CardService.newSwitch()
          .setFieldName('trust_reply_to_' + ind.domainPair)
          .setValue('true')
          .setSelected(rtIsTrusted)
          .setOnChangeAction(
            CardService.newAction()
              .setFunctionName('onReplyToTrustSwitchChanged')
              .setParameters({ domainPair: ind.domainPair })
          );
        _addIndicatorWidget(
          CardService.newDecoratedText()
            .setText('Trust email from ' + domainParts[0] +
                     ' with a reply-to of ' + domainParts[1] + '.')
            .setSwitchControl(rtSwitch)
            .setWrapText(true)
        );
      }

      if (ind.module === 'Email Routing' &&
          (ind.category === 'Sender Header Mismatch' ||
           ind.category === 'Sender Header Mismatch (trusted)') &&
          ind.domainPair) {
        var sIsTrusted = ind.category === 'Sender Header Mismatch (trusted)';
        var sParts     = ind.domainPair.split(' ');
        var sSwitch = CardService.newSwitch()
          .setFieldName('trust_sender_' + ind.domainPair)
          .setValue('true')
          .setSelected(sIsTrusted)
          .setOnChangeAction(
            CardService.newAction()
              .setFunctionName('onSenderTrustSwitchChanged')
              .setParameters({ domainPair: ind.domainPair })
          );
        _addIndicatorWidget(
          CardService.newDecoratedText()
            .setText('Trust email from ' + sParts[0] + ' submitted via ' + sParts[1] + '.')
            .setSwitchControl(sSwitch)
            .setWrapText(true)
        );
      }

      if (ind.module === 'Email Routing' &&
          (ind.category === 'Return-Path Mismatch' ||
           ind.category === 'Return-Path Mismatch (trusted)') &&
          ind.domainPair) {
        var rpIsTrusted = ind.category === 'Return-Path Mismatch (trusted)';
        var rpParts     = ind.domainPair.split(' ');
        var rpSwitch = CardService.newSwitch()
          .setFieldName('trust_return_path_' + ind.domainPair)
          .setValue('true')
          .setSelected(rpIsTrusted)
          .setOnChangeAction(
            CardService.newAction()
              .setFunctionName('onReturnPathTrustSwitchChanged')
              .setParameters({ domainPair: ind.domainPair })
          );
        _addIndicatorWidget(
          CardService.newDecoratedText()
            .setText('Trust email from ' + rpParts[0] + ' with bounces going to ' + rpParts[1] + '.')
            .setSwitchControl(rpSwitch)
            .setWrapText(true)
        );
      }

      if (ind.module === 'Email Routing' &&
          (ind.category === 'Mass Multi-Domain Recipient List' ||
           ind.category === 'Mass Multi-Domain Recipient List (trusted)') &&
          ind.fromAddress) {
        var mmdrIsTrusted = ind.category === 'Mass Multi-Domain Recipient List (trusted)';
        var mmdrSwitch = CardService.newSwitch()
          .setFieldName('trust_mass_recipient_from_' + ind.fromAddress)
          .setValue('true')
          .setSelected(mmdrIsTrusted)
          .setOnChangeAction(
            CardService.newAction()
              .setFunctionName('onMassRecipientTrustSwitchChanged')
              .setParameters({ fromAddress: ind.fromAddress })
          );
        _addIndicatorWidget(
          CardService.newDecoratedText()
            .setText('Trust mass-recipient emails from ' + ind.fromAddress + '.')
            .setSwitchControl(mmdrSwitch)
            .setWrapText(true)
        );
      }

      if (ind.module === 'HTML Manipulation' &&
          (ind.category === 'Image-Heavy Email' ||
           ind.category === 'Image-Heavy Email (trusted)') &&
          ind.fromAddress) {
        var ihIsTrusted = ind.category === 'Image-Heavy Email (trusted)';
        var ihSwitch = CardService.newSwitch()
          .setFieldName('trust_image_heavy_from_' + ind.fromAddress)
          .setValue('true')
          .setSelected(ihIsTrusted)
          .setOnChangeAction(
            CardService.newAction()
              .setFunctionName('onImageHeavyTrustSwitchChanged')
              .setParameters({ fromAddress: ind.fromAddress })
          );
        _addIndicatorWidget(
          CardService.newDecoratedText()
            .setText('Trust image-heavy emails from ' + ind.fromAddress + '.')
            .setSwitchControl(ihSwitch)
            .setWrapText(true)
        );
      }

      if (ind.module === 'Urgency Language' &&
          (ind.category === 'Threats & Intimidation' ||
           ind.category === 'Threats & Intimidation (trusted)') &&
          ind.senderDomain) {
        var tiIsTrusted = ind.category === 'Threats & Intimidation (trusted)';
        var tiSwitch = CardService.newSwitch()
          .setFieldName('trust_threats_from_' + ind.senderDomain)
          .setValue('true')
          .setSelected(tiIsTrusted)
          .setOnChangeAction(
            CardService.newAction()
              .setFunctionName('onThreatsTrustSwitchChanged')
              .setParameters({ senderDomain: ind.senderDomain })
          );
        _addIndicatorWidget(
          CardService.newDecoratedText()
            .setText('Trust threat-language emails from ' + ind.senderDomain + '.')
            .setSwitchControl(tiSwitch)
            .setWrapText(true)
        );
      }

      if (ind.module === 'Email Routing' &&
          (ind.category === 'Recipient Address Mismatch' ||
           ind.category === 'Recipient Address Mismatch (trusted)') &&
          ind.toAddress) {
        var ramIsTrusted = ind.category === 'Recipient Address Mismatch (trusted)';
        var ramSwitch = CardService.newSwitch()
          .setFieldName('trust_recipient_mismatch_' + ind.toAddress)
          .setValue('true')
          .setSelected(ramIsTrusted)
          .setOnChangeAction(
            CardService.newAction()
              .setFunctionName('onRecipientMismatchTrustSwitchChanged')
              .setParameters({ toAddress: ind.toAddress })
          );
        _addIndicatorWidget(
          CardService.newDecoratedText()
            .setText(ind.toAddress + ' is expected to forward emails to ' +
                     ind.deliveredToAddress + '.')
            .setSwitchControl(ramSwitch)
            .setWrapText(true)
        );
      }

      if (ind.module === 'Email Routing' &&
          (ind.category === 'Recipient Address Mismatch' ||
           ind.category === 'Recipient Address Mismatch (trusted)') &&
          (ind.toAddresses || []).length + (ind.ccAddresses || []).length > 1) {
        _addIndicatorWidget(
          CardService.newButtonSet()
            .addButton(
              CardService.newTextButton()
                .setText('View all addressees')
                .setOnClickAction(
                  CardService.newAction()
                    .setFunctionName('showAllAddressees')
                    .setParameters({
                      toAddresses: JSON.stringify(ind.toAddresses || []),
                      ccAddresses: JSON.stringify(ind.ccAddresses || [])
                    })
                )
            )
        );
      }
    });
  }

  // Single line at the bottom of the indicators list.
  _addIndicatorWidget(CardService.newDivider());

  // All indicator widgets above are always visible; only the legal notice
  // below is hidden behind "Show more".
  indicatorsSection.setNumUncollapsibleWidgets(_indicatorWidgetCount);

  // ── Legal Notice ──────────────────────────────────────────────────────────
  // Appended inside the collapsible indicators section so it is hidden behind
  // "Show more" by default and only revealed when the user expands the list.
  // Four-paragraph legal notice covering: no professional advice, accuracy
  // limitations, data privacy, and limitation of liability.  When threat
  // indicators are present the accuracy paragraph additionally notes that
  // any or all of them may be false positives.
  var disclaimerText = indicators.length > 0
    ? '<b>1. No Professional Advice.</b>\n' +
      'This application is provided for informational purposes only and does not constitute ' +
      'a comprehensive security assessment or professional cybersecurity advice. It is not a ' +
      'substitute for enterprise email security solutions.\n\n' +
      '<b>2. No Guarantee of Accuracy.</b>\n' +
      'The threat indicators identified above are generated by automated heuristic analysis ' +
      'and may include false positives \u2014 items flagged as potentially suspicious that are, ' +
      'in fact, legitimate. Conversely, the absence of additional threat indicators does not ' +
      'guarantee that this or any email is free from security risks, malicious content, or ' +
      'other threats. Additional risks may exist that are beyond the detection capabilities ' +
      'of this application.\n\n' +
      '<b>3. Data Privacy.</b>\n' +
      'All analysis is performed locally within your Google Workspace environment \u2014 no ' +
      'email content is transmitted to external servers.\n\n' +
      '<b>4. Limitation of Liability.</b>\n' +
      'This application is provided "as is" without warranty of any kind, express or implied. ' +
      'In no event shall the developer(s) be held liable for any damages arising from the use ' +
      'of this application. The user assumes sole responsibility for evaluating the safety of ' +
      'any email and for any actions taken in reliance upon the information provided herein.'
    : '<b>1. No Professional Advice.</b>\n' +
      'This application is provided for informational purposes only and does not constitute ' +
      'a comprehensive security assessment or professional cybersecurity advice. It is not a ' +
      'substitute for enterprise email security solutions.\n\n' +
      '<b>2. No Guarantee of Accuracy.</b>\n' +
      'The absence of threat indicators does not guarantee that this or any email is free ' +
      'from security risks, malicious content, or other threats. Additional risks may exist ' +
      'that are beyond the detection capabilities of this application.\n\n' +
      '<b>3. Data Privacy.</b>\n' +
      'All analysis is performed locally within your Google Workspace environment \u2014 no ' +
      'email content is transmitted to external servers.\n\n' +
      '<b>4. Limitation of Liability.</b>\n' +
      'This application is provided "as is" without warranty of any kind, express or implied. ' +
      'In no event shall the developer(s) be held liable for any damages arising from the use ' +
      'of this application. The user assumes sole responsibility for evaluating the safety of ' +
      'any email and for any actions taken in reliance upon the information provided herein.';

  indicatorsSection.addWidget(
    CardService.newTextParagraph().setText('<b>LEGAL NOTICE</b>')
  );
  indicatorsSection.addWidget(
    CardService.newTextParagraph().setText(disclaimerText)
  );

  return CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle('Forensic Email')
        .setSubtitle(result.wasTruncated ? 'Analysis of first ' + CONFIG.BODY_MAX_LENGTH + ' characters' : 'Analysis complete')
        .setImageUrl(FORENSIC_EMAIL_ICON_URL)
        .setImageStyle(CardService.ImageStyle.SQUARE)
        .setImageAltText('Forensic Email')
    )
    .addSection(riskSection)
    .addSection(indicatorsSection);
}

// ---------------------------------------------------------------------------
// buildHomepageCard — shown when add-on panel is opened outside an email
// ---------------------------------------------------------------------------
function buildHomepageCard() {
  var section = CardService.newCardSection()
    .addWidget(
      CardService.newTextParagraph()
        .setText('Open an email in Gmail to scan it automatically for phishing, spoofing, suspicious links, and other security threats.')
    )
    .addWidget(
      CardService.newTextParagraph()
        .setText('Use <b>\u22EE</b> Settings to enable or disable individual detection modules.')
    );

  return CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle('Forensic Email')
        .setSubtitle('Rule-based email security')
        .setImageUrl(FORENSIC_EMAIL_ICON_URL)
        .setImageStyle(CardService.ImageStyle.SQUARE)
        .setImageAltText('Forensic Email')
    )
    .addSection(section)
    .addSection(_buildStatisticsSection())
    .addSection(
      CardService.newCardSection()
        .addWidget(
          CardService.newTextParagraph().setText('Version ' + VERSION + ', Build ' + BUILD_NUMBER)
        )
        .addWidget(
          CardService.newButtonSet().addButton(
            CardService.newTextButton()
              .setText('Send Comments or Feedback')
              .setOpenLink(
                CardService.newOpenLink().setUrl(
                  'mailto:' + CONFIG.SUPPORT_EMAIL
                    + '?subject=' + encodeURIComponent('Feedback on Version ' + VERSION + ', build ' + BUILD_NUMBER)
                )
              )
          )
        )
    );
}

/**
 * Builds the Statistics card section shown on the homepage.
 * Always shows the all-time total scan count.  When the most recent scan
 * occurred today (in the user's local timezone) it also shows the number
 * of emails scanned today.  The section header includes the time of the
 * last scan so the user knows how current the data is.  A "Refresh
 * Statistics" button at the bottom forces a fresh rebuild via
 * refreshHomepage(), bypassing Gmail's homepage card cache.
 *
 * @returns {CardService.CardSection}
 */
function _buildStatisticsSection() {
  var section       = CardService.newCardSection();
  var refreshButton = CardService.newButtonSet().addButton(
    CardService.newTextButton()
      .setText('Refresh Statistics')
      .setOnClickAction(
        CardService.newAction().setFunctionName('refreshHomepage')
      )
  );

  var raw = PropertiesService.getUserProperties().getProperty(PROP_STATISTICS);
  if (!raw) {
    section.addWidget(CardService.newTextParagraph().setText('<b>Statistics</b>'));
    section.addWidget(
      CardService.newTextParagraph().setText('No emails scanned yet.')
    );
    section.addWidget(refreshButton);
    return section;
  }

  var stats   = JSON.parse(raw);
  var tz      = CalendarApp.getDefaultCalendar().getTimeZone();
  var today   = Utilities.formatDate(new Date(), tz, 'yyyy-MM-dd');
  var scanDay = stats.lastScanTime ? stats.lastScanTime.slice(0, 10) : null;
  var isToday = scanDay === today;

  // Section header: "Statistics as of 3:45 PM" (today) or
  // "Statistics as of Mar 7, 3:45 PM" (earlier date).
  var header = 'Statistics';
  if (stats.lastScanTime) {
    var scanDate = new Date(stats.lastScanTime);
    var timeStr  = isToday
      ? Utilities.formatDate(scanDate, tz, 'h:mm a')
      : Utilities.formatDate(scanDate, tz, 'MMM d, h:mm a');
    header = 'Statistics as of ' + timeStr;
  }
  section.addWidget(CardService.newTextParagraph().setText('<b>' + header + '</b>'));

  section.addWidget(
    CardService.newDecoratedText()
      .setTopLabel('Total emails scanned')
      .setText((stats.totalScanCount || 0).toLocaleString())
  );

  // Show today's count only when the last scan occurred today.
  if (isToday) {
    section.addWidget(
      CardService.newDecoratedText()
        .setTopLabel('Scanned today')
        .setText((stats.todayScanCount || 0).toLocaleString())
    );
  }

  section.addWidget(refreshButton);
  return section;
}

/**
 * Button action callback — rebuilds the homepage card with fresh data and
 * replaces the current card in the navigation stack.  Called by the
 * "Refresh Statistics" button; action callbacks bypass Gmail's homepage
 * card cache, so this always returns up-to-date statistics.
 *
 * @param {Object} e
 * @returns {ActionResponse}
 */
function refreshHomepage(e) {
  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().updateCard(buildHomepageCard().build())
    )
    .build();
}

// ---------------------------------------------------------------------------
// buildSettingsCard — module toggle switches, shown via ⚙ Settings
// ---------------------------------------------------------------------------
function buildSettingsCard(statusMessage) {
  var mods       = getModuleSettings();
  var saveAction = CardService.newAction().setFunctionName('saveModuleSettings');

  var section = CardService.newCardSection()
    .addWidget(CardService.newTextParagraph().setText('<b>Detection Modules</b>'));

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

// showHiddenElements, showFlaggedLinks, showAllAddressees, trust-switch
// helpers, and on*TrustSwitchChanged handlers live in TrustActions.gs.
// _formatSeverityBadge (below) is shared — both files use the same Apps Script
// global namespace.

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
function _formatRiskRating(rating, indicators) {
  switch ((rating || '').toUpperCase()) {
    case 'LOW':
      return (indicators && indicators.length === 0)
        ? '<font color="#2E7D32"><b>LOW</b></font>'
        : '<font color="#B8860B">LOW</font>';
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
    case 'low':         return '<font color="#B8860B">[LOW]</font>';
    case 'medium':      return '<font color="#CC6600"><b>[\u26A0\uFE0F MEDIUM]</b></font>';
    case 'high':        return '<font color="#CC0000"><b>[\u26A0\uFE0F HIGH \u26A0\uFE0F]</b></font>';
    case 'critical':    return '<font color="#8B0000"><b>[\uD83D\uDEA8 CRITICAL \uD83D\uDEA8]</b></font>';
    // Info indicators are purely informational observations that carry no risk
    // signal. Displayed in blue to distinguish them from risk indicators.
    case 'info':        return '<font color="#0277BD">[INFO]</font>';
    // Allowlisted indicators have been reviewed by the user and confirmed as
    // not a threat. Displayed in green with a checkmark to distinguish them
    // from active risk indicators without hiding them from the indicator list.
    case 'allowlisted': return '<font color="#2E7D32">[\u2713 ALLOWLISTED]</font>';
    default:            return '[' + (severity || '?').toUpperCase() + ']';
  }
}
