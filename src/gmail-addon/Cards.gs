// Cards.gs — All CardService card builders for the Forensic Email add-on.
//
// Module configuration (labels, hints, keys) lives in DETECTION_MODULES in
// Config.gs — the single source of truth shared by Cards.gs, Settings.gs,
// and Analyzer.gs.

// ---------------------------------------------------------------------------
// buildResultCard — the main analysis output
// ---------------------------------------------------------------------------

// Icon served from the public artifacts GitHub repo.
var FORENSIC_EMAIL_ICON_URL =
  'https://raw.githubusercontent.com/mgrand/forensic-email-public-artifacts/master/icons/icon128.png';

// Icon for Anchor Text Mismatch indicators; served from the public artifacts GitHub repo.
var ANCHOR_MISMATCH_ICON_URL =
  'https://raw.githubusercontent.com/mgrand/forensic-email-public-artifacts/master/icons/icon48.png';

// ---------------------------------------------------------------------------
// Trust switch configuration — data-driven definitions for all trust toggles
// ---------------------------------------------------------------------------

// Each entry describes one type of trust switch that can appear on an indicator.
// _buildTrustSwitchWidget() uses this table to render the correct switch for
// any matching indicator, eliminating the repetitive per-category blocks.
//
// Fields:
//   module        — indicator module name to match
//   category      — base category name (without ' (trusted)' suffix)
//   keyField      — indicator field holding the trust key value
//   fieldPrefix   — CardService switch fieldName prefix
//   handler       — Apps Script function name for the switch onChange action
//   paramKey      — parameter key name passed to the handler
//   textFn        — function(ind) returning the switch label text
//   iconUrl       — optional icon URL for the switch widget
var TRUST_SWITCH_DEFS = [
  {
    module: 'Link Analysis', category: 'Anchor Text Mismatch',
    keyField: 'trustDomain', fieldPrefix: 'trust_',
    handler: 'onTrustSwitchChanged', paramKey: 'domain',
    textFn: function(ind) { return 'Trust links actually going to ' + ind.trustDomain; },
    iconUrl: ANCHOR_MISMATCH_ICON_URL
  },
  {
    module: 'Link Analysis', category: 'Embedded Public Suffix',
    keyField: 'trustDomain', fieldPrefix: 'trust_embedded_',
    handler: 'onEmbeddedSuffixTrustSwitchChanged', paramKey: 'domain',
    textFn: function(ind) { return 'Trust links to ' + ind.trustDomain; },
    iconUrl: ANCHOR_MISMATCH_ICON_URL
  },
  {
    module: 'Email Routing', category: 'Reply-To Mismatch',
    keyField: 'domainPair', fieldPrefix: 'trust_reply_to_',
    handler: 'onReplyToTrustSwitchChanged', paramKey: 'domainPair',
    selectedField: 'isDomainTrusted',
    textFn: function(ind) {
      var parts = ind.domainPair.split(' ');
      return 'Trust email from ' + parts[0] + ' with a reply-to of ' + parts[1] + '.';
    }
  },
  {
    module: 'Email Routing', category: 'Reply-To Mismatch',
    keyField: 'addressPair', fieldPrefix: 'trust_reply_to_addr_',
    handler: 'onReplyToAddressTrustSwitchChanged', paramKey: 'addressPair',
    selectedField: 'isAddressTrusted',
    hiddenWhenField: 'isDomainTrusted',
    textFn: function(ind) {
      var parts = ind.addressPair.split(' ');
      return 'Trust email from ' + parts[0] + ' with a reply-to of ' + parts[1] + '.';
    }
  },
  {
    module: 'Email Routing', category: 'Sender Header Mismatch',
    keyField: 'domainPair', fieldPrefix: 'trust_sender_',
    handler: 'onSenderTrustSwitchChanged', paramKey: 'domainPair',
    textFn: function(ind) {
      var parts = ind.domainPair.split(' ');
      return 'Trust email from ' + parts[0] + ' submitted via ' + parts[1] + '.';
    }
  },
  {
    module: 'Email Routing', category: 'Return-Path Mismatch',
    keyField: 'domainPair', fieldPrefix: 'trust_return_path_',
    handler: 'onReturnPathTrustSwitchChanged', paramKey: 'domainPair',
    textFn: function(ind) {
      var parts = ind.domainPair.split(' ');
      return 'Trust email from ' + parts[0] + ' with bounces going to ' + parts[1] + '.';
    }
  },
  {
    module: 'Email Routing', category: 'Mass Multi-Domain Recipient List',
    keyField: 'fromAddress', fieldPrefix: 'trust_mass_recipient_from_',
    handler: 'onMassRecipientTrustSwitchChanged', paramKey: 'fromAddress',
    textFn: function(ind) { return 'Trust mass-recipient emails from ' + ind.fromAddress + '.'; }
  },
  {
    module: 'HTML Manipulation', category: 'Image-Heavy Email',
    keyField: 'fromAddress', fieldPrefix: 'trust_image_heavy_from_',
    handler: 'onImageHeavyTrustSwitchChanged', paramKey: 'fromAddress',
    textFn: function(ind) { return 'Trust image-heavy emails from ' + ind.fromAddress + '.'; }
  },
  {
    module: 'Urgency Language', category: 'Threats & Intimidation',
    keyField: 'senderDomain', fieldPrefix: 'trust_threats_from_',
    handler: 'onThreatsTrustSwitchChanged', paramKey: 'senderDomain',
    textFn: function(ind) { return 'Trust threat-language emails from ' + ind.senderDomain + '.'; }
  },
  {
    module: 'Email Routing', category: 'Recipient Address Mismatch',
    keyField: 'toAddress', fieldPrefix: 'trust_recipient_mismatch_',
    handler: 'onRecipientMismatchTrustSwitchChanged', paramKey: 'toAddress',
    textFn: function(ind) {
      return ind.toAddress + ' is expected to forward emails to ' + ind.deliveredToAddress + '.';
    }
  }
];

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
      CardService.newTextParagraph().setText('<font size="+1"><b>Risk Assessment</b></font>')
    )
    .addWidget(
      CardService.newTextParagraph()
        .setText('<font size="+1">' + _formatRiskRating(riskRating, result.indicators) + ' risk</font>')
    )
    .addWidget(
      CardService.newTextParagraph().setText('<font size="+1">' + summary + '</font>')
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
  indicators.sort(function(a, b) {
    var aOrder = SEVERITY_ORDER.hasOwnProperty(a.severity) ? SEVERITY_ORDER[a.severity] : 3;
    var bOrder = SEVERITY_ORDER.hasOwnProperty(b.severity) ? SEVERITY_ORDER[b.severity] : 3;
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

      // Tracking Pixels indicators get a "View IMG Elements" button.
      if (ind.module === 'HTML Manipulation' && ind.category === 'Tracking Pixels') {
        _addIndicatorWidget(
          CardService.newButtonSet()
            .addButton(
              CardService.newTextButton()
                .setText('View IMG Elements')
                .setOnClickAction(
                  CardService.newAction()
                    .setFunctionName('showTrackingPixels')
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

      // Link Analysis indicators get a "View Links" button.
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

        // Render a trust switch above View Links if one is defined for this category.
        var linkTrustRendered = _renderTrustSwitch(ind, _addIndicatorWidget);
        _addIndicatorWidget(viewLinksButtonSet);
      } else {
        // Non-link indicators: render trust switch if one matches.
        _renderTrustSwitch(ind, _addIndicatorWidget);
      }

      // Recipient Address Mismatch: "View all addressees" button when multiple
      // recipients are present across To and Cc headers.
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
  var tz      = _getUserTimezone();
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
  var mods           = getModuleSettings();
  var onChangeAction = CardService.newAction().setFunctionName('onModuleToggleChanged');

  var section = CardService.newCardSection()
    .addWidget(CardService.newTextParagraph().setText('<b>Detection Modules</b>'));

  if (statusMessage) {
    section.addWidget(
      CardService.newTextParagraph().setText(statusMessage)
    );
  }

  DETECTION_MODULES.forEach(function(mod) {
    var sw = CardService.newSwitch()
      .setFieldName(mod.key)
      .setValue('true')
      .setSelected(mods[mod.modKey])
      .setOnChangeAction(onChangeAction);

    section.addWidget(
      CardService.newDecoratedText()
        .setText(mod.label)
        .setBottomLabel(mod.hint)
        .setSwitchControl(sw)
        .setWrapText(true)
    );
  });

  // --- Timezone section ---
  var currentTz = PropertiesService.getUserProperties()
                    .getProperty(PROP_USER_TIMEZONE) || 'America/New_York';

  var tzSelect = CardService.newSelectionInput()
    .setType(CardService.SelectionInputType.DROPDOWN)
    .setFieldName(PROP_USER_TIMEZONE)
    .setTitle('Timezone')
    .setOnChangeAction(onChangeAction);

  TIMEZONE_OPTIONS.forEach(function(opt) {
    tzSelect.addItem(opt.label, opt.value, opt.value === currentTz);
  });

  var tzSection = CardService.newCardSection()
    .addWidget(CardService.newTextParagraph().setText('<b>Timezone</b>'))
    .addWidget(
      CardService.newTextParagraph()
        .setText('Used for the daily scan counter and timestamp display.')
    )
    .addWidget(tzSelect);

  return CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle('Settings')
        .setSubtitle('Forensic Email')
    )
    .addSection(tzSection)
    .addSection(section);
}

// showHiddenElements, showFlaggedLinks, showAllAddressees, trust-switch
// helpers, and on*TrustSwitchChanged handlers live in TrustActions.gs.
// _formatSeverityBadge (below) is shared — both files use the same Apps Script
// global namespace.

// ---------------------------------------------------------------------------
// Trust switch renderer
// ---------------------------------------------------------------------------

/**
 * Checks whether the given indicator matches any entry in TRUST_SWITCH_DEFS
 * and, if so, builds and adds the appropriate trust-switch widget via addFn.
 * Returns true if a switch was rendered, false otherwise.
 *
 * @param {Object}   ind   - The indicator object.
 * @param {Function} addFn - Callback to add a widget (e.g. _addIndicatorWidget).
 * @returns {boolean}
 */
function _renderTrustSwitch(ind, addFn) {
  var baseCategory = ind.category.replace(/ \(trusted\)$/, '');
  var rendered = false;
  for (var i = 0; i < TRUST_SWITCH_DEFS.length; i++) {
    var def = TRUST_SWITCH_DEFS[i];
    if (ind.module !== def.module || baseCategory !== def.category) continue;
    if (!ind[def.keyField]) continue;
    if (def.hiddenWhenField && ind[def.hiddenWhenField]) continue;

    var isTrusted = def.selectedField
        ? !!ind[def.selectedField]
        : ind.category !== baseCategory; // has ' (trusted)' suffix
    var keyValue  = ind[def.keyField];
    var params    = {};
    params[def.paramKey] = keyValue;

    var trustSwitch = CardService.newSwitch()
      .setFieldName(def.fieldPrefix + keyValue)
      .setValue('true')
      .setSelected(isTrusted)
      .setOnChangeAction(
        CardService.newAction()
          .setFunctionName(def.handler)
          .setParameters(params)
      );

    var widget = CardService.newDecoratedText()
      .setText(def.textFn(ind))
      .setSwitchControl(trustSwitch)
      .setWrapText(true);

    if (def.iconUrl) {
      widget.setStartIcon(CardService.newIconImage().setIconUrl(def.iconUrl));
    }

    addFn(widget);
    rendered = true;
  }
  return rendered;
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
