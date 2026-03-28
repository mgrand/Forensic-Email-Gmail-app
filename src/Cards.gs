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
  // Collapsible so the card stays compact; first 3 indicators always visible.
  var indicatorsSection = CardService.newCardSection()
    .setCollapsible(true)
    .setNumUncollapsibleWidgets(4);
  indicatorsSection.addWidget(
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
    indicatorsSection.addWidget(
      CardService.newTextParagraph()
        .setText('No threat indicators detected. This email passed all active checks.')
    );
  } else {
    indicators.forEach(function(ind, idx) {
      // Separator between indicators; the closing divider at the section
      // bottom handles the line after the last one.
      if (idx > 0) {
        indicatorsSection.addWidget(CardService.newDivider());
      }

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
          indicatorsSection.addWidget(
            CardService.newDecoratedText()
              .setText('Trust links actually going to ' + ind.trustDomain)
              .setSwitchControl(trustSwitch)
              .setStartIcon(CardService.newIconImage().setIconUrl(ANCHOR_MISMATCH_ICON_URL))
              .setWrapText(true)
          );
          indicatorsSection.addWidget(viewLinksButtonSet);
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
          indicatorsSection.addWidget(
            CardService.newDecoratedText()
              .setText('Trust links to ' + ind.trustDomain)
              .setSwitchControl(embTrustSwitch)
              .setStartIcon(CardService.newIconImage().setIconUrl(ANCHOR_MISMATCH_ICON_URL))
              .setWrapText(true)
          );
          indicatorsSection.addWidget(viewLinksButtonSet);
        } else {
          indicatorsSection.addWidget(viewLinksButtonSet);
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
        indicatorsSection.addWidget(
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
        indicatorsSection.addWidget(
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
        indicatorsSection.addWidget(
          CardService.newDecoratedText()
            .setText('Trust email from ' + rpParts[0] + ' with bounces going to ' + rpParts[1] + '.')
            .setSwitchControl(rpSwitch)
            .setWrapText(true)
        );
      }

      if (ind.module === 'HTML Manipulation' &&
          (ind.category === 'Image-Heavy Email' ||
           ind.category === 'Image-Heavy Email (trusted)') &&
          ind.senderDomain) {
        var ihIsTrusted = ind.category === 'Image-Heavy Email (trusted)';
        var ihSwitch = CardService.newSwitch()
          .setFieldName('trust_image_heavy_' + ind.senderDomain)
          .setValue('true')
          .setSelected(ihIsTrusted)
          .setOnChangeAction(
            CardService.newAction()
              .setFunctionName('onImageHeavyTrustSwitchChanged')
              .setParameters({ senderDomain: ind.senderDomain })
          );
        indicatorsSection.addWidget(
          CardService.newDecoratedText()
            .setText('Trust image-heavy emails from ' + ind.senderDomain + '.')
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
        indicatorsSection.addWidget(
          CardService.newDecoratedText()
            .setText('Trust threat-language emails from ' + ind.senderDomain + '.')
            .setSwitchControl(tiSwitch)
            .setWrapText(true)
        );
      }

      if (ind.module === 'Email Routing' &&
          ind.category === 'Recipient Address Mismatch' &&
          (ind.toAddresses || []).length + (ind.ccAddresses || []).length > 1) {
        indicatorsSection.addWidget(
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

  // Single line at the bottom of the last section (no framework separator follows it).
  indicatorsSection.addWidget(CardService.newDivider());

  // ── Legal Notice ──────────────────────────────────────────────────────────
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

  var disclaimerSection = CardService.newCardSection()
    .addWidget(
      CardService.newTextParagraph().setText('<b>LEGAL NOTICE</b>')
    )
    .addWidget(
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
    .addSection(indicatorsSection)
    .addSection(disclaimerSection);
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
          CardService.newTextParagraph().setText('Version Beta 1, Build ' + BUILD_NUMBER)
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
  // 'suspicious' → Hidden Text (LOW); 'ambiguous' → Possible Hidden Text (LOW).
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
        .setCollapsible(idx > 0)   // first element open, rest collapsed
        .setNumUncollapsibleWidgets(0);
      section.addWidget(
        CardService.newTextParagraph()
          .setText('<b>Element ' + (idx + 1) + ' \u00B7 &lt;' + s.tag + '&gt;  ' + severityLabel + '</b>')
      );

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
// showFlaggedLinks — detail card pushed by the "View Links" button
// ---------------------------------------------------------------------------

/**
 * Button action handler. Reads the flagged-link data stored during the most
 * recent analysis and pushes a card listing every link for the requested
 * category, separated by horizontal dividers.
 *
 * For most categories each item is a plain URL string. For Anchor Text
 * Mismatch each item is an object { display, actual, textDomain, urlDomain }
 * and two rows are shown: the text the link displayed and the actual URL.
 *
 * @param {Object} e - Add-on event object; e.commonEventObject.parameters.category
 *   must equal one of the Link Analysis category strings.
 */
function showFlaggedLinks(e) {
  var category = ((e.commonEventObject || {}).parameters || {}).category || '';

  var cardBuilder = CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle(category || 'Flagged Links')
        .setSubtitle('Detected during last analysis')
    );

  var raw;
  try {
    raw = PropertiesService.getUserProperties().getProperty('fe_link_indicators');
  } catch (err) { raw = null; }

  var linkData = raw ? JSON.parse(raw) : {};
  var links    = linkData[category] || [];

  var section = CardService.newCardSection();

  if (links.length === 0) {
    section.addWidget(
      CardService.newTextParagraph()
        .setText('No link data available. Re-open the email to refresh the analysis.')
    );
  } else {
    links.forEach(function(link, idx) {
      if (idx > 0) section.addWidget(CardService.newDivider());

      if (typeof link === 'string') {
        // Legacy plain URL string — fallback for older stored data.
        section.addWidget(
          CardService.newTextParagraph().setText(link)
        );
      } else if (link.url !== undefined) {
        // Standard link object: { url, text }
        if (link.text && link.text !== link.url) {
          section.addWidget(
            CardService.newDecoratedText()
              .setTopLabel('Display text')
              .setText(link.text)
              .setWrapText(true)
          );
        }
        section.addWidget(
          CardService.newDecoratedText()
            .setTopLabel('URL')
            .setText(link.url)
            .setWrapText(true)
        );
      } else {
        // Anchor Text Mismatch: { display, actual, textDomain, urlDomain }
        section.addWidget(
          CardService.newDecoratedText()
            .setTopLabel('Displayed as')
            .setText(link.display || link.textDomain || '(unknown)')
            .setWrapText(true)
        );
        section.addWidget(
          CardService.newDecoratedText()
            .setTopLabel('Actual URL')
            .setText(link.actual || '(unknown)')
            .setWrapText(true)
        );
      }
    });
  }

  cardBuilder.addSection(section);

  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().pushCard(cardBuilder.build())
    )
    .build();
}

// ---------------------------------------------------------------------------
// showAllAddressees — detail card pushed by the "View all addressees" button
// ---------------------------------------------------------------------------

/**
 * Button action handler. Receives the To and Cc address lists serialized as
 * JSON strings and pushes a card listing every stated recipient organized by
 * header, so the user can see the full audience of the email.
 *
 * @param {Object} e - Add-on event object; e.commonEventObject.parameters must
 *   contain toAddresses and ccAddresses as JSON-stringified arrays.
 */
function showAllAddressees(e) {
  var params      = (e.commonEventObject || {}).parameters || {};
  var toAddresses = JSON.parse(params.toAddresses || '[]');
  var ccAddresses = JSON.parse(params.ccAddresses || '[]');

  var cardBuilder = CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle('Email Addressees')
        .setSubtitle('Stated recipients of this email')
    );

  if (toAddresses.length > 0) {
    var toSection = CardService.newCardSection().setHeader('To');
    toAddresses.forEach(function(addr) {
      toSection.addWidget(
        CardService.newDecoratedText().setText(addr).setWrapText(true)
      );
    });
    cardBuilder.addSection(toSection);
  }

  if (ccAddresses.length > 0) {
    var ccSection = CardService.newCardSection().setHeader('Cc');
    ccAddresses.forEach(function(addr) {
      ccSection.addWidget(
        CardService.newDecoratedText().setText(addr).setWrapText(true)
      );
    });
    cardBuilder.addSection(ccSection);
  }

  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().pushCard(cardBuilder.build())
    )
    .build();
}

// ---------------------------------------------------------------------------
// Anchor Text Mismatch trust management
// ---------------------------------------------------------------------------

/**
 * Switch onChange handler for the "I trust links to <domain>" toggle on
 * Anchor Text Mismatch indicators.  Toggling ON stores a trustedMismatch
 * property; toggling OFF deletes it.  Either way the result card is rebuilt
 * immediately so severity and risk rating update without a page re-open.
 */
function onTrustSwitchChanged(e) {
  var params    = (e.commonEventObject || {}).parameters || {};
  var domain    = params.domain || '';
  var isTrusted = ((e.formInput || {})['trust_' + domain]) === 'true';

  var props = PropertiesService.getUserProperties();

  if (domain) {
    if (isTrusted) {
      var now       = new Date();
      var timestamp = Utilities.formatDate(now, 'UTC', "yyyy-MM-dd'T'HH:mm:ss") + 'Z';
      props.setProperty('trustedMismatch.' + domain, timestamp);
    } else {
      props.deleteProperty('trustedMismatch.' + domain);
    }
  }

  var raw = props.getProperty(PROP_LAST_RESULT);
  if (!raw) {
    return CardService.newActionResponseBuilder()
      .setNavigation(
        CardService.newNavigation()
          .updateCard(buildResultCard({ riskRating: 'LOW', indicators: [] }).build())
      )
      .build();
  }

  var result = JSON.parse(raw);

  // Extract allAnchorMismatches from whichever mismatch indicator has it.
  var allPairs = null;
  result.indicators.forEach(function(ind) {
    if ((ind.category === 'Anchor Text Mismatch' ||
         ind.category === 'Anchor Text Mismatch (trusted)') &&
        ind.allAnchorMismatches) {
      allPairs = ind.allAnchorMismatches;
    }
  });

  // Remove all existing Anchor Text Mismatch indicators.
  result.indicators = result.indicators.filter(function(ind) {
    return ind.category !== 'Anchor Text Mismatch' &&
           ind.category !== 'Anchor Text Mismatch (trusted)';
  });

  // Re-build both indicators based on current trust state.
  if (allPairs) {
    var currentProps = props.getProperties();
    var rebuilt = _buildAnchorMismatchIndicators(allPairs, currentProps);
    rebuilt.indicators.forEach(function(ind) { result.indicators.push(ind); });

    // Update the stored link data so "View Links" reflects the new split.
    try {
      var rawLinks = props.getProperty('fe_link_indicators');
      var linkData = rawLinks ? JSON.parse(rawLinks) : {};
      delete linkData['Anchor Text Mismatch'];
      delete linkData['Anchor Text Mismatch (trusted)'];
      if (rebuilt.untrustedLinks.length > 0) linkData['Anchor Text Mismatch']           = rebuilt.untrustedLinks;
      if (rebuilt.trustedLinks.length > 0)   linkData['Anchor Text Mismatch (trusted)'] = rebuilt.trustedLinks;
      props.setProperty('fe_link_indicators', JSON.stringify(linkData));
    } catch (err) { /* non-fatal */ }
  }

  // Recalculate risk rating and summary.
  result.riskRating = _aggregateRisk(result.indicators);
  var mods = getModuleSettings();
  result.summary = _buildSummary(result.riskRating, result.indicators, mods);

  // Persist updated result.
  try {
    props.setProperty(PROP_LAST_RESULT, JSON.stringify(result));
  } catch (err) { /* non-fatal */ }

  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().updateCard(buildResultCard(result).build())
    )
    .build();
}

// ---------------------------------------------------------------------------
// Embedded Public Suffix trust management
// ---------------------------------------------------------------------------

/**
 * Switch onChange handler for the "Trust links to <domain>" toggle on
 * Embedded Public Suffix indicators.  Toggling ON stores a
 * trustedEmbeddedSuffix property; toggling OFF deletes it.  Either way the
 * result card is rebuilt immediately so severity and risk rating update
 * without a page re-open.  Mirrors onTrustSwitchChanged.
 */
function onEmbeddedSuffixTrustSwitchChanged(e) {
  var params    = (e.commonEventObject || {}).parameters || {};
  var domain    = params.domain || '';
  var isTrusted = ((e.formInput || {})['trust_embedded_' + domain]) === 'true';

  var props = PropertiesService.getUserProperties();

  if (domain) {
    if (isTrusted) {
      var now       = new Date();
      var timestamp = Utilities.formatDate(now, 'UTC', "yyyy-MM-dd'T'HH:mm:ss") + 'Z';
      props.setProperty('trustedEmbeddedSuffix.' + domain, timestamp);
    } else {
      props.deleteProperty('trustedEmbeddedSuffix.' + domain);
    }
  }

  var raw = props.getProperty(PROP_LAST_RESULT);
  if (!raw) {
    return CardService.newActionResponseBuilder()
      .setNavigation(
        CardService.newNavigation()
          .updateCard(buildResultCard({ riskRating: 'LOW', indicators: [] }).build())
      )
      .build();
  }

  var result = JSON.parse(raw);

  // Extract allEmbeddedSuffixLinks from whichever embedded suffix indicator has it.
  var allLinks = null;
  result.indicators.forEach(function(ind) {
    if ((ind.category === 'Embedded Public Suffix' ||
         ind.category === 'Embedded Public Suffix (trusted)') &&
        ind.allEmbeddedSuffixLinks) {
      allLinks = ind.allEmbeddedSuffixLinks;
    }
  });

  // Remove all existing Embedded Public Suffix indicators.
  result.indicators = result.indicators.filter(function(ind) {
    return ind.category !== 'Embedded Public Suffix' &&
           ind.category !== 'Embedded Public Suffix (trusted)';
  });

  // Re-build all indicators based on current trust state.
  if (allLinks) {
    var currentProps = props.getProperties();
    var rebuilt = _buildEmbeddedSuffixIndicators(allLinks, currentProps);
    rebuilt.indicators.forEach(function(ind) { result.indicators.push(ind); });

    // Update the stored link data so "View Links" reflects the new split.
    try {
      var rawLinks = props.getProperty('fe_link_indicators');
      var linkData = rawLinks ? JSON.parse(rawLinks) : {};
      delete linkData['Embedded Public Suffix'];
      delete linkData['Embedded Public Suffix (trusted)'];
      if (rebuilt.untrustedLinks.length > 0) linkData['Embedded Public Suffix']           = rebuilt.untrustedLinks;
      if (rebuilt.trustedLinks.length > 0)   linkData['Embedded Public Suffix (trusted)'] = rebuilt.trustedLinks;
      props.setProperty('fe_link_indicators', JSON.stringify(linkData));
    } catch (err) { /* non-fatal */ }
  }

  // Recalculate risk rating and summary.
  result.riskRating = _aggregateRisk(result.indicators);
  var mods = getModuleSettings();
  result.summary = _buildSummary(result.riskRating, result.indicators, mods);

  // Persist updated result.
  try {
    props.setProperty(PROP_LAST_RESULT, JSON.stringify(result));
  } catch (err) { /* non-fatal */ }

  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().updateCard(buildResultCard(result).build())
    )
    .build();
}

// ---------------------------------------------------------------------------
// Reply-To Mismatch trust management
// ---------------------------------------------------------------------------

/**
 * Switch onChange handler for the "Trust email from <from> with a reply-to
 * of <replyTo>" toggle on Reply-To Mismatch indicators.  Toggling ON stores
 * a trustedReplyTo property keyed on the sender/reply-to domain pair (e.g.
 * "trustedReplyTo.a.com b.com"); toggling OFF deletes it.  The result card
 * is rebuilt immediately so severity and risk rating update without a page
 * re-open.  Mirrors onTrustSwitchChanged and onEmbeddedSuffixTrustSwitchChanged.
 */
function onReplyToTrustSwitchChanged(e) {
  var params     = (e.commonEventObject || {}).parameters || {};
  var domainPair = params.domainPair || '';
  var isTrusted  = ((e.formInput || {})['trust_reply_to_' + domainPair]) === 'true';

  var props = PropertiesService.getUserProperties();

  if (domainPair) {
    if (isTrusted) {
      var now       = new Date();
      var timestamp = Utilities.formatDate(now, 'UTC', "yyyy-MM-dd'T'HH:mm:ss") + 'Z';
      props.setProperty('trustedReplyTo.' + domainPair, timestamp);
    } else {
      props.deleteProperty('trustedReplyTo.' + domainPair);
    }
  }

  var raw = props.getProperty(PROP_LAST_RESULT);
  if (!raw) {
    return CardService.newActionResponseBuilder()
      .setNavigation(
        CardService.newNavigation()
          .updateCard(buildResultCard({ riskRating: 'LOW', indicators: [] }).build())
      )
      .build();
  }

  var result = JSON.parse(raw);

  // Flip the severity and category of the single Reply-To Mismatch indicator.
  result.indicators.forEach(function(ind) {
    if (ind.category === 'Reply-To Mismatch' ||
        ind.category === 'Reply-To Mismatch (trusted)') {
      ind.severity = isTrusted ? 'allowlisted' : 'medium';
      ind.category = isTrusted ? 'Reply-To Mismatch (trusted)' : 'Reply-To Mismatch';
    }
  });

  result.riskRating = _aggregateRisk(result.indicators);
  var mods = getModuleSettings();
  result.summary = _buildSummary(result.riskRating, result.indicators, mods);

  try {
    props.setProperty(PROP_LAST_RESULT, JSON.stringify(result));
  } catch (err) { /* non-fatal */ }

  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().updateCard(buildResultCard(result).build())
    )
    .build();
}

// ---------------------------------------------------------------------------
// Sender Header Mismatch trust management
// ---------------------------------------------------------------------------

/**
 * Switch onChange handler for the "Trust email from <from> submitted via
 * <sender>" toggle on Sender Header Mismatch indicators.  Mirrors
 * onReplyToTrustSwitchChanged.
 */
function onSenderTrustSwitchChanged(e) {
  var params     = (e.commonEventObject || {}).parameters || {};
  var domainPair = params.domainPair || '';
  var isTrusted  = ((e.formInput || {})['trust_sender_' + domainPair]) === 'true';

  var props = PropertiesService.getUserProperties();

  if (domainPair) {
    if (isTrusted) {
      var now       = new Date();
      var timestamp = Utilities.formatDate(now, 'UTC', "yyyy-MM-dd'T'HH:mm:ss") + 'Z';
      props.setProperty('trustedSender.' + domainPair, timestamp);
    } else {
      props.deleteProperty('trustedSender.' + domainPair);
    }
  }

  var raw = props.getProperty(PROP_LAST_RESULT);
  if (!raw) {
    return CardService.newActionResponseBuilder()
      .setNavigation(
        CardService.newNavigation()
          .updateCard(buildResultCard({ riskRating: 'LOW', indicators: [] }).build())
      )
      .build();
  }

  var result = JSON.parse(raw);

  result.indicators.forEach(function(ind) {
    if (ind.category === 'Sender Header Mismatch' ||
        ind.category === 'Sender Header Mismatch (trusted)') {
      ind.severity = isTrusted ? 'allowlisted' : 'low';
      ind.category = isTrusted ? 'Sender Header Mismatch (trusted)' : 'Sender Header Mismatch';
    }
  });

  result.riskRating = _aggregateRisk(result.indicators);
  var mods = getModuleSettings();
  result.summary = _buildSummary(result.riskRating, result.indicators, mods);

  try {
    props.setProperty(PROP_LAST_RESULT, JSON.stringify(result));
  } catch (err) { /* non-fatal */ }

  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().updateCard(buildResultCard(result).build())
    )
    .build();
}

// ---------------------------------------------------------------------------
// Return-Path Mismatch trust management
// ---------------------------------------------------------------------------

/**
 * Switch onChange handler for the "Trust email from <from> with bounces going
 * to <returnPath>" toggle on Return-Path Mismatch indicators.  Mirrors
 * onReplyToTrustSwitchChanged.
 */
function onReturnPathTrustSwitchChanged(e) {
  var params     = (e.commonEventObject || {}).parameters || {};
  var domainPair = params.domainPair || '';
  var isTrusted  = ((e.formInput || {})['trust_return_path_' + domainPair]) === 'true';

  var props = PropertiesService.getUserProperties();

  if (domainPair) {
    if (isTrusted) {
      var now       = new Date();
      var timestamp = Utilities.formatDate(now, 'UTC', "yyyy-MM-dd'T'HH:mm:ss") + 'Z';
      props.setProperty('trustedReturnPath.' + domainPair, timestamp);
    } else {
      props.deleteProperty('trustedReturnPath.' + domainPair);
    }
  }

  var raw = props.getProperty(PROP_LAST_RESULT);
  if (!raw) {
    return CardService.newActionResponseBuilder()
      .setNavigation(
        CardService.newNavigation()
          .updateCard(buildResultCard({ riskRating: 'LOW', indicators: [] }).build())
      )
      .build();
  }

  var result = JSON.parse(raw);

  result.indicators.forEach(function(ind) {
    if (ind.category === 'Return-Path Mismatch' ||
        ind.category === 'Return-Path Mismatch (trusted)') {
      ind.severity = isTrusted ? 'allowlisted' : 'low';
      ind.category = isTrusted ? 'Return-Path Mismatch (trusted)' : 'Return-Path Mismatch';
    }
  });

  result.riskRating = _aggregateRisk(result.indicators);
  var mods = getModuleSettings();
  result.summary = _buildSummary(result.riskRating, result.indicators, mods);

  try {
    props.setProperty(PROP_LAST_RESULT, JSON.stringify(result));
  } catch (err) { /* non-fatal */ }

  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().updateCard(buildResultCard(result).build())
    )
    .build();
}

// ---------------------------------------------------------------------------
// Image-Heavy Email trust management
// ---------------------------------------------------------------------------

/**
 * Switch onChange handler for the "Trust image-heavy emails from <domain>"
 * toggle on Image-Heavy Email indicators.  Toggling ON stores a
 * trustedImageHeavy property; toggling OFF deletes it.  The result card is
 * rebuilt immediately so severity and risk rating update without a page
 * re-open.  Mirrors onReplyToTrustSwitchChanged.
 */
function onImageHeavyTrustSwitchChanged(e) {
  var params       = (e.commonEventObject || {}).parameters || {};
  var senderDomain = params.senderDomain || '';
  var isTrusted    = ((e.formInput || {})['trust_image_heavy_' + senderDomain]) === 'true';

  var props = PropertiesService.getUserProperties();

  if (senderDomain) {
    if (isTrusted) {
      var now       = new Date();
      var timestamp = Utilities.formatDate(now, 'UTC', "yyyy-MM-dd'T'HH:mm:ss") + 'Z';
      props.setProperty('trustedImageHeavy.' + senderDomain, timestamp);
    } else {
      props.deleteProperty('trustedImageHeavy.' + senderDomain);
    }
  }

  var raw = props.getProperty(PROP_LAST_RESULT);
  if (!raw) {
    return CardService.newActionResponseBuilder()
      .setNavigation(
        CardService.newNavigation()
          .updateCard(buildResultCard({ riskRating: 'LOW', indicators: [] }).build())
      )
      .build();
  }

  var result = JSON.parse(raw);

  result.indicators.forEach(function(ind) {
    if (ind.category === 'Image-Heavy Email' ||
        ind.category === 'Image-Heavy Email (trusted)') {
      ind.severity = isTrusted ? 'allowlisted' : 'medium';
      ind.category = isTrusted ? 'Image-Heavy Email (trusted)' : 'Image-Heavy Email';
    }
  });

  result.riskRating = _aggregateRisk(result.indicators);
  var mods = getModuleSettings();
  result.summary = _buildSummary(result.riskRating, result.indicators, mods);

  try {
    props.setProperty(PROP_LAST_RESULT, JSON.stringify(result));
  } catch (err) { /* non-fatal */ }

  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().updateCard(buildResultCard(result).build())
    )
    .build();
}

// ---------------------------------------------------------------------------
// Threats & Intimidation trust management
// ---------------------------------------------------------------------------

/**
 * Switch onChange handler for the "Trust threat-language emails from <domain>"
 * toggle on Threats & Intimidation indicators.  Toggling ON stores a
 * trustedThreatsFrom property keyed on the sender domain; toggling OFF deletes
 * it.  The result card is rebuilt immediately so severity and risk rating
 * update without a page re-open.  Mirrors onImageHeavyTrustSwitchChanged.
 */
function onThreatsTrustSwitchChanged(e) {
  var params       = (e.commonEventObject || {}).parameters || {};
  var senderDomain = params.senderDomain || '';
  var isTrusted    = ((e.formInput || {})['trust_threats_from_' + senderDomain]) === 'true';

  var props = PropertiesService.getUserProperties();

  if (senderDomain) {
    if (isTrusted) {
      var now       = new Date();
      var timestamp = Utilities.formatDate(now, 'UTC', "yyyy-MM-dd'T'HH:mm:ss") + 'Z';
      props.setProperty('trustedThreatsFrom.' + senderDomain, timestamp);
    } else {
      props.deleteProperty('trustedThreatsFrom.' + senderDomain);
    }
  }

  var raw = props.getProperty(PROP_LAST_RESULT);
  if (!raw) {
    return CardService.newActionResponseBuilder()
      .setNavigation(
        CardService.newNavigation()
          .updateCard(buildResultCard({ riskRating: 'LOW', indicators: [] }).build())
      )
      .build();
  }

  var result = JSON.parse(raw);

  result.indicators.forEach(function(ind) {
    if (ind.category === 'Threats & Intimidation' ||
        ind.category === 'Threats & Intimidation (trusted)') {
      ind.severity = isTrusted ? 'allowlisted' : 'high';
      ind.category = isTrusted
        ? 'Threats & Intimidation (trusted)' : 'Threats & Intimidation';
    }
  });

  result.riskRating = _aggregateRisk(result.indicators);
  var mods = getModuleSettings();
  result.summary = _buildSummary(result.riskRating, result.indicators, mods);

  try {
    props.setProperty(PROP_LAST_RESULT, JSON.stringify(result));
  } catch (err) { /* non-fatal */ }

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
