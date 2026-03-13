// Cards.gs — All CardService card builders for the Forensic Email add-on.

// Module configuration used by the settings card.
// Kept here so both Cards.gs (display) and Settings.gs (save) reference the same shape.
var MODULE_CONFIG = [
  { key: 'mod_auth',          modKey: 'auth',          label: 'Authentication',        hint: 'SPF, DKIM, and DMARC header checks' },
  { key: 'mod_spoofing',      modKey: 'spoofing',      label: 'Sender Spoofing',       hint: 'Display name vs. domain, Reply-To mismatch' },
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

// Icon served from Google Drive; matches the logoUrl in appsscript.json.
var FORENSIC_EMAIL_ICON_URL =
  'https://drive.google.com/uc?export=view&id=1dd9l8CZUZfGswYvRIZJvDQpRHelenHJS';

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
        .setText('Risk Rating:  ' + _formatRiskRating(riskRating))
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
  var _severityOrder = { critical: 0, high: 1, medium: 2, low: 3, allowlisted: 4 };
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

        // Anchor Text Mismatch: trust button on its own row, View Links below it.
        if (ind.category === 'Anchor Text Mismatch' && ind.trustDomain) {
          indicatorsSection.addWidget(
            CardService.newButtonSet().addButton(
              CardService.newTextButton()
                .setText('I trust this')
                .setOnClickAction(
                  CardService.newAction()
                    .setFunctionName('showTrustConfirmation')
                    .setParameters({ domain: ind.trustDomain })
                )
                .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
            )
          );
          indicatorsSection.addWidget(viewLinksButtonSet);
        } else if (ind.category === 'Anchor Text Mismatch (trusted)' && ind.trustDomain) {
          indicatorsSection.addWidget(
            CardService.newButtonSet().addButton(
              CardService.newTextButton()
                .setText('I don\u2019t trust this')
                .setOnClickAction(
                  CardService.newAction()
                    .setFunctionName('revokeTrustDomain')
                    .setParameters({ domain: ind.trustDomain })
                )
                .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
            )
          );
          indicatorsSection.addWidget(viewLinksButtonSet);
        } else if (ind.category === 'Embedded Public Suffix' && ind.trustDomain) {
          viewLinksButtonSet.addButton(
            CardService.newTextButton()
              .setText('I trust this')
              .setOnClickAction(
                CardService.newAction()
                  .setFunctionName('showEmbeddedSuffixTrustConfirmation')
                  .setParameters({ domain: ind.trustDomain })
              )
              .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
          );
          indicatorsSection.addWidget(viewLinksButtonSet);
        } else if (ind.category === 'Embedded Public Suffix (trusted)' && ind.trustDomain) {
          viewLinksButtonSet.addButton(
            CardService.newTextButton()
              .setText('I don\u2019t trust this')
              .setOnClickAction(
                CardService.newAction()
                  .setFunctionName('revokeEmbeddedSuffixTrust')
                  .setParameters({ domain: ind.trustDomain })
              )
              .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
          );
          indicatorsSection.addWidget(viewLinksButtonSet);
        } else {
          indicatorsSection.addWidget(viewLinksButtonSet);
        }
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
    .addSection(_buildStatisticsSection());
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
// Anchor Text Mismatch trust management
// ---------------------------------------------------------------------------

/**
 * Button action handler called when "I trust this" is clicked on an Anchor
 * Text Mismatch HIGH-severity indicator.  Pushes a confirmation card that
 * asks the user to confirm they trust links to the given actual destination
 * domain, even when those links display a different domain as anchor text.
 */
function showTrustConfirmation(e) {
  var params = (e.commonEventObject || {}).parameters || {};
  var domain = params.domain || '';

  var section = CardService.newCardSection()
    .addWidget(
      CardService.newTextParagraph()
        .setText('Do you trust all links to ' + domain +
                 ' even if it looks like the link goes somewhere else?')
    )
    .addWidget(
      CardService.newButtonSet()
        .addButton(
          CardService.newTextButton()
            .setText('No. Don\u2019t trust this')
            .setOnClickAction(
              CardService.newAction().setFunctionName('dismissTrustCard')
            )
        )
        .addButton(
          CardService.newTextButton()
            .setText('Yes. Trust this')
            .setOnClickAction(
              CardService.newAction()
                .setFunctionName('confirmTrustDomain')
                .setParameters({ domain: domain })
            )
            .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
        )
    );

  var card = CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle('Trust this domain?')
        .setSubtitle('Anchor Text Mismatch')
    )
    .addSection(section)
    .build();

  return CardService.newActionResponseBuilder()
    .setNavigation(CardService.newNavigation().pushCard(card))
    .build();
}

/**
 * Button action handler for "No. Don't trust this" on the trust confirmation
 * card.  Pops the confirmation card without any side effects.
 */
function dismissTrustCard(e) {
  return CardService.newActionResponseBuilder()
    .setNavigation(CardService.newNavigation().popCard())
    .build();
}

/**
 * Button action handler for "Yes. Trust this" on the trust confirmation card.
 * Stores a 'trustedMismatch.<domain>' property with the current UTC timestamp,
 * pops the confirmation card, and updates the result card beneath it to reflect
 * the new ALLOWLISTED severity immediately.
 */
function confirmTrustDomain(e) {
  var params = (e.commonEventObject || {}).parameters || {};
  var domain = params.domain || '';

  var props = PropertiesService.getUserProperties();

  if (domain) {
    var now       = new Date();
    var timestamp = Utilities.formatDate(now, 'UTC', "yyyy-MM-dd'T'HH:mm:ss") + 'Z';
    props.setProperty('trustedMismatch.' + domain, timestamp);
  }

  // Rebuild the result card from the stored last result so the display
  // reflects the newly-trusted domain without requiring a re-open.
  var raw = props.getProperty(PROP_LAST_RESULT);
  if (!raw) {
    return CardService.newActionResponseBuilder()
      .setNavigation(CardService.newNavigation().popCard())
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
      CardService.newNavigation().popCard().updateCard(buildResultCard(result).build())
    )
    .build();
}

/**
 * Button action handler for "I don't trust this" on an ALLOWLISTED Anchor
 * Text Mismatch indicator.  Removes the trust property for the given domain,
 * rebuilds the Anchor Text Mismatch indicators from the stored last-result,
 * recalculates risk rating and summary, and replaces the current card.
 */
function revokeTrustDomain(e) {
  var params = (e.commonEventObject || {}).parameters || {};
  var domain = params.domain || '';

  var props = PropertiesService.getUserProperties();

  if (domain) {
    props.deleteProperty('trustedMismatch.' + domain);
  }

  // Rebuild the result card from the stored last result.
  var raw = props.getProperty(PROP_LAST_RESULT);
  if (!raw) {
    return CardService.newActionResponseBuilder()
      .setNavigation(CardService.newNavigation().popCard())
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
 * Button action handler called when "I trust this" is clicked on an Embedded
 * Public Suffix HIGH-severity indicator.  Pushes a confirmation card that
 * asks the user to confirm they trust links to the given registered domain,
 * even though its domain name embeds a public suffix at a non-terminal position.
 */
function showEmbeddedSuffixTrustConfirmation(e) {
  var params = (e.commonEventObject || {}).parameters || {};
  var domain = params.domain || '';

  var section = CardService.newCardSection()
    .addWidget(
      CardService.newTextParagraph()
        .setText('Do you trust all links to ' + domain +
                 ' even though its domain name embeds a public suffix?')
    )
    .addWidget(
      CardService.newButtonSet()
        .addButton(
          CardService.newTextButton()
            .setText('No. Don\u2019t trust this')
            .setOnClickAction(
              CardService.newAction().setFunctionName('dismissTrustCard')
            )
        )
        .addButton(
          CardService.newTextButton()
            .setText('Yes. Trust this')
            .setOnClickAction(
              CardService.newAction()
                .setFunctionName('confirmEmbeddedSuffixTrust')
                .setParameters({ domain: domain })
            )
            .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
        )
    );

  var card = CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle('Trust this domain?')
        .setSubtitle('Embedded Public Suffix')
    )
    .addSection(section)
    .build();

  return CardService.newActionResponseBuilder()
    .setNavigation(CardService.newNavigation().pushCard(card))
    .build();
}

/**
 * Button action handler for "Yes. Trust this" on the Embedded Public Suffix
 * trust confirmation card.  Stores a 'trustedEmbeddedSuffix.<domain>' property
 * with the current UTC timestamp, pops the confirmation card, and updates the
 * result card beneath it to reflect the new ALLOWLISTED severity immediately.
 */
function confirmEmbeddedSuffixTrust(e) {
  var params = (e.commonEventObject || {}).parameters || {};
  var domain = params.domain || '';

  var props = PropertiesService.getUserProperties();

  if (domain) {
    var now       = new Date();
    var timestamp = Utilities.formatDate(now, 'UTC', "yyyy-MM-dd'T'HH:mm:ss") + 'Z';
    props.setProperty('trustedEmbeddedSuffix.' + domain, timestamp);
  }

  var raw = props.getProperty(PROP_LAST_RESULT);
  if (!raw) {
    return CardService.newActionResponseBuilder()
      .setNavigation(CardService.newNavigation().popCard())
      .build();
  }

  var result = JSON.parse(raw);

  // Extract allEmbeddedSuffixLinks from whichever indicator has it.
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

  // Re-build both indicators based on current trust state.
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
      CardService.newNavigation().popCard().updateCard(buildResultCard(result).build())
    )
    .build();
}

/**
 * Button action handler for "I don't trust this" on an ALLOWLISTED Embedded
 * Public Suffix indicator.  Removes the trust property for the given domain,
 * rebuilds the Embedded Public Suffix indicators from the stored last-result,
 * recalculates risk rating and summary, and replaces the current card.
 */
function revokeEmbeddedSuffixTrust(e) {
  var params = (e.commonEventObject || {}).parameters || {};
  var domain = params.domain || '';

  var props = PropertiesService.getUserProperties();

  if (domain) {
    props.deleteProperty('trustedEmbeddedSuffix.' + domain);
  }

  var raw = props.getProperty(PROP_LAST_RESULT);
  if (!raw) {
    return CardService.newActionResponseBuilder()
      .setNavigation(CardService.newNavigation().popCard())
      .build();
  }

  var result = JSON.parse(raw);

  // Extract allEmbeddedSuffixLinks from whichever indicator has it.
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

  // Re-build both indicators based on current trust state.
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
    case 'low':         return '<font color="#B8860B">[LOW]</font>';
    case 'medium':      return '<font color="#CC6600"><b>[\u26A0\uFE0F MEDIUM]</b></font>';
    case 'high':        return '<font color="#CC0000"><b>[\u26A0\uFE0F HIGH \u26A0\uFE0F]</b></font>';
    case 'critical':    return '<font color="#8B0000"><b>[\uD83D\uDEA8 CRITICAL \uD83D\uDEA8]</b></font>';
    // Allowlisted indicators have been reviewed by the user and confirmed as
    // not a threat. Displayed in green with a checkmark to distinguish them
    // from active risk indicators without hiding them from the indicator list.
    case 'allowlisted': return '<font color="#2E7D32">[\u2713 ALLOWLISTED]</font>';
    default:            return '[' + (severity || '?').toUpperCase() + ']';
  }
}
