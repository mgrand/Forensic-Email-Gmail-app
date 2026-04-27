// TrustActions.gs — Detail-card builders and trust-switch handlers for Forensic Email.
//
// showHiddenElements, showFlaggedLinks, showAllAddressees push drill-down cards
// from buttons in the result card.  _handleRebuildTrustSwitch and
// _handleFlipTrustSwitch are the two generic trust-switch engines; the eight
// on*TrustSwitchChanged functions are the public Apps Script action callbacks.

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
// showTrackingPixels — detail card pushed by the "View IMG Elements" button
// ---------------------------------------------------------------------------

/**
 * Button action handler. Reads the tracking-pixel image data stored during
 * the most recent analysis and pushes a card listing the full IMG tag for
 * each detected 1×1 pixel image. All images are shown expanded — no
 * collapsible sections.
 */
function showTrackingPixels(e) {
  var cardBuilder = CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle('Tracking Pixel Images')
        .setSubtitle('Detected during last analysis')
    );

  var raw;
  try {
    raw = PropertiesService.getUserProperties().getProperty('fe_pixel_imgs');
  } catch (err) { raw = null; }

  var pixels = raw ? JSON.parse(raw) : [];

  if (pixels.length === 0) {
    cardBuilder.addSection(
      CardService.newCardSection()
        .addWidget(
          CardService.newTextParagraph()
            .setText('No image data available. Re-open the email to refresh the analysis.')
        )
    );
  } else {
    var section = CardService.newCardSection();
    pixels.forEach(function(px, idx) {
      if (idx > 0) {
        section.addWidget(CardService.newDivider());
      }
      var escaped = (px.html || '(unavailable)')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
      section.addWidget(
        CardService.newDecoratedText()
          .setTopLabel('Image ' + (idx + 1))
          .setText(escaped)
          .setWrapText(true)
      );
    });
    cardBuilder.addSection(section);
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
// Trust switch helpers
// ---------------------------------------------------------------------------

/**
 * Returns the current UTC time as an ISO 8601 string (e.g. "2026-03-29T14:30:45Z").
 * Used as the stored value for all trust-switch UserProperties entries so that
 * the rough date of the trust decision is visible in the Apps Script property
 * inspector.
 */
function _nowUtcTimestamp() {
  return Utilities.formatDate(new Date(), 'UTC', "yyyy-MM-dd'T'HH:mm:ss") + 'Z';
}

/**
 * Generic handler for trust switches that rebuild indicators from scratch.
 * Used by onTrustSwitchChanged and onEmbeddedSuffixTrustSwitchChanged.
 *
 * @param {Object} e   Apps Script event object.
 * @param {Object} opts
 * @param {string}   opts.propPrefix       UserProperties key prefix including trailing dot (e.g. TRUST_KEYS.MISMATCH).
 * @param {string}   opts.paramKey         Event parameter name holding the key value (e.g. 'domain').
 * @param {string}   opts.formInputPrefix  Form input key prefix (e.g. 'trust_').
 * @param {string}   opts.category         Base category name (e.g. 'Anchor Text Mismatch').
 * @param {string}   opts.dataField        Indicator field holding raw data (e.g. 'allAnchorMismatches').
 * @param {Function} opts.rebuildFn        fn(data, currentProps) ��� {indicators, untrustedLinks, trustedLinks}.
 */
function _handleRebuildTrustSwitch(e, opts) {
  var params    = (e.commonEventObject || {}).parameters || {};
  var key       = params[opts.paramKey] || '';
  var isTrusted = ((e.formInput || {})[opts.formInputPrefix + key]) === 'true';

  var props = PropertiesService.getUserProperties();

  if (key) {
    if (isTrusted) {
      props.setProperty(opts.propPrefix + key, _nowUtcTimestamp());
    } else {
      props.deleteProperty(opts.propPrefix + key);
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

  var result       = JSON.parse(raw);
  var trustedCat   = opts.category + ' (trusted)';

  // Extract the raw data payload from whichever existing indicator carries it.
  var allData = null;
  result.indicators.forEach(function(ind) {
    if ((ind.category === opts.category || ind.category === trustedCat) && ind[opts.dataField]) {
      allData = ind[opts.dataField];
    }
  });

  // Remove all existing indicators for this category.
  result.indicators = result.indicators.filter(function(ind) {
    return ind.category !== opts.category && ind.category !== trustedCat;
  });

  // Rebuild indicators based on current trust state. Convert flat props to a
  // trustState object so _buildAnchorMismatchIndicators and
  // _buildEmbeddedSuffixIndicators (which now accept trustState) work correctly.
  if (allData) {
    var currentProps = props.getProperties();
    var rebuildTrust = {};
    Object.keys(currentProps).forEach(function(k) {
      if (k.indexOf(TRUST_KEYS.MISMATCH) === 0) {
        rebuildTrust.mismatch = rebuildTrust.mismatch || {};
        rebuildTrust.mismatch[k.slice(TRUST_KEYS.MISMATCH.length)] = currentProps[k];
      }
      if (k.indexOf(TRUST_KEYS.EMBEDDED_SUFFIX) === 0) {
        rebuildTrust.embeddedSuffix = rebuildTrust.embeddedSuffix || {};
        rebuildTrust.embeddedSuffix[k.slice(TRUST_KEYS.EMBEDDED_SUFFIX.length)] = currentProps[k];
      }
    });
    var rebuilt = opts.rebuildFn(allData, rebuildTrust);
    rebuilt.indicators.forEach(function(ind) { result.indicators.push(ind); });

    // Update the stored link data so "View Links" reflects the new split.
    try {
      var rawLinks = props.getProperty('fe_link_indicators');
      var linkData = rawLinks ? JSON.parse(rawLinks) : {};
      delete linkData[opts.category];
      delete linkData[trustedCat];
      if (rebuilt.untrustedLinks.length > 0) linkData[opts.category] = rebuilt.untrustedLinks;
      if (rebuilt.trustedLinks.length > 0)   linkData[trustedCat]    = rebuilt.trustedLinks;
      props.setProperty('fe_link_indicators', JSON.stringify(linkData));
    } catch (err) { /* non-fatal */ }
  }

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

/**
 * Generic handler for trust switches that flip severity/category in place.
 * Used by the five routing/HTML trust handlers.
 *
 * @param {Object} e   Apps Script event object.
 * @param {Object} opts
 * @param {string} opts.propPrefix         UserProperties key prefix including trailing dot (e.g. TRUST_KEYS.REPLY_TO).
 * @param {string} opts.paramKey           Event parameter name holding the key value (e.g. 'domainPair').
 * @param {string} opts.formInputPrefix    Form input key prefix (e.g. 'trust_reply_to_').
 * @param {string} opts.category           Base category name (e.g. 'Reply-To Mismatch').
 * @param {string} opts.untrustedSeverity  Severity to restore when trust is removed (e.g. 'medium').
 */
function _handleFlipTrustSwitch(e, opts) {
  var params    = (e.commonEventObject || {}).parameters || {};
  var key       = params[opts.paramKey] || '';
  var isTrusted = ((e.formInput || {})[opts.formInputPrefix + key]) === 'true';

  var props = PropertiesService.getUserProperties();

  if (key) {
    if (isTrusted) {
      props.setProperty(opts.propPrefix + key, _nowUtcTimestamp());
    } else {
      props.deleteProperty(opts.propPrefix + key);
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

  var result     = JSON.parse(raw);
  var trustedCat = opts.category + ' (trusted)';

  result.indicators.forEach(function(ind) {
    if (ind.category === opts.category || ind.category === trustedCat) {
      ind.severity = isTrusted ? 'allowlisted' : opts.untrustedSeverity;
      ind.category = isTrusted ? trustedCat : opts.category;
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
// Trust switch public handlers
// ---------------------------------------------------------------------------

/**
 * Switch onChange handler for the "I trust links to <domain>" toggle on
 * Anchor Text Mismatch indicators.  Toggling ON stores a trustedMismatch
 * property; toggling OFF deletes it.  Either way the result card is rebuilt
 * immediately so severity and risk rating update without a page re-open.
 */
function onTrustSwitchChanged(e) {
  return _handleRebuildTrustSwitch(e, {
    propPrefix: TRUST_KEYS.MISMATCH, paramKey: 'domain', formInputPrefix: 'trust_',
    category: 'Anchor Text Mismatch', dataField: 'allAnchorMismatches',
    rebuildFn: _buildAnchorMismatchIndicators
  });
}

/**
 * Switch onChange handler for the "Trust links to <domain>" toggle on
 * Embedded Public Suffix indicators.  Toggling ON stores a
 * trustedEmbeddedSuffix property; toggling OFF deletes it.  Mirrors
 * onTrustSwitchChanged.
 */
function onEmbeddedSuffixTrustSwitchChanged(e) {
  return _handleRebuildTrustSwitch(e, {
    propPrefix: TRUST_KEYS.EMBEDDED_SUFFIX, paramKey: 'domain', formInputPrefix: 'trust_embedded_',
    category: 'Embedded Public Suffix', dataField: 'allEmbeddedSuffixLinks',
    rebuildFn: _buildEmbeddedSuffixIndicators
  });
}

/**
 * Switch onChange handler for the domain-level "Trust email from <fromDomain>
 * with a reply-to of <replyToDomain>" toggle on Reply-To Mismatch indicators.
 *
 * Cascade rules:
 *   - ON  → also sets the address-level trust property and isDomainTrusted,
 *           then delegates to _handleFlipTrustSwitch for the domain property.
 *   - OFF → deletes the domain property, then checks whether address-level
 *           trust is still active.  If so the indicator stays trusted;
 *           otherwise it reverts to medium.
 */
function onReplyToTrustSwitchChanged(e) {
  var params     = (e.commonEventObject || {}).parameters || {};
  var domainPair = params.domainPair || '';
  var isTrusted  = ((e.formInput || {})['trust_reply_to_' + domainPair]) === 'true';
  var props      = PropertiesService.getUserProperties();

  if (isTrusted) {
    // Domain ON → cascade: also set address trust, isDomainTrusted, isAddressTrusted
    var raw = props.getProperty(PROP_LAST_RESULT);
    if (raw && domainPair) {
      var result = JSON.parse(raw);
      var trustedCat = 'Reply-To Mismatch (trusted)';
      result.indicators.forEach(function(ind) {
        if (ind.category === 'Reply-To Mismatch' || ind.category === trustedCat) {
          ind.isDomainTrusted  = true;
          ind.isAddressTrusted = true;
          if (ind.addressPair) {
            props.setProperty(TRUST_KEYS.REPLY_TO_ADDR + ind.addressPair, _nowUtcTimestamp());
          }
        }
      });
      try { props.setProperty(PROP_LAST_RESULT, JSON.stringify(result)); } catch (err) {}
    }
    return _handleFlipTrustSwitch(e, {
      propPrefix: TRUST_KEYS.REPLY_TO, paramKey: 'domainPair',
      formInputPrefix: 'trust_reply_to_', category: 'Reply-To Mismatch',
      untrustedSeverity: 'medium'
    });
  }

  // Domain OFF — handle fully here because the indicator may remain trusted
  // if address-level trust is still active.
  if (domainPair) {
    props.deleteProperty(TRUST_KEYS.REPLY_TO + domainPair);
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
    if (ind.category === 'Reply-To Mismatch' || ind.category === 'Reply-To Mismatch (trusted)') {
      ind.isDomainTrusted = false;
      var addrStillTrusted = ind.addressPair &&
                             !!props.getProperty(TRUST_KEYS.REPLY_TO_ADDR + ind.addressPair);
      ind.severity = addrStillTrusted ? 'allowlisted' : 'medium';
      ind.category = addrStillTrusted ? 'Reply-To Mismatch (trusted)' : 'Reply-To Mismatch';
    }
  });

  result.riskRating = _aggregateRisk(result.indicators);
  var mods = getModuleSettings();
  result.summary = _buildSummary(result.riskRating, result.indicators, mods);

  try { props.setProperty(PROP_LAST_RESULT, JSON.stringify(result)); } catch (err) {}

  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().updateCard(buildResultCard(result).build())
    )
    .build();
}

/**
 * Switch onChange handler for the address-level "Trust email from <fromAddr>
 * with a reply-to of <replyToAddr>" toggle on Reply-To Mismatch indicators.
 *
 * Cascade rules:
 *   - ON  → sets only the address property (no domain effect); delegates to
 *           _handleFlipTrustSwitch.
 *   - OFF → also deletes the domain-level trust property and clears
 *           isDomainTrusted before delegating to _handleFlipTrustSwitch.
 */
function onReplyToAddressTrustSwitchChanged(e) {
  var params      = (e.commonEventObject || {}).parameters || {};
  var addressPair = params.addressPair || '';
  var isTrusted   = ((e.formInput || {})['trust_reply_to_addr_' + addressPair]) === 'true';
  var props       = PropertiesService.getUserProperties();
  var raw         = props.getProperty(PROP_LAST_RESULT);
  var trustedCat  = 'Reply-To Mismatch (trusted)';

  if (isTrusted && addressPair) {
    // Address ON → set isAddressTrusted (no domain effect)
    if (raw) {
      var result = JSON.parse(raw);
      result.indicators.forEach(function(ind) {
        if (ind.category === 'Reply-To Mismatch' || ind.category === trustedCat) {
          ind.isAddressTrusted = true;
        }
      });
      try { props.setProperty(PROP_LAST_RESULT, JSON.stringify(result)); } catch (err) {}
    }
  }

  if (!isTrusted && addressPair) {
    // Address OFF → cascade: also delete domain trust, clear both flags
    if (raw) {
      var result = JSON.parse(raw);
      result.indicators.forEach(function(ind) {
        if (ind.category === 'Reply-To Mismatch' || ind.category === trustedCat) {
          if (ind.domainPair) {
            props.deleteProperty(TRUST_KEYS.REPLY_TO + ind.domainPair);
          }
          ind.isDomainTrusted  = false;
          ind.isAddressTrusted = false;
        }
      });
      try { props.setProperty(PROP_LAST_RESULT, JSON.stringify(result)); } catch (err) {}
    }
  }

  return _handleFlipTrustSwitch(e, {
    propPrefix: TRUST_KEYS.REPLY_TO_ADDR, paramKey: 'addressPair',
    formInputPrefix: 'trust_reply_to_addr_', category: 'Reply-To Mismatch',
    untrustedSeverity: 'medium'
  });
}

/**
 * Switch onChange handler for the "Trust email from <from> submitted via
 * <sender>" toggle on Sender Header Mismatch indicators.  Mirrors
 * onReplyToTrustSwitchChanged.
 */
function onSenderTrustSwitchChanged(e) {
  return _handleFlipTrustSwitch(e, {
    propPrefix: TRUST_KEYS.SENDER, paramKey: 'domainPair',
    formInputPrefix: 'trust_sender_', category: 'Sender Header Mismatch',
    untrustedSeverity: 'low'
  });
}

/**
 * Switch onChange handler for the "Trust email from <from> with bounces going
 * to <returnPath>" toggle on Return-Path Mismatch indicators.  Mirrors
 * onReplyToTrustSwitchChanged.
 */
function onReturnPathTrustSwitchChanged(e) {
  return _handleFlipTrustSwitch(e, {
    propPrefix: TRUST_KEYS.RETURN_PATH, paramKey: 'domainPair',
    formInputPrefix: 'trust_return_path_', category: 'Return-Path Mismatch',
    untrustedSeverity: 'info'
  });
}

/**
 * Switch onChange handler for the "Trust image-heavy emails from <address>"
 * toggle on Image-Heavy Email indicators.  Mirrors onReplyToTrustSwitchChanged.
 */
function onImageHeavyTrustSwitchChanged(e) {
  return _handleFlipTrustSwitch(e, {
    propPrefix: TRUST_KEYS.IMAGE_HEAVY, paramKey: 'fromAddress',
    formInputPrefix: 'trust_image_heavy_from_', category: 'Image-Heavy Email',
    untrustedSeverity: 'medium'
  });
}

/**
 * Switch onChange handler for the "Trust mass-recipient emails from <address>"
 * toggle on Mass Multi-Domain Recipient List indicators.  Toggling ON stores a
 * trustedMassRecipientFrom property keyed on the full From address; toggling
 * OFF deletes it.  Mirrors onImageHeavyTrustSwitchChanged.
 */
function onMassRecipientTrustSwitchChanged(e) {
  return _handleFlipTrustSwitch(e, {
    propPrefix:        TRUST_KEYS.MASS_RECIPIENT,
    paramKey:          'fromAddress',
    formInputPrefix:   'trust_mass_recipient_from_',
    category:          'Mass Multi-Domain Recipient List',
    untrustedSeverity: 'medium'
  });
}

/**
 * Switch onChange handler for the "Trust threat-language emails from <domain>"
 * toggle on Threats & Intimidation indicators.  Mirrors
 * onImageHeavyTrustSwitchChanged.
 */
function onThreatsTrustSwitchChanged(e) {
  return _handleFlipTrustSwitch(e, {
    propPrefix: TRUST_KEYS.THREATS, paramKey: 'senderDomain',
    formInputPrefix: 'trust_threats_from_', category: 'Threats & Intimidation',
    untrustedSeverity: 'high'
  });
}

/**
 * Switch onChange handler for the "<toAddress> is expected to forward emails
 * to <deliveredToAddress>" toggle on Recipient Address Mismatch indicators.
 * Toggling ON stores a trustedRecipientMismatch property keyed on the single
 * To address; toggling OFF deletes it.  The switch is only shown for
 * single-To messages — see checkEmailRouting() in CheckRouting.gs.
 *
 * A custom handler is used instead of _handleFlipTrustSwitch because the
 * untrusted severity ('medium' or 'low') varies per message and is stored in
 * the indicator's originalSeverity field rather than being a fixed constant.
 */
function onRecipientMismatchTrustSwitchChanged(e) {
  var params    = (e.commonEventObject || {}).parameters || {};
  var toAddress = params.toAddress || '';
  var isTrusted = ((e.formInput || {})['trust_recipient_mismatch_' + toAddress]) === 'true';

  var props = PropertiesService.getUserProperties();
  if (toAddress) {
    if (isTrusted) {
      props.setProperty(TRUST_KEYS.RECIPIENT_MISMATCH + toAddress, _nowUtcTimestamp());
    } else {
      props.deleteProperty(TRUST_KEYS.RECIPIENT_MISMATCH + toAddress);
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

  var result     = JSON.parse(raw);
  var trustedCat = 'Recipient Address Mismatch (trusted)';

  result.indicators.forEach(function (ind) {
    if (ind.category === 'Recipient Address Mismatch' || ind.category === trustedCat) {
      ind.severity = isTrusted ? 'allowlisted' : (ind.originalSeverity || 'medium');
      ind.category = isTrusted ? trustedCat : 'Recipient Address Mismatch';
    }
  });

  result.riskRating = _aggregateRisk(result.indicators);
  var mods = getModuleSettings();
  result.summary = _buildSummary(result.riskRating, result.indicators, mods);

  try { props.setProperty(PROP_LAST_RESULT, JSON.stringify(result)); } catch (err) {}

  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().updateCard(buildResultCard(result).build())
    )
    .build();
}
