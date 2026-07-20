// CheckLinks.js — Module 4: Suspicious Links

function checkLinks(links, trustState, fromDomain) {
  trustState = trustState || {};
  var indicators = [];
  if (!links || links.length === 0) return { indicators: indicators, detailData: { linkIndicators: {} } };

  var zeroWidthLinks          = [];
  var deceptiveMailtoLinks    = [];
  var percentEncodedLinks     = [];
  var ipLinks              = [];
  var shortenerLinks       = [];
  var punycodeLinks        = [];
  var httpLinks            = [];
  var anchorMismatchLinks  = [];
  var embeddedSuffixLinks    = [];
  var excessiveSubdomainLinks = [];
  var redirectTrackingLinks   = [];
  var espTrackingLinks        = [];

  links.forEach(function(link) {
    // Strip trailing punctuation that can be inadvertently included in href
    // values (e.g. "http://example.com,") — such characters are not valid
    // URL endings and would otherwise corrupt domain extraction.
    var url  = (link.href || '').trim().replace(/[,;.]+$/, '');
    var text = (link.text || '').trim();
    if (!url) return;

    // 0. Zero-width / invisible Unicode in URL — test raw href before any
    //    case-folding or domain extraction, which fail silently on these characters.
    if (/[\u00AD\u034F\u200B-\u200D\u2060\u3164\uFEFF\uFFA0]/.test(url)) {
      zeroWidthLinks.push({ url: url, text: text });
      return; // domain extraction is unreliable on URLs containing these characters
    }

    var urlLower = url.toLowerCase();

    // mailto: anchor-text mismatch — check whether the email address visible in
    // the anchor text belongs to a different domain than the mailto: destination.
    if (urlLower.indexOf('mailto:') === 0) {
      // Extract the destination domain from mailto:localpart@domain[?params][;...]
      var mailtoAddress = url.slice('mailto:'.length).split('?')[0].split(';')[0];
      var atIdx = mailtoAddress.indexOf('@');
      if (atIdx !== -1) {
        var mailtoDomain = mailtoAddress.slice(atIdx + 1).toLowerCase();

        // Deceptive local part: the text before @ mimics a URL or domain name
        // (e.g. "www.paypal.com@attacker.com").  The real destination is the
        // domain after @; the local part is crafted to deceive the reader.
        var localPart = mailtoAddress.slice(0, atIdx).toLowerCase();
        if (/(?:^|\.)(?:www\.|[a-z0-9-]+\.(?:com|org|net|edu|gov|io|co|live|info|biz|me|us|uk|de|fr|ru|cn|app|dev|xyz)\b)/.test(localPart)) {
          deceptiveMailtoLinks.push({ url: url, text: text, localPart: localPart, domain: mailtoDomain });
        }

        if (mailtoDomain) {
          // Prefer an email address domain in the anchor text (TEXT_EMAIL_RE);
          // fall back to a bare domain name (TEXT_DOMAIN_RE) if none.
          var textMatch = TEXT_EMAIL_RE.exec(text) || TEXT_DOMAIN_RE.exec(text);
          if (textMatch) {
            var textDomain    = textMatch[1].toLowerCase();
            var mailtoRoot    = mailtoDomain.split('.').slice(-2).join('.').replace(/^www\./, '');
            var textEmailRoot = textDomain.split('.').slice(-2).join('.').replace(/^www\./, '');
            // Suppress when the edit distance is small AND the mailto:
            // destination is a well-known consumer brand.  A 1–2 character
            // difference in a well-known brand's contact email almost certainly
            // reflects an editorial typo rather than a phishing attempt (e.g.
            // "costo.com" displayed for a "costco.com" mailto: address).
            // Mismatches exceeding MAX_LEVENSHTEIN_DISTANCE are always flagged.
            var isLikelyTypo =
              _levenshtein(mailtoRoot, textEmailRoot) <= CONFIG.MAX_LEVENSHTEIN_DISTANCE &&
              WELL_KNOWN_CONSUMER_DOMAINS_SET[mailtoRoot];
            if (mailtoRoot !== textEmailRoot && !isLikelyTypo) {
              anchorMismatchLinks.push({
                display: text, actual: url,
                textDomain: textDomain, urlDomain: mailtoDomain
              });
            }
          }
        }
      }
      return; // mailto: links skip all http/https checks
    }

    var domainMatch = urlLower.match(/^https?:\/\/([^/?#:]+)/);
    if (!domainMatch) return;

    var linkDomain = domainMatch[1];

    // 1. Percent-encoded hostname — legitimate domain names are never percent-encoded;
    //    a % character in the hostname is unambiguous deliberate obfuscation.
    //    This check supersedes all subsequent per-link checks for this URL.
    if (linkDomain.indexOf('%') !== -1) {
      percentEncodedLinks.push({ url: url, text: text });
      return;
    }

    // 2. IP-address link
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(linkDomain)) {
      ipLinks.push({ url: url, text: text });
    }

    // 3. URL shortener
    var isShortener = URL_SHORTENER_DOMAINS.some(function(s) {
      return linkDomain === s || linkDomain.endsWith('.' + s);
    });
    if (isShortener) {
      shortenerLinks.push({ url: url, text: text });
    }

    // 4. Punycode / IDN homograph
    if (linkDomain.indexOf('xn--') !== -1) {
      punycodeLinks.push({ url: url, text: text });
    }

    // 5. Plain HTTP
    if (urlLower.indexOf('http://') === 0) {
      httpLinks.push({ url: url, text: text });
    }

    // 6. Anchor text domain mismatch
    // If the visible text looks like a domain, verify it matches the actual destination
    // Use (?:[\w-]+\.)+ rather than [\w-]+\. so that multi-label hostnames such
    // as "www.es.Medicare.gov" are captured in full instead of stopping at the
    // first label whose suffix happens to match a known TLD (e.g. treating "es"
    // as the TLD and returning "www.es" instead of "www.es.Medicare.gov").
    var textDomainMatch = text.match(TEXT_DOMAIN_RE);
    if (textDomainMatch) {
      var textDomain = textDomainMatch[1].toLowerCase();
      var linkRoot   = linkDomain.split('.').slice(-2).join('.');
      var textRoot   = textDomain.split('.').slice(-2).join('.');
      // Treat "www.example.com" and "example.com" as the same — a link whose
      // visible text omits (or includes) the www prefix is not a mismatch.
      var normLinkRoot = linkRoot.replace(/^www\./, '');
      var normTextRoot = textRoot.replace(/^www\./, '');
      if (normLinkRoot !== normTextRoot) {
        if (EMAIL_CLICK_TRACKING_DOMAINS_SET[_registeredDomain(linkDomain)] ||
            BRAND_CLICK_TRACKING_HOSTS_SET[linkDomain]) {
          // Known ESP click-tracking domain, or a brand's own click-tracking
          // subdomain (BRAND_CLICK_TRACKING_HOSTS_SET matches the full
          // hostname, so sibling subdomains like www.delta.com stay untouched).
          // Anchor text mismatch is expected — the anchor shows the final
          // destination while the href routes through the tracker — so flag
          // as Opaque Redirect Tracking URL instead of Anchor Text Mismatch.
          espTrackingLinks.push({ url: url, text: text, tracker: linkDomain });
        } else {
          // Suppress false positives from redirect tracking URLs where the anchor
          // text names the final destination, not the tracker.  For example,
          // google.com/url?q=https://pizzaathens.com displayed as "pizzaathens.com"
          // is accurate — the mismatch is intentional and already flagged by step 7.
          // Delegate to _extractRedirectTarget so both scheme-prefixed embeds and
          // bare-host trackers (BARE_HOST_REDIRECT_TRACKERS) are recognized.
          var anchorRedirectTarget = _extractRedirectTarget(url);
          var isRedirectToTextDomain = false;
          if (anchorRedirectTarget) {
            var embeddedRoot = anchorRedirectTarget.host.toLowerCase().split('.').slice(-2).join('.').replace(/^www\./, '');
            isRedirectToTextDomain = (embeddedRoot === normTextRoot);
          }
          if (!isRedirectToTextDomain) {
            anchorMismatchLinks.push({ display: text, actual: url, textDomain: textDomain, urlDomain: linkDomain });
          }
        }
      }
    }

    // 7a. Embedded public suffix — a known public suffix appears at a non-terminal
    //     position in the domain, used to impersonate a trusted namespace
    //     (e.g. registrar.mit.edu.evil.com embeds .edu before the true suffix .com).
    // 7b. Excessive subdomain nesting — more labels precede the true public suffix
    //     than CONFIG.EXCESSIVE_SUBDOMAIN_THRESHOLD allows.
    var domainLabels = linkDomain.split('.');
    var trueSuffix   = _getTrueSuffix(domainLabels);
    var suffixLabels = trueSuffix.split('.');
    var prefixLabels = domainLabels.slice(0, domainLabels.length - suffixLabels.length);

    if (_hasEmbeddedPublicSuffix(prefixLabels)) {
      embeddedSuffixLinks.push({ url: url, text: text, embeddedDomain: linkDomain });
    }
    if (prefixLabels.length >= CONFIG.EXCESSIVE_SUBDOMAIN_THRESHOLD) {
      excessiveSubdomainLinks.push({ url: url, text: text });
    }

    // 8. Redirect tracking URL — the path or query contains an embedded HTTP(S) URL,
    //    indicating an intermediate tracking service that redirects to the final destination.
    //    Skip links already flagged as URL shorteners (separate, higher-severity check).
    //    Skip social sharing intents (e.g. twitter.com/intent, facebook.com/sharer).
    if (!isShortener && !_isSocialShareIntent(linkDomain, urlLower)) {
      // Delegate to the shared helper so the Chrome extension's link-rewriter.js
      // uses the same extraction logic without duplicating the regex.
      var redirectTarget = _extractRedirectTarget(url);
      if (redirectTarget) {
        // Suppress when tracker and target share the same registered domain (eTLD+1)
        // — e.g. click.amazon.com → www.amazon.com is first-party, not a threat.
        if (_registeredDomain(linkDomain) !== _registeredDomain(redirectTarget.host)) {
          redirectTrackingLinks.push({ url: url, text: text, tracker: linkDomain, target: redirectTarget.host });
        }
      }
    }
  });

  // Pre-compute deduplicated anchor mismatch groups for storage and indicator
  // building below.  Trust status is checked once here using the properties
  // read at function entry so the split is consistent throughout.
  var anchorAllUnique = _deduplicateByKey(anchorMismatchLinks, function(ml) {
    return ml.textDomain + '\t' + ml.urlDomain;
  });
  // Pre-compute deduplicated embedded suffix links by full hostname so each
  // unique trust unit produces a separate indicator.
  var embeddedAllUnique = _deduplicateByKey(embeddedSuffixLinks, function(l) {
    return l.embeddedDomain;
  });

  var anchorMismatchResult    = _buildAnchorMismatchIndicators(anchorAllUnique, trustState, fromDomain);
  var embeddedSuffixResult    = _buildEmbeddedSuffixIndicators(embeddedAllUnique, trustState);

  // Build the link-indicator detail map for the "View Links" button.
  // Returned in detailData so the calling app can persist or display it.
  var linkIndicators = {};
  if (deceptiveMailtoLinks.length > 0) linkIndicators['Deceptive Mailto Link']        = deceptiveMailtoLinks;
  if (zeroWidthLinks.length > 0)      linkIndicators['Invisible Unicode in URL']     = zeroWidthLinks;
  if (percentEncodedLinks.length > 0) linkIndicators['Percent-Encoded Hostname']     = percentEncodedLinks;
  if (ipLinks.length > 0)             linkIndicators['IP Address Links']             = ipLinks;
  if (shortenerLinks.length > 0)      linkIndicators['URL Shorteners']               = shortenerLinks;
  if (punycodeLinks.length > 0)       linkIndicators['Homograph / Punycode Domains'] = punycodeLinks;
  if (anchorMismatchResult.untrustedLinks.length > 0)     linkIndicators['Anchor Text Mismatch']                 = anchorMismatchResult.untrustedLinks;
  if (anchorMismatchResult.senderDomainLinks.length > 0)  linkIndicators['Anchor Text Mismatch (Sender Domain)'] = anchorMismatchResult.senderDomainLinks;
  if (anchorMismatchResult.trustedLinks.length > 0)       linkIndicators['Anchor Text Mismatch (trusted)']       = anchorMismatchResult.trustedLinks;
  if (embeddedSuffixResult.untrustedLinks.length > 0) linkIndicators['Embedded Public Suffix']           = embeddedSuffixResult.untrustedLinks;
  if (embeddedSuffixResult.trustedLinks.length > 0)   linkIndicators['Embedded Public Suffix (trusted)'] = embeddedSuffixResult.trustedLinks;
  if (excessiveSubdomainLinks.length > 0) linkIndicators['Excessive Subdomains']   = excessiveSubdomainLinks;
  if (redirectTrackingLinks.length > 0) linkIndicators['Redirect Tracking URLs']         = redirectTrackingLinks;
  if (espTrackingLinks.length > 0)      linkIndicators['Opaque Redirect Tracking URL']  = espTrackingLinks;
  if (httpLinks.length > 0)           linkIndicators['Unencrypted HTTP Links']          = httpLinks;

  // Build indicators — one per issue type.
  if (zeroWidthLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'high',
      category: 'Invisible Unicode in URL',
      description: zeroWidthLinks.length + ' ' + _plural(zeroWidthLinks.length, 'link') + ' ' +
        _agree(zeroWidthLinks.length, 'contains', 'contain') +
        ' invisible Unicode characters (zero-width spaces or soft hyphens) inside the URL' +
        ' \u2014 a technique that makes \u201cpay\u200bpal.com\u201d look identical to' +
        ' \u201cpaypal.com\u201d while pointing to a completely different address.'
    });
  }
  if (deceptiveMailtoLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'high',
      category: 'Deceptive Mailto Link',
      description: deceptiveMailtoLinks.length + ' mailto: ' +
        _plural(deceptiveMailtoLinks.length, 'link') + ' ' +
        _agree(deceptiveMailtoLinks.length, 'has', 'have') +
        ' a local part that looks like a domain name: "' +
        _safeSubstring(deceptiveMailtoLinks[0].localPart + '@' + deceptiveMailtoLinks[0].domain, 80) +
        '". The apparent URL "' + _safeSubstring(deceptiveMailtoLinks[0].localPart, 40) +
        '" is not the real destination \u2014 email would actually be sent to "' +
        deceptiveMailtoLinks[0].domain + '".'
    });
  }
  if (percentEncodedLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'high',
      category: 'Percent-Encoded Hostname',
      description: percentEncodedLinks.length + ' ' + _plural(percentEncodedLinks.length, 'link') + ' ' +
        _agree(percentEncodedLinks.length, 'contains', 'contain') +
        ' a percent-encoded hostname. Legitimate domain names are rarely percent-encoded' +
        ' \u2014 this is a deliberate obfuscation technique used to hide the true destination.'
    });
  }
  if (ipLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'high',
      category: 'IP Address Links',
      description: ipLinks.length + ' ' + _plural(ipLinks.length, 'link') + ' ' + _agree(ipLinks.length, 'points', 'point') + ' to a bare numeric internet address (like http://203.0.113.5) instead of a named website. Legitimate services almost never do this.'
    });
  }
  if (shortenerLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'medium',
      category: 'URL Shorteners',
      description: shortenerLinks.length + ' ' + _plural(shortenerLinks.length, 'link') + ' ' + _agree(shortenerLinks.length, 'uses', 'use') + ' ' + _agree(shortenerLinks.length, 'a URL shortening service', 'URL shortening services') + ' that hide' + _agree(shortenerLinks.length, 's', '') + ' the real destination — you cannot tell where the ' + _plural(shortenerLinks.length, 'link') + ' ' + _agree(shortenerLinks.length, 'leads', 'lead') + ' before clicking.'
    });
  }
  if (punycodeLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'medium',
      category: 'Homograph / Punycode Domains',
      description: punycodeLinks.length + ' ' + _plural(punycodeLinks.length, 'link') + ' ' + _agree(punycodeLinks.length, 'uses', 'use') + ' look-alike international characters in the website name — a trick that can make a fake web address appear identical to a real one.'
    });
  }
  anchorMismatchResult.indicators.forEach(function(ind) { indicators.push(ind); });
  embeddedSuffixResult.indicators.forEach(function(ind) { indicators.push(ind); });
  if (excessiveSubdomainLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'low',
      category: 'Excessive Subdomains',
      description: excessiveSubdomainLinks.length + ' ' + _plural(excessiveSubdomainLinks.length, 'link') + ' ' + _agree(excessiveSubdomainLinks.length, 'has', 'have') + ' an unusually long chain of subdomains — a technique used to hide the actual destination domain at the end of a confusingly long address.'
    });
  }
  if (redirectTrackingLinks.length > 0) {
    // Deduplicate pairs by (tracker, target) key, then group by tracker.
    var rtUnique  = _deduplicateByKey(redirectTrackingLinks, function(rl) {
      return rl.tracker + '\t' + rl.target;
    });
    var rtOrder   = [];   // trackers in first-seen order
    var rtGroups  = {};   // tracker → [target, ...]
    rtUnique.forEach(function(rl) {
      if (!rtGroups[rl.tracker]) {
        rtGroups[rl.tracker] = [];
        rtOrder.push(rl.tracker);
      }
      rtGroups[rl.tracker].push(rl.target);
    });
    var rtBlocks = rtOrder.map(function(tracker) {
      var targets = rtGroups[tracker];
      return 'Links to\n' +
             targets.map(function(t) { return '\u2022 ' + t; }).join('\n') +
             '\nare routed through ' + tracker;
    });
    indicators.push({
      module: 'Link Analysis', severity: 'low',
      category: 'Redirect Tracking URLs',
      description: redirectTrackingLinks.length + ' ' + _plural(redirectTrackingLinks.length, 'link') + ' ' + _agree(redirectTrackingLinks.length, 'doesn\'t', 'don\'t') + ' go straight to ' + _agree(redirectTrackingLinks.length, 'its', 'their') + ' destination — ' + _agree(redirectTrackingLinks.length, 'it', 'each') + ' first stops at a click-tracking service that records the click and then forwards you.\n' +
                   rtBlocks.join('\n')
    });
  }
  if (espTrackingLinks.length > 0) {
    var espUnique = _deduplicateByKey(espTrackingLinks, function(el) { return el.tracker; });
    var espTrackers = espUnique.map(function(el) { return el.tracker; });
    indicators.push({
      module: 'Link Analysis', severity: 'low',
      category: 'Opaque Redirect Tracking URL',
      description: espTrackingLinks.length + ' ' + _plural(espTrackingLinks.length, 'link') + ' ' +
        _agree(espTrackingLinks.length, 'routes', 'route') + ' through ' +
        _agree(espTrackingLinks.length, 'a', '') + ' known email marketing click-tracker' +
        (espTrackers.length === 1 ? ' (' + espTrackers[0] + ')' : ': ' + espTrackers.join(', ')) +
        '. When you click, your action is recorded in a database before' +
        ' you are forwarded to the destination. The redirect path is opaque — the exact final' +
        ' address is not visible in the URL.'
    });
  }
  if (httpLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'low',
      category: 'Unencrypted HTTP Links',
      description: httpLinks.length + ' ' + _plural(httpLinks.length, 'link') + ' ' + _agree(httpLinks.length, 'uses', 'use') + ' plain HTTP instead of HTTPS — an unencrypted connection. Any data you enter on ' + _agree(httpLinks.length, 'this site', 'these sites') + ' could be intercepted.'
    });
  }

  return { indicators: indicators, detailData: { linkIndicators: linkIndicators } };
}

/**
 * Builds Anchor Text Mismatch indicator objects from a deduplicated list of
 * mismatch pairs.  Splits pairs into three groups by trust state and by
 * whether the actual destination shares the sender's registered domain:
 *
 *   - trusted             -> ALLOWLISTED 'Anchor Text Mismatch (trusted)'
 *   - same as fromDomain  -> MEDIUM      'Anchor Text Mismatch (Sender Domain)'
 *   - other               -> HIGH        'Anchor Text Mismatch'
 *
 * A mismatch whose actual destination is the sender's own registered domain
 * (e.g. LinkedIn sending an anchor labeled "boot.dev" that routes through
 * linkedin.com) is a common internal-tracking pattern, so its severity is
 * lowered from HIGH to MEDIUM.  When fromDomain is empty this split is
 * skipped and all untrusted pairs fall through to the HIGH group.
 *
 * Returns up to three indicators — one per non-empty group — and the three
 * link arrays for storing in fe_link_indicators.
 *
 * @param {{textDomain: string, urlDomain: string}[]} allPairs - deduplicated pairs
 * @param {Object} trustState - structured trust object (trustState.mismatch keyed by domain)
 * @param {string} [fromDomain] - the sender's From-header domain, for the same-domain check
 * @returns {{ indicators: Object[], untrustedLinks: Object[], senderDomainLinks: Object[], trustedLinks: Object[] }}
 */
function _buildAnchorMismatchIndicators(allPairs, trustState, fromDomain) {
  var mismatchTrust = (trustState && trustState.mismatch) || {};
  var senderRegistered = fromDomain ? _registeredDomain(fromDomain) : '';
  var untrusted    = [];
  var senderDomain = [];
  var trusted      = [];
  allPairs.forEach(function(pair) {
    if (mismatchTrust[pair.urlDomain]) {
      trusted.push(pair);
    } else if (senderRegistered && _registeredDomain(pair.urlDomain) === senderRegistered) {
      senderDomain.push(pair);
    } else {
      untrusted.push(pair);
    }
  });

  var newIndicators = [];

  // Group pairs by destination domain and emit one indicator per group.
  // severity, category, and an optional extra sentence vary between the
  // HIGH, MEDIUM (sender-domain), and ALLOWLISTED cases; everything else is shared.
  function _emitGrouped(pairs, severity, category, extraSentence) {
    var groups = {};
    var groupOrder = [];
    pairs.forEach(function(pair) {
      if (!groups[pair.urlDomain]) {
        groups[pair.urlDomain] = [];
        groupOrder.push(pair.urlDomain);
      }
      groups[pair.urlDomain].push(pair);
    });
    groupOrder.forEach(function(urlDomain) {
      var group  = groups[urlDomain];
      var uniqueTextDomains = [];
      var seenText = {};
      group.forEach(function(l) {
        if (!seenText[l.textDomain]) { seenText[l.textDomain] = true; uniqueTextDomains.push(l.textDomain); }
      });
      var displayBullets = uniqueTextDomains.slice(0, 3).map(function(d) { return '\n\u2022 ' + d; });
      var suffix = '\nLinks displayed as going to'
        + displayBullets.join('')
        + (uniqueTextDomains.length > 3 ? '\n\u2022 \u2026' : '')
        + '\nactually go to ' + urlDomain;
      newIndicators.push({
        module: 'Link Analysis', severity: severity,
        category: category,
        description: group.length
          + ' ' + _plural(group.length, 'link') + ' ' + _agree(group.length, 'displays', 'display') + ' a different domain name than where the link actually goes.'
          + extraSentence + suffix,
        trustDomain:         urlDomain,
        allAnchorMismatches: allPairs
      });
    });
  }

  _emitGrouped(untrusted,    'high',        'Anchor Text Mismatch',                 '');
  _emitGrouped(senderDomain, 'medium',      'Anchor Text Mismatch (Sender Domain)',
    ' However, the actual destination is the same domain the email was sent from — a common pattern for branded redirects, click tracking, or interstitial pages inside the sender’s own site.');
  _emitGrouped(trusted,      'allowlisted', 'Anchor Text Mismatch (trusted)',
    ' These mismatches have been marked as trusted by you.');

  return {
    indicators:        newIndicators,
    untrustedLinks:    untrusted,
    senderDomainLinks: senderDomain,
    trustedLinks:      trusted
  };
}

/**
 * Builds Embedded Public Suffix indicator objects from a list of flagged links,
 * splitting them into untrusted (HIGH) and trusted (ALLOWLISTED) groups based on
 * the 'trustedEmbeddedSuffix.<domain>' keys in userProps.
 *
 * Returns up to two indicators — one per group — and the two link arrays for
 * storing in fe_link_indicators.  Called by both checkLinks() and
 * revokeEmbeddedSuffixTrust() so that the indicator descriptions are always consistent.
 *
 * @param {{url: string, text: string, embeddedDomain: string}[]} allLinks - all flagged links
 * @param {Object} trustState - structured trust object (trustState.embeddedSuffix keyed by domain)
 * @returns {{ indicators: Object[], untrustedLinks: Object[], trustedLinks: Object[] }}
 */
function _buildEmbeddedSuffixIndicators(allLinks, trustState) {
  var embeddedTrust = (trustState && trustState.embeddedSuffix) || {};
  var untrusted = [];
  var trusted   = [];
  allLinks.forEach(function(link) {
    if (embeddedTrust[link.embeddedDomain]) {
      trusted.push(link);
    } else {
      untrusted.push(link);
    }
  });

  var newIndicators = [];

  // Emit one indicator per link (each link is a unique registered domain after
  // deduplication in checkLinks).  Mirrors _buildAnchorMismatchIndicators.
  function _emitGrouped(links, severity, category, extraSentence) {
    links.forEach(function(link) {
      newIndicators.push({
        module: 'Link Analysis', severity: severity,
        category: category,
        description: '1 link contains a deceptive domain built by inserting a trusted extension' +
                     ' (like .com, .edu, or .gov) in the middle \u2014 for example, "paypal.com.attacker.net"' +
                     ' looks like it belongs to paypal.com but doesn\'t.' +
                     extraSentence,
        trustDomain:            link.embeddedDomain,
        allEmbeddedSuffixLinks: allLinks
      });
    });
  }

  _emitGrouped(untrusted, 'high',        'Embedded Public Suffix',          '');
  _emitGrouped(trusted,   'allowlisted', 'Embedded Public Suffix (trusted)', ' This domain has been marked as trusted by you.');

  return { indicators: newIndicators, untrustedLinks: untrusted, trustedLinks: trusted };
}

// Social sharing intent domains and path prefixes. Links matching these are
// intentional share actions, not tracking redirects, even though they embed a URL.
var _SOCIAL_SHARE_PATTERNS = [
  { domain: 'twitter.com',  path: '/intent/' },
  { domain: 'x.com',        path: '/intent/' },
  { domain: 'facebook.com', path: '/sharer' },
  { domain: 'facebook.com', path: '/share.php' },
  { domain: 'facebook.com', path: '/dialog/share' },
  { domain: 'linkedin.com', path: '/sharearticle' },
  { domain: 'pinterest.com', path: '/pin/create' },
  { domain: 'reddit.com',   path: '/submit' }
];

function _isSocialShareIntent(domain, urlLower) {
  for (var i = 0; i < _SOCIAL_SHARE_PATTERNS.length; i++) {
    var p = _SOCIAL_SHARE_PATTERNS[i];
    if ((domain === p.domain || domain.endsWith('.' + p.domain)) &&
        urlLower.indexOf(p.path) !== -1) {
      return true;
    }
  }
  return false;
}

// Returns { host, url } when `url` is a redirect-tracker (i.e. its path/query
// embeds a target HTTP(S) URL), or null otherwise.
//   host — lowercase target hostname (for registered-domain comparison)
//   url  — decoded, case-preserved target URL (ready to use as a new href)
// Module-scope so the Chrome extension's link-rewriter.js can call it via the
// core bundle without duplicating the regex.
function _extractRedirectTarget(url) {
  if (!url) return null;
  var lower      = String(url).toLowerCase();
  var afterHost  = lower.replace(/^https?:\/\/[^/?#:]+/, '');
  // Match embedded URLs with any mix of literal and percent-encoded colon/slashes.
  var m = afterHost.match(/https?(?::|%3a)(?:\/\/|%2f%2f)([^/?#&\s%]+)/i);
  if (m) {
    // Re-extract from the original (case-preserved) URL so path/query characters
    // keep their original casing after decoding.
    var rawPrefix   = String(url).match(/^https?:\/\/[^/?#:]+/i);
    if (!rawPrefix) return null;
    var rawAfterHost = String(url).slice(rawPrefix[0].length);
    var rawMatch    = rawAfterHost.match(/https?(?::|%3A|%3a)(?:\/\/|%2F%2F|%2f%2f)[^\s]+/);
    var target      = rawMatch ? decodeURIComponent(rawMatch[0].replace(/&amp;/g, '&')) : null;
    return { host: m[1], url: target };
  }

  // Fall through to bare-host-in-path trackers (e.g. Postmark) — these embed
  // the destination hostname as a path segment without an http(s):// prefix.
  var hostMatch = lower.match(/^https?:\/\/([^/?#:]+)/);
  if (!hostMatch) return null;
  var linkHost = hostMatch[1];
  for (var i = 0; i < BARE_HOST_REDIRECT_TRACKERS.length; i++) {
    var entry = BARE_HOST_REDIRECT_TRACKERS[i];
    if (linkHost !== entry.domain) continue;
    var rawPath = String(url).slice(hostMatch[0].length).split(/[?#]/)[0];
    var segments = rawPath.split('/').filter(function (s) { return s.length > 0; });
    if (segments.length <= entry.hostSegment) return null;
    var seg = segments[entry.hostSegment];
    var decoded;
    try { decoded = decodeURIComponent(seg); } catch (e) { decoded = seg; }
    var host = decoded.split('/')[0];
    if (host.indexOf('.') === -1 || /\s/.test(host)) return null;
    return { host: host.toLowerCase(), url: decoded };
  }
  return null;
}
