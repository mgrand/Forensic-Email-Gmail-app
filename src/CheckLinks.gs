// CheckLinks.gs — Module 4: Suspicious Links

function checkLinks(links) {
  var indicators = [];
  if (!links || links.length === 0) return indicators;

  var ipLinks              = [];
  var shortenerLinks       = [];
  var punycodeLinks        = [];
  var httpLinks            = [];
  var anchorMismatchLinks  = [];
  var embeddedSuffixLinks    = [];
  var excessiveSubdomainLinks = [];

  links.forEach(function(link) {
    var url  = (link.href || '').trim();
    var text = (link.text || '').trim();
    if (!url) return;

    var urlLower    = url.toLowerCase();
    var domainMatch = urlLower.match(/^https?:\/\/([^/?#:]+)/);
    if (!domainMatch) return;

    var linkDomain = domainMatch[1];

    // 1. IP-address link
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(linkDomain)) {
      ipLinks.push({ url: url, text: text });
    }

    // 2. URL shortener
    var isShortener = URL_SHORTENER_DOMAINS.some(function(s) {
      return linkDomain === s || linkDomain.endsWith('.' + s);
    });
    if (isShortener) {
      shortenerLinks.push({ url: url, text: text });
    }

    // 3. Punycode / IDN homograph
    if (linkDomain.indexOf('xn--') !== -1) {
      punycodeLinks.push({ url: url, text: text });
    }

    // 4. Plain HTTP
    if (urlLower.indexOf('http://') === 0) {
      httpLinks.push({ url: url, text: text });
    }

    // 5. Anchor text domain mismatch
    // If the visible text looks like a domain, verify it matches the actual destination
    var textDomainMatch = text.match(/\b([\w-]+\.(?:com|org|net|gov|edu|io|co|uk|au|de|fr))\b/i);
    if (textDomainMatch) {
      var textDomain = textDomainMatch[1].toLowerCase();
      var linkRoot   = linkDomain.split('.').slice(-2).join('.');
      var textRoot   = textDomain.split('.').slice(-2).join('.');
      if (linkRoot !== textRoot) {
        anchorMismatchLinks.push({ display: text, actual: url, textDomain: textDomain, urlDomain: linkDomain });
      }
    }

    // 6a. Embedded public suffix — a known public suffix appears at a non-terminal
    //     position in the domain, used to impersonate a trusted namespace
    //     (e.g. registrar.mit.edu.evil.com embeds .edu before the true suffix .com).
    // 6b. Excessive subdomain nesting — more labels precede the true public suffix
    //     than CONFIG.EXCESSIVE_SUBDOMAIN_THRESHOLD allows.
    var domainLabels = linkDomain.split('.');
    var trueSuffix   = _getTrueSuffix(domainLabels);
    var suffixLabels = trueSuffix.split('.');
    var prefixLabels = domainLabels.slice(0, domainLabels.length - suffixLabels.length);

    if (_hasEmbeddedPublicSuffix(prefixLabels)) {
      embeddedSuffixLinks.push({ url: url, text: text });
    }
    if (prefixLabels.length >= CONFIG.EXCESSIVE_SUBDOMAIN_THRESHOLD) {
      excessiveSubdomainLinks.push({ url: url, text: text });
    }
  });

  // Persist all flagged link arrays so the "View Links" button can display them.
  // Stored as a single JSON object keyed by category name. Overwritten on every
  // analysis; non-fatal if storage fails.
  try {
    var linkData = {};
    if (ipLinks.length > 0)             linkData['IP Address Links']             = ipLinks;
    if (shortenerLinks.length > 0)      linkData['URL Shorteners']               = shortenerLinks;
    if (punycodeLinks.length > 0)       linkData['Homograph / Punycode Domains'] = punycodeLinks;
    if (anchorMismatchLinks.length > 0) linkData['Anchor Text Mismatch']         = anchorMismatchLinks;
    if (embeddedSuffixLinks.length > 0)     linkData['Embedded Public Suffix'] = embeddedSuffixLinks;
    if (excessiveSubdomainLinks.length > 0) linkData['Excessive Subdomains']   = excessiveSubdomainLinks;
    if (httpLinks.length > 0)           linkData['Unencrypted HTTP Links']        = httpLinks;
    PropertiesService.getUserProperties()
      .setProperty('fe_link_indicators', JSON.stringify(linkData));
  } catch (err) { /* non-fatal — detail card shows a "no data" message on read failure */ }

  // Build indicators — one per issue type.
  if (ipLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'high',
      category: 'IP Address Links',
      description: ipLinks.length + ' link(s) point directly to an IP address rather than a domain.'
    });
  }
  if (shortenerLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'medium',
      category: 'URL Shorteners',
      description: shortenerLinks.length + ' link(s) use URL shortening services that hide the real destination.'
    });
  }
  if (punycodeLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'high',
      category: 'Homograph / Punycode Domains',
      description: punycodeLinks.length + ' link(s) use internationalized domain names (xn-- punycode) that can visually impersonate legitimate sites.'
    });
  }
  if (anchorMismatchLinks.length > 0) {
    var seen = {};
    var uniquePairs = [];
    for (var i = 0; i < anchorMismatchLinks.length; i++) {
      var key = anchorMismatchLinks[i].textDomain + '\t' + anchorMismatchLinks[i].urlDomain;
      if (!seen[key]) {
        seen[key] = true;
        uniquePairs.push(anchorMismatchLinks[i]);
      }
    }
    var displayPairs = uniquePairs.slice(0, 3).map(function(l) {
      return '\n\u2022 ' + l.textDomain + ' \u2192 ' + l.urlDomain;
    });
    var pairSuffix = displayPairs.join('')
      + (uniquePairs.length > 3 ? '\n\u2022 \u2026' : '');
    indicators.push({
      module: 'Link Analysis', severity: 'high',
      category: 'Anchor Text Mismatch',
      description: uniquePairs.length
        + ' link(s) display a domain name that differs from where the link actually goes.'
        + pairSuffix
    });
  }
  if (embeddedSuffixLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'high',
      category: 'Embedded Public Suffix',
      description: embeddedSuffixLinks.length + ' link(s) embed a public suffix (such as .com, ' +
                   '.edu, or .co.uk) at a non-terminal position in the domain name \u2014 a technique ' +
                   'used to make a malicious domain appear to belong to a trusted namespace.'
    });
  }
  if (excessiveSubdomainLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'low',
      category: 'Excessive Subdomains',
      description: excessiveSubdomainLinks.length + ' link(s) have more than two subdomain ' +
                   'segments before the public suffix, a technique used to bury the real ' +
                   'registered domain at the end of a long hostname.'
    });
  }
  if (httpLinks.length > 0) {
    indicators.push({
      module: 'Link Analysis', severity: 'low',
      category: 'Unencrypted HTTP Links',
      description: httpLinks.length + ' link(s) use plain HTTP instead of HTTPS. Data sent to these addresses is not encrypted.'
    });
  }

  return indicators;
}
