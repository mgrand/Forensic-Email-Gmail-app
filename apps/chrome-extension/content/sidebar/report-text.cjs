'use strict';

// Plain-text report formatter for the paid "Copy report" button on the
// risk assessment card. Kept in a standalone CJS module (like
// sidebar-position.cjs) so Jest can require() it without pulling in the
// ES-module sidebar.js.
//
// The report is a text mirror of the rendered risk card with every
// disclosure expanded: "View Links", "View Elements", "View IMG Elements",
// "View all addressees", and the module-error detail. When the card's
// renderLink / renderHiddenSnippet / renderPixelImg / appendDetailButtons
// functions in sidebar.js change, the corresponding _*Lines helpers here
// must be updated to match, and vice versa. The report-text unit tests
// cover each detail shape so drift breaks a test rather than silently
// truncating reports.

// Mirrors SEVERITY_ORDER in sidebar.js and src/core/Config.gs.
const SEVERITY_ORDER = {
  critical: 0, high: 1, medium: 2, low: 3, allowlisted: 4, info: 5,
};

// Mirrors formatCategory in sidebar.js.
function _formatCategory(cat) {
  if (!cat) return 'Unknown';
  return cat.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
}

function _formatTimestamp(d) {
  const p = n => String(n).padStart(2, '0');
  return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) +
    ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
}

// Text mirror of renderLink in sidebar.js — handles the three link shapes
// the analyzer produces: plain string, { url, text }, and the
// anchor-mismatch shape { display, actual, textDomain, urlDomain }.
function _linkLines(link) {
  if (typeof link === 'string') {
    return ['- ' + link];
  }
  if (link.url !== undefined) {
    if (link.text && link.text !== link.url) {
      return [
        '- Display text: ' + link.text,
        '  URL:          ' + link.url,
      ];
    }
    return ['- URL: ' + link.url];
  }
  return [
    '- Displayed as: ' + (link.display || link.textDomain || '(unknown)'),
    '  Actual URL:   ' + (link.actual || '(unknown)'),
  ];
}

// Text mirror of renderHiddenSnippet in sidebar.js.
function _hiddenSnippetLines(s, idx) {
  const lines = ['- Element ' + (idx + 1) + ' · <' + s.tag + '>'];
  lines.push('  style:        ' + (s.style || '(none)'));
  if (s.cls) {
    lines.push('  class:        ' + s.cls);
  }
  if (s.aria) {
    lines.push('  aria-hidden:  true — hidden from screen readers too');
  }
  lines.push('  text content: ' + (s.text || '(empty)'));
  return lines;
}

// Text mirror of appendDetailButtons in sidebar.js: emits, fully expanded,
// every detail section the card offers behind a disclosure toggle for the
// given indicator.
function _detailLines(ind, detailData) {
  const dd    = detailData || {};
  const lines = [];

  if (ind.module === 'HTML Manipulation' &&
      (ind.category === 'Hidden Text' || ind.category === 'Possible Hidden Text')) {
    const snippets = ind.category === 'Hidden Text'
      ? (dd.hiddenSnippetsSuspicious || [])
      : (dd.hiddenSnippetsAmbiguous  || []);
    if (snippets.length > 0) {
      lines.push('Hidden elements:');
      snippets.forEach((s, i) => lines.push(..._hiddenSnippetLines(s, i)));
    }
  }

  if (ind.module === 'HTML Manipulation' && ind.category === 'Tracking Pixels') {
    const pixels = dd.pixelImgs || [];
    if (pixels.length > 0) {
      lines.push('IMG elements:');
      pixels.forEach((p, i) => {
        lines.push('- Image ' + (i + 1) + ': ' + (p.html || '(unavailable)'));
      });
    }
  }

  if (ind.category === 'Module Error' && ind.errorDetail) {
    lines.push('Error detail:');
    const detail = String(ind.errorDetail).split('\n');
    detail.forEach((d, i) => lines.push((i === 0 ? '- ' : '  ') + d));
  }

  if (ind.module === 'Link Analysis') {
    const links = (dd.linkIndicators || {})[ind.category] || [];
    if (links.length > 0) {
      lines.push('Links:');
      for (const l of links) lines.push(..._linkLines(l));
    }
  }

  const isRecipientMismatch = ind.module === 'Email Routing' &&
    (ind.category === 'Recipient Address Mismatch' ||
     ind.category === 'Recipient Address Mismatch (trusted)');
  if (isRecipientMismatch) {
    const to = ind.toAddresses || [];
    const cc = ind.ccAddresses || [];
    // Same threshold as the card's "View all addressees" toggle: a single
    // address is already implied by the indicator description.
    if (to.length + cc.length > 1) {
      if (to.length > 0) {
        lines.push('To:');
        for (const addr of to) lines.push('- ' + addr);
      }
      if (cc.length > 0) {
        lines.push('Cc:');
        for (const addr of cc) lines.push('- ' + addr);
      }
    }
  }

  return lines;
}

// Builds the full plain-text report for a result object as returned by the
// ANALYZE_MESSAGE / ANALYZE_THREAD handlers: risk rating, summary, optional
// emailMeta ({ from, subject, date } — absent on cache entries written
// before the field existed), and every indicator with its detail data
// expanded. `now` is injectable for tests and defaults to the current time.
function buildReportText(result, now) {
  const r          = result || {};
  const indicators = (r.indicators || []).slice().sort((a, b) => {
    const av = SEVERITY_ORDER[a.severity] != null ? SEVERITY_ORDER[a.severity] : 9;
    const bv = SEVERITY_ORDER[b.severity] != null ? SEVERITY_ORDER[b.severity] : 9;
    return av - bv;
  });

  const lines = [];
  lines.push('FORENSIC EMAIL — RISK REPORT');
  lines.push('Generated: ' + _formatTimestamp(now || new Date()));
  lines.push('');

  const meta = r.emailMeta;
  if (meta && (meta.from || meta.subject || meta.date)) {
    if (meta.from)    lines.push('From:    ' + meta.from);
    if (meta.subject) lines.push('Subject: ' + meta.subject);
    if (meta.date)    lines.push('Date:    ' + meta.date);
    lines.push('');
  }

  lines.push('RISK RATING: ' + (r.riskRating || 'UNKNOWN').toUpperCase());
  if (r.summary) lines.push(r.summary);
  lines.push('');

  lines.push('THREAT INDICATORS');
  if (indicators.length === 0) {
    lines.push('None — this email passed all active checks.');
    lines.push('');
  } else {
    lines.push('');
    const sevLabel = ind => '[' + (ind.severity || '?').toUpperCase() + ']';
    const padWidth = Math.max(...indicators.map(i => sevLabel(i).length));

    indicators.forEach((ind, i) => {
      const num   = String(i + 1).padStart(2) + '. ';
      const title = sevLabel(ind).padEnd(padWidth) + ' ' +
        (ind.module ? ind.module + ' — ' : '') + _formatCategory(ind.category);
      lines.push(num + title);
      if (ind.description) lines.push('    ' + ind.description);
      for (const dl of _detailLines(ind, r.detailData)) {
        lines.push('    ' + dl);
      }
      lines.push('');
    });
  }

  lines.push('--');
  lines.push('Generated locally by the Forensic Email Chrome extension.');
  lines.push('Automated heuristic analysis — may include false positives.');

  return lines.join('\n') + '\n';
}

module.exports = { buildReportText };
