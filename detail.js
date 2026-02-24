// detail.js — Full analysis page for Forensic Email extension

chrome.storage.session.get('lastAnalysis', (data) => {
  const result = data.lastAnalysis;

  if (!result) {
    document.getElementById('no-data').style.display    = 'flex';
    document.getElementById('main-content').style.display = 'none';
    return;
  }

  // Overall risk badge
  const badge       = document.getElementById('risk-badge');
  badge.textContent = result.riskRating || 'UNKNOWN';
  badge.className   = `risk-badge risk-${result.riskRating}`;

  // Summary
  document.getElementById('summary-text').textContent = result.summary || '';

  // Threat Indicators
  const indicatorsEl = document.getElementById('indicators-list');
  const indicators   = result.indicators || [];

  if (indicators.length === 0) {
    indicatorsEl.innerHTML = '<p class="empty">No specific threat indicators detected.</p>';
  } else {
    indicators.forEach((ind) => {
      const card = document.createElement('div');
      card.className = `indicator-card sev-${ind.severity}`;
      card.innerHTML = `
        <div class="indicator-header">
          <span class="indicator-cat">${escapeHtml(formatCategory(ind.category))}</span>
          <span class="sev-badge sev-badge-${ind.severity}">${(ind.severity || '').toUpperCase()}</span>
        </div>
        <p class="indicator-desc">${escapeHtml(ind.description)}</p>
      `;
      indicatorsEl.appendChild(card);
    });
  }

  // Suspicious Links
  const linksEl = document.getElementById('links-list');
  const links    = result.suspiciousLinks || [];

  if (links.length === 0) {
    linksEl.innerHTML = '<p class="empty">No suspicious links detected.</p>';
  } else {
    links.forEach((link) => {
      const item = document.createElement('div');
      item.className = 'link-item';
      item.innerHTML = `
        <div class="link-display">${escapeHtml(link.displayText)}</div>
        <div class="link-url">${escapeHtml(link.actualUrl)}</div>
        <div class="link-reason">${escapeHtml(link.reason)}</div>
      `;
      linksEl.appendChild(item);
    });
  }

  // Recommendations
  const recsEl = document.getElementById('recommendations-list');
  const recs    = result.recommendations || [];

  if (recs.length === 0) {
    recsEl.parentElement.insertAdjacentHTML(
      'beforeend',
      '<p class="empty">No specific recommendations.</p>'
    );
  } else {
    recs.forEach((rec) => {
      const li = document.createElement('li');
      li.textContent = rec;
      recsEl.appendChild(li);
    });
  }
});

// ── Helpers ───────────────────────────────────────────────────────────────────

function formatCategory(cat) {
  if (!cat) return 'Unknown';
  return cat.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

function escapeHtml(str) {
  if (!str) return '';
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}
