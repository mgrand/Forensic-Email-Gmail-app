// popup.js

const analyzeBtn    = document.getElementById('analyze-btn');
const detailsBtn    = document.getElementById('details-btn');
const settingsBtn   = document.getElementById('settings-btn');
const statusMsg     = document.getElementById('status-msg');
const lastResultEl  = document.getElementById('last-result');
const resultBadge   = document.getElementById('result-badge');
const resultSummary = document.getElementById('result-summary');

// ── 1. Check API key, then tab status ─────────────────────────────────────────
chrome.storage.local.get('geminiApiKey', ({ geminiApiKey }) => {
  if (!geminiApiKey) {
    statusMsg.textContent = 'API key not configured. Click \u2699\uFE0F\u00A0Settings to add your Gemini key.';
    statusMsg.className   = 'error';
    analyzeBtn.disabled   = true;
    return;
  }

  // Key is present — check whether the active tab is Gmail
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const tab     = tabs[0];
    const isGmail = tab?.url?.startsWith('https://mail.google.com/');

    if (!isGmail) {
      statusMsg.textContent = 'Open a Gmail tab to analyze an email.';
      analyzeBtn.disabled   = true;
      return;
    }

    const hash     = new URL(tab.url).hash;
    const hasEmail = /[A-Za-z0-9]{10,}$/.test(hash);

    statusMsg.textContent = hasEmail
      ? 'Gmail detected. Click below to analyze the open email.'
      : 'Open an email in Gmail, then click Analyze.';

    analyzeBtn.disabled = false;
  });
});

// ── 2. Load and display any previous analysis result ─────────────────────────
chrome.storage.session.get('lastAnalysis', (data) => {
  const result = data.lastAnalysis;
  if (!result) return;

  lastResultEl.style.display = 'block';
  detailsBtn.style.display   = 'block';

  resultBadge.textContent   = result.riskRating;
  resultBadge.className     = `risk-badge risk-${result.riskRating}`;
  resultSummary.textContent = result.summary || '';
});

// ── 3. Analyze button — sends a message to the content script ─────────────────
analyzeBtn.addEventListener('click', () => {
  analyzeBtn.disabled    = true;
  analyzeBtn.textContent = 'Analyzing\u2026';

  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const tabId = tabs[0]?.id;
    if (!tabId) return;

    chrome.tabs.sendMessage(tabId, { type: 'POPUP_TRIGGER_ANALYSIS' }, (response) => {
      if (chrome.runtime.lastError) {
        statusMsg.textContent  = 'Could not connect to Gmail. Please reload the Gmail tab.';
        analyzeBtn.disabled    = false;
        analyzeBtn.textContent = 'Analyze Current Email';
        return;
      }
      // Close the popup — the sidebar in the Gmail tab will show results.
      window.close();
    });
  });
});

// ── 4. View Details button — opens the full analysis page ─────────────────────
detailsBtn.addEventListener('click', () => {
  chrome.tabs.create({ url: chrome.runtime.getURL('detail.html') });
  window.close();
});

// ── 5. Settings button — opens the options page ───────────────────────────────
settingsBtn.addEventListener('click', () => {
  chrome.runtime.openOptionsPage();
  window.close();
});
