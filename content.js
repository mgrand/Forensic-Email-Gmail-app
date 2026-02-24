'use strict';

// ============================================================
// CONSTANTS
// ============================================================
const SIDEBAR_ID = 'forensic-email-sidebar';
const BUTTON_ID = 'forensic-email-btn';
const STYLE_ID = 'forensic-email-styles';

// ============================================================
// SIDEBAR CSS — injected as a <style> tag to avoid CSP issues
// ============================================================
const SIDEBAR_CSS = `
#forensic-email-sidebar {
  position: fixed;
  top: 0;
  right: 0;
  width: 320px;
  height: 100vh;
  background: #ffffff;
  border-left: 1px solid #dadce0;
  box-shadow: -2px 0 10px rgba(0,0,0,0.12);
  z-index: 2147483647;
  font-family: 'Google Sans', Roboto, Arial, sans-serif;
  font-size: 13px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  box-sizing: border-box;
}
#fe-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 13px 16px;
  background: #1a73e8;
  color: #ffffff;
  font-size: 14px;
  font-weight: 500;
  position: sticky;
  top: 0;
  z-index: 1;
  flex-shrink: 0;
}
#fe-close-btn {
  background: none;
  border: none;
  color: rgba(255,255,255,0.9);
  font-size: 20px;
  cursor: pointer;
  line-height: 1;
  padding: 0;
  margin: 0;
  width: 28px;
  height: 28px;
  display: flex;
  align-items: center;
  justify-content: center;
  border-radius: 50%;
}
#fe-close-btn:hover { background: rgba(255,255,255,0.15); }
#fe-body { padding: 16px; flex: 1; }
#fe-idle {
  text-align: center;
  padding: 28px 8px;
  color: #5f6368;
  line-height: 1.6;
}
#fe-idle-icon { font-size: 40px; margin-bottom: 12px; }
#fe-loading {
  display: none;
  text-align: center;
  padding: 36px 8px;
}
.fe-spinner {
  width: 36px;
  height: 36px;
  border: 3px solid #e8eaed;
  border-top-color: #1a73e8;
  border-radius: 50%;
  animation: fe-spin 0.8s linear infinite;
  margin: 0 auto 14px;
}
@keyframes fe-spin { to { transform: rotate(360deg); } }
#fe-loading p { color: #5f6368; margin: 0; }
#fe-result { display: none; }
#fe-risk-badge {
  display: inline-block;
  padding: 5px 14px;
  border-radius: 20px;
  font-weight: 700;
  font-size: 11px;
  letter-spacing: 0.5px;
  text-transform: uppercase;
  margin-bottom: 14px;
}
#fe-summary-text {
  font-size: 13px;
  line-height: 1.6;
  color: #3c4043;
  margin: 0 0 12px;
}
#fe-indicators-label {
  font-size: 11px;
  font-weight: 600;
  color: #80868b;
  text-transform: uppercase;
  letter-spacing: 0.5px;
  margin: 0 0 4px;
}
#fe-indicators-summary {
  font-size: 12px;
  color: #5f6368;
  margin: 0 0 16px;
  line-height: 1.5;
}
#fe-details-btn {
  background: #1a73e8;
  color: #ffffff;
  border: none;
  padding: 9px 20px;
  border-radius: 4px;
  cursor: pointer;
  font-size: 13px;
  font-family: 'Google Sans', Roboto, Arial, sans-serif;
  font-weight: 500;
  width: 100%;
}
#fe-details-btn:hover { background: #1557b0; }
#fe-error { display: none; text-align: center; padding: 28px 8px; }
#fe-error-icon { font-size: 36px; margin-bottom: 10px; }
#fe-error-text {
  font-size: 13px;
  color: #c5221f;
  line-height: 1.6;
  margin: 0 0 14px;
  word-break: break-word;
}
#fe-retry-btn {
  background: none;
  color: #1a73e8;
  border: 1px solid #1a73e8;
  padding: 8px 20px;
  border-radius: 4px;
  cursor: pointer;
  font-size: 13px;
  font-family: 'Google Sans', Roboto, Arial, sans-serif;
}
#fe-retry-btn:hover { background: #e8f0fe; }
`;

// ============================================================
// RISK RATING STYLES
// ============================================================
const RISK_STYLES = {
  LOW:      { bg: '#e6f4ea', color: '#137333' },
  MEDIUM:   { bg: '#fef7e0', color: '#b05e00' },
  HIGH:     { bg: '#fce8e6', color: '#c5221f' },
  CRITICAL: { bg: '#680000', color: '#ffffff' },
};

// ============================================================
// STYLE INJECTION
// ============================================================
function injectStyles() {
  if (document.getElementById(STYLE_ID)) return;
  const style = document.createElement('style');
  style.id = STYLE_ID;
  style.textContent = SIDEBAR_CSS;
  (document.head || document.documentElement).appendChild(style);
}

// ============================================================
// SIDEBAR HTML BUILDER
// ============================================================
function buildSidebarHTML() {
  return `
    <div id="fe-header">
      <span>Forensic Email</span>
      <button id="fe-close-btn" title="Close" aria-label="Close sidebar">&#x2715;</button>
    </div>
    <div id="fe-body">
      <div id="fe-idle">
        <div id="fe-idle-icon">&#x1F50D;</div>
        <p>Click <strong>Analyze</strong> in the toolbar to scan this email for security threats.</p>
      </div>
      <div id="fe-loading">
        <div class="fe-spinner"></div>
        <p>Analyzing with Gemini AI&hellip;</p>
      </div>
      <div id="fe-result">
        <div id="fe-risk-badge"></div>
        <p id="fe-summary-text"></p>
        <p id="fe-indicators-label">Threat Indicators</p>
        <p id="fe-indicators-summary"></p>
        <button id="fe-details-btn">View Full Analysis</button>
      </div>
      <div id="fe-error">
        <div id="fe-error-icon">&#x26A0;&#xFE0F;</div>
        <p id="fe-error-text"></p>
        <button id="fe-retry-btn">Try Again</button>
      </div>
    </div>
  `;
}

// ============================================================
// EMAIL DATA EXTRACTION
// ============================================================
function extractEmailData() {
  // Try multiple selectors for Gmail's email body (obfuscated class names can change)
  const bodyEl =
    document.querySelector('.a3s.aiL') ||
    document.querySelector('div.ii.gt div[dir="ltr"]') ||
    document.querySelector('.a3s') ||
    document.querySelector('[data-message-id] div[dir="ltr"]');

  if (!bodyEl) return null;

  const subjectEl = document.querySelector('h2.hP');
  const senderEl  = document.querySelector('.gD');
  const dateEl    = document.querySelector('.g3');

  const links = Array.from(bodyEl.querySelectorAll('a'))
    .filter((a) => a.href && !a.href.startsWith('mailto:') && !a.href.startsWith('javascript:'))
    .map((a) => ({ text: a.textContent.trim().substring(0, 120), href: a.href }))
    .slice(0, 50);

  return {
    subject:     subjectEl?.textContent?.trim() || '(no subject)',
    senderName:  senderEl?.getAttribute('name') || '',
    senderEmail: senderEl?.getAttribute('email') || senderEl?.textContent?.trim() || '',
    date:        dateEl?.textContent?.trim() || '',
    body:        bodyEl.innerText.trim(),
    links,
  };
}

// ============================================================
// SIDEBAR MANAGEMENT
// ============================================================
function createSidebar() {
  removeSidebar();
  const sidebar = document.createElement('div');
  sidebar.id = SIDEBAR_ID;
  sidebar.innerHTML = buildSidebarHTML();
  document.body.appendChild(sidebar);

  sidebar.querySelector('#fe-close-btn').addEventListener('click', removeSidebar);
  sidebar.querySelector('#fe-details-btn').addEventListener('click', openDetailPage);
  sidebar.querySelector('#fe-retry-btn').addEventListener('click', triggerAnalysis);

  return sidebar;
}

function removeSidebar() {
  document.getElementById(SIDEBAR_ID)?.remove();
}

function getSidebar() {
  return document.getElementById(SIDEBAR_ID);
}

function showLoading() {
  const s = getSidebar();
  if (!s) return;
  s.querySelector('#fe-idle').style.display    = 'none';
  s.querySelector('#fe-result').style.display  = 'none';
  s.querySelector('#fe-error').style.display   = 'none';
  s.querySelector('#fe-loading').style.display = 'block';
}

function showResult(result) {
  const s = getSidebar();
  if (!s) return;

  const style = RISK_STYLES[result.riskRating] || RISK_STYLES.MEDIUM;
  const badge = s.querySelector('#fe-risk-badge');
  badge.textContent = result.riskRating || 'UNKNOWN';
  badge.style.backgroundColor = style.bg;
  badge.style.color = style.color;

  s.querySelector('#fe-summary-text').textContent = result.summary || '';

  const indicators = result.indicators || [];
  const highCount   = indicators.filter((i) => i.severity === 'high').length;
  const medCount    = indicators.filter((i) => i.severity === 'medium').length;
  const lowCount    = indicators.filter((i) => i.severity === 'low').length;
  let indSummary;
  if (indicators.length === 0) {
    indSummary = 'No specific threats detected.';
  } else {
    const parts = [];
    if (highCount > 0) parts.push(`${highCount} high`);
    if (medCount > 0)  parts.push(`${medCount} medium`);
    if (lowCount > 0)  parts.push(`${lowCount} low`);
    indSummary = `${indicators.length} indicator(s): ${parts.join(', ')}`;
  }
  s.querySelector('#fe-indicators-summary').textContent = indSummary;

  s.querySelector('#fe-idle').style.display    = 'none';
  s.querySelector('#fe-loading').style.display = 'none';
  s.querySelector('#fe-error').style.display   = 'none';
  s.querySelector('#fe-result').style.display  = 'block';
}

function showError(message) {
  const s = getSidebar();
  if (!s) return;
  s.querySelector('#fe-error-text').textContent = message;
  s.querySelector('#fe-idle').style.display     = 'none';
  s.querySelector('#fe-loading').style.display  = 'none';
  s.querySelector('#fe-result').style.display   = 'none';
  s.querySelector('#fe-error').style.display    = 'block';
}

// ============================================================
// DETAIL PAGE
// ============================================================
function openDetailPage() {
  const url = chrome.runtime.getURL('detail.html');
  window.open(url, 'forensic-email-detail', 'width=820,height=720,resizable=yes');
}

// ============================================================
// ANALYSIS
// ============================================================
function triggerAnalysis() {
  const emailData = extractEmailData();
  if (!emailData) {
    if (!getSidebar()) createSidebar();
    showError(
      'Could not read the email content. Make sure an email is fully open and try again.'
    );
    return;
  }

  if (!getSidebar()) createSidebar();
  showLoading();

  chrome.runtime.sendMessage({ type: 'ANALYZE_EMAIL', payload: emailData }, (response) => {
    if (chrome.runtime.lastError) {
      showError('Extension error: ' + chrome.runtime.lastError.message);
      return;
    }
    if (response.error) {
      showError(response.error);
    } else {
      showResult(response.result);
      chrome.storage.session.set({ lastAnalysis: response.result });
    }
  });
}

// ============================================================
// GMAIL TOOLBAR BUTTON INJECTION
// ============================================================
let buttonRetries = 0;
const MAX_BUTTON_RETRIES = 10;

function findToolbarContainer() {
  // Gmail's toolbar containing Reply/Forward buttons.
  // Multiple selectors for robustness — Gmail class names are obfuscated.
  const candidates = [
    document.querySelector('.ade'),
    document.querySelector('.amn'),
    document.querySelector('[data-tooltip="Reply"]')?.closest('.ade'),
    document.querySelector('[aria-label^="Reply"]')?.closest('[role="toolbar"]'),
    document.querySelector('.T-I.J-J5-Ji.aap'),
  ];
  return candidates.find(Boolean) || null;
}

function injectButton() {
  if (document.getElementById(BUTTON_ID)) return;

  const container = findToolbarContainer();
  if (!container) {
    buttonRetries++;
    if (buttonRetries <= MAX_BUTTON_RETRIES) {
      setTimeout(injectButton, 400);
    }
    return;
  }
  buttonRetries = 0;

  const btn = document.createElement('div');
  btn.id = BUTTON_ID;
  btn.setAttribute('role', 'button');
  btn.setAttribute('tabindex', '0');
  btn.setAttribute('aria-label', 'Analyze email for security threats');
  btn.textContent = 'Analyze';

  const s = btn.style;
  s.backgroundColor = '#1a73e8';
  s.color           = '#ffffff';
  s.borderRadius    = '4px';
  s.padding         = '0 12px';
  s.height          = '28px';
  s.lineHeight      = '28px';
  s.fontSize        = '13px';
  s.fontFamily      = "'Google Sans', Roboto, Arial, sans-serif";
  s.fontWeight      = '500';
  s.cursor          = 'pointer';
  s.marginRight     = '8px';
  s.display         = 'inline-flex';
  s.alignItems      = 'center';
  s.userSelect      = 'none';
  s.whiteSpace      = 'nowrap';
  s.transition      = 'background 0.15s';

  btn.addEventListener('mouseenter', () => { btn.style.backgroundColor = '#1557b0'; });
  btn.addEventListener('mouseleave', () => { btn.style.backgroundColor = '#1a73e8'; });
  btn.addEventListener('click', () => {
    if (!getSidebar()) createSidebar();
    triggerAnalysis();
  });
  btn.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); btn.click(); }
  });

  container.parentElement
    ? container.parentElement.insertBefore(btn, container)
    : container.insertBefore(btn, container.firstChild);
}

// ============================================================
// GMAIL SPA NAVIGATION DETECTION
// ============================================================
let currentEmailId = null;
let detectTimeout  = null;

function getEmailId() {
  // Gmail URL hash ends with the thread/message ID (long alphanumeric string)
  const match = window.location.hash.match(/([A-Za-z0-9]{10,})$/);
  return match ? match[1] : null;
}

function checkForEmail() {
  const emailBody =
    document.querySelector('.a3s.aiL') ||
    document.querySelector('.a3s');
  const emailId = getEmailId();

  if (emailBody && emailId && emailId !== currentEmailId) {
    currentEmailId = emailId;
    buttonRetries  = 0;
    // Small delay to ensure Gmail finishes rendering the action toolbar
    setTimeout(injectButton, 700);
  }
}

function onNavigate() {
  const emailId = getEmailId();
  if (emailId === currentEmailId) return;

  currentEmailId = emailId;
  document.getElementById(BUTTON_ID)?.remove();
  buttonRetries = 0;

  if (emailId) {
    setTimeout(checkForEmail, 900);
  } else {
    removeSidebar();
  }
}

// MutationObserver watches for Gmail dynamically loading email content
const domObserver = new MutationObserver(() => {
  clearTimeout(detectTimeout);
  detectTimeout = setTimeout(checkForEmail, 350);
});

domObserver.observe(document.body, { childList: true, subtree: true });
window.addEventListener('hashchange', onNavigate);

// ============================================================
// MESSAGE LISTENER — allows popup to trigger analysis
// ============================================================
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'POPUP_TRIGGER_ANALYSIS') {
    if (!getSidebar()) createSidebar();
    triggerAnalysis();
    sendResponse({ ok: true });
  }
  return false;
});

// ============================================================
// INITIALIZATION
// ============================================================
injectStyles();
setTimeout(checkForEmail, 1500);
