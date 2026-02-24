// options.js — Forensic Email settings page

const input     = document.getElementById('api-key-input');
const toggleBtn = document.getElementById('toggle-btn');
const saveBtn   = document.getElementById('save-btn');
const statusMsg = document.getElementById('status-msg');

// ── Load any existing key on page open ────────────────────────────────────────
chrome.storage.local.get('geminiApiKey', ({ geminiApiKey }) => {
  if (geminiApiKey) {
    input.value = geminiApiKey;
    showStatus('API key is saved.', 'success');
  }
});

// ── Show / hide key ───────────────────────────────────────────────────────────
toggleBtn.addEventListener('click', () => {
  const isHidden = input.type === 'password';
  input.type       = isHidden ? 'text' : 'password';
  toggleBtn.textContent = isHidden ? 'Hide' : 'Show';
});

// ── Save key ──────────────────────────────────────────────────────────────────
saveBtn.addEventListener('click', () => {
  const key = input.value.trim();
  if (!key) {
    showStatus('Please enter an API key.', 'error');
    return;
  }
  chrome.storage.local.set({ geminiApiKey: key }, () => {
    showStatus('API key saved.', 'success');
  });
});

// ── Also save on Enter ────────────────────────────────────────────────────────
input.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') saveBtn.click();
});

function showStatus(msg, type) {
  statusMsg.textContent = msg;
  statusMsg.className   = type; // 'success' or 'error'
}
