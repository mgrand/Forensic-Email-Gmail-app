'use strict';

// DETECTION_MODULES is a global injected by core-bundle.js (loaded via <script>
// before this file). No local copy — see shared/settings.js for details.
/* global DETECTION_MODULES */

import {
  getModuleSettings,
  saveModuleSettings,
  getDomModificationEnabled,
  setDomModificationEnabled,
} from '../shared/settings.js';
import { getTrustEntries, removeTrustEntry } from '../shared/trust-state.js';

// ─── Module toggles ──────────────────────────────────────────────────────────

function renderModules(mods) {
  const list = document.getElementById('module-list');
  list.innerHTML = '';
  for (const m of DETECTION_MODULES) {
    const label = document.createElement('label');
    label.className = 'fe-toggle';

    const input = document.createElement('input');
    input.type    = 'checkbox';
    input.id      = `mod-${m.modKey}`;
    input.checked = mods[m.modKey] !== false;

    const text = document.createElement('span');
    text.className = 'fe-toggle-text';

    const name = document.createElement('span');
    name.className   = 'fe-toggle-label';
    name.textContent = m.label;

    const hint = document.createElement('span');
    hint.className   = 'fe-toggle-hint';
    hint.textContent = m.hint;

    text.appendChild(name);
    text.appendChild(hint);
    label.appendChild(input);
    label.appendChild(text);
    list.appendChild(label);
  }
}

function readModsFromForm() {
  const mods = {};
  for (const m of DETECTION_MODULES) {
    const input = document.getElementById(`mod-${m.modKey}`);
    mods[m.modKey] = input ? input.checked : true;
  }
  return mods;
}

// ─── Trust list ──────────────────────────────────────────────────────────────

async function renderTrust() {
  const entries = await getTrustEntries();
  const emptyEl = document.getElementById('trust-empty');
  const listEl  = document.getElementById('trust-list');
  listEl.innerHTML = '';

  if (entries.length === 0) {
    emptyEl.style.display = '';
    return;
  }
  emptyEl.style.display = 'none';

  for (const e of entries) {
    const li = document.createElement('li');
    li.className = 'fe-trust-entry';

    const labelEl = document.createElement('span');
    labelEl.className   = 'fe-trust-label';
    labelEl.textContent = e.label + ':';

    const valueEl = document.createElement('span');
    valueEl.className   = 'fe-trust-value';
    valueEl.textContent = e.value;

    const removeBtn = document.createElement('button');
    removeBtn.className   = 'fe-trust-remove';
    removeBtn.textContent = 'Remove';
    removeBtn.addEventListener('click', async () => {
      await removeTrustEntry(e.prefix, e.value);
      await renderTrust();
    });

    li.appendChild(labelEl);
    li.appendChild(valueEl);
    li.appendChild(removeBtn);
    listEl.appendChild(li);
  }
}

// ─── Status feedback ─────────────────────────────────────────────────────────

function showStatus(msg, isError = false) {
  const el = document.getElementById('status');
  el.textContent = msg;
  el.className   = isError ? 'fe-status-error' : 'fe-status-ok';
  setTimeout(() => { el.textContent = ''; el.className = ''; }, 3000);
}

// ─── Sign out ─────────────────────────────────────────────────────────────────

function signOut() {
  chrome.identity.getAuthToken({ interactive: false }, (token) => {
    if (chrome.runtime.lastError || !token) {
      showStatus('Already signed out.');
      return;
    }
    chrome.identity.removeCachedAuthToken({ token }, () => {
      showStatus('Signed out.');
    });
  });
}

// ─── Init ────────────────────────────────────────────────────────────────────

async function init() {
  // Module toggles
  const mods = await getModuleSettings();
  renderModules(mods);
  document.getElementById('save-modules').addEventListener('click', async () => {
    try {
      await saveModuleSettings(readModsFromForm());
      showStatus('Settings saved.');
    } catch (err) {
      showStatus('Save failed: ' + err.message, true);
    }
  });

  // DOM modification toggle — auto-saves on change
  const domEnabled = await getDomModificationEnabled();
  const domToggle  = document.getElementById('dom-mod-toggle');
  domToggle.checked = domEnabled;
  domToggle.addEventListener('change', async (e) => {
    await setDomModificationEnabled(e.target.checked);
  });

  // Trust list
  await renderTrust();

  // Sign out
  document.getElementById('sign-out').addEventListener('click', signOut);
}

document.addEventListener('DOMContentLoaded', init);
