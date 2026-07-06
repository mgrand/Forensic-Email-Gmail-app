'use strict';

// chrome.storage.sync wrapper for module toggles and the DOM-modification flag.
// Uses DETECTION_MODULES from core-bundle.js (a global in all three contexts:
// service worker via importScripts, content scripts via manifest content_scripts,
// and options page via an explicit <script> tag) so the module list has a single
// source of truth in src/core/Config.gs.
/* global DETECTION_MODULES */

// Storage key for the pixel-removal + link-rewriting toggle.
export const DOM_MOD_KEY = 'fe_dom_modification';

// Returns { auth, routing, typosquatting, … } — true when enabled.
// Modules with defaultOn: false in DETECTION_MODULES are disabled unless
// explicitly set to 'true' in storage; all others default to enabled.
export async function getModuleSettings() {
  const keys   = DETECTION_MODULES.map(m => m.key);
  const stored = await chrome.storage.sync.get(keys);
  const mods   = {};
  for (const m of DETECTION_MODULES) {
    mods[m.modKey] = m.defaultOn === false
      ? stored[m.key] === 'true'
      : stored[m.key] !== 'false';
  }
  return mods;
}

// Persists { auth: bool, routing: bool, … } to chrome.storage.sync.
export async function saveModuleSettings(mods) {
  const data = {};
  for (const m of DETECTION_MODULES) {
    data[m.key] = mods[m.modKey] === false ? 'false' : 'true';
  }
  await chrome.storage.sync.set(data);
}

// Storage key for the compact-indicator preference: 'true' hides the
// per-indicator explanation text in the risk card, leaving it available
// through the ⓘ popover on each indicator.
export const COMPACT_INDICATORS_KEY = 'fe_compact_indicators';

// Storage key recording that the one-time "explanations are now behind
// the ⓘ icons" hint has been dismissed and must not be shown again.
export const EXPLANATION_HINT_DISMISSED_KEY = 'fe_explanation_hint_dismissed';

export async function getCompactIndicatorsEnabled() {
  const stored = await chrome.storage.sync.get(COMPACT_INDICATORS_KEY);
  return stored[COMPACT_INDICATORS_KEY] === 'true';
}

export async function setCompactIndicatorsEnabled(enabled) {
  await chrome.storage.sync.set({ [COMPACT_INDICATORS_KEY]: enabled ? 'true' : 'false' });
}

export async function getExplanationHintDismissed() {
  const stored = await chrome.storage.sync.get(EXPLANATION_HINT_DISMISSED_KEY);
  return stored[EXPLANATION_HINT_DISMISSED_KEY] === 'true';
}

export async function setExplanationHintDismissed() {
  await chrome.storage.sync.set({ [EXPLANATION_HINT_DISMISSED_KEY]: 'true' });
}

export async function getDomModificationEnabled() {
  const stored = await chrome.storage.sync.get(DOM_MOD_KEY);
  return stored[DOM_MOD_KEY] !== 'false';
}

export async function setDomModificationEnabled(enabled) {
  await chrome.storage.sync.set({ [DOM_MOD_KEY]: enabled ? 'true' : 'false' });
}
