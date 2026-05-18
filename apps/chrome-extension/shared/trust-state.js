'use strict';

// Reads and manages trust-state entries stored in chrome.storage.sync.
// TRUST_KEYS (the prefix map) is a global injected by core-bundle.js.
/* global TRUST_KEYS */

// Maps each TRUST_KEYS property name to the trustState key expected by the
// Check modules (tsKey) and a human-readable label for the options page.
const TRUST_META = {
  MISMATCH:           { tsKey: 'mismatch',           label: 'Domain Mismatch'        },
  EMBEDDED_SUFFIX:    { tsKey: 'embeddedSuffix',     label: 'Embedded Suffix'        },
  REPLY_TO:           { tsKey: 'replyTo',            label: 'Reply-To Domain'        },
  REPLY_TO_ADDR:      { tsKey: 'replyToAddr',        label: 'Reply-To Address'       },
  SENDER:             { tsKey: 'sender',             label: 'Sender'                 },
  RETURN_PATH:        { tsKey: 'returnPath',         label: 'Return Path'            },
  MASS_RECIPIENT:     { tsKey: 'massRecipient',      label: 'Mass Recipient Sender'  },
  THREATS:            { tsKey: 'threats',            label: 'Threats Sender'         },
  IMAGE_HEAVY:        { tsKey: 'imageHeavy',         label: 'Image-Heavy Sender'     },
  RECIPIENT_MISMATCH: { tsKey: 'recipientMismatch',  label: 'Recipient Mismatch'     },
};

// Reads all chrome.storage.sync entries and builds the trustState object
// expected by analyzeEmailLocally(). Shape mirrors loadTrustState() in
// src/gmail-addon/TrustState.gs.
export async function loadTrustState() {
  const all = await chrome.storage.sync.get(null);
  const ts  = {};
  for (const [name, meta] of Object.entries(TRUST_META)) {
    const prefix = TRUST_KEYS[name];
    for (const [k, v] of Object.entries(all)) {
      if (k.startsWith(prefix)) {
        if (!ts[meta.tsKey]) ts[meta.tsKey] = {};
        ts[meta.tsKey][k.slice(prefix.length)] = v;
      }
    }
  }
  return ts;
}

// Returns a flat array of trust entries for the options page UI.
// Each entry: { prefix, tsKey, label, value }
export async function getTrustEntries() {
  const all     = await chrome.storage.sync.get(null);
  const entries = [];
  for (const [name, meta] of Object.entries(TRUST_META)) {
    const prefix = TRUST_KEYS[name];
    for (const [k, v] of Object.entries(all)) {
      if (k.startsWith(prefix) && v === 'true') {
        entries.push({ prefix, tsKey: meta.tsKey, label: meta.label, value: k.slice(prefix.length) });
      }
    }
  }
  return entries.sort((a, b) => a.label.localeCompare(b.label) || a.value.localeCompare(b.value));
}

// Removes a single trust entry: the storage key is prefix + value.
export async function removeTrustEntry(prefix, value) {
  await chrome.storage.sync.remove(prefix + value);
}

// 64-bit FNV-1a hash of the current trust state. Used by the cache layer to
// invalidate cached risk assessments whenever the user changes a trust entry.
// Content-addressed: a no-op round-trip (e.g. toggling a switch off and on)
// produces the same digest, so the cache stays valid.
const FNV_OFFSET = 0xcbf29ce484222325n;
const FNV_PRIME  = 0x100000001b3n;
const FNV_MASK64 = 0xffffffffffffffffn;

function fnv1a64Hex(str) {
  let hash = FNV_OFFSET;
  for (let i = 0; i < str.length; i++) {
    hash = ((hash ^ BigInt(str.charCodeAt(i))) * FNV_PRIME) & FNV_MASK64;
  }
  return hash.toString(16).padStart(16, '0');
}

export async function computeTrustHash() {
  const all      = await chrome.storage.sync.get(null);
  const prefixes = Object.values(TRUST_KEYS);
  const keys     = [];
  for (const [k, v] of Object.entries(all)) {
    if (v !== 'true') continue;
    if (prefixes.some(p => k.startsWith(p))) keys.push(k);
  }
  keys.sort();
  const canonical = keys.map(k => k + '=' + all[k]).join('\n');
  return fnv1a64Hex(canonical);
}
