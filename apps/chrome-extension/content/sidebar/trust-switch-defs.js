'use strict';

// Per-indicator trust-switch definitions. Each entry describes one toggle that
// may appear next to a matching indicator in the sidebar.
//
// Fields:
//   module          — indicator.module string to match
//   category        — base category name (the analyzer also produces a
//                     '<category> (trusted)' variant; both match)
//   keyField        — indicator field whose value is appended to the storage
//                     prefix to form the chrome.storage.sync key
//   prefixName      — TRUST_KEYS property name supplying the storage prefix
//   selectedField   — indicator boolean field that overrides the default
//                     "trusted iff category ends in (trusted)" detection
//                     (used by the reply-to domain/address split)
//   hiddenWhenField — if set, the def is skipped when this field is truthy
//                     (hides the address-level switch when the domain-level
//                     switch already covers it)
//   iconUrl         — optional small icon shown next to the label
//   textFn(ind)     — returns the human-readable label
//   cascade(action, ind, setKeys, removeKeys) — optional. Adds extra storage
//                     mutations for cascading trust rules.  action is 'add'
//                     when the switch was turned on, 'remove' when turned off.
//
// TRUST_KEYS is a global injected by core-bundle.js (loaded as a separate
// content script before main.js).
/* global TRUST_KEYS */

const ANCHOR_MISMATCH_ICON_URL =
  'https://raw.githubusercontent.com/mgrand/forensic-email-public-artifacts/master/icons/icon48.png';

export const TRUST_SWITCH_DEFS = [
  {
    module: 'Link Analysis', category: 'Anchor Text Mismatch',
    keyField: 'trustDomain', prefixName: 'MISMATCH',
    iconUrl: ANCHOR_MISMATCH_ICON_URL,
    textFn: ind => 'Trust links actually going to ' + ind.trustDomain,
  },
  {
    module: 'Link Analysis', category: 'Anchor Text Mismatch (Sender Domain)',
    keyField: 'trustDomain', prefixName: 'MISMATCH',
    iconUrl: ANCHOR_MISMATCH_ICON_URL,
    textFn: ind => 'Trust links actually going to ' + ind.trustDomain,
  },
  {
    module: 'Link Analysis', category: 'Embedded Public Suffix',
    keyField: 'trustDomain', prefixName: 'EMBEDDED_SUFFIX',
    iconUrl: ANCHOR_MISMATCH_ICON_URL,
    textFn: ind => 'Trust links to ' + ind.trustDomain,
  },
  {
    module: 'Email Routing', category: 'Reply-To Mismatch',
    keyField: 'domainPair', prefixName: 'REPLY_TO',
    selectedField: 'isDomainTrusted',
    textFn: ind => {
      const [from, replyTo] = ind.domainPair.split(' ');
      return 'Trust email from ' + from + ' with a reply-to of ' + replyTo + '.';
    },
    // Domain ON also trusts the corresponding address pair so the address
    // switch starts in the on state.  Domain OFF does not cascade — the
    // address-level switch may still keep the indicator allowlisted.
    cascade: (action, ind, setKeys /*, removeKeys */) => {
      if (action === 'add' && ind.addressPair) {
        setKeys[TRUST_KEYS.REPLY_TO_ADDR + ind.addressPair] = 'true';
      }
    },
  },
  {
    module: 'Email Routing', category: 'Reply-To Mismatch',
    keyField: 'addressPair', prefixName: 'REPLY_TO_ADDR',
    selectedField: 'isAddressTrusted',
    hiddenWhenField: 'isDomainTrusted',
    textFn: ind => {
      const [from, replyTo] = ind.addressPair.split(' ');
      return 'Trust email from ' + from + ' with a reply-to of ' + replyTo + '.';
    },
    // Address OFF also removes domain-level trust so the indicator returns
    // to its un-trusted severity.
    cascade: (action, ind, _setKeys, removeKeys) => {
      if (action === 'remove' && ind.domainPair) {
        removeKeys.push(TRUST_KEYS.REPLY_TO + ind.domainPair);
      }
    },
  },
  {
    module: 'Email Routing', category: 'Sender Header Mismatch',
    keyField: 'domainPair', prefixName: 'SENDER',
    textFn: ind => {
      const [from, sender] = ind.domainPair.split(' ');
      return 'Trust email from ' + from + ' submitted via ' + sender + '.';
    },
  },
  {
    module: 'Email Routing', category: 'Return-Path Mismatch',
    keyField: 'domainPair', prefixName: 'RETURN_PATH',
    textFn: ind => {
      const [from, returnPath] = ind.domainPair.split(' ');
      return 'Trust email from ' + from + ' with bounces going to ' + returnPath + '.';
    },
  },
  {
    module: 'Email Routing', category: 'Mass Multi-Domain Recipient List',
    keyField: 'fromAddress', prefixName: 'MASS_RECIPIENT',
    textFn: ind => 'Trust mass-recipient emails from ' + ind.fromAddress + '.',
  },
  {
    module: 'HTML Manipulation', category: 'Image-Heavy Email',
    keyField: 'fromAddress', prefixName: 'IMAGE_HEAVY',
    textFn: ind => 'Trust image-heavy emails from ' + ind.fromAddress + '.',
  },
  {
    module: 'Content Analysis', category: 'Threats & Intimidation',
    keyField: 'senderDomain', prefixName: 'THREATS',
    textFn: ind => 'Trust threat-language emails from ' + ind.senderDomain + '.',
  },
  {
    module: 'Email Routing', category: 'Recipient Address Mismatch',
    keyField: 'toAddress', prefixName: 'RECIPIENT_MISMATCH',
    textFn: ind =>
      ind.toAddress + ' is expected to forward emails to ' + ind.deliveredToAddress + '.',
  },
];

// Writes or removes a trust entry in chrome.storage.sync, batching the primary
// key and any cascade mutations into a single set/remove call.  main.js's
// chrome.storage.onChanged listener picks up the change and triggers a
// re-analysis, which rebuilds the sidebar with the new trust state.
export async function applyTrustToggle(def, ind, checked) {
  const suffix = ind[def.keyField];
  if (!suffix) return;

  const setKeys    = {};
  const removeKeys = [];

  const primaryKey = TRUST_KEYS[def.prefixName] + suffix;
  if (checked) setKeys[primaryKey] = 'true';
  else         removeKeys.push(primaryKey);

  if (def.cascade) {
    def.cascade(checked ? 'add' : 'remove', ind, setKeys, removeKeys);
  }

  if (Object.keys(setKeys).length) await chrome.storage.sync.set(setKeys);
  if (removeKeys.length)           await chrome.storage.sync.remove(removeKeys);
}
