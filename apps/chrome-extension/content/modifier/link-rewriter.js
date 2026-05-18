'use strict';

// Rewrites tracking-redirect hrefs in Gmail email bodies to point directly at
// their real destinations. Detection delegates to _extractRedirectTarget() and
// _registeredDomain() from core-bundle.js so the rewriter stays in lockstep
// with the analysis engine's redirect-tracker detection.
//
// Runs *after* analysis completes so the sidebar's risk indicators reflect the
// original, unmodified email.
//
// All three globals are injected by core-bundle.js, which is listed before this
// script in manifest.json's content_scripts.
/* global _extractRedirectTarget, _registeredDomain, _isSocialShareIntent */

const SCANNED = 'data-fe-link-scanned';

function rewriteLinksIn(container) {
  let count = 0;
  for (const a of container.querySelectorAll('a[href]')) {
    if (a.dataset.feOriginalHref) continue; // already rewritten

    let href;
    try { href = a.href; } catch { continue; }
    if (!href || !href.startsWith('http')) continue;

    const target = _extractRedirectTarget(href);
    if (!target || !target.url) continue;

    let hostname;
    try { hostname = new URL(href).hostname; } catch { continue; }
    // Suppress first-party redirects (e.g. click.amazon.com → www.amazon.com).
    if (_registeredDomain(hostname) === _registeredDomain(target.host)) continue;
    // Suppress intentional social-share intents (Twitter /intent/, Facebook
    // /dialog/share, etc.) — they embed a target URL by design, not as a
    // tracking redirect. CheckLinks skips these for the same reason, so the
    // rewriter and the indicator list stay consistent.
    if (_isSocialShareIntent(hostname.toLowerCase(), href.toLowerCase())) continue;

    a.dataset.feOriginalHref = href;
    a.href = target.url;
    a.title = 'Forensic Email rewrote tracking redirect → ' + target.url;

    // Insert a discreet badge after the link so the user can see what changed.
    const badge = document.createElement('span');
    badge.className = 'fe-rewritten-badge';
    badge.textContent = '✎'; // ✎
    badge.title = a.title;
    if (a.nextSibling) {
      a.parentNode.insertBefore(badge, a.nextSibling);
    } else {
      a.parentNode.appendChild(badge);
    }
    count++;
  }
  return count;
}

function sweepRoot(root) {
  let count = rewriteLinksIn(root);
  for (const iframe of root.querySelectorAll('iframe')) {
    try {
      const doc = iframe.contentDocument;
      if (doc) count += rewriteLinksIn(doc.body || doc.documentElement || doc);
    } catch { /* cross-origin iframe — skip */ }
  }
  return count;
}

let totalRewritten  = 0;
let onUpdate        = null;
const bodyObservers = [];
let rootObserver    = null;
let rootDebounce    = null;

function watchEmailBody(root) {
  const obs = new MutationObserver(() => {
    const n = sweepRoot(root);
    if (n > 0) {
      totalRewritten += n;
      if (onUpdate) onUpdate(totalRewritten);
    }
  });
  obs.observe(root, { childList: true, subtree: true });
  bodyObservers.push(obs);
}

function processEmailBodies() {
  for (const root of document.querySelectorAll('div.a3s')) {
    if (root.hasAttribute(SCANNED)) continue;
    root.setAttribute(SCANNED, '1');

    const n = sweepRoot(root);
    if (n > 0) {
      totalRewritten += n;
      if (onUpdate) onUpdate(totalRewritten);
    }
    watchEmailBody(root);
  }
}

// Starts link rewriting for the currently open email.
// `callback` receives the running rewrite count each time links are processed.
export function startLinkRewriter(callback) {
  for (const obs of bodyObservers) obs.disconnect();
  bodyObservers.length = 0;
  if (rootObserver) { rootObserver.disconnect(); rootObserver = null; }
  clearTimeout(rootDebounce);

  totalRewritten = 0;
  onUpdate       = callback;

  processEmailBodies();

  // Watch for div.a3s elements added when the user expands a collapsed message.
  rootObserver = new MutationObserver(() => {
    clearTimeout(rootDebounce);
    rootDebounce = setTimeout(processEmailBodies, 200);
  });
  rootObserver.observe(document.body, { childList: true, subtree: true });
}

export function stopLinkRewriter() {
  onUpdate       = null;
  totalRewritten = 0;
  clearTimeout(rootDebounce);

  for (const obs of bodyObservers) obs.disconnect();
  bodyObservers.length = 0;
  if (rootObserver) { rootObserver.disconnect(); rootObserver = null; }

  // Clear scan markers so the next email's bodies are processed fresh.
  for (const el of document.querySelectorAll(`[${SCANNED}]`)) {
    el.removeAttribute(SCANNED);
  }
}
