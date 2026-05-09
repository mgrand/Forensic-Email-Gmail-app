'use strict';

// Removes 1×1 tracking-pixel <img> elements from Gmail email bodies.
//
// Detection delegates to _isTrackingPixelAttrs() from core-bundle.js (the same
// function used by CheckHtml.gs) so the filter rules stay in lockstep with
// analysis. Runs *after* analysis completes so the sidebar's risk indicators
// reflect the original, unmodified email.
//
// _isTrackingPixelAttrs is a global injected by core-bundle.js, which is
// listed before this script in manifest.json's content_scripts.
/* global _isTrackingPixelAttrs */

function domImgToAttrs(img) {
  return {
    width:  img.getAttribute('width')  || '',
    height: img.getAttribute('height') || '',
    // Pass raw attribute string — _isTrackingPixelAttrs uses regex on it,
    // matching the tokenizer path in CheckHtml.gs.
    style:  img.getAttribute('style')  || '',
    // Browser has already decoded HTML entities in attribute values, so the
    // entity-stripping step inside _isTrackingPixelAttrs is a no-op here.
    alt:    img.getAttribute('alt')    || '',
    src:    img.getAttribute('src')    || '',
  };
}

function sweepImgs(container) {
  let count = 0;
  for (const img of Array.from(container.querySelectorAll('img'))) {
    if (_isTrackingPixelAttrs(domImgToAttrs(img))) {
      img.remove();
      count++;
    }
  }
  return count;
}

// Sweeps one email body root, including same-origin iframe content.
// Gmail occasionally wraps image-heavy emails in about:blank iframes.
function sweepRoot(root) {
  let count = sweepImgs(root);
  for (const iframe of root.querySelectorAll('iframe')) {
    try {
      const doc = iframe.contentDocument;
      if (doc) count += sweepImgs(doc.body || doc.documentElement || doc);
    } catch { /* cross-origin iframe — skip */ }
  }
  return count;
}

let totalRemoved  = 0;
let onUpdate      = null;
const bodyObservers = [];
let rootObserver  = null;
let rootDebounce  = null;
const SCANNED     = 'data-fe-pixel-scanned';

// Watches one email body for images added by Gmail's lazy renderer.
function watchEmailBody(root) {
  const obs = new MutationObserver(() => {
    const n = sweepRoot(root);
    if (n > 0) {
      totalRemoved += n;
      if (onUpdate) onUpdate(totalRemoved);
    }
  });
  obs.observe(root, { childList: true, subtree: true });
  bodyObservers.push(obs);
}

// Processes any div.a3s bodies not yet scanned.
// Called on start and again when new bodies appear (thread expansion).
function processEmailBodies() {
  for (const root of document.querySelectorAll('div.a3s')) {
    if (root.hasAttribute(SCANNED)) continue;
    root.setAttribute(SCANNED, '1');

    const n = sweepRoot(root);
    if (n > 0) {
      totalRemoved += n;
      if (onUpdate) onUpdate(totalRemoved);
    }
    watchEmailBody(root);
  }
}

// Starts pixel removal for the currently open email.
// `callback` receives the running removal total each time pixels are found.
export function startPixelRemover(callback) {
  // Reset state — disconnect observers from any previous email.
  for (const obs of bodyObservers) obs.disconnect();
  bodyObservers.length = 0;
  if (rootObserver) { rootObserver.disconnect(); rootObserver = null; }
  clearTimeout(rootDebounce);

  totalRemoved = 0;
  onUpdate     = callback;

  processEmailBodies();

  // Watch for div.a3s elements added when the user expands a collapsed message.
  rootObserver = new MutationObserver(() => {
    clearTimeout(rootDebounce);
    rootDebounce = setTimeout(processEmailBodies, 200);
  });
  rootObserver.observe(document.body, { childList: true, subtree: true });
}

export function stopPixelRemover() {
  onUpdate     = null;
  totalRemoved = 0;
  clearTimeout(rootDebounce);

  for (const obs of bodyObservers) obs.disconnect();
  bodyObservers.length = 0;
  if (rootObserver) { rootObserver.disconnect(); rootObserver = null; }

  // Clear scan markers so the next email's bodies are processed fresh.
  for (const el of document.querySelectorAll(`[${SCANNED}]`)) {
    el.removeAttribute(SCANNED);
  }
}
