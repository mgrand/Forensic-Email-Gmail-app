'use strict';

// Minimized "Risk Analysis" button — a colored pill rendered just to the LEFT
// of Gmail's "n of m" pagination indicator while an email is open. It is the
// minimized form of the risk-assessment card: clicking it opens the card, and
// main.js keeps the two mutually exclusive (card visible ⇒ button hidden, and
// vice-versa).
//
// The button's background is the same color as that email's inbox risk dot
// (shared RISK_COLOR palette); the label color is chosen for legibility on
// whatever background is used.
//
// PLACEMENT: the button is a position:fixed overlay in document.body, placed
// relative to the pagination indicator's live bounding rect — it does NOT get
// inserted into Gmail's toolbar. This is deliberate: injecting into Gmail's
// width-managed pagination container disturbs its layout and clips the "n of m"
// count. An overlay never mutates Gmail's DOM, and reading the rect keeps the
// button correctly placed across window sizes.
//
// The ONLY dependency on Gmail's (obfuscated, volatile) DOM is finding the
// pagination anchor — that knowledge is isolated in findPaginationAnchor()
// below. Everything else (the element, its styling, show/hide) is self-owned.
// Resilience provisions: a locale-independent text-pattern primary anchor, a
// fixed top-right graceful-degradation fallback so the button never disappears
// if Gmail restructures its toolbar, defensive try/catch so an unexpected DOM
// shape can never crash the content script, and a one-time console warning when
// the fallback is used so selector drift is noticeable.

import { RISK_COLOR, RISK_COLOR_FALLBACK, readableTextColor } from '../shared-risk-colors.cjs';
import { looksLikePaginationText } from './pagination-anchor.cjs';

const BTN_ID = 'fe-risk-analysis-btn';
const LABEL  = 'Risk Analysis';

// Fixed-position fallback coordinates (top-right, roughly level with Gmail's
// per-email navigation arrows) used only when no pagination anchor is found.
const FALLBACK_TOP_PX   = 96;
const FALLBACK_RIGHT_PX = 16;

let shown         = false;   // whether the button should currently be visible
let currentRating = null;    // last rating applied (null / 'PENDING' → grey)
let clickHandler  = null;    // invoked on click (main.js opens the card)
let observer      = null;
let debounceTimer = null;
let warnedFallback = false;   // one-shot: fixed-position fallback in use
let warnedError    = false;   // one-shot: injection threw

// ── Element + styling ──────────────────────────────────────────────────────

// Visual + fixed-overlay styling (background/color and the left/top coordinates
// are applied separately so recoloring and re-positioning don't clobber it).
const BASE_STYLE = [
  'position:fixed',
  'z-index:2147483000',
  'display:inline-flex',
  'align-items:center',
  'box-sizing:border-box',
  'height:24px',
  'padding:0 10px',
  'margin:0',
  'border:none',
  'border-radius:12px',
  'font:500 12px/1 Roboto,Arial,sans-serif',
  'white-space:nowrap',
  'cursor:pointer',
].join(';');

function applyColors(btn, rating) {
  const bg = (rating && RISK_COLOR[rating]) || RISK_COLOR_FALLBACK;
  btn.style.background = bg;
  btn.style.color      = readableTextColor(bg);
}

function createButton() {
  const btn = document.createElement('button');
  btn.id = BTN_ID;
  btn.type = 'button';
  btn.textContent = LABEL;
  btn.setAttribute('aria-label', 'Show risk analysis');
  btn.style.cssText = BASE_STYLE;
  applyColors(btn, currentRating);
  btn.addEventListener('click', (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (clickHandler) clickHandler();
  });
  return btn;
}

// ── Anchor resolution (the only Gmail-DOM dependency) ──────────────────────

// True when the element is actually rendered. Gmail keeps the inbox-list
// toolbar (with its own "1–50 of 200" count) in the DOM as a display:none
// subtree while an email is open — matching text inside it must be ignored,
// or the button would be inserted where the user can't see it.
function isDisplayed(el) {
  try {
    const rects = el.getClientRects();
    return rects.length > 0 && rects[0].width > 0 && rects[0].height > 0;
  } catch {
    return false;
  }
}

// querySelectorAll returns elements in document (pre-)order, so the first text
// match is the OUTERMOST container whose combined text is the pagination
// string (many Gmail toolbar buttons are icon-only, contributing no text).
// Drill down to the deepest descendant that still holds just that string — the
// tight wrapper around the numbers — so the button lands right next to them.
function innermostPaginationNode(el) {
  let node = el;
  for (;;) {
    let advanced = false;
    for (const child of node.children) {
      const t = (child.textContent || '').trim();
      if (looksLikePaginationText(t) && isDisplayed(child)) { node = child; advanced = true; break; }
    }
    if (!advanced) return node;
  }
}

// Tier 1: find a displayed element whose visible text looks like "1–50 of 200".
// Locale-independent (see pagination-anchor.cjs). Only runs when the button is
// missing (see ensureInjected), so the div/span sweep is infrequent.
function findByText() {
  const candidates = document.querySelectorAll('span, div');
  for (const el of candidates) {
    const text = (el.textContent || '').trim();
    // Cheap length reject before the regex; skips the huge container subtrees.
    if (text.length === 0 || text.length > 40) continue;
    if (!looksLikePaginationText(text)) continue;
    if (!isDisplayed(el)) continue;
    return innermostPaginationNode(el);
  }
  return null;
}

// Returns the element to insert the button *before*, or null if none found.
// Isolated so a future Gmail change is a one-function fix.
function findPaginationAnchor() {
  return findByText();
}

// ── Placement (fixed overlay — never mutates Gmail's DOM) ───────────────────

const ANCHOR_GAP_PX = 8;   // space between the button and the "n of m" text

// Positions the button just left of the pagination indicator's live rect, or —
// if no indicator is found — pins it to the top-right corner so it never
// disappears. Reading the rect (never writing to Gmail's DOM) means the "n of
// m" count can't be clipped by our presence.
function positionButton(btn) {
  const anchor = findPaginationAnchor();
  if (anchor) {
    const r  = anchor.getBoundingClientRect();
    const bw = btn.offsetWidth  || 90;
    const bh = btn.offsetHeight || 24;
    btn.style.right = 'auto';
    btn.style.left  = Math.max(4, r.left - bw - ANCHOR_GAP_PX) + 'px';
    btn.style.top   = Math.max(4, r.top + (r.height - bh) / 2) + 'px';
  } else {
    btn.style.left  = 'auto';
    btn.style.right = FALLBACK_RIGHT_PX + 'px';
    btn.style.top   = FALLBACK_TOP_PX + 'px';
    if (!warnedFallback) {
      warnedFallback = true;
      console.warn(
        '[Forensic Email] Risk Analysis button: could not locate Gmail\'s ' +
        '"n of m" pagination indicator; pinning to the top-right corner. ' +
        'Gmail may have changed its toolbar markup.'
      );
    }
  }
}

// Ensures the overlay button exists in document.body and is positioned. Never
// inserts into Gmail's own DOM.
function ensureInjected() {
  let btn = document.getElementById(BTN_ID);
  if (!btn) btn = createButton();
  if (!btn.isConnected) document.body.appendChild(btn);
  applyColors(btn, currentRating);
  positionButton(btn);
}

// All work is wrapped so an unexpected DOM shape can never take down the rest
// of the content script (inbox dots, the card, the modifiers).
function safeEnsureInjected() {
  if (!shown) return;
  try {
    ensureInjected();
  } catch (err) {
    if (!warnedError) {
      warnedError = true;
      console.warn('[Forensic Email] Risk Analysis button placement error:', err);
    }
  }
}

function scheduleEnsure() {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(safeEnsureInjected, 150);
}

// Gmail mutates aggressively; each debounced pass repositions the overlay so it
// tracks the toolbar. A resize listener covers pure-CSS layout changes (e.g.
// window resize, opening Gmail's side panel) that don't mutate the DOM.
function onWindowResize() { scheduleEnsure(); }

function startObserver() {
  if (observer) return;
  observer = new MutationObserver(scheduleEnsure);
  observer.observe(document.body, { childList: true, subtree: true });
  window.addEventListener('resize', onWindowResize);
}

function stopObserver() {
  if (observer) { observer.disconnect(); observer = null; }
  window.removeEventListener('resize', onWindowResize);
  clearTimeout(debounceTimer);
}

// ── Public API ──────────────────────────────────────────────────────────────

// Shows the button for the given rating (use 'PENDING' or null for the grey
// placeholder while analysis is in flight) and registers the click handler.
// Re-positions itself as Gmail's toolbar moves and re-creates the overlay if it
// ever gets torn out of document.body.
export function showRiskButton(rating, onClick) {
  currentRating = rating;
  if (onClick) clickHandler = onClick;
  shown = true;
  safeEnsureInjected();
  startObserver();
}

// Recolors the button in place (e.g. PENDING → the resolved rating). No-op when
// the button is not currently shown.
export function setRiskButton(rating) {
  currentRating = rating;
  if (!shown) return;
  const btn = document.getElementById(BTN_ID);
  if (btn) applyColors(btn, rating);
}

// Removes the button and stops watching for re-injection.
export function hideRiskButton() {
  shown = false;
  stopObserver();
  const btn = document.getElementById(BTN_ID);
  if (btn) btn.remove();
}
