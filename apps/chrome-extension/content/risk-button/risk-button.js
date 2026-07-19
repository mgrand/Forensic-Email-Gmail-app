'use strict';

// Minimized "Risk Analysis" button — a colored pill rendered just to the LEFT
// of Gmail's "n of m" pagination indicator while an email is open. It is the
// minimized form of the risk-assessment card: clicking it opens the card, and
// main.js keeps the two mutually exclusive (card visible ⇒ button hidden, and
// vice-versa).
//
// The button's background is the same color as that email's inbox risk icon
// (shared RISK_COLOR palette); the label color is chosen for legibility on
// whatever background is used. For colorblind accessibility the rating is also
// carried by two non-color channels: the rating word in the label ("Risk
// Analysis — HIGH") and the same shape+glyph icon the inbox rows use (drawn
// inverted: shape in the label color, glyph showing through in the pill color).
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
// Resilience provisions: two locale-independent anchors tried in order (Tier 1,
// the "n of m" text pattern; Tier 2, the per-email navigation arrows), a fixed
// top-right graceful-degradation fallback so the button never disappears if
// Gmail restructures its toolbar, defensive try/catch so an unexpected DOM shape
// can never crash the content script, and a one-time console warning when the
// fallback is used so selector drift is noticeable.
//
// Tier 2 exists because after a page refresh with an email open, Gmail renders
// the "Newer"/"Older" navigation arrows but omits the "n of m" text entirely —
// so Tier 1 finds nothing. In that state the button anchors to the LEFT of the
// "<" (Newer) arrow instead.

import { RISK_COLOR, RISK_COLOR_FALLBACK, readableTextColor } from '../shared-risk-colors.cjs';
import { buildRiskIconSvg } from '../shared-risk-icons.cjs';
import { looksLikePaginationText } from './pagination-anchor.cjs';

const BTN_ID = 'fe-risk-analysis-btn';
const LABEL  = 'Risk Analysis';
const BTN_ICON_SIZE_PX = 14;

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
  'gap:6px',
].join(';');

// Applies everything rating-dependent: pill/label colors, the label text
// (rating word included for known ratings), the aria-label, and the inverted
// shape+glyph icon. Skips the rebuild when the rating hasn't changed —
// ensureInjected re-runs on every debounced mutation pass.
function applyRating(btn, rating) {
  const known = !!(rating && RISK_COLOR[rating]);
  if (btn.dataset.feRating === String(rating)) return;
  btn.dataset.feRating = String(rating);

  const bg = known ? RISK_COLOR[rating] : RISK_COLOR_FALLBACK;
  btn.style.background = bg;
  btn.style.color      = readableTextColor(bg);
  btn.setAttribute('aria-label',
    known ? `Show risk analysis — ${rating} risk` : 'Show risk analysis');

  const children = [];
  if (known) children.push(buildRiskIconSvg(document, rating, BTN_ICON_SIZE_PX, true));
  children.push(document.createTextNode(known ? `${LABEL} — ${rating}` : LABEL));
  btn.replaceChildren(...children);
}

function createButton() {
  const btn = document.createElement('button');
  btn.id = BTN_ID;
  btn.type = 'button';
  btn.style.cssText = BASE_STYLE;
  applyRating(btn, currentRating);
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

// Tier 2: after a refresh with an email open, Gmail renders the per-email
// navigation arrows (◀ ▶, "Newer"/"Older") but omits the "n of m" text, so
// Tier 1 finds nothing. Anchor to the LEFT ("Newer") arrow instead. Located
// structurally, with NO dependence on the localized "Newer"/"Older" labels
// (consistent with Tier 1's locale independence): within the message-view
// toolbar (div[gh="tm"] — a stable, non-obfuscated semantic marker), find the
// isolated pair of small, square, icon-only <div role=button> siblings whose
// parent holds nothing but that pair (plus, optionally, the pagination-text
// span). That "only children" rule is what tells the arrows apart from the
// message action-button row (many buttons) and the search box's input-tools
// pair (which are <a>, and sit further right). Returns the left arrow of the
// rightmost such pair. Only runs when Tier 1 misses, so the query is infrequent.
const NAV_ARROW_MIN_PX = 12;             // arrows are small square icon buttons…
const NAV_ARROW_MAX_PX = 40;             // …roughly 20px each in current Gmail
const NAV_ARROW_SQUARE_TOLERANCE_PX = 10;// |width − height| must stay under this
const NAV_ARROW_ROW_TOLERANCE_PX = 6;    // the pair sits on one row (similar top)
const NAV_ARROW_ADJACENT_GAP_PX = 30;    // max horizontal gap between the pair

function isNavArrowButton(el) {
  if (el.tagName !== 'DIV' || el.getAttribute('role') !== 'button') return false;
  if ((el.textContent || '').trim().length !== 0) return false;   // icon-only
  if (!isDisplayed(el)) return false;
  const r = el.getBoundingClientRect();
  return r.width  >= NAV_ARROW_MIN_PX && r.width  <= NAV_ARROW_MAX_PX &&
         r.height >= NAV_ARROW_MIN_PX && r.height <= NAV_ARROW_MAX_PX &&
         Math.abs(r.width - r.height) <= NAV_ARROW_SQUARE_TOLERANCE_PX;
}

function findNavArrowAnchor() {
  const toolbar = document.querySelector('div[gh="tm"]');
  if (!toolbar) return null;
  let bestLeftArrow = null;
  let bestLeftPx = -Infinity;
  const seenParents = new Set();
  for (const btn of toolbar.querySelectorAll('[role="button"]')) {
    const parent = btn.parentElement;
    if (!parent || seenParents.has(parent)) continue;
    seenParents.add(parent);
    const arrows = Array.prototype.filter.call(parent.children, isNavArrowButton);
    if (arrows.length !== 2) continue;
    // The container must hold nothing but the arrow pair, save for the optional
    // pagination-text span — this is what separates the arrows from the message
    // action-button row and other multi-button toolbar clusters.
    const extras = Array.prototype.filter.call(
      parent.children,
      (c) => !arrows.includes(c) && (c.textContent || '').trim().length > 0
    );
    if (extras.length > 1) continue;
    arrows.sort((a, b) => a.getBoundingClientRect().left - b.getBoundingClientRect().left);
    const [left, right] = arrows;
    const rl = left.getBoundingClientRect();
    const rr = right.getBoundingClientRect();
    if (Math.abs(rl.top - rr.top) > NAV_ARROW_ROW_TOLERANCE_PX) continue;
    if (rr.left - rl.right > NAV_ARROW_ADJACENT_GAP_PX) continue;
    // Prefer the rightmost qualifying pair — the nav arrows live at the far
    // right of the toolbar, past the action buttons.
    if (rl.left > bestLeftPx) { bestLeftArrow = left; bestLeftPx = rl.left; }
  }
  return bestLeftArrow;
}

// Returns the element to place the button to the left of, or null if none
// found. Tier 1 (the "n of m" text) then Tier 2 (the "<" navigation arrow).
// Isolated so a future Gmail change is a one-function fix.
function findPaginationAnchor() {
  return findByText() || findNavArrowAnchor();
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
  applyRating(btn, currentRating);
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

// Restyles the button in place (e.g. PENDING → the resolved rating): colors,
// label text, icon, aria-label. No-op when the button is not currently shown.
export function setRiskButton(rating) {
  currentRating = rating;
  if (!shown) return;
  const btn = document.getElementById(BTN_ID);
  if (btn) applyRating(btn, rating);
}

// Removes the button and stops watching for re-injection.
export function hideRiskButton() {
  shown = false;
  stopObserver();
  const btn = document.getElementById(BTN_ID);
  if (btn) btn.remove();
}
