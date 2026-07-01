'use strict';

// Pure positioning helpers for the risk-assessment sidebar. Kept in a
// standalone CJS module so Jest can require() it without pulling in the
// ES-module sidebar.js (which imports sidebar.css via esbuild's text
// loader).
//
// EMAIL_OPEN_TOP_PX is chosen to clear Gmail's per-email older/newer
// navigation arrows in the open-email view — those arrows sit around
// y=100-115px, so anchoring below them prevents the sidebar from
// covering the controls.

const EMAIL_OPEN_TOP_PX = 140;
const INBOX_LIST_TOP_PX = 80;
const BOTTOM_MARGIN_PX  = 20;

// Returns the mode-specific position CSS fragment appended to the
// sidebar host's cssText. Returns '' for 'free' mode so a user-dragged
// position is not overwritten.
function computePositionStyle({ mode, inboxAnchorLeft }) {
  if (mode === 'inbox-list') {
    return 'top:' + INBOX_LIST_TOP_PX + 'px;left:' +
      (inboxAnchorLeft || 0) + 'px;right:auto';
  }
  if (mode === 'free') {
    return '';
  }
  return 'top:' + EMAIL_OPEN_TOP_PX + 'px;right:8px;left:auto';
}

// Returns the max-height CSS fragment so the sidebar's bottom edge
// preserves BOTTOM_MARGIN_PX of clearance regardless of the top offset.
// Returns '' for 'free' mode; a dragged sidebar keeps whatever height
// the base style already set.
function computeMaxHeightStyle(mode) {
  if (mode === 'free') return '';
  const top = mode === 'inbox-list' ? INBOX_LIST_TOP_PX : EMAIL_OPEN_TOP_PX;
  return 'max-height:calc(100vh - ' + (top + BOTTOM_MARGIN_PX) + 'px)';
}

module.exports = {
  EMAIL_OPEN_TOP_PX,
  INBOX_LIST_TOP_PX,
  BOTTOM_MARGIN_PX,
  computePositionStyle,
  computeMaxHeightStyle,
};
