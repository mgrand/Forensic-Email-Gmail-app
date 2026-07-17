'use strict';

// Pure, locale-independent predicate for recognizing Gmail's "n of m"
// pagination text (e.g. "1–50 of 200", "1 of 50", "1-50 of 1,234"). Kept in a
// standalone CJS module so Jest can require() it directly and esbuild can
// import it into risk-button.js.
//
// This is the primary (Tier 1) anchor signal used to place the minimized
// "Risk Analysis" button just left of the pagination indicator. It is
// deliberately structural rather than word-based: the separator between the
// numbers ("of", "von", "de", "／", …) is matched as a short run of 1–5
// non-space characters so the check survives Gmail localizations and copy
// tweaks without depending on the English word "of" or any obfuscated class
// name.

// A single number, or a "start–end" range, then a short separator token, then
// the total. Thousands separators (',' or '.') inside the numbers are allowed.
const PAGINATION_TEXT_RE =
  /^\d[\d.,]*(?:\s*[–—-]\s*\d[\d.,]*)?\s+\S{1,5}\s+\d[\d.,]*$/;

// Longest plausible "n of m" string; anything longer is some other toolbar
// text and is rejected cheaply before the regex runs.
const MAX_PAGINATION_TEXT_LENGTH = 40;

function looksLikePaginationText(text) {
  if (!text) return false;
  const t = String(text).trim();
  if (t.length === 0 || t.length > MAX_PAGINATION_TEXT_LENGTH) return false;
  return PAGINATION_TEXT_RE.test(t);
}

module.exports = {
  PAGINATION_TEXT_RE,
  MAX_PAGINATION_TEXT_LENGTH,
  looksLikePaginationText,
};
