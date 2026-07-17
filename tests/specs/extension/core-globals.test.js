'use strict';

// Smoke tests for the core-bundle globals that the Chrome extension
// content scripts call directly:
//   _isTrackingPixelAttrs   — pixel-remover.js
//   _extractRedirectTarget  — link-rewriter.js
//   _isSocialShareIntent    — link-rewriter.js (suppress share-intent rewrites)
//   _registeredDomain       — link-rewriter.js (suppress first-party rewrites)
//
// These functions are extracted to module scope in CheckHtml.js and
// CheckLinks.js so the extension can reuse them without duplicating
// detection logic. These tests verify they behave correctly as globals
// in a plain vm context — the same way core-bundle.js exposes them in
// the extension's service worker and content scripts.

const { createAnalyzerContext } = require('../../setup/context');

let ctx;
beforeAll(() => {
  ctx = createAnalyzerContext();
});

// ─── _isTrackingPixelAttrs ────────────────────────────────────────────────────

describe('_isTrackingPixelAttrs', () => {
  test('detects a plain 1×1 tracking pixel', () => {
    expect(ctx._isTrackingPixelAttrs({
      width: '1', height: '1', src: 'https://tracker.example.com/open.gif',
    })).toBe(true);
  });

  test('accepts leading zero in width/height (e.g. width="01")', () => {
    expect(ctx._isTrackingPixelAttrs({
      width: '01', height: '01', src: 'https://tracker.example.com/t.gif',
    })).toBe(true);
  });

  test('rejects image larger than 1×1', () => {
    expect(ctx._isTrackingPixelAttrs({
      width: '100', height: '100', src: 'https://example.com/logo.png',
    })).toBe(false);
  });

  test('rejects image with only one dimension set to 1', () => {
    expect(ctx._isTrackingPixelAttrs({
      width: '1', height: '50', src: 'https://example.com/img.gif',
    })).toBe(false);
  });

  // F1: CSS dimension override
  test('F1 — rejects 1×1 with CSS width > 1px', () => {
    expect(ctx._isTrackingPixelAttrs({
      width: '1', height: '1', style: 'width:200px;height:200px',
      src: 'https://tracker.example.com/t.gif',
    })).toBe(false);
  });

  test('F1 — rejects 1×1 with CSS percentage width', () => {
    expect(ctx._isTrackingPixelAttrs({
      width: '1', height: '1', style: 'width:100%;height:auto',
      src: 'https://tracker.example.com/t.gif',
    })).toBe(false);
  });

  test('F1 — accepts 1×1 with harmless CSS (no dimension override)', () => {
    expect(ctx._isTrackingPixelAttrs({
      width: '1', height: '1', style: 'display:block;border:0',
      src: 'https://tracker.example.com/t.gif',
    })).toBe(true);
  });

  // F2: meaningful alt text
  test('F2 — rejects 1×1 with meaningful alt text', () => {
    expect(ctx._isTrackingPixelAttrs({
      width: '1', height: '1', alt: 'company logo',
      src: 'https://tracker.example.com/t.gif',
    })).toBe(false);
  });

  test('F2 — accepts 1×1 with empty alt text', () => {
    expect(ctx._isTrackingPixelAttrs({
      width: '1', height: '1', alt: '',
      src: 'https://tracker.example.com/t.gif',
    })).toBe(true);
  });

  test('F2 — accepts 1×1 with single-char alt (e.g. alt="*")', () => {
    expect(ctx._isTrackingPixelAttrs({
      width: '1', height: '1', alt: '*',
      src: 'https://tracker.example.com/t.gif',
    })).toBe(true);
  });

  // F3: innocuous spacer filename
  test('F3 — rejects 1×1 with spacer.gif filename', () => {
    expect(ctx._isTrackingPixelAttrs({
      width: '1', height: '1', src: 'https://cdn.example.com/images/spacer.gif',
    })).toBe(false);
  });

  test('F3 — rejects 1×1 with blank.png filename', () => {
    expect(ctx._isTrackingPixelAttrs({
      width: '1', height: '1', src: 'https://cdn.example.com/blank.png',
    })).toBe(false);
  });

  test('F3 — accepts 1×1 data: URI (no filename to check)', () => {
    expect(ctx._isTrackingPixelAttrs({
      width: '1', height: '1',
      src: 'data:image/gif;base64,R0lGODlhAQABAAAAACH5BAEAAAAALAAAAAABAAEAAAI=',
    })).toBe(true);
  });
});

// ─── _extractRedirectTarget ───────────────────────────────────────────────────

describe('_extractRedirectTarget', () => {
  test('extracts destination from a query-param redirect URL', () => {
    const result = ctx._extractRedirectTarget(
      'https://click.tracker.com/r?url=https://evil.com/phish'
    );
    expect(result).not.toBeNull();
    expect(result.host).toBe('evil.com');
    expect(result.url).toContain('https://evil.com/phish');
  });

  test('extracts destination from a path-encoded redirect URL', () => {
    const result = ctx._extractRedirectTarget(
      'https://links.tracker.com/go/https%3A%2F%2Fevil.com%2Fpage'
    );
    expect(result).not.toBeNull();
    expect(result.host).toBe('evil.com');
  });

  test('returns null for a plain non-redirect URL', () => {
    expect(ctx._extractRedirectTarget('https://example.com/normal-page')).toBeNull();
  });

  test('returns null for null input', () => {
    expect(ctx._extractRedirectTarget(null)).toBeNull();
  });

  test('returns null for empty string', () => {
    expect(ctx._extractRedirectTarget('')).toBeNull();
  });

  test('does not flag a URL whose path merely contains "http" as text', () => {
    expect(ctx._extractRedirectTarget('https://example.com/about-http-security')).toBeNull();
  });

  test('extracts destination from uppercase-encoded redirect', () => {
    const result = ctx._extractRedirectTarget(
      'https://redirect.co/out?dest=https%3A%2F%2Freal-dest.example.org%2Fpath'
    );
    expect(result).not.toBeNull();
    expect(result.host).toMatch(/real-dest\.example\.org/);
  });
});

// ─── _isSocialShareIntent ─────────────────────────────────────────────────────
// Used by link-rewriter.js to avoid rewriting Facebook/Twitter/etc. share
// dialogs. These URLs embed a destination by design — the user is meant to
// see and post it — so they must not be treated as tracking redirects, even
// though _extractRedirectTarget recognizes the embedded URL.

describe('_isSocialShareIntent', () => {
  test('recognizes a Twitter intent/tweet URL', () => {
    expect(ctx._isSocialShareIntent(
      'twitter.com',
      'https://twitter.com/intent/tweet?url=https%3a%2f%2fexample.com'
    )).toBe(true);
  });

  test('recognizes an X.com intent URL', () => {
    expect(ctx._isSocialShareIntent(
      'x.com',
      'https://x.com/intent/post?text=hello'
    )).toBe(true);
  });

  test('recognizes a Facebook /dialog/share URL', () => {
    expect(ctx._isSocialShareIntent(
      'www.facebook.com',
      'https://www.facebook.com/dialog/share?app_id=123&href=https%3a%2f%2fexample.com'
    )).toBe(true);
  });

  test('recognizes facebook.com/sharer', () => {
    expect(ctx._isSocialShareIntent(
      'www.facebook.com',
      'https://www.facebook.com/sharer.php?u=https%3a%2f%2fexample.com'
    )).toBe(true);
  });

  test('recognizes LinkedIn /shareArticle', () => {
    expect(ctx._isSocialShareIntent(
      'www.linkedin.com',
      'https://www.linkedin.com/sharearticle?url=https%3a%2f%2fexample.com'
    )).toBe(true);
  });

  test('rejects a generic tracker domain even with /intent/ in path', () => {
    expect(ctx._isSocialShareIntent(
      'click.tracker.com',
      'https://click.tracker.com/intent/r?url=https%3a%2f%2fevil.com'
    )).toBe(false);
  });

  test('rejects Twitter URL that is not a share intent', () => {
    expect(ctx._isSocialShareIntent(
      'twitter.com',
      'https://twitter.com/someuser/status/12345'
    )).toBe(false);
  });

  test('rejects Facebook URL that is not a share endpoint', () => {
    expect(ctx._isSocialShareIntent(
      'www.facebook.com',
      'https://www.facebook.com/pages/example'
    )).toBe(false);
  });
});

// ─── Combined rewriter decision ───────────────────────────────────────────────
// Mirrors the guard chain inside link-rewriter.js's rewriteLinksIn(): a link
// is rewritten only when _extractRedirectTarget finds a target AND it is
// neither a first-party redirect nor a social-share intent. These tests pin
// the contract that the three globals together produce the expected verdict.

describe('link-rewriter guard chain', () => {
  function shouldRewrite(href) {
    const target = ctx._extractRedirectTarget(href);
    if (!target || !target.url) return false;
    const hostname = new URL(href).hostname;
    if (ctx._registeredDomain(hostname) === ctx._registeredDomain(target.host)) return false;
    if (ctx._isSocialShareIntent(hostname.toLowerCase(), href.toLowerCase())) return false;
    return true;
  }

  test('rewrites a cross-domain redirect tracker', () => {
    expect(shouldRewrite('https://click.tracker.com/r?url=https://evil.com/phish')).toBe(true);
  });

  test('skips a first-party redirect (same registered domain)', () => {
    expect(shouldRewrite('https://click.amazon.com/r?url=https://www.amazon.com/deal')).toBe(false);
  });

  test('skips a Twitter share intent', () => {
    expect(shouldRewrite(
      'https://twitter.com/intent/tweet?url=https%3A%2F%2Ffinance.arcamax.com%2Fdoonesbury'
    )).toBe(false);
  });

  test('skips a Facebook /dialog/share intent', () => {
    expect(shouldRewrite(
      'https://www.facebook.com/dialog/share?app_id=1&href=https%3A%2F%2Ffinance.arcamax.com%2Fdoonesbury'
    )).toBe(false);
  });

  test('skips a plain non-redirect link', () => {
    expect(shouldRewrite('https://example.com/about')).toBe(false);
  });
});
