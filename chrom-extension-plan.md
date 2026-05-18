# Forensic Email — Chrome Extension

## Context

Forensic Email currently ships as a Google Workspace Add-on that appears in
Gmail's right-hand sidebar. The detection engine in `src/core/` is pure
JavaScript — already used by both the add-on (`src/gmail-addon/`) and a CLI
tool (`apps/cli/`). The goal is to add a third surface: a Chrome extension
that runs the same engine directly in the user's browser when they use Gmail
in the web UI, with two capabilities the add-on cannot offer:

1. Inline risk icons on every conversation in the inbox list view, not just
   on the email currently open.
2. Active modification of email content as it is rendered — removing
   tracking pixels and rewriting tracking-redirect link `href`s to point to
   their real destinations.

Design decisions already confirmed by the user:

| Decision         | Choice                                                  |
|------------------|---------------------------------------------------------|
| Platform         | Chrome Extension, Manifest V3                           |
| UI when email open | Risk assessment pop-up card (mirrors the add-on look) |
| UI in inbox list | Inline risk icon per conversation row                   |
| Tracking pixels  | Remove `<img>` element from DOM                         |
| Redirect links   | Rewrite `href` to extracted destination URL             |
| Data source      | Gmail REST API + OAuth (full 8-module coverage)         |
| Code location    | New `apps/chrome-extension/` folder, alongside `apps/cli/` |
| Engine sharing   | Reuse `src/core/*.gs` files unmodified                  |

## Architecture overview

```
┌─────────────────────────────────────────────────────────────────────┐
│  Chrome browser, mail.google.com tab                                │
│                                                                      │
│  ┌─────────────────────┐    ┌────────────────────────────────────┐ │
│  │ Content scripts     │◄──►│  Service worker (background.js)    │ │
│  │  - state-detector   │    │  - chrome.identity OAuth           │ │
│  │  - sidebar          │    │  - Gmail REST API calls            │ │
│  │  - inline-icons     │    │  - MIME parsing                    │ │
│  │  - dom-modifier     │    │  - Runs core/ engine               │ │
│  │                     │    │  - chrome.storage cache            │ │
│  └─────────────────────┘    └────────────────────────────────────┘ │
│         ▲                              │                            │
│         │ analysis result               │ HTTPS                     │
│         │ (chrome.runtime msg)          ▼                           │
│         │                       ┌──────────────────┐                │
│         │                       │ gmail.googleapis │                │
│         └──────────────────────►│ messages.get     │                │
│                                 │ format=raw       │                │
│                                 └──────────────────┘                │
└─────────────────────────────────────────────────────────────────────┘
```

The detection engine is bundled into the service worker (not the content
script) because (a) the engine is pure JS and runs anywhere, and (b) keeping
it out of every page load is more efficient. The content script only handles
DOM detection, risk assessment pop-up card rendering, inline-icon injection, pixel removal, and
link rewriting.

## File layout

```
apps/chrome-extension/
  manifest.json                    MV3 manifest
  background/
    service-worker.js              Entry point; message router
    auth.js                        chrome.identity OAuth wrapper
    gmail-api.js                   gmail.users.messages.get wrapper
    mime-parser.js                 RFC 822 parser (browser-compatible)
    analyze.js                     Builds emailData, calls analyzeEmailLocally
    cache.js                       chrome.storage.local cache by message ID
  content/
    main.js                        Bootstraps observers and message bridge
    state-detector.js              Detects "inbox list" vs "email open" via
                                   URL hash + MutationObserver
    sidebar/
      sidebar.js                   Builds and updates the risk assessment pop-up card
      sidebar.css                  Shadow-DOM scoped styles
      sidebar.html                 Static template
    inline/
      inline-icons.js              Inserts risk icons in inbox-list rows
      inline-icons.css
    modifier/
      pixel-remover.js             1×1 image detection + DOM removal
      link-rewriter.js             Redirect-tracker detection + href rewrite
  popup/
    popup.html                     Toolbar popup — sign-in button + status
    popup.js
    popup.css
  options/
    options.html                   Module toggles + trust list management
    options.js
    options.css
  shared/
    detector-bridge.js             Loads core/* into the service worker
                                   (concatenates files in the order CLI uses)
    settings.js                    chrome.storage.sync wrapper for module
                                   toggles (mirrors getModuleSettings)
    trust-state.js                 chrome.storage.sync wrapper for trust keys
                                   (mirrors loadTrustState)
  icons/
    16.png, 48.png, 128.png        Reuses existing icons/ artwork
  build/
    build.mjs                      esbuild script — bundles content +
                                   service worker, copies core/*.gs as JS
  package.json                     dev deps: esbuild, postal-mime
  README.md                        Install/dev/test instructions
```

The `src/core/*.gs` files are **not** copied — the build step concatenates
them in the order from `apps/cli/forensic-email-cli.js` (`Config.gs` →
`BayesWeights.gs` → `Analyzer.gs` → all `Check*.gs`) into a single
`core-bundle.js` that the service worker imports. This keeps `src/core/`
the single source of truth for all three surfaces (add-on, CLI, extension).

## Detection engine reuse

The Chrome extension calls the same entry point as the add-on and CLI:

```js
analyzeEmailLocally(emailData, message, mods, trustState)
```

`emailData` is already a plain object (`subject`, `from`, `date`, `body`,
`bodyForUrgency`, `htmlBody`, `links`, `headers`). The service worker
constructs it from the Gmail REST API response — same shape, different
source. The `message` parameter exists for attachments only
(`checkAttachments` uses `message.getAttachments()`); the extension passes
a small mock object exposing `getAttachments()` that returns parts parsed
from the MIME tree, with each part exposing `getName()` and
`getContentType()` like `GmailMessage`. This is the same technique the
existing test suite uses (`tests/lib/email-loader.js` builds `msgMock`).

`mods` and `trustState` are read from `chrome.storage.sync` instead of
`PropertiesService.getUserProperties()`. The settings keys (`mod_*` and
`TRUST_KEYS.*`) match the add-on so a future cross-surface sync feature
remains trivial.

## OAuth

`chrome.identity.getAuthToken({ interactive: true })` is the MV3 mechanism.
The OAuth client ID is declared in `manifest.json` under
`oauth2.client_id` with scope `https://www.googleapis.com/auth/gmail.readonly`.
The user is prompted once on first message analysis (or via the popup's
"Sign in" button); the token is then cached by Chrome and refreshed
automatically. A separate Google Cloud Console project is required to
register the client ID — the README walks the user through this.

## DOM modification

When an email is open, the content script:

1. Locates the rendered email body. Gmail historically wraps bodies in
   `div.a3s` (or similar), with some campaigns inside an `<iframe>`. The
   detector scans for both — the `state-detector` module exposes
   `findEmailBodyRoot()` which returns an array of root `Element` nodes.
2. **Pixel removal.** Iterates `root.querySelectorAll('img')` and applies
   the same three filters as `CheckHtml.gs` (CSS dimension override,
   meaningful alt text, innocuous filename). Each surviving 1×1 image is
   removed via `img.remove()`. Uses the regex constants exported from
   `core-bundle.js` (`SPACER_FILENAME_RE`, etc.) so the rules stay in
   lockstep with detection.
3. **Link rewriting.** Iterates `root.querySelectorAll('a[href]')` and
   reuses `_extractRedirectTarget(href)` (a small new helper added to
   `CheckLinks.gs` that takes the existing inline regex
   `/https?(?::|%3a)(?:\/\/|%2f%2f)([^/?#&\s%]+)/i` and returns the
   decoded target URL). When a target is found and it differs from the
   link's registered domain, the `href` is replaced and a discreet badge
   (`✎ rewritten`) is inserted as a sibling so the user can see what
   changed. The badge is opt-out via the options page.

The pixel-remover and link-rewriter both run *after* analysis completes,
so the user-facing risk indicators in the risk assessment pop-up card reflect the email as it
arrived, not the cleaned version.

## Inbox list view

`state-detector` raises a `STATE_CHANGE` event distinguishing
`inbox-list`, `email-open`, and `other`. When the state is `inbox-list`,
`inline-icons.js`:

1. Uses a MutationObserver on Gmail's main pane to discover thread rows
   (typically `tr.zA`).
2. For each unseen row, extracts the conversation/message ID. Gmail
   exposes it via `data-thread-id` or as part of the row's anchor `href`.
3. Looks up the cached analysis in `chrome.storage.local`. If present,
   inserts a colored dot (gray = LOW, yellow = MEDIUM, orange = HIGH,
   red = CRITICAL) in a free column at the row's left edge.
4. If absent, queues a background analysis via the service worker. To
   avoid hammering the API, the queue is rate-limited to N concurrent
   requests (configurable, default 4) and batches requests via
   `messages.batchGet` if available. A tiny pulsing dot indicates
   "analyzing".

Caching: each entry stores `{ result, analyzedAt }`, keyed by message ID.
Entries older than 30 days are evicted on extension startup.

## Risk assessment pop-up card

When the state is `email-open`, the risk assessment pop-up card:

1. Mounts a Shadow DOM root inside Gmail's right rail (or as a fixed
   panel on the right edge if Gmail's layout changes break the rail).
   Shadow DOM isolates Gmail's CSS from the risk assessment pop-up card's CSS.
2. Reads the message ID from the URL fragment, requests analysis from
   the service worker, and renders the result.
3. Mirrors the structure of `buildResultCard()` in
   `src/gmail-addon/Cards.gs`: header (risk rating + summary), then a
   section per indicator group, with collapsible details, "View Links"
   and "View Elements" expanders, and a Settings link.
4. Applies the user's trust toggles by re-running analysis through the
   service worker when a trust state changes (the trust mutation
   functions in `shared/trust-state.js` notify the active tab).

The risk assessment pop-up card markup is a simple HTML template, not CardService — so it
is more flexible visually than the add-on. Severity colors and icons
match the add-on for consistency.

## Settings & trust state

`options.html` provides:

- 8 module toggles (matches the add-on's `getModuleSettings`)
- Trust list management: per-key list of allowlisted values, with
  remove buttons (matches the add-on's trust-confirmation flow but is
  a single screen rather than a card stack)
- A "Sign out / revoke token" button that calls
  `chrome.identity.removeCachedAuthToken`
- A toggle to enable/disable inline DOM modification (pixels + links)
  independently from analysis

`popup.html` is a minimal toolbar UI showing:

- Sign-in status
- Pause/resume toggle (suppresses the extension on the current page)
- Open Options link
- Open homepage analytics link (mirrors `buildHomepageCard`)

## Build & development

`apps/chrome-extension/build/build.mjs` (esbuild):

- Concatenates `src/core/*.gs` in the CLI's load order to
  `dist/core-bundle.js`
- Bundles `background/service-worker.js` (importing `core-bundle.js`)
- Bundles each content-script entry point to `dist/content/*.js`
- Copies static assets (HTML, CSS, icons, manifest) to `dist/`
- Produces a `dist/` folder loadable as an unpacked extension

`npm run watch` runs esbuild in watch mode for fast iteration.

`npm run package` produces a `dist.zip` ready for the Chrome Web Store.

## Phased implementation

Each phase is independently shippable and testable. Phases 1–3 land a
useful MVP; phases 4–7 add the differentiated capabilities; phases 8–10
polish.

| Phase | Goal                                                              |
|-------|-------------------------------------------------------------------|
| 1     | Skeleton: manifest, service worker, content script, esbuild build, unpacked install loads on Gmail and shows a placeholder risk assessment pop-up card |
| 2     | OAuth via `chrome.identity`; popup "Sign in" works; service worker can call `messages.get` for a hard-coded ID and log the response |
| 3     | MIME parsing + `emailData` construction; bundle `src/core/*.gs`; service worker runs `analyzeEmailLocally` end-to-end; risk assessment pop-up card renders the result for the currently open email |
| 4     | URL hash + MutationObserver state detection; risk assessment pop-up card updates as the user navigates between emails and the inbox list |
| 5     | Inline risk icons in the inbox list, backed by `chrome.storage.local` cache and rate-limited background analysis |
| 6     | Tracking-pixel DOM removal (uses the same filters as `CheckHtml.gs`) |
| 7     | Redirect-link `href` rewriting (uses the same patterns as `CheckLinks.gs`) |
| 8     | Options page: module toggles, trust list management, modification on/off |
| 9     | Trust state propagation: changes in options trigger re-analysis of the open email |
| 10    | README, packaging script, Chrome Web Store listing assets, end-to-end manual test checklist |

## Critical files to add or modify

- `apps/chrome-extension/**` — new (per layout above)
- `src/core/CheckLinks.gs` — minor change: extract the inline embedded-URL
  regex into an exported helper `_extractRedirectTarget(url)` so the
  link-rewriter content script can call it via the bundle
- `tests/specs/extension/*.test.js` — new tests that exercise the new
  helper directly against the existing `.eml` fixtures
- `README.md` — add a "Chrome extension" section under the existing
  "Architecture" heading and update the table of contents
- `.claspignore` — add `apps/chrome-extension/` so it does not get pushed
  to Apps Script

## Implementation reference

Concrete details an implementer needs that aren't obvious from the
existing code. Read this section before writing the first line of phase 1.

### Bundle file order (must match `apps/cli/forensic-email-cli.js`)

```
src/core/Config.gs
src/core/BayesWeights.gs
src/core/Analyzer.gs
src/core/CheckAuth.gs
src/core/CheckRouting.gs
src/core/CheckTyposquatting.gs
src/core/CheckLinks.gs
src/core/CheckUrgency.gs
src/core/CheckCredentials.gs
src/core/CheckAttachments.gs
src/core/CheckHtml.gs
```

The build script reads each file as text and concatenates them with
newlines into `dist/core-bundle.js`. The files use `var` declarations
that become globals at script scope — concatenation preserves the same
implicit-global behavior Apps Script gives them. Do **not** wrap them in
modules or IIFEs. Prepend a single line `'use strict';` is fine; the
files already work in strict mode.

The service worker imports the bundle with classic `importScripts`
(allowed in MV3 service workers) **or** with an ES `import` if you set
`"type": "module"` on the service worker. Either works; `importScripts`
is simpler and avoids needing all bundle code to be ES module syntax.

### `manifest.json` starter

```json
{
  "manifest_version": 3,
  "name": "Forensic Email",
  "version": "0.1.0",
  "description": "Analyze Gmail messages for phishing and remove tracking pixels and redirect links.",
  "icons": { "16": "icons/16.png", "48": "icons/48.png", "128": "icons/128.png" },
  "action": { "default_popup": "popup/popup.html", "default_icon": "icons/16.png" },
  "options_page": "options/options.html",
  "background": { "service_worker": "background/service-worker.js" },
  "permissions": ["identity", "storage", "scripting"],
  "host_permissions": [
    "https://mail.google.com/*",
    "https://gmail.googleapis.com/*"
  ],
  "content_scripts": [{
    "matches": ["https://mail.google.com/*"],
    "js": ["content/main.js"],
    "css": ["content/sidebar/sidebar.css", "content/inline/inline-icons.css"],
    "run_at": "document_idle"
  }],
  "oauth2": {
    "client_id": "REPLACE_WITH_CLIENT_ID.apps.googleusercontent.com",
    "scopes": ["https://www.googleapis.com/auth/gmail.readonly"]
  },
  "key": "OPTIONAL_PUBLIC_KEY_FOR_STABLE_EXTENSION_ID",
  "web_accessible_resources": [{
    "resources": ["content/sidebar/sidebar.html"],
    "matches": ["https://mail.google.com/*"]
  }]
}
```

`"key"` pins the extension ID across reloads, which the OAuth client
ID is bound to. Generate it once with
`chrome --pack-extension=apps/chrome-extension/dist` and copy the
public key from the resulting `.pem` (instructions in the README).

### Mapping Gmail REST API → `emailData`

Use `users.messages.get?format=raw` — this returns the full RFC 822
message base64url-encoded in `response.raw`. Decode with
`atob(raw.replace(/-/g, '+').replace(/_/g, '/'))`, then parse with
**postal-mime** (`npm i postal-mime` — browser-compatible, the only
MIME parser that works in MV3 service workers without polyfills;
`mailparser` is Node-only).

Mapping table (constructs the same shape as
`src/gmail-addon/Main.gs:_buildEmailData`):

| `emailData` field | Source                                              |
|-------------------|-----------------------------------------------------|
| `subject`         | `parsed.subject`                                    |
| `from`            | `parsed.from.address` formatted as `"Name <addr>"`  |
| `date`            | `parsed.date.toDateString()`                        |
| `body`            | `_normalizeQuoteChars(parsed.text.slice(0, 10000))` (uses `_normalizeQuoteChars` from `core-bundle.js`) |
| `bodyForUrgency`  | `_plainBodyWithoutAltText(parsed.html).slice(0, 10000)` (uses helper from `Analyzer.gs`) |
| `htmlBody`        | `parsed.html \|\| ''`                                |
| `links`           | `_extractLinks(parsed.html)` (port the inline regex from `Main.gs`) |
| `wasTruncated`    | `parsed.text.length > 10000`                        |
| `headers`         | object — see below                                  |

`headers` sub-fields (each is either a single string or an array of
strings; postal-mime gives header values via `parsed.headers.get(name)`
which returns the first; for arrays use `parsed.headers.getAll(name)`):

```
authResults         : 'Authentication-Results' (single)
arcAuthResults      : 'ARC-Authentication-Results' (single)
fromValues          : 'From' (all)
dateValues          : 'Date' (all)
messageIdValues     : 'Message-ID' (all)
subjectValues       : 'Subject' (all)
replyTo             : 'Reply-To' (single)
deliveredTo         : 'Delivered-To' (first)
deliveredToCount    : 'Delivered-To' (all).length
deliveredToAll      : 'Delivered-To' (all)
to                  : 'To' (first)
cc                  : 'Cc' (first)
bcc                 : 'Bcc' (first)
sender              : 'Sender' (single)
returnPath          : 'Return-Path' (single)
xYahooForwarded     : 'X-Yahoo-Forwarded' (single)
xGoogleOriginalFrom : 'X-Google-Original-From' (single)
resentFrom          : 'Resent-From' (single)
resentSender        : 'Resent-Sender' (single)
```

Plus the routing-indicator headers used by `checkAuthentication`:
`Received`, `X-Received`, `X-Original-Sender`, `Sender`, `Return-Path`
(see the rest of `_buildEmailData` in `src/gmail-addon/Main.gs` lines
244–end for the full list — copy them verbatim).

### `message` mock for `checkAttachments`

`checkAttachments` calls `message.getAttachments()` which returns an
array of attachment objects, each exposing `getName()` and
`getContentType()`. Build a plain JS mock:

```js
const messageMock = {
  getAttachments: () => parsed.attachments.map(att => ({
    getName:        () => att.filename || '',
    getContentType: () => att.mimeType  || ''
  }))
};
```

This matches the shape `tests/lib/email-loader.js` uses.

### Module settings & trust state in `chrome.storage`

Store both in `chrome.storage.sync` (small, syncs across devices, 100KB
total quota, plenty for these). Use the same key strings as
`UserProperties` so the same `loadTrustState` logic works:

**Module toggles** — keys: `mod_auth`, `mod_routing`, `mod_typosquatting`,
`mod_links`, `mod_urgency`, `mod_credentials`, `mod_attachments`,
`mod_html`. Value: `'true'` or `'false'`. Default = enabled when key
absent. Mirrors `getModuleSettings()` in `src/gmail-addon/Settings.gs`.

**Trust state** — keys are concatenations of `TRUST_KEYS.*` prefix +
suffix-specific value. Prefixes (from `src/core/Config.gs:203`):

```
trustedMismatch.{textDomain} {urlDomain}
trustedEmbeddedSuffix.{embeddedDomain}
trustedReplyTo.{fromDomain} {replyToDomain}
trustedReplyToAddr.{addr}
trustedSender.{addr}
trustedReturnPath.{addr}
trustedMassRecipientFrom.{fromDomain}
trustedThreatsFrom.{fromDomain}
trustedImageHeavyFrom.{fromDomain}
trustedRecipientMismatch.{recipientDomain}
```

Port `loadTrustState()` from `src/gmail-addon/TrustState.gs` verbatim
to `shared/trust-state.js`, swapping `PropertiesService.getUserProperties().getProperties()`
for `await chrome.storage.sync.get(null)`.

### Pixel removal — exact filters

Reuse the logic from `src/core/CheckHtml.gs` lines 288–356. In the
content script, work with DOM elements directly:

```js
function isTrackingPixel(img) {
  // Primary: width="1" height="1" (HTML attrs, with optional leading zeros)
  const w = (img.getAttribute('width')  || '').trim();
  const h = (img.getAttribute('height') || '').trim();
  if (!/^0*1$/.test(w) || !/^0*1$/.test(h)) return false;

  // F1: CSS dimension override > 1 or any % value
  const css = img.style;
  if (css.width  && (css.width.endsWith('%')  || parseFloat(css.width)  > 1)) return false;
  if (css.height && (css.height.endsWith('%') || parseFloat(css.height) > 1)) return false;

  // F2: meaningful alt text (any word longer than 1 char)
  const alt = (img.getAttribute('alt') || '').trim();
  if (alt && alt.split(/\s+/).some(w => w.length > 1)) return false;

  // F3: spacer-style filename
  const SPACER = /^(?:spacer|blank|clear|transparent|empty|placeholder|dot)\.[a-z]{2,4}$/;
  const src = (img.getAttribute('src') || '').toLowerCase().trim();
  if (src && !src.startsWith('data:')) {
    const filename = src.replace(/[?#].*$/, '').replace(/^.*[/\\]/, '');
    if (SPACER.test(filename)) return false;
  }

  return true;
}
```

Walk every email body root and call `img.remove()` for matches. Track
removals so the risk assessment pop-up card can show "N tracking pixels removed".

### Redirect-link rewriting — extract a reusable helper

Edit `src/core/CheckLinks.gs` to extract the existing inline regex into
a top-level function so both detection and rewriting use the same code:

```js
// Add this function near the bottom of CheckLinks.gs (above the
// existing helpers section). Returns the decoded target host+URL when
// `url` is a redirect tracker, or null when it isn't.
function _extractRedirectTarget(url) {
  if (!url) return null;
  var lower = String(url).toLowerCase();
  var afterHost = lower.replace(/^https?:\/\/[^/?#:]+/, '');
  var m = afterHost.match(/https?(?::|%3a)(?:\/\/|%2f%2f)([^/?#&\s%]+)/i);
  if (!m) return null;
  // Re-extract from original (case-preserved) URL using the same offsets so
  // path/query characters keep their original case.
  var rawAfterHost = String(url).slice(String(url).match(/^https?:\/\/[^/?#:]+/i)[0].length);
  var rawMatch = rawAfterHost.match(/https?(?::|%3A|%3a)(?:\/\/|%2F%2F|%2f%2f)[^\s]+/);
  var target = rawMatch ? decodeURIComponent(rawMatch[0].replace(/&amp;/g, '&')) : null;
  return { host: m[1], url: target };
}
```

Then change the redirect-tracker block at lines 181–195 of
`CheckLinks.gs` to call `_extractRedirectTarget(url)` instead of doing
the inline regex match. Behavior must be byte-identical — verify by
running `cd tests && npm test` and confirming no specs change output.

In the content script:

```js
function rewriteRedirectLinks(root) {
  const anchors = root.querySelectorAll('a[href]');
  let rewritten = 0;
  for (const a of anchors) {
    const target = self._extractRedirectTarget(a.href);
    if (!target || !target.url) continue;
    if (self._registeredDomain(new URL(a.href).hostname)
        === self._registeredDomain(target.host)) continue;
    a.dataset.feOriginalHref = a.href;
    a.href = target.url;
    a.title = `Forensic Email rewrote tracking redirect → ${target.url}`;
    rewritten++;
  }
  return rewritten;
}
```

`self._extractRedirectTarget` and `self._registeredDomain` are both
made available via the bundle (the content script imports the same
`core-bundle.js` as the service worker — pixel detection and link
rewriting need them, so the bundle is shared).

Note: the content script can't `import` from the service worker, but
the bundle is a regular JS file. Include it as a content script in
`manifest.json` or fetch it from `chrome.runtime.getURL` and inject.
The cleanest pattern: list the bundle in `content_scripts.js` BEFORE
`content/main.js` so its globals are already in scope when `main.js`
runs.

### Gmail DOM selectors and quirks

Gmail's classes are obfuscated and change occasionally, so query
selectors must be defensive. Known stable patterns as of 2026:

| Target              | Selector (use as starting point, not gospel)        |
|---------------------|-----------------------------------------------------|
| Inbox thread row    | `tr.zA` (also `tr[role="row"]` inside `[role="main"]`) |
| Thread ID on a row  | Read from anchor `href` matching `#inbox/[a-f0-9]+` or `data-thread-id` |
| Open email body     | `div.a3s` (one or more — multi-message threads have one per message) |
| Right rail (sidebar)| `[role="complementary"]` or the DOM sibling of `[role="main"]` |
| URL hash for open   | `window.location.hash` matches `#inbox/THREAD_ID` or `#label/.../THREAD_ID` |

Implementation guidance:

- Use a single top-level `MutationObserver` on `document.body` with
  `subtree: true, childList: true`. Debounce its callback (50–100 ms)
  before doing any work — Gmail mutates aggressively during loads.
- Don't trust the URL hash alone for "email open" — Gmail sometimes
  shows a thread overlay without changing the URL. Check both:
  hash matches `#.+/[a-f0-9]+$` AND `document.querySelector('div.a3s')`
  exists.
- When pixel-removing or link-rewriting, watch each `div.a3s` with its
  own scoped MutationObserver — Gmail can lazy-render embedded image
  content after the initial DOM is built.
- The thread ID in the URL is the *thread* ID; `users.messages.list`
  with `q=rfc822msgid:` or `users.threads.get` is needed to map it to
  individual messages. For single-message threads, the thread ID = the
  message ID for our purposes; for multi-message threads, fetch all
  messages in the thread and analyze the latest, or analyze each.

### Service worker lifecycle (MV3)

Service workers are killed after ~30 seconds idle. State that must
survive (OAuth tokens, in-flight analysis caches) lives in
`chrome.storage` or is re-fetched on demand. Don't keep module-scope
state alive across messages; assume a fresh worker per call.

The content script and service worker communicate via
`chrome.runtime.sendMessage` / `chrome.runtime.onMessage`. Use a
typed message envelope:

```js
{ type: 'ANALYZE_MESSAGE', threadId, messageId }
{ type: 'ANALYZE_RESULT',  result }
{ type: 'GET_SETTINGS' }
{ type: 'TRUST_TOGGLE',    key, value }
```

### OAuth setup (one-time, documented in the README)

1. Create a project in https://console.cloud.google.com
2. APIs & Services → Library → enable "Gmail API"
3. APIs & Services → OAuth consent screen → External, add scope
   `gmail.readonly`, add test users (developer's Gmail address)
4. APIs & Services → Credentials → Create OAuth client ID → Chrome
   App → Application ID = the extension's ID (from `chrome://extensions`
   after first load with the pinned `key`)
5. Copy the client ID into `manifest.json`
6. Reload the extension

### Per-phase task list (what each phase actually delivers)

**Phase 1 — Skeleton.** `manifest.json` (no oauth2 yet), service-worker
that logs on install, content script that logs on Gmail load and shows
a `<div>Hello</div>` injected into the right rail. `npm run build` and
`npm run watch` work via esbuild. README has install-unpacked steps.

**Phase 2 — OAuth.** Add `oauth2` block to manifest. Popup with
"Sign in" button calls `chrome.identity.getAuthToken({ interactive: true })`
and shows the resulting email. Service worker exposes a
`getAuthToken({ interactive })` helper. README documents Cloud Console
setup. Acceptance: clicking Sign in twice reuses the cached token.

**Phase 3 — Analysis end-to-end.** `npm i postal-mime` and bundle it.
Build script concatenates `src/core/*.gs` into `dist/core-bundle.js`
and includes it as the first content script. Service worker:
`fetch('https://gmail.googleapis.com/gmail/v1/users/me/messages/'+id+'?format=raw', { headers: { Authorization: 'Bearer '+token } })`,
decodes, parses, builds `emailData`, calls `analyzeEmailLocally(...)`,
returns the result. Content script reads URL hash, requests analysis,
JSON.stringify result into a placeholder div in the right rail.

**Phase 4 — State detector + risk assessment pop-up card UI.** State detector raises
events. Replace the placeholder div with proper risk assessment pop-up card HTML that
mirrors the add-on result card structure. Re-runs analysis when the
URL hash changes. Add Shadow DOM to isolate styles.

**Phase 5 — Inline icons.** Iterate `tr.zA`, extract thread IDs,
look up cache, insert colored dot. Queue uncached threads for
background analysis with a concurrency limit of 4. Cache entries
with TTL eviction on startup (max 30 days, max 1000 entries by LRU).

**Phase 6 — Pixel removal.** `pixel-remover.js` walks each `div.a3s`
and removes 1×1 images that pass the three filters. Tracks counts
for a risk assessment pop-up card badge. MutationObserver re-applies as Gmail lazy-renders
content. Toggleable via options page.

**Phase 7 — Link rewriting.** Extract `_extractRedirectTarget` helper
in `CheckLinks.gs` (existing tests must still pass). Content script
rewrites `href`s and adds tooltip + `data-fe-original-href` attribute.
Toggleable via options page.

**Phase 8 — Options page.** Module toggles (8 switches) + trust list
viewer/remover + modification toggles. Backed by `chrome.storage.sync`.

**Phase 9 — Trust state propagation.** Options page mutations send
`TRUST_TOGGLE` to all open Gmail tabs which re-request analysis.

**Phase 10 — Polish.** README with screenshots, packaging script,
Chrome Web Store listing assets (screenshots, promotional tile,
description), `tests/specs/extension/` smoke tests.

### Common pitfalls to avoid

1. **Don't put the engine in the content script.** Keeps the page
   fast and avoids running 11 files of detection logic in every
   Gmail tab. Service worker is the right home.
2. **Don't run `analyzeEmailLocally` on every keystroke or scroll.**
   Debounce, cache by message ID, and only analyze on URL hash change
   or new visible row.
3. **`chrome.identity.getAuthToken` returns the same token until
   expiry; on 401 from the Gmail API, call
   `chrome.identity.removeCachedAuthToken` then retry once.**
4. **postal-mime's `parsed.from` may be undefined for malformed
   messages — guard every header access.**
5. **The bundle's globals collide with anything else loaded in the
   service worker — give the bundle its own scope or accept the
   collision and don't use generic names like `_` in your wrapper code.**
6. **Gmail uses iframes for some image-heavy emails.** When walking
   the email body, also iterate `document.querySelectorAll('iframe')`
   inside `div.a3s` and walk their `contentDocument` if same-origin
   (they usually are; Gmail uses about:blank iframes).
7. **MV3 host_permissions are NOT inferred from `oauth2.scopes` —
   you must declare `https://gmail.googleapis.com/*` separately.**
8. **`chrome.storage.sync` total quota is 102,400 bytes and per-item
   8,192 bytes. Trust-state can grow large for power users — fall
   back to `chrome.storage.local` if you exceed quota.**

## Verification

Functional, executed in a fresh Chrome profile:

1. `cd apps/chrome-extension && npm install && npm run build`
2. `chrome://extensions` → Developer mode → Load unpacked → select `dist/`
3. Open `mail.google.com`. Confirm the popup shows "Not signed in".
4. Click Sign in; complete the OAuth flow; popup now shows the signed-in
   email address.
5. Open a known-phishing test email (one of the existing
   `test-emails/phishing/*.eml`, sent to a test inbox). Verify:
   - Risk assessment pop-up card appears with the same risk rating and indicators as the
     existing add-on for that fixture.
   - Tracking pixels are gone from the rendered email (use DevTools to
     confirm `<img width="1" height="1">` elements are removed).
   - Redirect-tracker links have rewritten `href`s pointing at the real
     destination, with a `✎ rewritten` badge nearby.
6. Return to the inbox list. Confirm risk icons appear next to rows
   that have been analyzed; an unanalyzed row triggers a fetch and the
   icon appears within a few seconds.
7. Open the options page. Toggle off the HTML module. Re-open the
   phishing email; confirm HTML indicators are no longer shown.
8. Sign out via the options page. Confirm the next analysis prompts
   for re-authentication.

Automated:

- `cd tests && npm test` — existing detection suite must continue to
  pass (the `_extractRedirectTarget` extraction is the only change).
- `cd apps/chrome-extension && npm test` — new minimal test suite that
  loads the bundle in a Node `vm` and asserts pixel-detection and
  redirect-target extraction match expected output for representative
  HTML snippets, mirroring the technique in `tests/setup/context.js`.
