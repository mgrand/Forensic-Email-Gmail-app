# Forensic Email — Chrome Extension

A Chrome Extension that runs the Forensic Email detection engine directly in your browser when you use Gmail. The same engine that powers the CLI analyzes each email locally in the extension's service worker — no API key required, no email content sent to any external service.

## Features

- **Inline risk icons** — color + shape + glyph icon on every conversation row in the inbox list, readable without color perception (green circle-check LOW, yellow triangle-! MEDIUM, orange diamond-! HIGH, crimson octagon-✕ CRITICAL)
- **Risk assessment pop-up card** — full 8-module risk report in a Shadow DOM panel when you open an email
- **Tracking-pixel removal** — 1×1 tracking images removed from the rendered email body before they load
- **Redirect-link rewriting** — tracking redirect `href`s replaced with their real destinations; a ✎ badge marks each rewritten link
- **Module toggles** — enable or disable each of the 8 detection modules via the Options page
- **Trust management** — trust decisions persist in `chrome.storage.sync` and propagate instantly to the open email
- **Cache** — analyzed results cached for 30 days so inbox icons reappear instantly on return visits

## Prerequisites

- Node.js 18 or later
- npm 9 or later
- Google Chrome 120 or later
- A Google Cloud project with the Gmail API enabled (see [OAuth setup](#oauth-setup) below)

## Development setup

```bash
cd apps/chrome-extension
npm install
npm run build       # one-shot build to dist/
npm run watch       # rebuild automatically on file changes
npm test            # run extension smoke tests
npm run package     # build + zip dist/ → forensic-email.zip
```

## Loading as an unpacked extension

1. Run `npm run build` to produce the `dist/` folder.
2. Open `chrome://extensions` in Chrome.
3. Enable **Developer mode** (toggle in the top-right corner).
4. Click **Load unpacked** and select the `dist/` folder inside this directory.
5. Open `mail.google.com`. The Forensic Email toolbar icon appears in the address bar.

## Reloading after changes

Run `npm run build` (or keep `npm run watch` running), then click the **↺** reload icon on the Forensic Email card in `chrome://extensions`. Refresh the Gmail tab.

## OAuth setup

This is a one-time setup per developer. You need a Google Cloud project with an OAuth client ID registered for the extension.

1. Go to [console.cloud.google.com](https://console.cloud.google.com) and create a project.
2. **APIs & Services → Library** — enable the **Gmail API**.
3. **APIs & Services → OAuth consent screen** — choose **External**; add the scope `https://www.googleapis.com/auth/gmail.readonly`; add your Gmail address as a test user.
4. **APIs & Services → Credentials → Create OAuth client ID** — choose **Chrome App**; set the Application ID to the extension ID shown in `chrome://extensions` after loading the unpacked build.
5. Copy the Client ID into `manifest.json` under `"oauth2": { "client_id": "..." }`.
6. Reload the extension.

### Pinning the extension ID

The OAuth client ID is bound to a specific extension ID. To keep the ID stable across reloads:

```bash
google-chrome --pack-extension=dist
```

Copy the public key from the resulting `.pem` file into `manifest.json` under `"key"`. The extension ID will then remain constant regardless of where `dist/` is loaded from.

## Options page

Open the Options page from `chrome://extensions → Forensic Email → Details → Extension options`, or by right-clicking the toolbar icon and choosing **Options**.

- **Detection Modules** — toggle any of the 8 modules on or off. Changes take effect immediately on the next analysis.
- **DOM Modifications** — toggle tracking-pixel removal and redirect-link rewriting independently from analysis. Turning this off stops modifiers on the currently open email immediately.
- **Trusted Items** — lists all trust decisions made while analyzing emails (e.g. "Reply-To Domain: payroll.acme.com"). Click **Remove** to un-trust an entry; the open email re-analyzes instantly.
- **Account** — sign out to revoke the cached OAuth token. The next analysis will prompt for re-authentication.

## Project layout

```
manifest.json          MV3 manifest — permissions, content scripts, oauth2 block
background/
  service-worker.js    Entry point and message router
  auth.js              chrome.identity OAuth wrapper with 401-retry logic
  gmail-api.js         Gmail REST API — messages.get (raw format) + threads.get
  mime-parser.js       postal-mime wrapper — decodes raw base64url messages
  analyze.js           emailData construction + analyzeEmailLocally call
  cache.js             chrome.storage.local result cache (30-day TTL, LRU-1000)
content/
  main.js              Bootstraps state detection, risk assessment pop-up card, icons, modifiers,
                       and storage-change listener for settings propagation
  state-detector.js    URL hash + MutationObserver — raises EMAIL_OPEN /
                       INBOX_LIST / OTHER state events
  sidebar/
    sidebar.js         Mounts Shadow DOM risk assessment pop-up card; setLoading / setResult /
                       setError / setModifications / hide API
    sidebar.css        Shadow-DOM scoped styles
    sidebar.html       Static HTML template (web-accessible resource)
  inline/
    inline-icons.js    Observes tr.zA rows, batch-looks up cache, queues
                       background analysis (concurrency limit 4)
    inline-icons.css   Risk dot and rewritten-badge styles
  modifier/
    pixel-remover.js   Sweeps div.a3s for 1×1 tracking images; MutationObserver
                       re-sweeps as Gmail lazy-renders content
    link-rewriter.js   Rewrites redirect tracker hrefs; inserts ✎ badge
popup/
  popup.html           Toolbar popup — sign-in status + open options link
  popup.js
  popup.css
options/
  options.html         Module toggles, DOM mod toggle, trust list, sign-out
  options.js
  options.css
shared/
  settings.js          chrome.storage.sync wrapper — getModuleSettings,
                       saveModuleSettings, getDomModificationEnabled,
                       setDomModificationEnabled
  trust-state.js       chrome.storage.sync wrapper — loadTrustState,
                       getTrustEntries, removeTrustEntry
build/
  build.mjs            esbuild script — builds dist/ from source
  package.mjs          Cross-platform zip packager (PowerShell / zip)
  test.mjs             Delegates npm test to the project-level Jest suite
store/
  description.txt      Chrome Web Store listing description
dist/                  Build output (gitignored) — load this folder as unpacked
```

## Testing

Extension-specific smoke tests live in `tests/specs/extension/` and run as part of the project-level Jest suite. They load `src/core/*.js` in a Node vm and verify that `_isTrackingPixelAttrs` and `_extractRedirectTarget` — the shared globals the content scripts call — behave correctly.

```bash
# From apps/chrome-extension/ (runs only the extension smoke tests):
npm test

# From tests/ (runs the full suite including extension tests):
npm test
```

## Packaging for the Chrome Web Store

```bash
npm run package
```

This builds `dist/` and then zips it to `forensic-email.zip` in this directory. Upload the zip to the [Chrome Web Store developer dashboard](https://chrome.google.com/webstore/devconsole).

## Manual test checklist

Run these steps in a fresh Chrome profile after each release build:

1. `npm run build` → load `dist/` as an unpacked extension.
2. Open `mail.google.com`. Confirm the Forensic Email toolbar icon appears and the popup shows "Not signed in".
3. Click **Sign in** and complete the OAuth flow. Confirm the popup shows your Gmail address.
4. Open a known-phishing email. Verify:
   - The risk assessment pop-up card appears with a risk rating and indicator list.
   - Tracking pixels (`<img width="1" height="1">`) are absent from the rendered email (check DevTools Elements panel).
   - Redirect-tracker links show a ✎ badge; hovering reveals the rewritten `href`.
5. Return to the inbox. Confirm a risk icon (colored shape with a check/!/✕ glyph) appears on the row for the email you just analyzed. Unanalyzed rows show a pulsing gray dot while analysis runs.
6. Open the **Options** page. Toggle off one detection module, then reopen the phishing email. Confirm the corresponding indicators no longer appear in the risk assessment pop-up card (re-analysis is automatic).
7. In the Options page, remove a trusted item (if any). Confirm the risk assessment pop-up card re-analyzes instantly.
8. Toggle **DOM Modifications** off while viewing the phishing email. Confirm the risk assessment pop-up card's "tracking pixels removed / links rewritten" counts clear immediately.
9. Click **Sign out** in the Options page. Confirm the next email analysis prompts for re-authentication.
