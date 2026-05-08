# Forensic Email — Chrome Extension

A Chrome Extension that runs the Forensic Email detection engine directly in your
browser when you use Gmail. The same engine that powers the Google Workspace Add-on
and CLI analyzes each email locally in the extension's service worker.

**Current status:** Phase 3 — end-to-end analysis is wired up. Opening an email in
Gmail triggers OAuth-authenticated Gmail API fetch → postal-mime parsing → full
8-module detection engine → JSON result displayed in the right rail. Inline risk
icons (Phase 5) and the full sidebar UI (Phase 4) are not yet implemented.

## Features (planned)

- Inline risk icons on every conversation in the inbox list
- Sidebar with the same risk indicators as the add-on when an email is open
- Tracking-pixel removal from rendered email bodies
- Redirect-link rewriting so you see real destinations instead of trackers

## Prerequisites

- Node.js 18 or later
- npm 9 or later
- Google Chrome 120 or later

## Development setup

```bash
cd apps/chrome-extension
npm install
npm run build       # one-shot build to dist/
npm run watch       # rebuild automatically on file changes
```

## Loading as an unpacked extension

1. Run `npm run build` to produce the `dist/` folder.
2. Open `chrome://extensions` in Chrome.
3. Enable **Developer mode** (toggle in the top-right corner).
4. Click **Load unpacked** and select the `dist/` folder inside this directory.
5. Open `mail.google.com`. The Forensic Email toolbar icon appears next to the
   address bar, and a placeholder "Hello from Forensic Email" label appears in
   Gmail's right-hand sidebar.

## Reloading after changes

Run `npm run build` (or keep `npm run watch` running), then click the reload icon
on the Forensic Email card in `chrome://extensions`. Refresh the Gmail tab.

## Packaging for the Chrome Web Store

```bash
npm run package     # produces forensic-email.zip in apps/chrome-extension/
```

Upload the `.zip` to the Chrome Web Store developer dashboard.

## Project layout

```
manifest.json          MV3 manifest
background/
  service-worker.js    Service worker entry point and message router
  auth.js              chrome.identity OAuth helpers
  gmail-api.js         Gmail REST API wrapper (messages.get, threads.get)
  mime-parser.js       postal-mime wrapper — decodes raw base64url messages
  analyze.js           emailData construction + analyzeEmailLocally call
content/
  main.js              Content script — DOM injection entry point
  sidebar/
    sidebar.css        Shadow-DOM scoped sidebar styles
    sidebar.html       Sidebar template (web-accessible resource)
  inline/
    inline-icons.css   Inline risk icon styles (Phase 5)
popup/
  popup.html           Toolbar popup
  popup.js
  popup.css
build/
  build.mjs            esbuild script
dist/                  Build output (gitignored) — load this as unpacked extension
```

## OAuth setup (Phase 2)

After Phase 2 is implemented, a one-time Cloud Console setup is required:

1. Create a project at <https://console.cloud.google.com>.
2. **APIs & Services → Library** — enable the Gmail API.
3. **APIs & Services → OAuth consent screen** — External; add scope
   `https://www.googleapis.com/auth/gmail.readonly`; add your Gmail address as a
   test user.
4. **APIs & Services → Credentials → Create OAuth client ID** — choose
   **Chrome App**; set the Application ID to the extension ID shown in
   `chrome://extensions` after loading the unpacked extension.
5. Copy the Client ID into `manifest.json` under `oauth2.client_id`.
6. Reload the extension.

Pin the extension ID by generating a key once:
```bash
google-chrome --pack-extension=dist
```
Copy the public key from the resulting `.pem` file into `manifest.json` under `"key"`.
