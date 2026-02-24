# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

**Forensic Email** is a Chrome Extension (Manifest V3) that integrates with Gmail to analyze emails for security threats using Google's Gemini AI (`gemini-1.5-flash`). No build tools — plain JavaScript, no TypeScript, no bundler.

## Loading the Extension

1. Open `chrome://extensions` in Chrome
2. Enable **Developer mode** (top-right toggle)
3. Click **Load unpacked** and select this directory
4. Open Gmail, open an email — an **Analyze** button appears in the toolbar

After editing any file, click the refresh icon on the extension card at `chrome://extensions`.

## Gemini API Key

The API key is entered by the user and stored in `chrome.storage.local` (persists across browser sessions, never leaves the browser). To set it up, click the extension icon → **⚙ Settings**, or right-click the extension icon → **Options**. Get a key at https://aistudio.google.com/app/apikey.

`background.js` reads the key from storage on each request. The popup disables the Analyze button and prompts the user to open Settings if no key is stored.

## Icons

Icons are custom-designed PNGs (16×16, 48×48, 128×128) located in `icons/`. The source files for the custom icons are the canonical reference — do not overwrite them with the procedural blue-square generator used during initial scaffolding.

## Architecture

```
manifest.json        Extension config — permissions, content script, service worker
background.js        Service worker: receives ANALYZE_EMAIL messages, calls Gemini API
content.js           Content script injected into mail.google.com:
                       - MutationObserver detects when Gmail opens an email
                       - Reads email data from the DOM (subject, sender, body, links)
                       - Injects "Analyze" button into Gmail's message toolbar
                       - Manages the sidebar (fixed panel, right side of Gmail)
                       - Handles POPUP_TRIGGER_ANALYSIS messages from popup.js
popup.html/js        Extension toolbar popup — checks API key + active tab, triggers analysis
options.html/js      Settings page — user enters and saves their Gemini API key
detail.html/js       Full analysis report page (opens in a new window)
styles/detail.css    Styles for the detail page
icons/               16×16, 48×48, 128×128 PNG icons
```

### Data flow

```
[Gmail toolbar "Analyze" button]  or  [popup.js → content.js via sendMessage]
  → content.js: extractEmailData() reads DOM
  → chrome.runtime.sendMessage({ type: 'ANALYZE_EMAIL', payload })
  → background.js: callGemini() → fetch Gemini API → JSON.parse response
  → sendResponse({ result })
  → content.js: showResult() updates sidebar
  → chrome.storage.session.set({ lastAnalysis: result })
  → "View Full Analysis" button → window.open(detail.html)
  → detail.js: chrome.storage.session.get('lastAnalysis') → render
```

### Key implementation notes

- `return true` in `background.js` message listener is required for async `sendResponse`.
- Sidebar CSS is inlined as a template-literal string in `content.js` and injected as a `<style>` tag (not a `<link>`) to avoid Gmail's Content Security Policy.
- Gmail DOM selectors (`.a3s.aiL`, `.gD`, `h2.hP`, `.ade`) are heuristic — multiple fallbacks are used with a retry loop in case Gmail hasn't finished rendering.
- `chrome.storage.local` holds the user's Gemini API key (persistent). `chrome.storage.session` (cleared on browser restart) passes analysis results from content.js to the detail page, since they run in separate contexts.
- The popup closes itself after triggering analysis; results appear in the Gmail tab's sidebar.

### Gemini response schema

```json
{
  "riskRating": "LOW | MEDIUM | HIGH | CRITICAL",
  "summary": "string",
  "indicators": [{ "category": "string", "severity": "low|medium|high", "description": "string" }],
  "suspiciousLinks": [{ "displayText": "string", "actualUrl": "string", "reason": "string" }],
  "recommendations": ["string"]
}
```
