# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

**Forensic Email** is a Google Workspace Add-on that integrates with Gmail to analyze emails for security threats using Google's Gemini AI (`gemini-2.0-flash`). It appears as a native card in Gmail's right-hand sidebar panel. Code is written in Apps Script (`.gs` files) and managed locally with CLASP.

## Dev commands

```bash
clasp push          # upload local src/*.gs + appsscript.json to Apps Script
clasp pull          # download remote changes back to local files
clasp logs          # stream Stackdriver execution logs
clasp open          # open the Apps Script project in the browser editor
```

After `clasp push`, refresh Gmail to see changes (no re-deployment needed for test deployments).

## First-time setup

```bash
npm install -g @google/clasp
clasp login
clasp create --type addon --title "Forensic Email"
# paste the printed scriptId into .clasp.json
clasp push
# In script.google.com: Deploy → Test deployments → install in Gmail
```

## Gemini API Key

The API key is entered by the user via the **⚙ Settings** card (universal action, always accessible) and stored with `PropertiesService.getUserProperties()` — scoped per Google account, persists across sessions and redeployments. `Settings.gs` owns all key reads and writes.

## Icons

Icons are custom-designed PNGs (16×16, 48×48, 128×128) located in `icons/`. The `logoUrl` in `appsscript.json` points to the 128×128 icon served from this GitHub repo's `main` branch. Do not overwrite the custom icons.

## Architecture

```
appsscript.json      Manifest — OAuth scopes, contextual trigger, universal action, homepage trigger
.clasp.json          CLASP config — scriptId placeholder + rootDir → ./src
src/
  Main.gs            Trigger entry points (see below)
  GeminiApi.gs       callGemini() via UrlFetchApp + buildPrompt()
  Cards.gs           All CardService card/widget builders
  Settings.gs        getApiKey() / saveApiKey() via PropertiesService
icons/               128×128 icon referenced in appsscript.json logoUrl
```

### Trigger functions (Main.gs)

| Function | Trigger | Purpose |
|---|---|---|
| `onGmailMessage(e)` | Contextual trigger | Fires when user opens an email; returns setup or ready card |
| `onHomepage(e)` | Homepage trigger | Fires when panel opened outside an email |
| `onSettings(e)` | Universal action | Always accessible; pushes settings card |
| `analyzeEmail(e)` | Button action | Reads email, calls Gemini, returns result card |

### Data flow

```
User opens email → onGmailMessage(e)
  → no key: buildSetupCard()
  → key present: buildReadyCard(e)  [shows sender/subject + Analyze button]

User clicks "Analyze This Email" → analyzeEmail(e)
  → GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken)
  → GmailApp.getMessageById(e.gmail.messageId)
  → reads subject, from, date, plainBody, links (parsed from HTML body)
  → callGemini(emailData, apiKey)  [UrlFetchApp.fetch → Gemini API]
  → buildResultCard(result)  [risk, summary, indicators, links, recommendations]
  → ActionResponse.updateCard()

User clicks ⚙ Settings → onSettings(e)
  → buildSettingsCard()  [TextInput + Save button → saveApiKey()]
```

### Key implementation notes

- `GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken)` must be called before any `GmailApp.getMessageById()` call — the token is message-scoped.
- `UrlFetchApp` calls require the `script.external_request` OAuth scope; there are no CORS restrictions server-side.
- `PropertiesService.getUserProperties()` is per-user and persists until explicitly deleted — correct for a personal API key.
- CardService has no free-form HTML or CSS. Severity and risk levels are conveyed via label text. `setCollapsible(true)` keeps long indicator/link lists manageable.
- Apps Script execution limit is 6 minutes; Gemini 2.0 Flash typically responds in a few seconds.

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
