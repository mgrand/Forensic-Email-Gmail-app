# Forensic Email

A Chrome extension that adds a one-click security analysis button to Gmail, powered by Google's Gemini AI. Open any email, click **Analyze**, and get an instant risk assessment covering phishing, spoofing, suspicious links, and social engineering tactics.

---

## Features

- **Risk rating** — every email is scored LOW, MEDIUM, HIGH, or CRITICAL
- **AI-generated summary** — plain-English explanation of what was found
- **Threat indicators** — categorised findings (phishing, spoofing, urgency, suspicious links, social engineering, malware) each with a severity level
- **Link inspection** — flags links where the display text doesn't match the actual destination
- **Recommendations** — concrete actions to take based on the findings
- **Sidebar UI** — results appear in a non-intrusive panel inside Gmail
- **Full analysis view** — a dedicated detail page for the complete breakdown
- **Two trigger methods** — the injected Gmail toolbar button, or the extension popup

---

## Installation

The extension is not yet published to the Chrome Web Store. Load it manually in developer mode:

1. Clone or download this repository
2. Open Chrome and navigate to `chrome://extensions`
3. Enable **Developer mode** (toggle in the top-right corner)
4. Click **Load unpacked** and select the repository folder
5. The Forensic Email icon will appear in the Chrome toolbar

---

## Setup

A Gemini API key is required. The extension will not function without one.

1. Get a free key at [https://aistudio.google.com/app/apikey](https://aistudio.google.com/app/apikey)
2. Click the Forensic Email icon in the Chrome toolbar and choose **⚙ Settings**
   — or right-click the icon and choose **Options**
3. Paste your key into the field and click **Save**

The key is stored in `chrome.storage.local` — it stays in your browser and is never transmitted anywhere other than the Gemini API.

---

## Usage

1. Open Gmail and navigate to any email
2. Click the **Analyze** button that appears in the message toolbar
   — or click the Forensic Email icon in the Chrome toolbar and choose **Analyze Current Email**
3. A sidebar will appear with the risk rating and summary
4. Click **View Full Analysis** to open the detailed report in a new window

---

## How it works

The extension reads the email's subject, sender, body text, and links directly from the Gmail DOM — no Gmail API or OAuth flow is required. This data is sent to the Gemini API (`gemini-1.5-flash`) with a structured security analysis prompt. Gemini returns a JSON object which the extension renders in the sidebar and detail page.

```
Gmail DOM  →  content.js  →  background.js  →  Gemini API
                                ↓
              sidebar (summary)  +  detail page (full report)
```

All analysis results are stored in `chrome.storage.session` — they are never sent anywhere other than the Gemini API and are cleared when the browser session ends.

---

## Permissions

| Permission | Reason |
|---|---|
| `storage` | Stores the API key (`chrome.storage.local`) and passes analysis results between the Gmail tab and the detail page (`chrome.storage.session`) |
| `activeTab` | Lets the popup identify and communicate with the current Gmail tab |
| `https://mail.google.com/*` | Allows the content script to run inside Gmail |
| `https://generativelanguage.googleapis.com/*` | Allows the service worker to call the Gemini API |

The extension does **not** request access to browsing history, all tabs, or any other sites.

---

## Project structure

```
manifest.json        Extension manifest (MV3)
background.js        Service worker — Gemini API integration
content.js           Content script — Gmail DOM injection, sidebar, analysis trigger
popup.html / .js     Toolbar popup
options.html / .js   Settings page — API key entry and storage
detail.html / .js    Full analysis report page
styles/detail.css    Detail page styles
icons/               Extension icons (16×16, 48×48, 128×128)
```

---

## Limitations

- Reads email content from the Gmail DOM. If Gmail updates its markup, selectors may need adjusting (`content.js` uses multiple fallbacks and a retry loop to mitigate this).
- Email headers (SPF, DKIM, DMARC raw values) are not currently extracted — Gemini analyses the visible content only.
- The Gemini free tier has rate limits. Repeated rapid analyses may result in temporary API errors.

---
