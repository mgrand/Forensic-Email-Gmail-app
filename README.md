# Forensic Email

A Google Workspace Add-on that appears in Gmail's native sidebar panel and analyzes emails for security threats using a built-in rule-based detection engine. Open any email, click **Analyze This Email**, and get an instant risk assessment — no API key required, no data sent to external services.

---

## Features

- **Native Gmail sidebar** — appears alongside Calendar, Tasks, and Keep in Gmail's right-hand panel
- **Risk rating** — every email is scored LOW, MEDIUM, HIGH, or CRITICAL
- **8 independent detection modules** — each targeting a distinct class of threat (see below)
- **Module toggles** — enable or disable individual checks via ⚙ Settings
- **No API key required** — all analysis runs locally inside Apps Script; no email content leaves Google's infrastructure

---

## Requirements

- [Node.js](https://nodejs.org) (for the CLASP CLI)
- A Google account with Gmail

---

## Setup

### 1. Install CLASP

```bash
npm install -g @google/clasp
clasp login
```

`clasp login` opens a browser window to authorize CLASP with your Google account.

### 2. Create the Apps Script project

```bash
clasp create --type addon --title "Forensic Email"
```

This prints a `scriptId`. Copy it and paste it into `.clasp.json`:

```json
{
  "scriptId": "YOUR_SCRIPT_ID_HERE",
  "rootDir": "./src"
}
```

### 3. Push the code

```bash
clasp push
```

### 4. Deploy and install

1. Open [script.google.com](https://script.google.com) and find the **Forensic Email** project
2. Click **Deploy → Test deployments**
3. Copy the **Install URL** and open it in your browser
4. Follow the prompts to install the add-on in Gmail

### 5. Configure detection modules (optional)

All 8 detection modules are enabled by default. To adjust:

1. Open Gmail — the Forensic Email icon appears in the right sidebar
2. Click **⚙ Settings** (or from the ⋮ menu on any card)
3. Toggle individual modules on or off, then click **Save Settings**

---

## Usage

1. Open Gmail and navigate to any email
2. Click the **Forensic Email** icon in the right sidebar panel
3. Click **Analyze This Email**
4. The card updates with the risk rating, summary, and all detected threat indicators

---

## Detection Modules

### Email Authentication
Parses the `Authentication-Results` and `ARC-Authentication-Results` headers to check the results of SPF, DKIM, and DMARC verification. SPF verifies that the sending server is authorized to send mail for the claimed domain. DKIM verifies that the message was not tampered with in transit. DMARC checks whether the email aligns with the domain owner's published policy. Failures or missing results are the strongest indicators that an email has been forged or spoofed.

### Sender Spoofing
Examines the From header for three common deception patterns: (1) a display name that contains a known brand name while the actual sending domain is a free email provider (e.g. `PayPal Support <random123@gmail.com>`); (2) a local part of the email address that impersonates a brand via the same free-provider trick; and (3) a Reply-To domain that differs from the From domain, which redirects your reply to an attacker-controlled address.

### Typosquatting / Lookalike Domains
Compares the sender's domain against ~25 commonly impersonated targets (PayPal, Microsoft, Google, Apple, Amazon, major banks, and others). Uses three techniques: detecting the legitimate domain embedded as a subdomain (e.g. `paypal.com.evil.com`), detecting the brand name used as a prefix or suffix with hyphens (e.g. `paypal-security.com`), and computing Levenshtein edit distance after normalizing common character substitutions (`0→o`, `1→l`, `rn→m`, `vv→w`, etc.) to catch variants like `paypa1.com` or `micosoft.com`.

### Suspicious Links
Analyzes every link extracted from the email HTML for six issue types: (1) links that go directly to an IP address rather than a domain name; (2) links using known URL shortening services that hide the real destination; (3) internationalized domain names using punycode (`xn--` prefix) that can visually impersonate legitimate sites using look-alike Unicode characters; (4) links using plain HTTP instead of HTTPS; (5) anchor text that displays one domain while the actual link goes to a different domain; and (6) links with an unusually deep subdomain chain (4+ levels) used to bury the real domain.

### Urgency Language
Scans the email plain-text body for four categories of manipulative language using regular-expression pattern matching: urgency tactics that pressure hasty action (e.g. "act now", "within 24 hours", "account suspended"), threats and intimidation (e.g. "legal action", "arrest warrant", "account terminated"), prize and lottery scam language (e.g. "you have won", "claim your prize"), and fear-based security alerts (e.g. "unauthorized access detected", "your account has been compromised").

### Credential Harvesting
Identifies language in the email body that requests sensitive personal or financial information. Checks for requests targeting passwords, Social Security numbers, credit and debit card numbers, one-time codes or OTPs, PINs, and bank account or routing numbers. This module catches both direct requests and softer phrasing (e.g. "please verify your password", "provide your billing information").

### Dangerous Attachments
Inspects every attachment's file name and extension. High-risk executable types (`.exe`, `.bat`, `.cmd`, `.vbs`, `.ps1`, `.jar`, `.msi`, `.scr`, and others) are flagged at high severity. Macro-enabled Office documents (`.xlsm`, `.docm`, `.pptm`) are flagged at medium severity. Double-extension tricks — where a file is named something like `invoice.pdf.exe` to disguise its true type — are flagged at high severity. Password-protected archives (`.zip`, `.rar`, `.7z`) are flagged at low severity because their contents cannot be inspected.

### HTML Manipulation
Examines the raw HTML source of the email for three structural deception techniques: hidden text elements styled with white-on-white color, zero font size, `display:none`, or `visibility:hidden` (used to inject content that readers cannot see but that may be read by scanners); 1×1 pixel images used as tracking pixels to silently notify the sender when you open the email; and emails composed almost entirely of images with very little readable text, a technique used to bypass text-based content filters.

---

## Development workflow

```bash
clasp push          # upload local changes to Apps Script
clasp pull          # download remote changes to local files
clasp logs          # stream Stackdriver logs for debugging
clasp open          # open the Apps Script editor in your browser
```

After `clasp push`, refresh Gmail to pick up changes (no re-deployment needed for test deployments).

---

## How it works

The add-on runs entirely server-side on Google's infrastructure — no local server required. When the user clicks Analyze, Apps Script reads the email via the Gmail API, runs the enabled detection modules locally, and renders the result as a native Gmail card. No email content is transmitted to any external service.

```
User clicks "Analyze This Email"
  → analyzeEmail() runs in Apps Script (server-side)
  → GmailApp reads subject, from, body, HTML, headers, links, attachments
  → analyzeEmailLocally() runs all enabled detection modules
      → checkAuthentication()      — SPF / DKIM / DMARC headers
      → checkSenderSpoofing()      — display name and Reply-To tricks
      → checkTyposquatting()       — lookalike sender domain
      → checkLinks()               — IP links, shorteners, anchor mismatch
      → checkUrgencyLanguage()     — pressure tactics and threats
      → checkCredentialHarvesting()— requests for sensitive data
      → checkAttachments()         — dangerous file types
      → checkHtmlManipulation()    — hidden text and tracking pixels
  → aggregateRisk() → riskRating (LOW / MEDIUM / HIGH / CRITICAL)
  → buildResultCard() → Gmail sidebar updated
```

Module settings (on/off toggles) are stored with `PropertiesService.getUserProperties()` — scoped to your Google account and persisted across sessions.

---

## Permissions

| OAuth Scope | Reason |
|---|---|
| `gmail.addons.execute` | Required to run as a Gmail Add-on |
| `gmail.readonly` | Read email subject, sender, body, headers, and attachments for analysis |

---

## Project structure

```
appsscript.json      Apps Script manifest — scopes, triggers, add-on config
.clasp.json          CLASP config — scriptId and rootDir
src/
  Main.gs            Trigger handlers: onGmailMessage, onHomepage, onSettings, analyzeEmail
  Analyzer.gs        Local rule-based analysis engine — all 8 detection modules
  Cards.gs           All CardService card/widget builders
  Settings.gs        Module toggle storage via PropertiesService.getUserProperties()
icons/               Add-on icons (16×16, 48×48, 128×128)
```

---

## Limitations

- **Header availability** — Gmail does not expose all raw SMTP headers via the Apps Script API. The `Authentication-Results` header is typically available on Gmail-received messages but may be absent on some messages.
- **Regex-based content analysis** — the urgency, credential harvesting, and HTML manipulation modules use pattern matching that can produce false positives on legitimate emails. Adjust sensitivity by disabling specific modules via ⚙ Settings.
- **HTML-embedded text images** — text rendered as an image (e.g. a screenshot of a phishing form) cannot be read by the HTML manipulation or content modules.
- **Apps Script execution limit** — 6 minutes per call; local analysis of a typical email completes in well under one second.

---

## License

MIT
