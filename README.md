# Forensic Email

Forensic Email is a Chrome extension that analyzes Gmail messages for phishing, impersonation, and social engineering using a built-in rule-based detection engine. It adds inline risk dots on every inbox row and a pop-up risk assessment card alongside any open email — and actively removes tracking pixels and unmasks redirect links as you read.

All analysis runs locally inside the extension's service worker. No email content is sent to any external service, and no API key is required.

---

## Table of Contents

- [Features](#features)
- [Requirements](#requirements)
- [Setup](#setup)
- [Usage](#usage)
- [Detection Modules](#detection-modules)
- [Severity Levels](#severity-levels)
- [Development workflow](#development-workflow)
- [Release process](#release-process)
- [Testing](#testing)
- [How it works](#how-it-works)
- [Permissions](#permissions)
- [Project structure](#project-structure)
- [Limitations](#limitations)
- [License](#license)

---

## Features

- **Risk rating** — every email is scored LOW, MEDIUM, HIGH, or CRITICAL; individual indicators can be marked ALLOWLISTED when the user has reviewed a specific detail and decided it is not a real threat for that value
- **8 independent detection modules** — each targeting a distinct class of threat (see below)
- **Module toggles** — enable or disable individual checks from the extension's options page
- **No API key required** — analysis runs locally in the extension's service worker; no email content is transmitted to any external service
- **Inline risk icons** — color + shape + glyph icon on every inbox row so you can spot suspicious messages before opening them; the shape and glyph carry the rating for users with color vision deficiency
- **Tracking-pixel removal** — 1×1 tracking images removed from the rendered email body before they load
- **Redirect-link rewriting** — tracking redirect `href`s replaced with their real destinations; a ✎ badge marks each rewritten link
- **Result cache** — analyzed results cached locally for 30 days; inbox icons reappear instantly on return visits
- **Copy report** (paid feature) — one-click plain-text export of the full risk assessment — rating, summary, and every indicator with its link, hidden-element, tracking-pixel, and addressee details — to the clipboard for pasting into a ticket or forwarding to a security team; enabled by the "Paid Features" switch on the options page

---

## Requirements

- [Node.js](https://nodejs.org) (for building the extension from source)
- Google Chrome (or another Chromium-based browser that supports Manifest V3 extensions)
- A Google account with Gmail

---

## Setup

### 1. Build the extension

```bash
cd apps/chrome-extension
npm install
npm run build           # outputs dist/
```

### 2. Load it into Chrome

1. Open `chrome://extensions`
2. Enable **Developer mode** in the top-right
3. Click **Load unpacked** and select `apps/chrome-extension/dist/`

### 3. Sign in

1. Open Gmail
2. Click the Forensic Email icon in the Chrome toolbar
3. Click **Sign in** and authorize the `gmail.readonly` scope

A one-time OAuth setup in Google Cloud Console is required to register a Chrome App client ID. See [apps/chrome-extension/README.md](apps/chrome-extension/README.md) for the full walkthrough.

### 4. Configure detection modules (optional)

All 8 detection modules are enabled by default. To adjust:

1. Right-click the Forensic Email icon → **Options**
2. Toggle individual modules on or off

---

## Usage

1. Open Gmail. Each inbox row gets a risk icon once analysis completes (a grey dot pulses while analyzing). The icon encodes the rating in color, shape, and glyph — circle-check, triangle-!, diamond-!, octagon-✕ — so it is readable with any kind of color vision.
2. Open any email — the risk assessment card pops up in the top-right with the risk rating, summary, and all detected threat indicators.
3. Click a risk dot in the inbox list to see the assessment without opening the email.
4. Experienced users can shrink the card by clicking **Hide explanations** in the Threat Indicators title bar. Each indicator then shows only its finding; the full explanation stays one click away behind the ⓘ icon (which also offers **Always show explanations** to switch back). The preference syncs across your Chrome installs and can also be changed on the Options page.

---

## Detection Modules

### Email Authentication
Parses the `Authentication-Results` and `ARC-Authentication-Results` headers to check the results of SPF, DKIM, and DMARC verification. SPF verifies that the sending server is authorized to send mail for the claimed domain. DKIM verifies that the message was not tampered with in transit. DMARC checks whether the email aligns with the domain owner's published policy. Failures or missing results are the strongest indicators that an email has been forged or spoofed. Additionally, when DKIM passes but every passing signing domain (`header.d=` / `header.i=`) is unrelated to the `From` address and DMARC has not independently verified alignment, the email was authenticated by a third-party relay rather than the claimed sender's own infrastructure. The module also counts occurrences of the `From`, `Date`, `Message-ID`, and `Subject` headers — each must appear exactly once in a legitimate email, so any duplicate is a sign of header injection used to forge sender identity or manipulate routing. A `From` header containing two or more distinct email addresses is similarly invalid under RFC 2822 and is flagged as a separate indicator.

| Severity | Threat Indicator |
|---|---|
| Critical | Complete Authentication Failure |
| High | Duplicate Singleton Headers |
| High | Multiple From Addresses |
| High | SPF Failure |
| High | DKIM Failure |
| High | DMARC Failure |
| Medium | No Authentication Headers |
| Medium | SPF Warning |
| Medium | DKIM Missing |
| Medium | DKIM Unaligned Signing Domain |
| Medium | DMARC Not Configured |

### Email Routing
Examines the From header, reply routing, relay headers, and recipient addressing for these patterns:

1. A display name that contains a known brand name while the actual sending domain is a free email provider (e.g. `PayPal Support <random123@gmail.com>`)
2. A local part of the email address that impersonates a brand via the same free-provider trick
3. A sending domain listed as a known disposable / temporary email provider (e.g. `mailinator.com`, `guerrillamail.com`), which signals a throwaway identity commonly used for phishing and low-effort scams
4. A Reply-To domain that differs from the From domain, which redirects your reply to an attacker-controlled address
5. A mismatch between the `To` header (who the email claims it was sent to) and the `Delivered-To` header (who the receiving mail server actually delivered it to), which is a hallmark of mass phishing campaigns that hide the real recipient list
6. A `Bcc` header that contains the delivered-to address, indicating the recipient was intentionally hidden via blind carbon copy — a benign explanation for why the recipient's address does not appear in the `To` or `Cc` fields
7. Forwarding headers (`X-Yahoo-Forwarded`, `X-Google-Original-From`, `Resent-From`, `Resent-Sender`) that reveal the email passed through a free email provider account before reaching the recipient, a technique used to obscure a phishing campaign's origin
8. A display name formatted as an email address (e.g. `"user@example.com" <attacker@evil.com>`), a trick used to make the visible name look like a trusted address
9. An undisclosed-recipients `To` header, which hides the real distribution list
10. A `Sender` header domain that differs from the `From` domain, indicating the message was submitted by a different account than the stated author
11. A `Return-Path` domain that differs from the `From` domain, meaning bounce messages go to a different address than the claimed sender
12. A `From` address or relay path that belongs to a known mass-marketing ESP (e.g. Mailchimp, Constant Contact, SendGrid), which means the actual sending organization is obscured behind a third-party platform
13. A `To` header listing recipients from more than six distinct registered domains, which is characteristic of a mass phishing distribution list rather than targeted correspondence
14. A `From` address that uses a known marketing platform's own sending domain (e.g. `@app.usehatchapp.com`), making the actual sender unidentifiable
15. A machine-generated sender address whose local part contains a long hexadecimal token, indicating the message was sent by an automated platform rather than a person
16. A signature name in the plain-text body that does not match the display name or local part of the `From` address, suggesting the claimed sender identity does not match the message author
17. HTML tags or JavaScript event handlers embedded in a displayed header value (From, To, Reply-To, Cc, or Subject) — mail clients that render header values as HTML could execute arbitrary code or load attacker-controlled content; null bytes and other C0 control characters are stripped before pattern matching so that split attack strings (e.g. `one\x00rror=`) are still detected
18. Null bytes or other C0 control characters in a displayed header value — prohibited by RFC 5322, these characters create parser desynchronization: security tools that stop at the control character see a different value than mail clients that strip it, allowing a payload to be hidden from scanners while still being delivered to a vulnerable client
19. A `Message-ID` domain that does not match the `From` domain (and is not accounted for by a known relay such as the `Sender` header, `Return-Path`, or a recognized marketing ESP), indicating the message was generated by a different system than the sender it claims — a strong signal of a forged or relayed phishing email

| Severity | Threat Indicator |
|---|---|
| Critical | Header Injection Attack |
| High | Display Name Spoofing |
| High | Address Local-Part Spoofing |
| High | Display Name Formatted as Email Address |
| High | Control Characters in Header |
| Medium | Disposable Email Sender |
| Medium | Reply-To Mismatch |
| Medium | Recipient Address Mismatch |
| Medium | Undisclosed Recipients |
| Medium | Mass Multi-Domain Recipient List |
| Medium | Message-ID Domain Mismatch |
| Medium | Signature Name Mismatch |
| Low | BCC Recipient |
| Low | Forwarded via Free Email Provider |
| Low | Sender Header Mismatch |
| Low | Mass Marketing |
| Low | Opaque Marketing Platform Sender |
| Low | Machine-Generated Sender Address |
| Info | Return-Path Mismatch |

### Typosquatting / Lookalike Domains
Compares the sender's domain against ~25 commonly impersonated targets (PayPal, Microsoft, Google, Apple, Amazon, major banks, and others). Uses four techniques: detecting the legitimate domain embedded as a subdomain (e.g. `paypal.com.evil.com`), detecting the brand name used as a prefix or suffix with hyphens (e.g. `paypal-security.com`), detecting Unicode homoglyph characters — such as Cyrillic or Greek lookalikes — substituted for Latin letters in the domain name, and computing Levenshtein edit distance after normalizing common character substitutions (`0→o`, `1→l`, `rn→m`, `vv→w`, etc.) to catch variants like `paypa1.com` or `micosoft.com`.

| Severity | Threat Indicator |
|---|---|
| High | Domain Embedding Trick |
| High | Unicode Homoglyph Domain |
| High | Lookalike Domain |

### Suspicious Links
Analyzes every link extracted from the email HTML for eleven issue types:

1. Links that go directly to an IP address rather than a domain name
2. Links using known URL shortening services that hide the real destination — you cannot tell where the link leads before clicking
3. Internationalized domain names using punycode (`xn--` prefix) that can visually impersonate legitimate sites using look-alike Unicode characters
4. Links containing invisible Unicode characters (zero-width spaces or soft hyphens) in the URL — a technique that makes a domain appear identical to a legitimate one while actually navigating to a different address
5. Links using plain HTTP instead of HTTPS
6. Anchor text that displays one domain while the actual link goes to a different domain
7. Links with an unusually deep subdomain chain (4+ levels) used to bury the real domain
8. Redirect tracking URLs where the link routes through an intermediate tracking service before redirecting to the final destination, obscuring the true URL (social sharing intents are excluded)
9. Links routing through a known email marketing click-tracker — your click is recorded in a database and the redirect path is opaque (the exact final address is not visible in the URL)
10. Mailto links whose local part is formatted as a URL (e.g. `www.paypal.com@attacker.com`), a trick that makes the visible address appear to belong to a trusted domain while actually emailing an attacker-controlled address
11. Links whose hostname contains a percent-encoded character — legitimate domain names are never percent-encoded, so this is a deliberate obfuscation technique

| Severity | Threat Indicator |
|---|---|
| High | Invisible Unicode in URL |
| High | Percent-Encoded Hostname |
| High | Deceptive Mailto Link |
| High | IP Address Links |
| Medium | Homograph / Punycode Domains |
| High | Anchor Text Mismatch |
| High | Embedded Public Suffix |
| Medium | URL Shorteners |
| Low | Excessive Subdomains |
| Low | Redirect Tracking URLs |
| Low | Opaque Redirect Tracking URL |
| Low | Unencrypted HTTP Links |

### Content Analysis
Scans the email subject line and plain-text body for twelve categories of manipulative language and vishing techniques, and scans the email body for word-salad text inserted to poison Bayesian spam filters. Most categories are scored with a Naive Bayes classifier trained on characteristic phrase patterns; structural phone-number checks and threat patterns use regular expressions.

1. Urgency tactics that pressure hasty action (e.g. "act now", "within 24 hours", "account suspended") — scored by Naive Bayes
2. Threats and intimidation with second-person targeting (e.g. "legal action will be taken against you", "arrest warrant") — regex
3. Prize and lottery scam language (e.g. "you have won", "claim your prize") — Naive Bayes
4. Fear-based security alerts (e.g. "unauthorized access detected", "your account has been compromised") — Naive Bayes
5. Weak urgency signals that score below the primary threshold individually but still indicate pressure language — Naive Bayes
6. Fake order or transaction confirmation language designed to prompt a call to a fraudulent support line — Naive Bayes
7. Phone numbers where digits have been replaced with visually similar letters (e.g. `I` for `1`, `O` for `0`) to evade automated detection while remaining readable to humans — regex
8. A real phone number in the email subject line (legitimate transactional services rarely embed support numbers in subjects — this is a vishing injection technique)
9. A real phone number appearing alongside fraud-related language such as "hacked" or "unauthorized" in the body
10. A real phone number found near payment recipient or merchant field labels — a sign that an attacker injected a fake support number into the payee field of a legitimate payment-platform receipt
11. A phone number appearing near customer-support hotline labels (e.g. "call us now", "toll-free number") without a passive-referral framing — a pattern used to route victims to an attacker-controlled call center
12. Obfuscated pharmaceutical drug names with inserted repeated vowels (e.g. "Viiagra", "Ciiialis") used to evade content filters in spam promoting unlicensed medication

| Severity | Threat Indicator |
|---|---|
| High | Threats & Intimidation |
| High | Phone Number in Subject Line |
| High | Vishing Phone Number |
| High | Phone Number in Transaction Details |
| High | Fake Customer Support Hotline |
| High | Obfuscated Phone Number |
| Medium | Urgency Tactics |
| Medium | Prize / Lottery Scam |
| Medium | Fear / Security Alert |
| Medium | Pharmaceutical Spam |
| Low | Weak Urgency Signals |
| Low | Fake Order Bait |

### Credential Harvesting
Identifies language in the email body that requests sensitive personal or financial information. Checks for requests targeting passwords, Social Security numbers, credit and debit card numbers, one-time codes or OTPs, PINs, and bank account or routing numbers. This module catches both direct requests and softer phrasing (e.g. "please verify your password", "provide your billing information").

| Severity | Threat Indicator |
|---|---|
| High | Password Request |
| High | SSN Request |
| High | Credit / Debit Card Request |
| High | Bank Account Request |
| Medium | OTP / Verification Code Request |
| Medium | PIN Request |

### Dangerous Attachments
Inspects every attachment's file name and extension. Double-extension tricks — where a file is named something like `invoice.pdf.exe` to disguise an executable as a document — are flagged at critical severity, as this pattern has no legitimate use and conclusively indicates an attempt to deliver malware. High-risk executable and script types (`.exe`, `.bat`, `.cmd`, `.vbs`, `.js`, `.lnk`, `.ps1`, `.jar`, `.msi`, `.scr`, and others), along with disk-image and app-package formats used to smuggle executables past mail filters (`.iso`, `.img`, `.vhd`, `.msix`, `.dmg`, `.apk`), are flagged at high severity. Macro-enabled Office documents (`.xlsm`, `.docm`, `.pptm`) are flagged at medium severity. Password-protected archives (`.zip`, `.rar`, `.7z`) are flagged at low severity because their contents cannot be inspected.

| Severity | Threat Indicator |
|---|---|
| Critical | Double Extension Trick |
| High | High-Risk File Type |
| Medium | Macro-Enabled Document |
| Low | Archive File |

### HTML Manipulation
Examines the raw HTML source of the email for five structural deception techniques: hidden text elements styled with white-on-white color, zero font size, `display:none`, or `visibility:hidden` (used to inject content that readers cannot see but that may be read by scanners); 1×1 pixel images used as tracking pixels to silently notify the sender when you open the email; emails composed almost entirely of images with very little readable text, a technique used to bypass text-based content filters; visible body text in which a high proportion of alphabetic characters are Unicode confusables — Cyrillic, Greek, or small-capital lookalikes substituted for Latin letters to evade content-based scanning; and word salad / Bayesian poisoning, where random sentences drawn from unrelated sources are injected into the body to manipulate spam filters by inflating legitimate-word frequency counts, while the actual payload is hidden in a linked image.

| Severity | Threat Indicator |
|---|---|
| High | Unicode Text Obfuscation |
| Medium | Image-Heavy Email |
| Medium | Word Salad / Bayesian Poisoning |
| Low | Hidden Text |
| Low | Possible Hidden Text |
| Low | Tracking Pixels |

---

## Severity Levels

Each indicator is assigned one of six severity levels. The level reflects how strongly the detected pattern signals a real threat, and how commonly it appears in legitimate email.

| Level | Meaning |
|---|---|
| **Critical** | Near-conclusive evidence of a malicious email. The technique has no legitimate use, or every independent authentication mechanism has failed simultaneously. A single critical indicator immediately raises the overall rating to CRITICAL. |
| **High** | Strong evidence of active deception or an attack technique. The pattern rarely appears in legitimate email. A single high indicator raises the overall rating to HIGH. |
| **Medium** | A meaningful signal that warrants attention, but the pattern also occurs in some legitimate email. Confidence increases when multiple medium indicators are present — three or more raise the overall rating to HIGH. |
| **Low** | A weak or context-dependent signal. Common in legitimate email, but worth noting as a contributing factor alongside other findings. Three or more low indicators raise the overall rating to MEDIUM. |
| **Info** | A purely informational observation with no inherent risk signal. Does not influence the overall rating under any circumstances. |
| **Allowlisted** | The user has reviewed this specific finding and decided it is not a real threat. Allowlisted indicators are displayed but excluded from the risk rating entirely. |

---

## Development workflow

```bash
cd apps/chrome-extension
npm run build           # esbuild → dist/
npm run watch           # rebuild on file changes
```

After a build, reload the extension at `chrome://extensions` to pick up the change. With `npm run watch` running, just reload — no manual rebuild needed.

---

## Release process

Each commit automatically increments the `BUILD_NUMBER` constant in `src/core/Config.js` via a pre-commit git hook. The hook must be installed once per clone:

```bash
bash install-hooks.sh
```

To release:

1. Commit any pending changes — `BUILD_NUMBER` is incremented automatically.
2. Run `npm run build` in `apps/chrome-extension/` so `dist/` matches the new build number.
3. `git push` once the build succeeds.

Use `/release` in Claude Code to be guided through these steps interactively.

For Chrome Web Store distribution, run `npm run package` to produce `forensic-email.zip` from `dist/`.

---

## Testing

The test suite runs source files inside a Node.js vm sandbox using Jest. There are two categories of tests:

- **Spec-driven module tests** (`all-specs.test.js` + per-spec generated files under `specs/generated/`) run the detection modules against real `.eml` files. Each test is driven by a JSON spec file that declares which email to load and what each module is expected to find. The spec files are auto-discovered — adding a new test requires only a new `.eml` file and a new `.json` spec.
- **Chrome extension unit tests** (`tests/specs/extension/`) cover the popup logic, popup-message handler, state detector, cache-clear flow, and the cross-check between the analyzer and the link rewriter.

### Setup

```bash
cd tests
npm install
```

### Running tests

```bash
cd tests
npm test                   # run all specs
npm test -- --verbose      # show individual test names
npm test -- --watch        # re-run on file changes
```

### Adding a test

1. Download the email from Gmail (⋮ → **Download message**) and save it under `test-emails/` (e.g. `test-emails/phishing/example.eml`)
2. Create a spec file under `test-specs/` (e.g. `test-specs/phishing/example.json`)
3. Run `npm test` — no changes to the test runner are needed

### Spec format

```json
{
  "email": "phishing/example.eml",
  "_description": "Optional label shown in Jest output",
  "modules": {
    "auth": {
      "indicators": [
        { "severity": "high", "description": "spf=fail" }
      ]
    },
    "routing": { "noIndicators": true },
    "links":    {}
  }
}
```

**Module keys:** `auth`, `routing`, `typosquatting`, `links`, `urgency`, `credentials`, `attachments`, `html`

**Assertion options per module entry:**

| Option | Meaning |
|---|---|
| `"noIndicators": true` | Assert the module returns zero indicators |
| `"indicators": [...]` | Assert at least one actual indicator matches each entry in the array |
| `{}` (empty object) | Assert only that the function runs without error and returns an array |

String values in an indicator entry may be a plain string (exact match for `category` and `severity`; substring match for `description`) or a `/pattern/flags` regex string (e.g. `"/spf.*(fail|softfail)/i"`).

---

## How it works

The extension runs entirely on your machine — there is no server. When you open Gmail, the content script watches the URL hash and DOM for state changes (inbox list vs. open email). When an email opens, the service worker fetches it via the Gmail REST API (`gmail.readonly` scope), runs the enabled detection modules locally, and renders the result in a Shadow-DOM risk assessment card pinned to the top-right of the page. No email content is transmitted to any external service.

```
User opens an email
  → state-detector.js detects #label/.../THREAD_ID
  → service worker fetches raw RFC 822 via gmail.users.messages.get
  → mime-parser.js (postal-mime) decodes headers + parts
  → loadTrustState() reads trust allowlists from chrome.storage.sync
  → analyzeEmailLocally() runs all enabled detection modules
      → checkAuthentication()       — SPF / DKIM / DMARC headers
      → checkEmailRouting()         — display name, Reply-To, recipient mismatch, and relay tricks
      → checkTyposquatting()        — lookalike sender domain
      → checkLinks()                — IP links, shorteners, anchor mismatch
      → checkUrgencyLanguage()      — pressure tactics, threats, and word-salad detection
      → checkCredentialHarvesting() — requests for sensitive data
      → checkAttachments()          — dangerous file types
      → checkHtmlManipulation()     — hidden text and tracking pixels
  → _aggregateRisk() → riskRating (LOW / MEDIUM / HIGH / CRITICAL)
                       (ALLOWLISTED indicators are excluded from risk roll-up)
  → result cached in chrome.storage.local (30-day TTL, LRU-1000)
  → sidebar/sidebar.js renders the risk assessment card
```

### Risk roll-up

After all enabled modules run, `_aggregateRisk()` counts indicators by severity and applies these rules in order (first match wins):

| Result | Condition |
|---|---|
| **CRITICAL** | ≥1 `critical` indicator, OR ≥3 `high` indicators |
| **HIGH** | ≥1 `high` indicator, OR ≥3 `medium` indicators |
| **MEDIUM** | ≥1 `medium` indicator, OR ≥3 `low` indicators |
| **LOW** | everything else |

`allowlisted` indicators are excluded entirely from the count. An allowlisted indicator means the user reviewed that specific finding and decided it is not a real threat for this email, so it does not influence the rating.

Module settings (on/off toggles) and trust state are stored in `chrome.storage.sync` — scoped to your Google account and synced across the Chrome installs where you are signed in.

---

## Permissions

| Permission | Reason |
|---|---|
| `identity` | `chrome.identity` OAuth flow — requests a `gmail.readonly` token on first use |
| `storage` | `chrome.storage.sync` for module settings and trust state; `chrome.storage.local` for the 30-day analysis cache |
| Host permission: `https://mail.google.com/*` | Content scripts run on Gmail pages |
| Host permission: `https://gmail.googleapis.com/*` | Service worker fetches raw messages via the Gmail REST API |

---

## Project structure

```
src/
  core/              Pure analysis engine — plain JavaScript, no DOM or chrome.* references
    Config.js          Shared constants, domain lists, pattern groups, CONFIG thresholds,
                       DETECTION_MODULES registry, and TRUST_KEYS prefixes
    BayesWeights.js    Naive Bayes weight tables for urgency and credential scoring
    Analyzer.js        Orchestrator (analyzeEmailLocally), risk aggregation, shared helpers
    CheckAuth.js       Module 1 — Email Authentication (SPF / DKIM / DMARC)
    CheckRouting.js    Module 2 — Email Routing
    CheckTyposquatting.js  Module 3 — Typosquatting / Lookalike Domains
    CheckLinks.js      Module 4 — Suspicious Links; exports _extractRedirectTarget()
    CheckUrgency.js    Module 5 — Content Analysis (urgency tactics, threats, prize scams, word-salad detection)
    CheckCredentials.js  Module 6 — Credential Harvesting
    CheckAttachments.js  Module 7 — Dangerous Attachments
    CheckHtml.js       Module 8 — HTML Manipulation; exports _isTrackingPixelAttrs()
apps/
  cli/               Command-line analysis tool (Node.js, standalone)
    forensic-email-cli.js  Analyzes a .eml file and prints a formatted threat report
    package.json
  chrome-extension/  Chrome Extension (Manifest V3) — Gmail analysis in the browser
    manifest.json      MV3 manifest — permissions, oauth2 block, content scripts
    background/
      service-worker.js  Entry point and message router
      auth.js            chrome.identity OAuth wrapper with 401-retry logic
      gmail-api.js       Gmail REST API — messages.get (raw) + threads.get
      mime-parser.js     postal-mime wrapper — decodes raw base64url messages
      analyze.js         emailData construction + analyzeEmailLocally call
      cache.js           chrome.storage.local result cache (30-day TTL, LRU-1000)
    content/
      main.js            Bootstraps state detection, risk assessment pop-up card, icons, modifiers,
                         and storage-change listener for live settings propagation
      state-detector.js  URL hash + MutationObserver state machine
      sidebar/           Shadow DOM risk assessment pop-up card — setLoading / setResult / setError /
                         setModifications / hide API; compact mode hides per-indicator
                         explanations behind ⓘ popovers (indicator-explanations.cjs)
      inline/            Inbox-list risk icons — batch cache lookup, queued analysis
      modifier/
        pixel-remover.js   Removes 1×1 tracking images from rendered email bodies;
                           calls _isTrackingPixelAttrs() from core-bundle.js
        link-rewriter.js   Rewrites redirect-tracker hrefs to real destinations;
                           calls _extractRedirectTarget() from core-bundle.js
    popup/             Toolbar popup — sign-in status, context-aware action button
    options/           Options page — module toggles, DOM mod toggle, compact
                       risk-card toggle, trust list management, sign-out
    shared/
      settings.js        chrome.storage.sync wrapper for module toggles, the DOM
                         modification flag, and the compact risk-card preference
      trust-state.js     chrome.storage.sync wrapper for trust state; uses TRUST_KEYS
                         from core-bundle.js
    build/
      build.mjs          esbuild script — concatenates src/core/*.js into
                         core-bundle.js; bundles and copies to dist/
      package.mjs        Cross-platform zip packager → forensic-email.zip
      test.mjs           Delegates npm test to the project-level Jest suite
    store/
      description.txt    Chrome Web Store listing description
    dist/              Build output (gitignored) — load as unpacked extension
icons/               Brand icons (16×16, 48×48, 128×128) used by the extension
test-emails/         .eml fixture files used by the test suite
  phishing/          Known phishing and malicious email samples
  legitimate/        Known-good emails for false-positive regression tests
  edge-cases/        Edge-case and boundary condition samples
test-specs/          JSON spec files — one per test scenario (auto-discovered by Jest)
tests/               Jest test runner and supporting libraries
  specs/
    all-specs.test.js  Single Jest entry point — auto-discovers all test-specs/**/*.json
    extension/         Chrome extension unit tests (popup, state detector, cache, etc.)
    ...                Other hand-written unit tests (analyzer helpers, matchers)
  lib/               email-loader.js, spec-loader.js, matcher.js
  setup/             context.js — loads core/ files for module tests
                     generate-tests.js — pre-generates one .test.js per spec
  mocks/             logger.js
```

---

## Limitations

- **Header availability** — Gmail does not expose all raw SMTP headers via the REST API. The `Authentication-Results` header is typically available on Gmail-received messages but may be absent on some messages.
- **Pattern-based content analysis** — the urgency, credential harvesting, and HTML manipulation modules use Naive Bayes scoring and regular-expression pattern matching that can produce false positives on legitimate emails. Adjust sensitivity by disabling specific modules in the options page.
- **HTML-embedded text images** — text rendered as an image (e.g. a screenshot of a phishing form) cannot be read by the HTML manipulation or content modules.
- **Web-only** — the extension only runs on `mail.google.com` in Chromium-based desktop browsers. The mobile Gmail apps are not covered.

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
