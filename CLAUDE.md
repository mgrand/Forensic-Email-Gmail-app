# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Style

Always use American English (USA) spelling in all code, comments, documentation, and user-facing text (e.g. "color" not "colour", "analyze" not "analyse").

## Project Overview

**Forensic Email** is a Google Workspace Add-on that integrates with Gmail to analyze emails for security threats using a built-in rule-based detection engine. Analysis runs entirely inside Apps Script — no external API calls, no API key required. It appears as a native card in Gmail's right-hand sidebar panel. Code is written in Apps Script (`.gs` files) and managed locally with CLASP.

**Website:** https://forensic-email.markgrand.com/home — the public-facing Google Sites website for the add-on. Use this as context for user-facing copy, feature descriptions, and marketing language.

## Dev commands

```bash
clasp push          # upload local src/*.gs + appsscript.json to Apps Script
clasp pull          # download remote changes back to local files
clasp logs          # stream Stackdriver execution logs
clasp open-script   # open the Apps Script project in the browser editor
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
# Install the pre-commit hook (increments BUILD_NUMBER on every commit)
bash install-hooks.sh
```

## Chrome extension signing key

The Chrome extension's signing key (the `.pem` that derives the extension ID) is **not** stored in this repo. It lives at `g:\My Drive\Forensic Email\extension-key.pem`. Losing or replacing this key would change the extension ID and break update delivery to existing installs — never commit it, and never regenerate it without a deliberate decision to publish under a new ID.

## README table of contents

`README.md` contains a table of contents with anchor links to each section. When adding, removing, or renaming a section heading in the README, update the table of contents to match.

## Icons

Icons are custom-designed PNGs (16×16, 48×48, 128×128) located in `icons/`. The `logoUrl` in `appsscript.json` points to the 128×128 icon served from this GitHub repo's `main` branch. Do not overwrite the custom icons.

## Architecture

```
appsscript.json      Manifest — OAuth scopes, contextual trigger, universal action, homepage trigger
.clasp.json          CLASP config — scriptId placeholder + rootDir → ./src
src/
  core/              Pure analysis engine — zero Apps Script API references
    Config.gs          Shared constants, domain/pattern lists, and CONFIG thresholds object
    BayesWeights.gs    Naive Bayes weight tables for urgency and credential scoring
    Analyzer.gs        Orchestrator (analyzeEmailLocally), risk aggregation, shared utility helpers
    CheckAuth.gs       Module 1 — Email Authentication (SPF / DKIM / DMARC)
    CheckRouting.gs    Module 2 — Email Routing
    CheckTyposquatting.gs  Module 3 — Typosquatting / Lookalike Domains
    CheckLinks.gs      Module 4 — Suspicious Links
    CheckUrgency.gs    Module 5 — Urgency & Threat Language
    CheckCredentials.gs  Module 6 — Credential Harvesting
    CheckAttachments.gs  Module 7 — Dangerous Attachments
    CheckHtml.gs       Module 8 — HTML Manipulation + HTML tokenizer helpers
  gmail-addon/       Apps Script-specific triggers and UI — references CardService, GmailApp, PropertiesService
    Main.gs            Trigger entry points (see below)
    Cards.gs           All CardService card/widget builders
    Settings.gs        getModuleSettings() / saveModuleSettings() via PropertiesService
    TrustActions.gs    Trust-toggle action handlers
    TrustState.gs      loadTrustState() / persistDetailData() — bridges UserProperties and the core
apps/
  cli/               Command-line analyzer (Node.js, no Apps Script dependency)
    forensic-email-cli.js
icons/               128×128 icon referenced in appsscript.json logoUrl
test-emails/         .eml fixture files (excluded from clasp push by .claspignore)
test-specs/          JSON spec files — one per test scenario, auto-discovered by Jest
tests/               Jest test runner and supporting libraries
```

Apps Script loads all `.gs` files in `src/` into a single global namespace — no import/export needed. The split is purely for navigability; load order does not matter at runtime. `src/core/` files contain **zero** Apps Script API references — they are pure JavaScript that runs identically in Node.js and Apps Script. For tests, `context.js` loads files in dependency order: `core/Config.gs` → `core/Analyzer.gs` → `core/Check*.gs`.

### Trigger functions (Main.gs)

| Function | Trigger | Purpose |
|---|---|---|
| `onGmailMessage(e)` | Contextual trigger | Fires when user opens an email; runs all enabled detection modules immediately and returns the result card |
| `onHomepage(e)` | Gmail homepage trigger | Fires when the add-on panel is opened outside an email context |
| `onSettings(e)` | Universal action | Always accessible from ⋮ menu; pushes the settings card |

`homepageTrigger` is registered under `addOns.gmail` (inside the `gmail` block). This gives the homepage and contextual result card independent navigation stacks, so Gmail re-invokes `onHomepage` each time the user returns to the no-email-selected state — ensuring the Statistics section always reflects the latest scan data. The trade-off is that Gmail injects Cancel/View stack-switching buttons on the homepage card that cannot be removed or styled through the Card API.

### Data flow

```
User opens email → onGmailMessage(e)
  → GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken)
  → GmailApp.getMessageById(e.gmail.messageId)
  → reads subject, from, date, plainBody, htmlBody, links, headers
  → getModuleSettings()      [reads mod_* keys from UserProperties]
  → loadTrustState()         [reads trust-related UserProperties → structured trustState object]
  → analyzeEmailLocally(emailData, msg, mods, trustState)
      → checkAuthentication()       — SPF / DKIM / DMARC headers
      → checkEmailRouting()         — display name, Reply-To, and recipient address checks
      → checkTyposquatting()        — lookalike sender domain
      → checkLinks()                — IP links, shorteners, anchor mismatch
      → checkUrgencyLanguage()      — pressure tactics and threats
      → checkCredentialHarvesting() — requests for sensitive data
      → checkAttachments()          — dangerous file types
      → checkHtmlManipulation()     — hidden text and tracking pixels
  → aggregateRisk(indicators) → riskRating
  → persistDetailData(result.detailData)  [writes fe_* keys to UserProperties for detail cards]
  → buildResultCard(result) → Gmail sidebar updated

User clicks ⚙ Settings → onSettings(e)
  → buildSettingsCard()  [8 module-toggle switches + Save → saveModuleSettings()]
```

### Result schema (from analyzeEmailLocally)

```json
{
  "riskRating": "LOW | MEDIUM | HIGH | CRITICAL",
  "summary": "auto-generated sentence from indicator count and severity",
  "indicators": [
    {
      "module":      "Authentication",
      "severity":    "allowlisted | low | medium | high | critical",
      "category":    "Human-readable label",
      "description": "Specific finding details"
    }
  ],
  "detailData": {
    "linkIndicators":           {},
    "hiddenSnippetsSuspicious": [],
    "hiddenSnippetsAmbiguous":  [],
    "pixelImgs":                []
  }
}
```

Risk roll-up logic in `aggregateRisk()`:
- Any `critical`, or 3+ `high` → CRITICAL
- Any `high`, or 3+ `medium` → HIGH
- Any `medium`, or 3+ `low` → MEDIUM
- Otherwise → LOW
- `allowlisted` indicators are excluded from risk roll-up entirely — the user has reviewed a specific detail (e.g. a domain name) and decided that, for that particular value, the indicated risk is not actually a problem

### Module toggle system

`PropertiesService.getUserProperties()` stores one key per module as `"true"` or `"false"`. Default is enabled when no value has been stored. Keys: `mod_auth`, `mod_routing`, `mod_typosquatting`, `mod_links`, `mod_urgency`, `mod_credentials`, `mod_attachments`, `mod_html`.

Trust state (allowlisted domains, senders, etc.) is also stored in `UserProperties` under the `TRUST_KEYS.*` prefixes defined in `Config.gs`. `gmail-addon/TrustState.gs` reads all trust keys at analysis time (via `loadTrustState()`) and converts them to the structured `trustState` object that the `src/core/` Check modules accept as a parameter. The `src/core/` files contain **no** `PropertiesService` references — trust decisions flow in as plain JavaScript objects.

### CONFIG thresholds (Config.gs)

All tunable magic numbers are centralised in the `CONFIG` object in `Config.gs`. Each constant has a full-sentence comment explaining its purpose. Key values:

| Constant | Value | Used by |
|---|---|---|
| `BODY_MAX_LENGTH` | 10000 | Main.gs — plain-text body truncation |
| `ANCHOR_TEXT_MAX_LENGTH` | 100 | Main.gs — anchor text truncation |
| `NEGATION_WINDOW` | 80 | CheckCredentials.gs — lookback chars for negation guard |
| `MIN_TYPO_BASE_LENGTH` | 4 | CheckTyposquatting.gs — min domain base length for Levenshtein |
| `MAX_LEVENSHTEIN_DISTANCE` | 2 | CheckTyposquatting.gs — max edit distance |
| `EXCESSIVE_SUBDOMAIN_THRESHOLD` | 4 | CheckLinks.gs — prefix labels count to flag |
| `HIDDEN_TEXT_WORD_THRESHOLD` | 10 | CheckHtml.gs — word count threshold separating Hidden Text (LOW) from Possible Hidden Text (LOW) |
| `IMAGE_ONLY_MIN_IMAGES` / `IMAGE_ONLY_MAX_WORDS` | 2 / 30 | CheckHtml.gs — image-only heuristic |
| `WORD_SALAD_MIN_WORDS` | 150 | CheckHtml.gs — minimum content-word count per paragraph for the word-salad three-signal vote to run |
| `WORD_SALAD_HAPAX_RATIO_MIN` / `WORD_SALAD_TOP10_SHARE_MAX` / `WORD_SALAD_STOP_DENSITY_MAX` | 0.70 / 0.20 / 0.55 | CheckHtml.gs — per-signal thresholds for the salad-likeness vote |
| `WORD_SALAD_MIN_VOTES` | 2 | CheckHtml.gs — number of three signals (hapax, top-10 share, stop-word density) that must vote salad-like |
| `SNIPPET_STYLE_MAX` / `SNIPPET_CLASS_MAX` / `SNIPPET_TEXT_MAX` | 300 / 100 / 250 | CheckHtml.gs — snippet truncation |
| `PHONE_CONTEXT_WINDOW` | 300 | CheckUrgency.gs — chars to scan on each side of a body phone match for fraud/transaction/hotline context |
| `PHONE_SUBJECT_LABEL_WINDOW` | 40 | CheckUrgency.gs — lookback chars before a subject phone match for non-phone labels (e.g. "account", "order") |

### Key implementation notes

- `GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken)` must be called before any `GmailApp.getMessageById()` call — the token is message-scoped.
- `PropertiesService.getUserProperties()` is per-user and persists until explicitly deleted — correct for per-account module preferences.
- CardService has no free-form HTML or CSS. Severity and risk levels are conveyed via label text. `setCollapsible(true)` keeps long indicator lists manageable.
- Apps Script execution limit is 6 minutes; local analysis of a typical email completes in well under one second.
- **Returning to the result card after a confirmation flow:** when a handler pops a pushed card (e.g. a trust-confirmation card) and the result card beneath it must reflect updated data, chain `.popCard().updateCard(buildResultCard(result).build())` in a single `newNavigation()`. A bare `.popCard()` reveals the old card unchanged; `.updateCard()` alone replaces the current card without popping first. The chain is required to both dismiss the top card and refresh the one below it.

#### Naive Bayes detection (`BayesWeights.gs`)

`_nbTokenize()` and `_nbScore()` in `Analyzer.gs` implement a log-likelihood ratio scorer used by `CheckUrgency.gs` and `CheckCredentials.gs`. Apostrophes (`'`, `´`, `'`, `` ` ``) are stripped before tokenizing so contractions normalize consistently. Features are unigrams, bigrams, and trigrams joined by `_`.

**`CheckUrgency.gs`** — four NB categories:
- `BAYES_URGENCY_TACTICS_WEIGHTS` → "Urgency Tactics" (strong — fires independently when score ≥ `URGENCY_NB_STRONG_THRESHOLD`)
- `BAYES_PRIZE_SCAM_WEIGHTS` → "Prize / Lottery Scam" (strong — fires independently)
- `BAYES_WEAK_URGENCY_WEIGHTS` → "Weak Urgency Signals" (weak — fires only when combined weak score ≥ `URGENCY_NB_WEAK_THRESHOLD`)
- `BAYES_FEAR_ALERT_WEIGHTS` → "Fear / Security Alert" (weak — fires only when combined weak score ≥ `URGENCY_NB_WEAK_THRESHOLD`)

All urgency NB scores are halved when `URGENCY_INFORMATIONAL_RE` matches the body (passive/notification framing).

**`CheckCredentials.gs`** — six NB sub-tables inside `BAYES_CREDENTIAL_WEIGHTS`, one per category: `password`, `ssn`, `creditCard`, `otp`, `pin`, `bankAccount`. Each fires independently when its score ≥ `CREDENTIAL_NB_THRESHOLD`. After NB fires, the corresponding `CREDENTIAL_CHECKS` regex entry is tried to extract a matched example phrase for the description.

**Still regex-based (not converted to NB):**
- Threats & Intimidation — requires second-person proximity that bag-of-words cannot capture
- Obfuscated Phone Number — detects structural character-substitution patterns
- All phone-number structural checks (A–D in `checkUrgencyLanguage`) — structural, not wording-based

#### `checkCredentialHarvesting()` — false-positive reduction

Negation suppression is built into the NB weight tables: bigrams such as `will_never` (−3.0) and `never_ask` (−3.0) carry large negative weights that dominate when protective language surrounds a credential term ("We will never ask for your password"), keeping the score below threshold without a separate negation guard pass. Verb-anchored trigrams (`enter_your_password` 4.0, `provide_your_ssn` 4.0, etc.) are the primary detection signal; bare bigrams like `your_password` are intentionally absent to avoid false positives on security notifications that discuss passwords without requesting them.

#### `checkHtmlManipulation()` — false-positive suppression

Several techniques prevent legitimate HTML conventions from triggering hidden-text indicators:

- **`(?<!-)` lookbehind in `HIDDEN_STYLE_RE`** — the pattern for white/transparent color (`color\s*:\s*#fff…`) is prefixed with `(?<!-)` so that `background-color: #fff` does not match (the substring `color: #fff` appears inside `background-color`).
- **`visibility:hidden` preheader** — the preheader guard accepts either `display:none` or `visibility:hidden` as the hiding mechanism, covering LinkedIn-style preheader spans that use `visibility` rather than `display`.
- **`font-size:0` layout cells** — `_innerHtmlExcludingOverrides` tracks a third hiding path (`isFontSizeZero`) alongside `isDisplayNone` and `isVisibilityHidden`. When a parent element has `font-size:0`, only child subtrees that explicitly declare a non-zero `font-size` (`OVERRIDE_FONT_RE`) are considered visible; the rest are stripped, preventing whitespace-collapse layout cells from flagging their visible children.
- **Styled-button skip** — when an element has white text (`color:#fff` or `color:white`) the analyzer checks three signals before flagging it: (1) `cursor:pointer` in the element's style, (2) a non-white `bgcolor` HTML attribute (hex containing at least one digit 0–9), or (3) a non-white `background` or `background-color` CSS value. Any one signal identifies the element as a visible colored button. `consumedUntil` is advanced to the element's closing tag so that nested label spans are also suppressed.
- **Descendant background check** — if a white-text element has no background on itself or its ancestors, `_hasDescendantBackground()` scans child tokens for a non-white `background-color` or `bgcolor`. This catches the common email pattern where `<a style="color:#fff">` wraps a `<span style="background-color:#3AAEE0">` button — the white text is visible against the child's colored background, not hidden.

## Testing

The test suite uses Jest to run source files inside a Node.js `vm` sandbox with mocked Google APIs.

**Spec-driven module tests** (`all-specs.test.js`) run detection modules against real `.eml` files. Each JSON spec file declares which email to load and what each module is expected to produce. The Jest entry point auto-discovers all spec files under `test-specs/` — adding a test requires no changes to the test runner.

**Card-building tests** (`cards.test.js`) verify `buildResultCard`, `buildHomepageCard`, and `buildSettingsCard` render the correct widget structure, including indicator widgets, "View Elements"/"View Links" buttons, toggle switches, and status messages.

**Disclaimer tests** (`disclaimer.test.js`) run `Cards.gs` inside a vm sandbox with a recording `CardService` mock. The mock captures every fluent builder call (`setHeader`, `addWidget`, `setText`, etc.) into inspectable underscore-prefixed properties (`_header`, `_widgets`, `_text`, etc.) so tests can assert on the resulting card structure.

**Main trigger tests** (`main.test.js`) verify `onGmailMessage`, `onHomepage`, `onSettings`, and `_extractLinks` end-to-end, using `main-context.js` which loads all source files into a single vm context with full mocks.

### Directory layout

```
test-emails/         Raw .eml files downloaded from Gmail (⋮ → Download message)
  phishing/          Known phishing and malicious email samples
  legitimate/        Known-good emails for false-positive regression tests
  edge-cases/        Edge-case and boundary condition samples
test-specs/          JSON spec files — one per test scenario
tests/
  specs/
    all-specs.test.js    Single Jest entry point — auto-discovers all test-specs/**/*.json
    cards.test.js        Tests for buildResultCard, buildHomepageCard, buildSettingsCard
    main.test.js         Tests for onGmailMessage, onHomepage, onSettings, _extractLinks
    disclaimer.test.js   Verifies disclaimer section presence and correct text variant
  lib/
    email-loader.js      Parses .eml via mailparser; builds emailData + msgMock
    spec-loader.js       Recursively finds all .json files under test-specs/
    matcher.js           matchIndicators() — compares expected vs actual with regex support
  setup/
    context.js           createAnalyzerContext() — loads core/*.gs; no PropertiesService/GmailApp mock needed
    cards-context.js     createCardsContext() — loads core/Config.gs + core/Analyzer.gs + gmail-addon/{Settings,Cards,TrustActions}.gs
    main-context.js      createMainContext() — loads all src/**/*.gs for end-to-end trigger tests
  mocks/
    card-service.js      Recording CardService mock — fluent builders store data for inspection
    gmail-app.js         GmailApp stub
    properties-service.js  In-memory UserProperties store (fresh per context)
    logger.js            Logger.log → console.log
  package.json
  jest.config.js
```

### Running tests

```bash
cd tests
npm install           # first time only
npm test              # run all specs
npm test -- --verbose # show individual test names
npm test -- --watch   # re-run on file changes
```

### Committing test emails

Whenever a new test is added, check whether all files in `test-emails/` are committed:

1. Run `git status` to find untracked or modified files inside `test-emails/`.
2. Stage any untracked `.eml` files with `git add`.
3. Commit them — bundled with the spec commit or separately — so the repo always contains every `.eml` fixture the test suite needs.

This prevents the repo from reaching a state where a spec references an `.eml` file that a fresh clone cannot find.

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

**Top-level spec fields:**
- `"email"` — path to the .eml fixture relative to `test-emails/`
- `"_description"` — optional label shown in Jest output
- `"modules"` — map of module key → assertion object (see below)
- `"userProperties"` — optional map of `PropertiesService` key → value strings pre-loaded into the mock UserProperties store before each module runs. Use this to simulate trust state (e.g. `"trustedReplyTo.a.com b.com": "true"`) so that allowlisted indicator variants can be tested.

**Assertion options per module entry:**
- `"noIndicators": true` — assert zero indicators returned
- `"indicators": [...]` — assert at least one actual indicator matches each entry
- `"absentCategories": [...]` — assert that no actual indicator has a category in this list; can be combined with `indicators`
- `{}` (empty) — assert only that the function runs without error and returns an array

String values in indicator entries may be plain strings (exact match for `category`/`severity`; substring match for `description`) or `/pattern/flags` regex strings.
