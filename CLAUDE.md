# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Style

Always use American English (USA) spelling in all code, comments, documentation, and user-facing text (e.g. "color" not "colour", "analyze" not "analyse").

## Project Overview

**Forensic Email** is a Chrome extension that integrates with Gmail to analyze emails for security threats using a built-in rule-based detection engine. Analysis runs entirely in the extension's service worker — no external API calls, no API key required. It shows inline risk dots on every inbox row and a pop-up "risk assessment card" alongside any open email. The detection engine is plain JavaScript under `src/core/`; the browser surface lives under `apps/chrome-extension/`.

**Website:** https://forensic-email.markgrand.com/home — the public-facing Google Sites website. Use this as context for user-facing copy, feature descriptions, and marketing language.

## Dev commands

```bash
# Chrome extension build (from apps/chrome-extension/):
npm install        # first time only
npm run build      # esbuild → apps/chrome-extension/dist/
npm run watch      # rebuild on file changes
npm run package    # build + zip for Chrome Web Store

# Tests (from tests/):
npm install        # first time only
npm test           # full Jest suite

# CLI smoke test (from repo root):
node apps/cli/forensic-email-cli.js <path-to-email.eml>
```

After `npm run build`, reload the extension at `chrome://extensions` to pick up changes.

## First-time setup

```bash
# Build the extension once so dist/ exists:
cd apps/chrome-extension && npm install && npm run build

# Install the pre-commit hook (increments BUILD_NUMBER on every commit):
cd ../.. && bash install-hooks.sh

# Load the unpacked extension at chrome://extensions → "Load unpacked"
# → select apps/chrome-extension/dist/
```

## Chrome extension signing key

The Chrome extension's signing key (the `.pem` that derives the extension ID) is **not** stored in this repo. It lives at `g:\My Drive\Forensic Email\extension-key.pem`. Losing or replacing this key would change the extension ID and break update delivery to existing installs — never commit it, and never regenerate it without a deliberate decision to publish under a new ID.

## README table of contents

`README.md` contains a table of contents with anchor links to each section. When adding, removing, or renaming a section heading in the README, update the table of contents to match.

## Icons

Icons are custom-designed PNGs (16×16, 48×48, 128×128) located in `icons/` (also mirrored into `apps/chrome-extension/icons/` at build time). Do not overwrite the custom icons.

## Architecture

```
src/
  core/              Pure analysis engine — plain JavaScript, no DOM or chrome.* references
    Config.js          Shared constants, domain/pattern lists, and CONFIG thresholds object
    BayesWeights.js    Naive Bayes weight tables for urgency and credential scoring
    Analyzer.js        Orchestrator (analyzeEmailLocally), risk aggregation, shared utility helpers
    CheckAuth.js       Module 1 — Email Authentication (SPF / DKIM / DMARC)
    CheckRouting.js    Module 2 — Email Routing
    CheckTyposquatting.js  Module 3 — Typosquatting / Lookalike Domains
    CheckLinks.js      Module 4 — Suspicious Links
    CheckUrgency.js    Module 5 — Content Analysis (urgency tactics, threats, prize scams, word-salad detection)
    CheckCredentials.js  Module 6 — Credential Harvesting
    CheckAttachments.js  Module 7 — Dangerous Attachments
    CheckHtml.js       Module 8 — HTML Manipulation + HTML tokenizer helpers

apps/
  chrome-extension/  Browser surface — service worker, content scripts, popup, options page
    background/        Service worker entry points (Gmail REST fetch, OAuth, cache, analyzer glue)
    content/           Injected into mail.google.com — state detector, inline dots, sidebar, modifiers
    shared/            Cross-context utilities (settings, trust state, paid-feature
                       entitlements — feature code calls isFeatureAvailable(), never
                       reads the interim fe_paid_features switch directly)
    popup/             Toolbar popup (sign-in, refresh, show-risk-assessment)
    options/           Module-toggle + trust state UI
    build/             esbuild scripts → dist/
  cli/               Command-line analyzer (Node.js, no extension dependency)
    forensic-email-cli.js

icons/               16×16 / 48×48 / 128×128 brand icons
test-emails/         .eml fixture files
test-specs/          JSON spec files — one per test scenario, auto-discovered by Jest
tests/               Jest test runner and supporting libraries
data_updates/        Scripts + committed artifacts for refreshing bundled data sources
                     (currently: DISPOSABLE_EMAIL_PROVIDERS_SET).  See each subdir's
                     README.md for its refresh procedure.
```

The `src/core/` files are pure JavaScript that runs identically in Node.js (CLI + tests) and in the extension's service worker (via the bundled `core-bundle.js`). (They carried a historical `.gs` extension from the project's Google Apps Script origin until July 2026.) For tests, `tests/setup/context.js` loads files in dependency order: `core/Config.js` → `core/BayesWeights.js` → `core/Analyzer.js` → `core/Check*.js`.

### Data flow (Chrome extension)

```
User opens email → content/state-detector.js detects #label/.../THREAD_ID
  → content/main.js sends { type: 'ANALYZE_MESSAGE', threadId } to the service worker
  → background/service-worker.js → background/gmail-api.js fetches raw RFC 822 via gmail.users.messages.get
  → background/analyze.js parses MIME (postal-mime), builds emailData, loads settings + trust state
  → analyzeEmailLocally(emailData, msg, mods, trustState) — the same entry point the CLI uses
      → checkAuthentication() / checkEmailRouting() / checkTyposquatting()
      → checkLinks() / checkUrgencyLanguage() / checkCredentialHarvesting()
      → checkAttachments() / checkHtmlManipulation()
  → aggregateRisk(indicators) → riskRating
  → response cached in chrome.storage.local keyed by threadId
  → content/sidebar/sidebar.js renders the risk assessment card

User opens the inbox list → content/inline/inline-icons.js
  → for each row: cache lookup, or queue an ANALYZE_THREAD background job
  → renders a colored risk dot (4-concurrent queue)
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

Risk roll-up logic in `_aggregateRisk()`:
- Any `critical`, or 3+ `high` → CRITICAL
- Any `high`, or 3+ `medium` → HIGH
- Any `medium`, or 3+ `low` → MEDIUM
- Otherwise → LOW
- `allowlisted` indicators are excluded from risk roll-up entirely — the user has reviewed a specific detail (e.g. a domain name) and decided that, for that particular value, the indicated risk is not actually a problem

### Module toggle + trust state

Module enablement and trust state are persisted in `chrome.storage.sync` (per Google account, synced across the user's Chrome installs). `apps/chrome-extension/shared/settings.js` and `shared/trust-state.js` read these keys and convert them to the structured `mods` and `trustState` objects that `analyzeEmailLocally` accepts. `src/core/` files contain **no** `chrome.*` references — trust decisions flow in as plain JavaScript objects.

### CONFIG thresholds (Config.js)

All tunable magic numbers are centralized in the `CONFIG` object in `Config.js`. Each constant has a full-sentence comment explaining its purpose. Key values:

| Constant | Value | Used by |
|---|---|---|
| `ANCHOR_TEXT_MAX_LENGTH` | 100 | Chrome extension link extraction — anchor text truncation |
| `NEGATION_WINDOW` | 80 | CheckUrgency.js — window width passed to `_isInformationalContext` around threat-pattern matches |
| `MIN_TYPO_BASE_LENGTH` | 4 | CheckTyposquatting.js — min domain base length for Levenshtein |
| `MAX_LEVENSHTEIN_DISTANCE` | 2 | CheckTyposquatting.js — max edit distance |
| `EXCESSIVE_SUBDOMAIN_THRESHOLD` | 4 | CheckLinks.js — prefix labels count to flag |
| `HIDDEN_TEXT_WORD_THRESHOLD` | 10 | CheckHtml.js — word count threshold separating Hidden Text (LOW) from Possible Hidden Text (LOW) |
| `IMAGE_ONLY_MIN_IMAGES` / `IMAGE_ONLY_MAX_WORDS` | 2 / 30 | CheckHtml.js — image-only heuristic |
| `WORD_SALAD_MIN_WORDS` | 150 | CheckHtml.js — minimum content-word count per paragraph for the word-salad three-signal vote to run |
| `WORD_SALAD_HAPAX_RATIO_MIN` / `WORD_SALAD_TOP10_SHARE_MAX` / `WORD_SALAD_STOP_DENSITY_MAX` | 0.70 / 0.20 / 0.55 | CheckHtml.js — per-signal thresholds for the salad-likeness vote |
| `WORD_SALAD_MIN_VOTES` | 2 | CheckHtml.js — number of three signals (hapax, top-10 share, stop-word density) that must vote salad-like |
| `SNIPPET_STYLE_MAX` / `SNIPPET_CLASS_MAX` / `SNIPPET_TEXT_MAX` | 300 / 100 / 250 | CheckHtml.js — snippet truncation |
| `PHONE_CONTEXT_WINDOW` | 300 | CheckUrgency.js — chars to scan on each side of a body phone match for fraud/transaction/hotline context |
| `PHONE_SUBJECT_LABEL_WINDOW` | 40 | CheckUrgency.js — lookback chars before a subject phone match for non-phone labels (e.g. "account", "order") |

### Key implementation notes

- The Chrome extension's `gmail.users.messages.get?format=raw` returns the full RFC 822 message — `apps/chrome-extension/background/mime-parser.js` (wrapping `postal-mime`) decodes it into headers + parts before the analyzer runs.
- `chrome.storage.sync` is per-Google-account and synced across the user's Chrome installs; `chrome.storage.local` is per-device and used for the per-threadId result cache.
- Cached results are invalidated on any trust-state change (see the storage listener in `content/main.js`).

#### Naive Bayes detection (`BayesWeights.js`)

`_nbTokenize()` and `_nbScore()` in `Analyzer.js` implement a log-likelihood ratio scorer used by `CheckUrgency.js` and `CheckCredentials.js`. Apostrophes (`'`, `´`, `'`, `` ` ``) are stripped before tokenizing so contractions normalize consistently. Features are unigrams, bigrams, and trigrams joined by `_`.

**`CheckUrgency.js`** — four NB categories:
- `BAYES_URGENCY_TACTICS_WEIGHTS` → "Urgency Tactics" (strong — fires independently when score ≥ `URGENCY_NB_STRONG_THRESHOLD`)
- `BAYES_PRIZE_SCAM_WEIGHTS` → "Prize / Lottery Scam" (strong — fires independently)
- `BAYES_WEAK_URGENCY_WEIGHTS` → "Weak Urgency Signals" (weak — fires only when combined weak score ≥ `URGENCY_NB_WEAK_THRESHOLD`)
- `BAYES_FEAR_ALERT_WEIGHTS` → "Fear / Security Alert" (weak — fires only when combined weak score ≥ `URGENCY_NB_WEAK_THRESHOLD`)

All urgency NB scores are halved when `URGENCY_INFORMATIONAL_RE` matches the body (passive/notification framing).

**`CheckCredentials.js`** — six NB sub-tables inside `BAYES_CREDENTIAL_WEIGHTS`, one per category: `password`, `ssn`, `creditCard`, `otp`, `pin`, `bankAccount`. Each fires independently when its score ≥ `CREDENTIAL_NB_THRESHOLD`. After NB fires, the corresponding `CREDENTIAL_CHECKS` regex entry is tried to extract a matched example phrase for the description.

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

The test suite uses Jest to run source files inside a Node.js `vm` sandbox. `src/core/` files are pure JavaScript with no external dependencies, so no Google API mocks are needed — trust state is passed directly to check functions.

**Spec-driven module tests** (`all-specs.test.js` plus per-spec generated files) run detection modules against real `.eml` files. Each JSON spec file declares which email to load and what each module is expected to produce. The Jest entry point auto-discovers all spec files under `test-specs/` — adding a test requires no changes to the test runner.

**Chrome-extension unit tests** under `tests/specs/extension/` cover popup logic, the popup-message handler, the state detector, the cache-clear flow, and the redirect-link rewriter / analyzer cross-check.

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
    extension/           Chrome-extension unit tests
    ...                  Other hand-written unit tests (analyzer helpers, matchers, etc.)
  lib/
    email-loader.js      Parses .eml via mailparser; builds emailData + msgMock
    spec-loader.js       Recursively finds all .json files under test-specs/
    matcher.js           matchIndicators() — compares expected vs actual with regex support
  setup/
    context.js           createAnalyzerContext() — loads core/*.js into a vm sandbox
    generate-tests.js    Pre-generates one .test.js per spec for Jest parallelism
  mocks/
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
- `"trustState"` — optional pre-built trust state object passed directly to check functions, to test allowlisted-indicator variants.

**Assertion options per module entry:**
- `"noIndicators": true` — assert zero indicators returned
- `"indicators": [...]` — assert at least one actual indicator matches each entry
- `"absentCategories": [...]` — assert that no actual indicator has a category in this list; can be combined with `indicators`
- `{}` (empty) — assert only that the function runs without error and returns an array

String values in indicator entries may be plain strings (exact match for `category`/`severity`; substring match for `description`) or `/pattern/flags` regex strings.
