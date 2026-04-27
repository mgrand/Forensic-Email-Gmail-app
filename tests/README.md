# tests

Node.js / Jest test suite for the Forensic Email analysis modules.
This directory is **never pushed to Apps Script** (excluded via
`.claspignore`).

---

## Prerequisites

- Node.js 18 or later
- npm

## Setup

```bash
cd tests
npm install
```

This installs Jest and `mailparser` (used to parse `.eml` fixture files).

## Running the tests

```bash
# From the tests/ directory:
npm test

# Verbose output (shows each individual test name):
npm run test:verbose

# Watch mode (re-runs on file changes):
npx jest --watch
```

Tests are discovered automatically.  Every `.json` file found anywhere
under `test-specs/` is read and turned into a Jest test suite; no
changes to test code are needed when adding new spec files.

---

## Directory layout

```
tests/
  setup/
    context.js          createAnalyzerContext() — loads src/core/*.gs into a
                        Node.js vm context.  No PropertiesService or GmailApp
                        mock needed; trust state is passed directly to check
                        functions.  Provides a fresh isolated context per run.
    cards-context.js    createCardsContext() — loads src/core/*.gs plus
                        src/gmail-addon/Cards.gs and Settings.gs.
    main-context.js     createMainContext() — loads all src/ files (core/ and
                        gmail-addon/) with full mocks for end-to-end trigger
                        tests.

  mocks/
    gmail-app.js        GmailApp stub (setCurrentMessageAccessToken, getMessageById)
    properties-service.js  PropertiesService stub (getUserProperties)
    logger.js           Logger stub (Logger.log → console.log)

  lib/
    email-loader.js     Parses a .eml file with mailparser and returns the
                        { emailData, msgMock } pair the modules expect.
    spec-loader.js      Recursively discovers all .json files under
                        test-specs/ and returns parsed spec objects.
    matcher.js          Indicator matching logic — exact, substring, and
                        /regex/flags matching for indicator fields.

  specs/
    all-specs.test.js   Single Jest entry point.  Calls spec-loader, then
                        generates one describe/test block per module entry
                        in each discovered spec file.
    cards.test.js       Tests for buildResultCard, buildHomepageCard,
                        buildSettingsCard.
    main.test.js        End-to-end tests for onGmailMessage, onHomepage,
                        onSettings, and _extractLinks.
    disclaimer.test.js  Verifies disclaimer section presence and text variants.
```

---

## Adding a test

1. Download an email from Gmail ("Download message" → `.eml`) and place
   it under `test-emails/` in the appropriate sub-directory.
2. Create a `.json` spec file under `test-specs/` describing which
   modules to run and what output to expect.
3. Run `npm test` — the new spec is picked up automatically.

See `test-specs/README.md` for the full spec format reference.
