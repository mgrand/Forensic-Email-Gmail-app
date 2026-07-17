# tests

Node.js / Jest test suite for the Forensic Email analysis modules.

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
    context.js          createAnalyzerContext() — loads src/core/*.js into a
                        Node.js vm context.  Trust state is passed directly
                        to check functions.  Provides a fresh isolated
                        context per run.
    generate-tests.js   Generates one .test.js file per JSON spec under
                        test-specs/ so Jest can distribute them across
                        workers.

  mocks/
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
    extension/          Chrome-extension-specific unit tests (popup, cache,
                        state detector, message handlers).
```

---

## Adding a test

1. Download an email from Gmail ("Download message" → `.eml`) and place
   it under `test-emails/` in the appropriate sub-directory.
2. Create a `.json` spec file under `test-specs/` describing which
   modules to run and what output to expect.
3. Run `npm test` — the new spec is picked up automatically.

See `test-specs/README.md` for the full spec format reference.
