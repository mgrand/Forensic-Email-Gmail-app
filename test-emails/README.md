# test-emails

Raw `.eml` email files used as fixtures for the Forensic Email module
test suite.  These files are **never pushed to Apps Script** (excluded via
`.claspignore`).

## How to obtain email files

1. Open Gmail in a browser.
2. Open the email you want to use as a fixture.
3. Click the ⋮ menu (top-right of the message) → **Download message**.
4. Gmail saves a `.eml` file to your downloads folder.
5. Move it into the appropriate sub-directory below.

## Sub-directories

| Directory | Purpose |
|---|---|
| `phishing/` | Emails that should trigger one or more threat indicators — phishing attempts, spoofed senders, malicious links, etc. |
| `legitimate/` | Genuine, benign emails that should produce few or no indicators — used to verify the absence of false positives. |
| `edge-cases/` | Emails that exercise boundary conditions: unusual encodings, empty bodies, deeply nested HTML, mixed signals, etc. |

## Naming convention

Use a short, descriptive name that captures the threat or characteristic
being tested:

```
phishing/paypal-spoof-spf-fail.eml
phishing/credential-harvest-urgent.eml
legitimate/newsletter-mailchimp.eml
legitimate/transactional-order-confirmation.eml
edge-cases/empty-html-body.eml
edge-cases/deeply-nested-display-none.eml
```

## Notes

- Files are read at test time by `tests/lib/email-loader.js`, which uses
  the `mailparser` library to parse the raw MIME structure into the
  `emailData` object and `msgMock` that the analysis modules expect.
- Do not commit real personal emails containing sensitive information.
  Sanitise names, addresses, and content where necessary before
  committing a fixture.
