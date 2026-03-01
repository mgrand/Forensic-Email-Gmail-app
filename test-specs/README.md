# test-specs

JSON files that define what the Forensic Email analysis modules are
expected to produce when run against a specific email.  These files are
**never pushed to Apps Script** (excluded via `.claspignore`).

The Jest file `tests/specs/all-specs.test.js` recursively discovers
every `.json` file in this directory and turns each one into a Jest
`describe` / `test` block automatically — no changes to test code are
needed when adding a new spec.

---

## Spec file format

```jsonc
{
  // Optional human-readable note shown in the Jest test name.
  "_description": "PayPal spoof — SPF failure, credential harvesting",

  // Path to the .eml fixture, relative to test-emails/.
  "email": "phishing/paypal-spoof-spf-fail.eml",

  // One entry per module to test.  Only the modules listed here are run;
  // omitting a module key means "do not test that module for this email".
  "modules": {

    "auth": {
      // noIndicators: true  — assert the module returns NO indicators.
      // noIndicators: false — indicators are expected (default).
      "noIndicators": false,

      // Each entry must be matched by at least one indicator in the actual
      // output.  Only the fields listed here are checked; all others are
      // ignored (partial / subset match).
      "indicators": [
        {
          "category": "SPF",
          "severity": "high",
          "description": "/spf.*fail/i"
        }
      ]
    },

    "spoofing": {
      "noIndicators": false,
      "indicators": [
        {
          "category": "Display Name Spoofing",
          "severity": "medium"
        }
      ]
    },

    "credentials": {
      "indicators": [
        {
          "category": "/password|credential/i",
          "severity": "high"
        }
      ]
    },

    "links": {
      "noIndicators": true
    }

  }
}
```

---

## Module keys

| Key | Module tested |
|---|---|
| `"auth"` | Email Authentication (SPF, DKIM, DMARC) |
| `"spoofing"` | Sender Spoofing |
| `"typosquatting"` | Typosquatting |
| `"links"` | Suspicious Links |
| `"urgency"` | Urgency Language |
| `"credentials"` | Credential Harvesting |
| `"attachments"` | Dangerous Attachments |
| `"html"` | HTML Manipulation |

---

## Field matching rules

Every string value inside an `indicators` entry supports two forms:

| Form | Behaviour |
|---|---|
| `"plain string"` | `category` and `severity`: **exact** match.  `description`: **substring** match (case-sensitive). |
| `"/pattern/flags"` | **Regex** match — applies to any field, including `category`, `severity`, and `description`. |

An `indicators` entry matches an actual indicator when **every field
present in the entry** passes its matcher against the corresponding field
of that indicator.  Unspecified fields are not checked.

### Examples

```jsonc
"category": "SPF"               // exact — only "SPF"
"category": "/spf/i"            // regex — "SPF", "spf", "Spf" …
"severity": "high"              // exact
"description": "fail"           // substring — passes if description contains "fail"
"description": "/fail|reject/i" // regex — passes if description contains "fail" or "reject"
```

---

## Naming convention

Name spec files to match the email fixture they reference:

```
phishing/paypal-spoof-spf-fail.json   → tests test-emails/phishing/paypal-spoof-spf-fail.eml
legitimate/newsletter-mailchimp.json  → tests test-emails/legitimate/newsletter-mailchimp.eml
```

Using the same subdirectory layout as `test-emails/` keeps fixtures and
specs easy to locate alongside each other.
