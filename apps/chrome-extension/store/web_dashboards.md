# Web Dashboards — Submission Text

Reference text for the two Google web dashboards used to publish the Forensic Email Chrome extension. Nothing in this file is loaded by the extension at build or runtime — it exists so the same copy can be pasted into both dashboards consistently and updated in one place.

## Dashboard 1 — Chrome Web Store Developer Dashboard

Sign in at <https://chrome.google.com/webstore/devconsole>. After uploading the packaged zip (produced by `npm run package`), open the listing and fill in the **Privacy practices** tab.

### Permission justifications

The dashboard renders one text field per declared permission and host permission. Paste the matching block into each field.

**`identity`**

> Required to obtain an OAuth access token via chrome.identity so the extension can fetch the user's Gmail messages through the Gmail API. The token is requested on demand, cached by Chrome, and used only to call gmail.googleapis.com.

**`storage`**

> Stores per-user preferences (which detection modules are enabled, whether tracking-pixel removal is on) and a local 30-day cache of analysis results keyed by Gmail message ID, so previously analyzed messages don't need to be re-fetched. No user data is transmitted off device.

**Host permission — `https://mail.google.com/*`**

> Required to inject the risk assessment pop-up card and the risk-dot icons into the Gmail web UI, and to remove tracking pixels and rewrite redirect links in the rendered email body. The extension runs only on this host.

**Host permission — `https://gmail.googleapis.com/*`**

> Required to call the Gmail REST API (messages.get in raw format) to retrieve the message currently being viewed. Without this, the extension cannot access the message content needed for local analysis.

### Remote code

The dashboard asks: *Are you using remote code?*

Answer: **No.**

Justification text:

> All JavaScript is bundled at build time via esbuild and ships inside the package. The extension never loads, evaluates, or executes code fetched from a remote URL at runtime.

### Data usage disclosures

The dashboard presents a checkbox list. Mark each item as follows:

| Category                            | Answer | Notes                                                                                            |
|-------------------------------------|--------|--------------------------------------------------------------------------------------------------|
| Personally identifiable information | No     | The extension never transmits user data.                                                         |
| Health information                  | No     |                                                                                                  |
| Financial and payment information   | No     |                                                                                                  |
| Authentication information          | No     | OAuth tokens are handled by chrome.identity and never read by extension code.                    |
| Personal communications             | Yes    | Email content is processed locally only; never transmitted to the developer or any third party.  |
| Location                            | No     |                                                                                                  |
| Web history                         | No     |                                                                                                  |
| User activity                       | No     |                                                                                                  |
| Website content                     | No     |                                                                                                  |

### Certifications

Affirm all three checkboxes at the bottom of the Privacy practices tab:

- I do not sell or transfer user data to third parties, apart from the approved use cases.
- I do not use or transfer user data for purposes that are unrelated to my item's single purpose.
- I do not use or transfer user data to determine creditworthiness or for lending purposes.

All three are true for this extension.

---

## Dashboard 2 — Google Cloud OAuth Consent Screen

Sign in at <https://console.cloud.google.com> and open the Google Cloud project that owns the OAuth client ID referenced in `manifest.json` (`oauth2.client_id`). Navigate to **APIs & Services → OAuth consent screen**.

`gmail.readonly` is a **restricted scope**. Before the extension can be used by anyone outside the test-user list, Google requires the consent screen to be verified. Verification includes a written justification, a demo video, and possibly a third-party security assessment.

### Scope justification

Paste this into the *Why does your app need to access sensitive scopes?* field on the consent screen:

> Forensic Email is a Chrome extension that analyzes Gmail messages for phishing, impersonation, and social engineering threats. The gmail.readonly scope is used to fetch the raw RFC 822 content of the message the user is currently viewing in Gmail, so the extension can parse headers (SPF/DKIM/DMARC, Reply-To, Received chain), body text, HTML structure, links, and attachment metadata to run eight on-device detection modules. All analysis runs locally in the user's browser; message content is never transmitted to any server operated by us or by any third party. The extension does not use the gmail.send, gmail.modify, or gmail.compose scopes — it only reads.

### Other consent-screen fields

| Field                          | Value                                                                                         |
|--------------------------------|-----------------------------------------------------------------------------------------------|
| App name                       | Forensic Email                                                                                |
| User support email             | (real, monitored address)                                                                     |
| App logo                       | 128×128 icon from `icons/icon128.png`                                                         |
| Application home page          | <https://forensic-email.markgrand.com/home>                                                   |
| Application privacy policy URL | Public URL for the privacy policy (see *Privacy policy hosting* below)                        |
| Application terms of service   | Optional — leave blank unless one exists                                                      |
| Authorized domains             | `markgrand.com` (and any other domain referenced by the home page or privacy policy URL)      |
| Developer contact email        | (real, monitored address)                                                                     |

### Demo video

Restricted-scope verification requires an **unlisted YouTube video** demonstrating:

1. The OAuth consent screen as the user sees it (showing the requested scopes).
2. The user granting access.
3. The extension using the granted access — i.e. opening an email and showing the risk assessment pop-up card populated with analysis results.
4. A clear narration or on-screen text explaining how `gmail.readonly` is used and that no message content leaves the device.

Link the video in the verification submission form.

### Privacy policy hosting

The privacy policy at `privacy-policy.md` in this repo must be hosted at a public URL before verification. Easiest path: add a `/privacy` page on the existing Google Site at <https://forensic-email.markgrand.com>. The resulting URL goes in:

- The Chrome Web Store listing's *Privacy policy* field.
- The Cloud Console consent screen's *Application privacy policy URL* field.

Before publishing, update `privacy-policy.md` so it covers the Chrome extension (not only the Workspace Add-on) and replace the `[Contact email or address]` placeholder with a real address.

### Possible security assessment

Google may require a CASA (Cloud Application Security Assessment) third-party security review for apps that handle restricted-scope data and are distributed publicly. They sometimes waive this for extensions that demonstrably keep all data on-device — the demo video and scope justification above are written to support that argument. Expect the question during the verification back-and-forth.
