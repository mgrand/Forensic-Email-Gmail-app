# Terms of Service — Forensic Email

**Effective date:** June 23, 2026

By installing or using the Forensic Email Chrome extension ("the Extension"),
you agree to these Terms of Service ("Terms"). If you do not agree, do not install
or use the Extension.

---

## 1. Description of the Service

Forensic Email is a Chrome extension that analyzes Gmail messages for security
threats using a built-in, rule-based detection engine. All analysis runs locally
in your browser, inside the extension's service worker. No email content,
metadata, or analysis results are transmitted to any server, service, or third
party operated by the developer.

---

## 2. Google Account and Permissions

Using the Extension requires a Google account with Gmail. The first time you sign
in, Google will ask you to grant the Extension the OAuth scope it requests. The
Extension requests a single scope, `https://www.googleapis.com/auth/gmail.readonly`,
which allows it to:

- Read the content of the email you are viewing in Gmail (subject, sender, date,
  body, headers, and links) for the sole purpose of performing local analysis.

Your per-module settings (enabled/disabled toggles) and trust decisions are stored
in Chrome's extension storage, scoped to your Google account and synced by Chrome
across your installs. A local cache of analysis results, keyed by Gmail message ID,
is kept on your device to avoid re-fetching previously analyzed messages.

The Extension does not have permission to send, modify, delete, or compose email.
It does not store, log, or transmit any email content off your device. You may
revoke access at any time via your Google Account's security settings
(myaccount.google.com → Security → Third-party apps with account access).

---

## 3. No Guarantee of Accuracy

The Extension uses heuristic rules to identify signals that may indicate a phishing
or malicious email. It does not guarantee detection of all threats, nor that every
flagged email is malicious. Analysis results are advisory only.

You are solely responsible for any action taken — or not taken — based on the
Extension's output. Do not rely on the Extension as your sole means of evaluating
email security.

---

## 4. No Warranty

THE EXTENSION IS PROVIDED "AS IS" AND "AS AVAILABLE," WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE, OR NON-INFRINGEMENT. THE DEVELOPER DOES NOT
WARRANT THAT THE EXTENSION WILL BE ERROR-FREE, UNINTERRUPTED, OR FREE OF SECURITY
VULNERABILITIES.

---

## 5. Limitation of Liability

TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, THE DEVELOPER SHALL NOT BE
LIABLE FOR ANY INDIRECT, INCIDENTAL, SPECIAL, CONSEQUENTIAL, OR PUNITIVE DAMAGES,
OR FOR ANY LOSS OF DATA, REVENUE, PROFITS, OR GOODWILL, ARISING OUT OF OR
RELATED TO YOUR USE OF OR INABILITY TO USE THE EXTENSION, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGES.

IN NO EVENT SHALL THE DEVELOPER'S TOTAL LIABILITY TO YOU FOR ALL CLAIMS RELATED
TO THE EXTENSION EXCEED THE AMOUNT YOU PAID FOR THE EXTENSION (WHICH, IF THE
EXTENSION WAS PROVIDED FREE OF CHARGE, IS ZERO).

---

## 6. Acceptable Use

You agree not to:

- Use the Extension for any unlawful purpose or in violation of the Chrome Web
  Store policies or the Gmail Terms of Service.
- Attempt to reverse-engineer, decompile, or tamper with the Extension in a way
  that circumvents its intended security analysis function.
- Use the Extension to analyze emails you are not authorized to access.

---

## 7. Third-Party Services

The Extension runs in Google Chrome and uses Google's OAuth 2.0 authorization and
the Gmail API to read the message you are viewing. Your use of Gmail and your
Google account remains subject to Google's Terms of Service
(policies.google.com/terms). The developer is not affiliated with or endorsed by
Google LLC.

---

## 8. Changes to These Terms

The developer may update these Terms from time to time. The effective date at the
top of this document will be updated accordingly. Continued use of the Extension
after changes are posted constitutes acceptance of the revised Terms.

---

## 9. Governing Law

These Terms are governed by the laws of the State of Georgia, USA, without regard
to conflict-of-law principles. Any disputes arising from these Terms or your use
of the Extension shall be resolved in the state courts located in Forsyth County,
Georgia, or the federal courts located in Atlanta, Georgia, and you consent to
personal jurisdiction in those courts.

---

## 10. Contact

For questions about these Terms or to report a security issue, contact us at
info@forensic-email.com.
