# Forensic Email — Indicators Reference for Icon Design

## App Overview

Forensic Email is a Google Workspace Add-on that appears as a panel in Gmail's right-hand
sidebar. When a user opens an email, the add-on automatically scans it for security threats
using a built-in rule engine and displays a risk rating (LOW / MEDIUM / HIGH / CRITICAL)
alongside a list of threat indicators. Each indicator has a severity badge and a short
description. Icons will appear next to individual indicator entries in this sidebar panel —
small, inline glyphs that give users an at-a-glance visual cue for each threat type.

---

## Design Notes

- **Size:** 48×48 or 64×64 px; must be legible at 24×24 px (displayed inline in a sidebar)
- **Style:** flat or minimal line-art; no gradients or drop shadows; 1–2 px strokes
- **Palette:** monochromatic or two-color; icons will sit next to colored severity badges so
  the icon itself should carry meaning, not just color
- **Goal:** each icon should be instantly recognizable as representing its specific threat
  type — avoid generic "warning triangle" or "shield" shapes that would apply to everything

---

## Indicators by Module

### 1. Authentication

Email authentication headers (SPF, DKIM, DMARC) prove an email originated from the
domain it claims to be from. Failures mean the email may have been forged or tampered with.

| Name | Severity | What it means | Icon concept |
|---|---|---|---|
| No Authentication Headers | medium | The email arrived with no SPF, DKIM, or DMARC results — the mail server didn't check or report who sent it. | A blank or empty stamp outline (no ink impression). |
| SPF Failure | high | The sending server is not authorized by the domain's SPF policy — the domain explicitly says this server should not be sending on its behalf. | A server/tower with a red "no entry" X mark. |
| SPF Warning | medium | SPF result was softfail, neutral, or none — the domain hasn't strictly restricted who can send mail for it. | A server/tower with a question mark. |
| DKIM Failure | high | The email's cryptographic signature is invalid — the message content may have been altered in transit or the sender is not who they claim. | A broken wax seal or a key with a crack through it. |
| DKIM Missing | medium | The domain doesn't digitally sign its outgoing mail, so there's no way to verify the content hasn't been modified. | A key outline with a gap / missing tooth. |
| DKIM Unaligned Signing Domain | medium | The email has a valid DKIM signature, but it was issued by a domain unrelated to the claimed sender — meaning authentication succeeded for a third-party relay, not the actual sending domain. | A key with a valid check-mark, but the key belongs to a silhouette figure wearing a mask (unrelated third party). |
| DMARC Failure | high | The email violates the sender domain's published DMARC policy — the domain says to reject or quarantine mail like this. | A shield with a diagonal strikethrough. |
| DMARC Not Configured | medium | The domain has no DMARC policy, meaning there's no instruction on how to handle unauthenticated mail from it. | A shield outline, empty interior (no checkmark). |
| Complete Authentication Failure | critical | SPF, DKIM, and DMARC all failed simultaneously — the strongest possible signal that this email is forged. | Three overlapping broken icons (key + server + shield), all cracked or Xed. |

---

### 2. Sender Spoofing

Spoofing tricks the recipient into thinking the email is from a trusted person or brand
by manipulating the visible display name, the reply address, the recipient fields, or the
relay path the message traveled through.

| Name | Severity | What it means | Icon concept |
|---|---|---|---|
| Display Name Spoofing | high | The sender's visible name claims to be a known brand (e.g. "PayPal"), but the actual email address is from a free provider like Gmail or Yahoo. | A name tag or badge showing a brand logo but with a generic envelope behind it. |
| Address Local-Part Spoofing | high | The email address itself contains a brand keyword (e.g. `paypal-support@gmail.com`) to look official, but it's sent from a free email service. | An envelope with a disguise / mask over the "from" label. |
| Reply-To Mismatch | medium | The From address and Reply-To address belong to different organizations — replies would go somewhere different than where the email appears to be from. | Two arrows pointing in different directions, or a forked path. |
| Recipient Address Mismatch | medium | The email was delivered to an address that does not appear in either the "To" or "Cc" header. Mass phishing campaigns use this to send one message to thousands of targets while hiding the real recipient list. Legitimate Cc recipients are excluded. | An envelope addressed to one person being opened by another. |
| BCC Recipient | low | The recipient's address appears in the Bcc header rather than the To or Cc fields — the sender intentionally hid the recipient list via blind carbon copy. This is a benign explanation for a To/Delivered-To mismatch. | An envelope with a subtle eye-slash or "hidden" badge, indicating the recipient was intentionally concealed. |
| Forwarded via Free Email Provider | low | Routing headers reveal the email passed through a free email account (Yahoo, Gmail, etc.) before reaching the recipient — a technique used to obscure a phishing campaign's true origin. | An envelope passing through a chain of generic mailboxes before landing, with one mailbox stamped with a free-provider logo. |

---

### 3. Typosquatting / Lookalike Domains

Attackers register domains that look nearly identical to legitimate ones to trick users
into trusting a link or sender that is actually under attacker control.

| Name | Severity | What it means | Icon concept |
|---|---|---|---|
| Domain Embedding Trick | high | A real brand's domain is embedded inside a different domain to make it look legitimate (e.g. `paypal.com.evil.com`). | A domain/URL bar with a snake or vine wrapping through it, hiding a label inside. |
| Lookalike Domain | high | The sender's domain is visually almost identical to a well-known brand's domain — differing by one character swap, insertion, or deletion (e.g. `paypa1.com`). | Two words side-by-side that look identical but have a subtle difference highlighted — like a "spot the difference" motif or a magnifying glass over a misspelled word. |

---

### 4. Suspicious Links

Links in email are a primary phishing vector. These indicators flag URLs that hide
their true destination or use techniques associated with malicious redirects.

| Name | Severity | What it means | Icon concept |
|---|---|---|---|
| IP Address Links | high | A link points directly to a numeric IP address instead of a domain name — legitimate services almost never do this. | A chain link with digits (four dotted-decimal octets) replacing the domain text. |
| URL Shorteners | medium | The link uses a shortening service (bit.ly, tinyurl, etc.) that hides where it actually leads. | A long chain link compressed into a tiny loop, or a squished/contracted arrow. |
| Homograph / Punycode Domains | high | The link domain uses internationalized characters that render as familiar Latin letters but are actually different Unicode code points — a visual impersonation trick. | The letter "a" beside a visually identical but different character, or the text "xn--" in a link bar. |
| Anchor Text Mismatch | high | The visible, clickable text of a link shows one domain, but the actual destination URL goes somewhere else entirely. | A signpost or road sign whose text label points in the opposite direction from where the arrow is aimed. |
| Embedded Public Suffix | high | A public domain suffix (.com, .co.uk, etc.) appears in the middle of a URL path rather than at the end — a technique to make a malicious URL look like a legitimate one. | A URL bar with a suspicious segment highlighted in the middle, or a domain with an unexpected ".com" embedded inside. |
| Excessive Subdomains | low | The domain has an unusually deep chain of subdomains (4+), sometimes used to bury the real domain far to the right. | A long cascading chain of nested boxes, each smaller, labeled with dots. |
| Redirect Tracking URLs | low | The URL contains another full URL embedded inside it as a redirect target — the email is routing you through an intermediary before the real destination. | A chain of arrows looping through a waypoint before reaching a destination. |
| Unencrypted HTTP Links | low | The link uses plain HTTP instead of HTTPS, meaning the connection is not encrypted and the site has no TLS certificate. | A padlock that is open / unlocked, with "http" in the URL bar. |

---

### 5. Urgency & Threat Language

Phishing emails use psychological pressure to bypass critical thinking — either by
demanding immediate action or by threatening consequences.

| Name | Severity | What it means | Icon concept |
|---|---|---|---|
| Urgency Tactics | medium | The email uses language designed to rush the reader into acting without thinking: "act now," "expires today," "action required." | A clock with hands racing toward midnight, or an hourglass almost empty. |
| Threats & Intimidation | high | The email threatens legal action, arrest, prosecution, or account termination to frighten the reader into compliance. | A gavel (judge's mallet) with a lightning bolt, or a stern official badge. |
| Prize / Lottery Scam | medium | The email falsely claims the reader has won a prize, lottery, or been selected as a beneficiary — a classic advance-fee fraud setup. | A gift box with a hidden hook inside, or a star-burst "winner" ribbon with a question mark. |
| Fear / Security Alert | medium | The email claims the reader's account has been hacked, breached, or compromised — to create panic and prompt hasty action. | A broken lock on a door, or a shield with a crack and an exclamation point. |
| Obfuscated Phone Number | medium | A phone number in the email has digits replaced with visually similar letters (e.g. I for 1, O for 0) to evade automated detection — a technique used to embed fake support numbers that route victims to attacker-controlled call centers. | A phone handset with scrambled digit characters on its keypad. |

---

### 6. Credential Harvesting

These indicators flag explicit requests for sensitive personal or financial information —
the core action a phishing email is designed to elicit.

| Name | Severity | What it means | Icon concept |
|---|---|---|---|
| Password Request | high | The email directly asks the reader to enter or provide their password. | A text field with asterisks (●●●●) and a cursor, or a key being handed over. |
| SSN Request | high | The email asks for a Social Security Number or national ID number. | A government ID card with a magnifying glass or extraction arrow. |
| Credit / Debit Card Request | high | The email requests credit or debit card numbers, CVV codes, or card details. | A payment card tilted with an extraction arrow pulling the number off it. |
| OTP / Verification Code Request | medium | The email asks the reader to share a one-time passcode or 2FA authentication code. | A mobile phone showing a six-digit code with an outward arrow (sending it away). |
| PIN Request | medium | The email asks for a PIN or ATM PIN — a numeric personal access code. | A keypad with a four-digit entry and an eye (surveillance) or outward arrow. |
| Bank Account Request | high | The email asks for bank account or routing numbers, or wire transfer details. | A bank building with an extraction arrow, or a vault door being pried open. |

---

### 7. Dangerous Attachments

Malicious files are delivered as email attachments. These indicators flag file types
commonly used to execute malware or deliver macro-based exploits.

| Name | Severity | What it means | Icon concept |
|---|---|---|---|
| Double Extension Trick | high | The attachment has two extensions (e.g. `invoice.pdf.exe`) — the real, dangerous extension is hidden at the end, while the fake extension makes it look safe. | A file icon showing `.pdf` with a hidden `.exe` sliding out from behind it, or a wolf in sheep's clothing shape. |
| High-Risk File Type | high | The attachment is an executable or script (`.exe`, `.bat`, `.ps1`, `.vbs`, etc.) that can directly run code on the recipient's machine. | A file icon with a radioactive or hazard symbol, or a file with a skull. |
| Macro-Enabled Document | medium | The attachment is an Office document with macros enabled (`.docm`, `.xlsm`, etc.) — macros can run arbitrary code when opened. | A Word/Excel document icon with a small cog or gear overlay (automation). |
| Archive File | low | The attachment is a compressed archive (`.zip`, `.rar`, `.7z`) which may conceal malicious files inside. | A compressed/wrapped box with a question mark inside, or a zip-fastener closing over a mystery object. |

---

### 8. HTML Manipulation

Email HTML can be crafted to hide text from the human reader while making it visible to
spam filters, or to include invisible trackers that report when an email is opened.

| Name | Severity | What it means | Icon concept |
|---|---|---|---|
| Hidden Text | low | A block of text is styled to be invisible to the human reader (white on white, zero font size, or display:none) but remains in the HTML — a technique used to stuff keywords for filter evasion. | A text block with a slash through it, or text fading into the background. |
| Possible Hidden Text | low | A small amount of invisibly-styled text was found — may be legitimate (e.g. an email preheader) or may be filter evasion; flagged for awareness. | A text block that is partially transparent or has a question mark overlay. |
| Tracking Pixels | low | The email contains a 1×1 invisible image that pings a remote server when the email is opened, confirming the address is active. | A tiny dot with radiating signal waves, or a surveillance eye shrunk to a single pixel. |
| Image-Heavy Email | medium | The email body is almost entirely images with very little readable text — a technique to hide phishing content from text-based spam filters. | A large image frame filling a document outline, with only a tiny text line visible at the bottom. |
