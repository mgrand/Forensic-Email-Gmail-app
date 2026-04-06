# Forensic Email — Website Indicator Descriptions

Content for the Forensic Email website pages describing each threat indicator.
One section per page. Related indicators that share a page are grouped under a single section heading.

---

## AUTHENTICATION MODULE

---

### Page: Complete Authentication Failure

**Heading:** Complete Authentication Failure

**Subheading:** Every standard identity check failed — this email almost certainly did not come from who it claims

---

When you receive an email, three independent checks work behind the scenes to verify that the message genuinely came from the address shown in the From field. Forensic Email raises a Complete Authentication Failure indicator when all three checks fail simultaneously, and the sending domain's own policy explicitly states that such messages should be rejected.

**The three checks**

SPF (Sender Policy Framework) verifies that the server that delivered this email is on the list of servers the domain owner has authorized to send mail on their behalf.

DKIM (DomainKeys Identified Mail) verifies that the email carries a valid cryptographic signature issued by the claimed sender's domain, and that the message has not been altered since it was signed.

DMARC (Domain-based Message Authentication, Reporting, and Conformance) ties SPF and DKIM together. It checks that at least one of them passes and is aligned with the From address, then applies the domain owner's stated policy — which can be to reject, quarantine, or allow the message.

**Why the combination matters**

Any one of these checks can fail for an innocent reason. A misconfigured mail server might cause an SPF failure. A legitimate forwarding service can break a DKIM signature. A new domain might not yet have a DMARC policy in place. But failing all three at the same time, on a domain whose owner has explicitly configured a reject policy, leaves no innocent explanation. The domain owner has already anticipated this scenario and declared that messages like this one should not be trusted.

**What it means for you**

This email was almost certainly sent by someone impersonating the organization shown in the From field. You should assume its contents — including any links, attachments, phone numbers, and instructions — may be fabricated. Do not act on any request in this email. If it appears to come from an organization you use, contact that organization directly using contact information you already have, not anything provided in this message.

---

### Page: SPF Failure and SPF Warning

**Heading:** SPF Failure and SPF Warning

**Subheading:** The server that sent this email was not authorized to do so by the claimed domain

---

**What SPF is**

When an organization sets up email, it publishes a list of servers that are permitted to send mail on its behalf. This list is stored in the domain's public DNS records and is called an SPF record (Sender Policy Framework). When a receiving mail server accepts a message, it checks whether the server that actually delivered the message is on that authorized list. If it is not, the check fails.

**SPF Failure**

An SPF failure means the delivering server is definitively not on the authorized list. The domain owner has not granted this server permission to send mail on their behalf.

The most common cause is a forged From address. An attacker puts a legitimate company's domain in the From field — for example, "billing@paypal.com" — but sends the message through a server they control. PayPal's SPF record does not include that server, so the check fails. From the recipient's inbox, the email appears to come from PayPal; the SPF failure is the technical trace left behind.

SPF failures can also occur when mail is forwarded: when a mail server forwards your messages to another address, the SPF check is performed against the forwarding server rather than the original sender, and the forwarding server is typically not on the original domain's authorized list. Forensic Email applies suppression logic to common forwarding scenarios so that routine forwarding arrangements are not misidentified.

**SPF Warning**

An SPF warning — returned as a "softfail," "neutral," or "none" result — means the domain has not fully committed to a strict policy. A "none" result means no SPF record exists at all. A "neutral" result means the record exists but deliberately does not make a pass-or-fail claim about the delivering server. A "softfail" result means the server failed the check, but the domain owner has requested that failures be treated as suspicious rather than rejected outright.

An SPF warning is less conclusive than a hard failure. The email may be legitimate, but the domain's incomplete policy creates a gap that attackers can exploit. Many phishing campaigns specifically target domains with weak SPF policies because emails sent through unauthorized servers have a better chance of reaching recipients without being filtered.

---

### Page: DKIM Failure and DKIM Missing

**Heading:** DKIM Failure and DKIM Missing

**Subheading:** The cryptographic signature that proves this email's authenticity is invalid or absent

---

**What DKIM is**

DKIM (DomainKeys Identified Mail) is a system that lets a mail server sign outgoing emails with a private cryptographic key. The corresponding public key is published in the domain's DNS records. When a receiving server gets a message, it retrieves the public key, checks the signature, and confirms two things: that the email genuinely came from the claimed domain's mail infrastructure, and that the message was not altered in transit.

The signature covers the email's headers and body. Any modification after signing — changing a word in the body, altering the subject line, adding a forwarding header — will invalidate the signature.

**DKIM Failure**

A DKIM failure means a signature was present but did not pass verification. Either the signature was crafted with a key that does not match the domain's published public key (indicating the email was not sent by the legitimate domain's servers), or the email was modified after it was signed.

Both explanations are serious. The first means the email is an impostor — someone used a different key than the legitimate domain's. The second means the email was tampered with somewhere between the sender and your inbox.

Certain types of legitimate email processing — such as mailing list software that adds headers or rewrites the body — can also break a DKIM signature. Forensic Email presents this indicator alongside other authentication results so you can weigh it in context.

**DKIM Missing**

A DKIM missing result means the email was delivered with no digital signature at all. No verification is possible.

The absence of a signature is not proof of fraud on its own — many smaller organizations and older mail systems do not sign their outgoing mail. However, phishing emails often lack DKIM signatures because attackers cannot produce a valid signature for a domain they do not control. When DKIM is missing alongside other authentication failures, the combined picture becomes more concerning.

---

### Page: DKIM Unaligned Signing Domain

**Heading:** DKIM Unaligned Signing Domain

**Subheading:** This email's digital signature was issued by a third party, not by the sender's own domain

---

**What alignment means**

A DKIM signature includes a field that names the domain that issued it. For an email to be considered fully authenticated, that signing domain should be the same organization as the From address — or at minimum aligned with it at the registered domain level (for example, "mail.paypal.com" is aligned with "paypal.com").

When a DKIM signature passes but belongs to a completely unrelated domain, the email's identity has been authenticated by a third party, not by the sender themselves.

**Why this matters**

Any organization can sign an email that passes through their mail relay, even if they are not the actual author of the message. A signature from "sendgrid.net" or "outbound-mailer.com" proves that the message passed through that relay with its content intact — but it says nothing about whether the From address is legitimate.

In a well-configured email system, this situation is covered by DMARC, which independently checks that the DKIM signing domain is aligned with the From address. When DMARC passes, the unaligned signature is less meaningful. This indicator is therefore only raised when DMARC has not independently confirmed alignment.

**What it typically looks like**

A phishing email might claim to be from "admin@yourbank.com" while actually being routed through a bulk-mail relay. The relay signs the message with its own domain, producing a technically valid DKIM signature — but that signature provides no evidence that yourbank.com was involved in sending the message. Automated filters that only check "did DKIM pass" without checking alignment could be fooled.

Forensic Email checks both the pass/fail status of DKIM signatures and whether the signing domain is aligned with the From address, so this form of third-party authentication is flagged separately.

---

### Page: DMARC Failure and DMARC Not Configured

**Heading:** DMARC Failure and DMARC Not Configured

**Subheading:** The domain's own anti-spoofing policy was violated, or no policy has been set up at all

---

**What DMARC is**

DMARC (Domain-based Message Authentication, Reporting, and Conformance) is a policy system built on top of SPF and DKIM. It gives domain owners the ability to declare what should happen to emails that fail authentication checks and, crucially, to require that passing authentication results are properly aligned with the address in the From field.

This alignment requirement is the key contribution DMARC makes. SPF and DKIM can each pass independently on headers that are different from the visible From address. DMARC closes that gap by insisting the domain being verified matches the domain the recipient actually sees.

**DMARC Failure**

A DMARC failure means this email violated the sender domain's own published authentication policy. The domain owner has explicitly stated, in their public DNS records, how they want their domain to be protected — and this message did not meet that standard.

DMARC policies come in three strengths: "none" (report failures but take no action), "quarantine" (treat failing messages as suspicious), and "reject" (refuse delivery of failing messages). A DMARC failure against a "reject" policy is the strongest available signal that a domain's infrastructure is being impersonated.

**DMARC Not Configured**

When no DMARC record exists for a domain, there is no policy enforcement. Any email that claims to come from that domain will not be automatically rejected by receiving servers, regardless of whether SPF or DKIM fail.

The absence of a DMARC record does not make an email fraudulent — many legitimate organizations have not yet configured DMARC, particularly smaller companies and older domains. However, it means that this domain provides no formal protection against impersonation. Attackers routinely target domains without DMARC because spoofed emails sent using those domains are less likely to be filtered out automatically.

---

### Page: No Authentication Headers

**Heading:** No Authentication Headers

**Subheading:** This email arrived without any of the standard sender verification records

---

**What authentication headers are**

When an email travels through the internet, each mail server that handles it adds a record called an Authentication-Results header. This header documents the results of SPF, DKIM, and DMARC checks performed at each stage of delivery. By the time a legitimate externally-delivered email reaches your inbox, it should carry at least one Authentication-Results header showing what checks were run and what they found.

**What the absence of these headers means**

The complete absence of authentication headers in an externally-delivered email is unusual. It means either that the email bypassed the normal mail relay infrastructure that performs these checks, or that headers which should have been added were stripped out.

A few legitimate scenarios exist where authentication headers are expected to be absent. If you are looking at a message in your own Sent folder that you composed and sent yourself, it was never handled by an inbound mail server, so no authentication records were stamped. Similarly, if an email was sent entirely within the same organization — from one address to another on the same mail system, without any external relay — the receiving server may not apply authentication checks to its own internal traffic. Forensic Email applies suppression logic for these scenarios.

**When it is suspicious**

Outside of those expected scenarios, the absence of authentication headers in a message that appears to have arrived from an external sender is a signal worth noting. Sophisticated phishing tools sometimes inject messages directly into mail systems in ways that bypass normal relay processing, intentionally avoiding the authentication checks that would expose the forgery. The absence of headers is not definitive proof of fraud, but it removes the evidence that would otherwise be used to clear a message.

---

### Page: Duplicate Singleton Headers

**Heading:** Duplicate Singleton Headers

**Subheading:** Headers that must appear exactly once appeared more than once — a sign of header injection

---

**What singleton headers are**

An email message is made up of two parts: a body (the content you read) and a set of headers (metadata about who sent the message, when, where it came from, and what it contains). Several of these headers are defined by email standards as "singleton" headers — meaning a well-formed email must contain exactly one of each. The From header, the Date header, the Message-ID header, and the Subject header all fall into this category.

**What happens when there are duplicates**

Legitimate mail software always produces exactly one From header, one Date header, and so on. When an email contains more than one copy of any of these headers with different values, it is a sign that someone has manually constructed or injected additional headers into the message.

This technique — called header injection — is used for two purposes. The first is identity forgery: mail clients typically display only the first From header they encounter, but some components of the mail delivery chain may process a different copy, creating a situation where the address a person sees differs from the address that authentication checks are applied to. The second is routing manipulation: duplicate Received, Date, or Message-ID headers can confuse filtering systems or create false records of the message's path.

**What legitimate duplicates look like**

Identical duplicate headers — where the same header appears twice with exactly the same value — can occur as a benign technical artifact in certain forwarding and archiving systems. Forensic Email ignores identical duplicates; it only raises this indicator when the duplicate copies contain different values, which is what distinguishes deliberate injection from accidental duplication.

---

## EMAIL ROUTING MODULE

---

### Page: Spoofed Sender Identity

**Heading:** Spoofed Sender Identity

**Subheading:** The name or address shown in the From field is designed to impersonate a trusted organization

---

The From field of an email has two components: a display name (the human-readable label your mail client shows you) and an email address (the actual address the message was sent from). Attackers exploit the gap between these two components in several ways, all aimed at making you believe a message came from a trusted source when it did not.

**Display Name Spoofing**

Your inbox typically shows you the sender's display name rather than their email address. For example, you might see "PayPal Security" in your inbox rather than the underlying address. Attackers set their display name to a trusted brand — "PayPal," "Microsoft," "IRS," "Your Bank" — while the actual sending address is a free personal email account such as a Gmail or Yahoo address.

When Forensic Email detects a well-known brand name in the display name paired with a free email provider as the sending domain, it flags this combination. Legitimate organizations do not send official communications from free personal email accounts.

**Address Local-Part Spoofing**

A subtler variant embeds the brand name in the email address itself. An address like "paypal.support@gmail.com" or "microsoft-security@yahoo.com" contains a recognizable name before the @ sign, but the domain after @ is a free email provider with no connection to the genuine company.

Mail clients that display the full email address may still present this as convincing at a quick glance. The attack relies on recipients not scrutinizing the domain portion of the address. Forensic Email checks the part before the @ sign for brand keywords and flags addresses where a brand name prefix is paired with a free provider domain.

**Display Name Formatted as Email Address**

A third technique sets the display name itself to look like an email address that differs from the real sending address. For example, the display name might be "noreply@paypal.com" while the actual sending address is "attacker@evil.com." Mail clients that show only the display name present the fake PayPal address; the real sending address is hidden unless you inspect the full header. A casual reply check — hovering over the sender name — might reveal the display name rather than the true address, deceiving the recipient into believing they are replying to the genuine party.

---

### Page: Reply-To Mismatch

**Heading:** Reply-To Mismatch

**Subheading:** Replies to this email will go to a different organization than the one that sent it

---

**What the Reply-To header does**

An email can carry a Reply-To header that specifies where replies should be sent, independently of the From address. When you click Reply in your mail client, the reply is automatically addressed to the Reply-To address rather than the From address. This is a legitimate feature used by organizations that send automated emails from a system address but want human replies routed to a team inbox.

**When a mismatch is suspicious**

The Reply-To address in this email belongs to a different organization than the From address. If you reply, your response will go to a party other than the apparent sender — without any visible warning from your mail client.

Attackers use this in two ways. In the simpler form, they send an email from an address they control, set the Reply-To to a different address they also control, and use this to hide their tracks or consolidate incoming replies. In a more sophisticated form, they use a compromised or spoofed From address belonging to a trusted party, but route all replies to their own address so they receive your response.

**Context matters**

A Reply-To mismatch is not always malicious. Some organizations use different domains for different functions — for example, their outbound mail system may use a subdomain while their inbound reply handling uses the root domain. Forensic Email compares registered domains (the core domain name, ignoring subdomain prefixes) so that legitimate intra-organization routing is not flagged. The indicator is only raised when the Reply-To and From addresses belong to demonstrably different organizations.

If you trust this sender's use of a different reply address — for example, because it is a known contact or a service you subscribed to — you can mark it as trusted directly in Forensic Email and the indicator will no longer affect the risk rating for this sender.

---

### Page: Recipient Address Mismatch

**Heading:** Recipient Address Mismatch

**Subheading:** This email was addressed to someone else but delivered to you

---

**How email addressing works**

An email message carries two layers of addressing. The envelope layer — used by mail servers during delivery — contains the actual delivery address. The header layer — what you see in your mail client — contains the To field that names the apparent recipient. In a normally-delivered email, both layers agree: the To field shows your address, and your address is where the message was delivered.

**What a mismatch reveals**

When the address in the To field and the address the message was actually delivered to are different, one of two things happened. Either the email was forwarded through an intermediate address before reaching you — an entirely normal thing — or the sender deliberately placed a different address in the To field while targeting you (and many others) behind the scenes.

This second scenario is a hallmark of mass phishing campaigns. An attacker sends the same message to thousands of harvested email addresses but places a single generic or decoy address in the To field — for example, "customers@thecompany.com" or a made-up address. Each recipient's copy looks like it was sent to someone else. This creates plausible ambiguity and makes the message harder to trace back to a targeted campaign.

Forensic Email inspects the Delivered-To header (stamped by the mail server that accepted the message for your account) and compares it to every address in the To and Cc fields. It also checks for forwarding chains and describes any intermediate relay addresses found, so you can tell whether the mismatch reflects a legitimate forwarding arrangement or unexplained routing.

---

### Page: Hidden Recipient Lists

**Heading:** Hidden Recipient Lists

**Subheading:** Your address was not shown in the To field — either because you were blind-copied or because the sender hid the full recipient list

---

These two indicators both arise when your address is absent from the visible To field, but for different reasons. Understanding the distinction helps you assess how much concern each warrants.

**Undisclosed Recipients**

When the To field is empty or contains a placeholder such as "undisclosed-recipients" — a special RFC syntax for explicitly signaling that the recipient list is being withheld — your address does not appear in the message at all. You received it, but the message gives no indication that you were a target.

This pattern is a hallmark of mass phishing and spam campaigns. Senders who blast the same message to thousands of addresses have no reason to list all recipients in the To field. Hiding the list prevents any single recipient from seeing how broadly the message was sent and makes each copy appear more personally targeted.

Legitimate uses of undisclosed recipients exist — some privacy-conscious newsletters and mailing lists omit recipient addresses to protect subscriber privacy. However, this is unusual in legitimate transactional email (receipts, alerts, confirmations), where the recipient's own address would typically appear.

**BCC Recipient**

A Bcc (blind carbon copy) header means the sender intentionally copied you without revealing your address to the other recipients. Your address is present in the message metadata but not in the To or Cc fields that other recipients see.

This is a lower-severity indicator because Bcc is a standard, built-in email feature used for entirely legitimate purposes — forwarding a thread to a colleague without the original sender's knowledge, sharing a document confidentially, or protecting a recipient list from mutual exposure. Forensic Email surfaces it at low severity for transparency, so you are aware that you received this message as a hidden recipient.

---

### Page: Sender and Return-Path Mismatches

**Heading:** Sender and Return-Path Mismatches

**Subheading:** The technical headers that identify who submitted this email and where bounces go point to a different organization than the From address

---

Beyond the From address you see, a standard email carries two additional headers that identify the parties involved in transmission: the Sender header and the Return-Path header. Mismatches in either of these can signal that the visible From address does not accurately represent who sent the message.

**The Sender Header**

The RFC 5322 Sender header identifies the agent that actually submitted the message to the mail system — distinct from the From header, which names the author. When a person composes and sends their own email directly, Sender and From are the same. When a third-party service submits the message on someone's behalf — for example, a CRM tool, a newsletter platform, or an employee sending on behalf of a department — the Sender header identifies that third party.

When the Sender domain belongs to an unrelated organization (and is not a recognized marketing platform that Forensic Email already accounts for separately), the mismatch means a party you may not recognize submitted this email claiming to be someone else. This can be legitimate — many businesses use email platforms — but it can also be a sign that a third party's infrastructure is being used deceptively.

**The Return-Path Header**

The Return-Path header contains the bounce address — the address to which delivery failure notifications (bouncebacks) are sent. In a well-configured setup, the Return-Path domain matches the From domain so that the sender receives their own bounce messages. When the Return-Path points to a completely different organization, any delivery failures will go to a party you may not know is involved.

Like the Sender header, a Return-Path mismatch is a common characteristic of bulk email platforms, which route bounces back to their own infrastructure for processing. Forensic Email recognizes known marketing platforms and replaces this indicator with the lower-severity Mass Marketing indicator when the mismatch is attributable to a recognized platform.

---

### Page: Forwarded via Free Email Provider

**Heading:** Forwarded via Free Email Provider

**Subheading:** This email was relayed through a personal free email account before being delivered to you

---

**What the indicator detects**

Some email headers record intermediate relay steps in a message's journey. When any of these forwarding headers contain an address at a free email provider — such as Gmail, Yahoo, Hotmail, or Outlook.com — Forensic Email raises this indicator. The affected headers include X-Yahoo-Forwarded, X-Google-Original-From, Resent-From, and Resent-Sender.

**Why routing through a free account is suspicious**

Legitimate organizations manage their email routing through their own mail servers or contracted email service providers. A message that bounced through a free personal account on its way to you has traveled through infrastructure that is not associated with the claimed sender.

Phishing campaigns sometimes chain messages through free email accounts for two reasons. First, free accounts are easy to create and discard, making them useful as disposable relay points. Second, a message that has been through a real (if free) email account acquires routing headers that look less obviously machine-generated than those of email sent directly from a bulk-spam platform.

**Context and severity**

This indicator is rated low severity because forwarding through a free account can occasionally occur legitimately — for example, if you have set up a personal Gmail account to forward messages from another address, or if you are part of a mailing list that uses a free-account relay. The indicator is surfaced so you can make your own judgment rather than being hidden because it might sometimes be benign.

---

### Page: Mass Multi-Domain Recipient List

**Heading:** Mass Multi-Domain Recipient List

**Subheading:** This email was sent to a large number of recipients across many different organizations at once

---

**What the indicator detects**

Forensic Email counts how many distinct registered domains appear in the To header's recipient list. When that count exceeds a threshold — meaning recipients from many different organizations were explicitly named in the same email — this indicator is raised.

**Why it matters**

Legitimate bulk email typically falls into two categories: internal announcements sent to many people within the same organization (all sharing the same domain), or newsletters and marketing campaigns sent through a bulk platform that addresses each recipient individually in their own separate copy of the message. In neither case would you expect to see dozens of unrelated organizations listed together in a single message's To field.

A long To field full of addresses from unrelated organizations is a characteristic of a specific type of phishing campaign: the kind built from a harvested contact list. Attackers who scrape email addresses from websites, data breaches, or purchased lists often do not bother to send individual copies — they simply blast the same message to all addresses at once. The diverse mix of recipient domains is a visible trace of this technique.

**What it means for you**

If you received this email as part of a large, diverse recipient list, you are unlikely to have been personally selected or targeted. This is more likely to be a high-volume, low-effort campaign sent to everyone on a list. That does not make it safe — a non-targeted phishing email can still steal credentials if you follow its instructions — but it does mean your address was probably harvested rather than your account specifically being attacked.

---

### Page: Commercial Email Marketing Platform

**Heading:** Commercial Email Marketing Platform

**Subheading:** This email was sent through a third-party bulk email service, making it harder to verify who actually sent it

---

**How email marketing platforms work**

Organizations that send marketing, newsletter, or promotional email at scale frequently use third-party email service providers (ESPs) — companies such as Mailchimp, Constant Contact, SendGrid, HubSpot, and many others. These platforms handle sending infrastructure, bounce management, and delivery optimization on behalf of their clients. The trade-off is that the technical details of an email sent through an ESP — its routing headers, signing domains, and bounce addresses — reflect the ESP's infrastructure rather than the sender's own.

**Mass Marketing**

When Forensic Email detects that the Sender header or Return-Path domain belongs to a recognized marketing ESP, it raises a Mass Marketing indicator rather than a generic routing mismatch. This signals that the email was submitted through a bulk platform on behalf of the apparent sender, which is a normal commercial practice.

The indicator is rated low severity. It is surfaced for transparency — so you know that a third-party infrastructure was involved in sending this message — not because it is inherently dangerous.

**Opaque Marketing Platform Sender**

A more opaque variant occurs when the From address itself uses the ESP's domain rather than the actual organization's domain. For example, an address like "newsletter@updates.mailplatform.com" uses the platform's own domain in the From field, making it impossible to determine from the address alone which company is actually sending this email.

This is distinct from a normal ESP arrangement, where a company uses "newsletter@theircompany.com" in the From field while the ESP operates behind the scenes. When the ESP's domain is in the From field, the sender's identity is fully obscured by the platform. This is sometimes used by legitimate small businesses that have not configured custom sending domains, but it is also a technique used by senders who want to disassociate their real identity from their email campaigns.

---

### Page: Machine-Generated Sender Address

**Heading:** Machine-Generated Sender Address

**Subheading:** The From address contains a randomly generated token, suggesting it was created automatically rather than assigned to a person

---

**What the indicator detects**

Forensic Email examines the portion of the From address before the @ sign (the local part). When that portion contains a long sequence of hexadecimal characters — the digits 0–9 and the letters a–f — possibly separated by dots or hyphens, it is a sign that the address was generated automatically rather than created by or for a human being. Examples include addresses like "3f8a2c1d-0045-4b9e@platform.com" or "a1b2c3d4e5f6.user@crm-platform.net."

**Why organizations use generated addresses**

CRM platforms, email marketing systems, and customer service tools sometimes assign auto-generated From addresses to individualize outbound emails, track replies, or route responses to the correct agent or ticket. In these systems, each customer or interaction gets a unique address rather than a shared inbox.

**Why it matters**

When the From address is machine-generated, the person or organization responsible for the email cannot be identified from the address alone. The domain portion may indicate the platform, but the platform can be used by any of its customers. This obscures accountability and makes it harder to assess the email's legitimacy by examining the sender address.

This indicator is rated low severity. Many machine-generated addresses are entirely benign, arising from legitimate CRM or support workflows. It is surfaced so you are aware that the apparent sender address does not correspond to a named person or organizational inbox that can be independently verified.

---

## TYPOSQUATTING MODULE

---

### Page: Lookalike and Embedded Domains

**Heading:** Lookalike and Embedded Domains

**Subheading:** The sender's domain is built to look like a trusted brand's domain through structural manipulation

---

Attackers frequently register domain names that appear, at a glance, to belong to well-known organizations. Forensic Email maintains a list of commonly impersonated domains and compares the sender's domain against it using several detection techniques.

**Lookalike Domain**

A lookalike domain is a domain name that closely resembles a legitimate one through a deliberate near-miss. Common techniques include:

*Character substitution* — replacing one letter with another that looks or sounds similar. "paypa1.com" (with the digit 1 instead of the letter l), "rn1crosoft.com" (using "rn" to mimic "m"), or "arnazon.com" (transposing two letters) are examples of this type. These differences are difficult to spot in a quickly scanned email.

*Hyphenated additions* — wrapping a brand name with extra words, separated by hyphens. "paypal-security.com," "secure-microsoft.com," and "apple-supportteam.com" are examples. The legitimate brand name is present, but the domain as a whole belongs to the attacker.

*TLD switching* — using an unexpected top-level domain. "paypal.net" or "microsoft.co" may look similar to the real domains in a hurried reading.

Forensic Email uses a Levenshtein distance algorithm — a measure of how many single-character edits separate two strings — to detect character-substitution lookalikes, with thresholds tuned to the length of the brand name being compared.

**Domain Embedding Trick**

The domain embedding trick places a legitimate, recognizable domain inside a longer attacker-controlled domain. For example, "paypal.com.attacker.net" begins with "paypal.com" — which looks completely legitimate on its own — but the actual registered domain is "attacker.net." The real domain is the rightmost portion of an address, not anything that appears before it.

This trick is particularly effective because many people scan from the left side of an address and stop reading once they see a familiar name. The attacker's domain begins with the trusted name precisely to trigger this behavior.

---

### Page: Unicode Homoglyph Domain

**Heading:** Unicode Homoglyph Domain

**Subheading:** The sender's domain contains Unicode characters that look identical to standard letters but are technically different

---

**What a homoglyph is**

A homoglyph is a character that looks visually identical — or nearly identical — to a different character. The Latin alphabet and many other writing systems contain characters that overlap in appearance. The Cyrillic letter "а" (Unicode U+0430) is, in most fonts, indistinguishable from the Latin letter "a" (Unicode U+0061). The same is true for several letters in Greek, Cyrillic, Armenian, and other scripts when rendered next to Latin equivalents.

**How it is used as an attack**

The internet's domain name system supports internationalized domain names (IDN), allowing domains in non-Latin scripts. A domain like "pаypal.com" — where the first "а" is a Cyrillic character rather than Latin — is technically a different domain from "paypal.com." The two look identical in a browser address bar, an email header, or any rendered text, but they resolve to entirely different servers.

An attacker who controls "pаypal.com" (Cyrillic а) can send phishing emails that appear to come from the genuine PayPal domain to any casual inspection. Links in the email that display "paypal.com" may also point to the homoglyph domain — making the deception consistent across both the sender address and the URLs.

**How Forensic Email detects it**

Forensic Email normalizes the sender's domain by mapping known confusable Unicode characters to their Latin equivalents, then compares the result against the list of targeted legitimate domains. If the normalized version matches a known brand but the raw version differs, the domain is flagged as a Unicode homoglyph.

---

## LINK ANALYSIS MODULE

---

### Page: IP Address Links

**Heading:** IP Address Links

**Subheading:** One or more links in this email point directly to a numeric IP address instead of a domain name

---

**What an IP address link is**

A normal web link points to a domain name — for example, "https://www.yourbank.com/login." Behind the scenes, your browser looks up that domain name in the DNS system to find the numeric IP address of the server to connect to. An IP address link skips this entirely, pointing directly to a number — for example, "http://203.0.113.47/login."

**Why legitimate services don't use them**

Organizations with a legitimate public presence use domain names because domain names are tied to their identity, their brand, and their SSL certificates. A website's security certificate is issued to a domain name, not a raw IP address. A site reached through an IP address cannot present a valid certificate for a named domain, which means the connection cannot be verified as belonging to any known organization.

Legitimate email from banks, retailers, government agencies, and any established service will always link to named domains, not raw IP addresses.

**Why attackers use them**

An attacker hosting a phishing page on a rented server or a compromised machine does not have a domain name registered to a trusted brand. Instead of registering a lookalike domain (which can be traced and taken down), they may simply use the numeric address of whatever server they control. This makes the infrastructure harder to take down and avoids the need to register a domain that might attract scrutiny.

IP address links are also sometimes used to obscure the destination: an IP address tells you nothing about the organization running the server, whereas a domain name at least hints at the identity the attacker is trying to project.

---

### Page: URL Shorteners

**Heading:** URL Shorteners

**Subheading:** One or more links use a shortening service that conceals the real destination

---

**What URL shorteners are**

URL shortening services — such as bit.ly, tinyurl.com, t.co, and many others — take a long web address and produce a short, opaque substitute. Clicking the short link takes you to the shortening service's server, which immediately redirects your browser to the original destination. The short link itself contains no information about the destination.

**Legitimate uses**

URL shorteners are genuinely useful in contexts where long links are awkward — printed materials, SMS messages, social media posts with character limits. They are also commonly used by marketing departments to make links in promotional emails shorter and to track click-through rates.

**Why they are a phishing risk**

When a link in an email uses a URL shortener, you cannot see where the link actually leads before clicking it. You are trusting the shortening service to route you correctly, and you are trusting that the link was created by the apparent sender rather than an attacker.

Phishing emails use URL shorteners to hide malicious destinations from both recipients and automated security tools. A link to "bit.ly/abc123" reveals nothing — it could go to a login page designed to steal your credentials, a malware download, or an entirely harmless site. Security scanners that check link destinations often do not follow short links, making shortened URLs an effective way to evade automated screening.

The presence of a URL shortener in an email is not proof of malicious intent — it may simply reflect how the sender tracks engagement. However, before clicking a shortened link in any email that has other suspicious characteristics, consider whether the email's origin is trustworthy.

---

### Page: Anchor Text Mismatch

**Heading:** Anchor Text Mismatch

**Subheading:** A link displays one domain name but actually points to a different one

---

**What anchor text is**

In HTML email, a link has two components: the visible text that you see and click (the anchor text) and the underlying URL that the link actually points to (the href). These can be set completely independently. A link can display "www.paypal.com" as its text while actually pointing to "attacker.net/steal-credentials."

**Why this is one of the most effective phishing techniques**

Most people read email quickly and click links based on the visible text rather than inspecting the underlying URL. Even security-aware users who hover over links before clicking may still not examine every URL in a long email. An attacker who makes a link look like it goes to a trusted site can direct victims to a malicious one without any visual sign that something is wrong.

This technique requires no technical sophistication on the attacker's part — it is a basic feature of HTML that is trivially misused.

**What Forensic Email checks**

Forensic Email extracts the visible text of every link and checks whether it appears to contain a domain name — a pattern such as "paypal.com," "login.microsoft.com," or "secure-bank.co.uk." When visible text looks like a domain and the root domain in the text differs from the root domain the link actually points to, the mismatch is flagged.

The comparison is made at the registered-domain level, so that "www.paypal.com" displayed as "paypal.com" is not flagged — the www prefix is a common variation that does not indicate deception. Only mismatches between different organizations (different registered domains) are raised.

**Redirect tracking suppression**

A common legitimate pattern is a tracking redirect where the anchor text names the final destination rather than the tracker. For example, a link that displays "order.pizza.com" but passes through a click tracker at "click.emailplatform.com" before reaching the pizza site is not a deceptive mismatch — the anchor text accurately describes where you will end up. Forensic Email detects this pattern and suppresses the anchor text mismatch in such cases, raising a Redirect Tracking URL indicator instead.

---

### Page: Homograph and Punycode Domains

**Heading:** Homograph and Punycode Domains in Links

**Subheading:** One or more links use international domain names that can look identical to familiar sites in a browser's address bar

---

**What Punycode is**

The internet's domain name system was originally designed for ASCII characters — the standard English alphabet, digits, and hyphens. To support domain names in other scripts (Arabic, Chinese, Cyrillic, Korean, and others), a system called Internationalized Domain Names (IDN) was developed. IDN domains are stored in DNS using a special encoding called Punycode, where the human-readable international characters are converted into an ASCII-compatible form. For example, a domain containing a Cyrillic character might be stored as "xn--pypal-4ve.com" in DNS, while your browser renders it as "рaypal.com."

**The homograph attack**

This encoding system creates an opportunity for deception. Many characters in non-Latin scripts look visually identical — or near-identical — to Latin characters in standard fonts. A domain name that uses a Cyrillic, Greek, or Armenian letter in place of its Latin twin will look identical to a familiar brand domain when rendered in a browser address bar or as link text in an email, but it is a completely different domain that resolves to a different server.

The attack is called a homograph attack because it exploits homoglyphs — characters that look the same but are technically different.

**What to look for**

Links flagged with this indicator contain "xn--" in the raw domain, which is the Punycode prefix indicating that international characters are present. Forensic Email surfaces these links in the "View Links" detail card so you can inspect the Punycode form and compare it to what the link's text suggests.

---

### Page: Invisible Unicode in URL

**Heading:** Invisible Unicode in URL

**Subheading:** One or more links contain invisible characters that make the URL appear different from what it actually is

---

**What invisible Unicode characters are**

Unicode includes a number of characters that have no visible glyph — they take up no space on screen and are invisible to a reader. These include zero-width spaces (U+200B), zero-width non-joiners (U+200C), zero-width joiners (U+200D), soft hyphens (U+00AD), word joiners (U+2060), and several others. They are used legitimately in certain typographic and linguistic contexts — for example, the soft hyphen is used to suggest a word-break point in long compound words.

**How they are used in URLs**

When inserted into a URL, these characters produce an address that looks like one thing but is technically another. The string "pay​pal.com" — with a zero-width space between "pay" and "pal" — looks exactly like "paypal.com" when rendered on screen. However, it is a different string: the domain resolver would look up "pay​pal.com" (with the invisible character), which is a different domain from "paypal.com."

In practice, most DNS resolvers strip or reject invisible Unicode characters, so the deception is more likely to work by fooling a human reader or a security tool that inspects the visible representation of a URL rather than its raw byte sequence. A security analyst reviewing the email by eye, or a simple text-matching filter comparing visible strings, might conclude the URL is safe while the underlying bytes tell a different story.

**What Forensic Email checks**

Forensic Email scans the raw bytes of each link's href attribute before any rendering or display processing, looking for the specific Unicode code points used in this technique. Links containing these characters are flagged immediately, and further domain-level analysis of the affected URL is skipped because the raw URL cannot be reliably parsed.

---

### Page: Percent-Encoded Hostname

**Heading:** Percent-Encoded Hostname

**Subheading:** One or more links have a percent-encoded domain name — a deliberate obfuscation technique with no legitimate use

---

**What percent encoding is**

Percent encoding (also called URL encoding) is a standard mechanism for representing characters that cannot appear directly in a URL. A character is replaced by a percent sign followed by its two-digit hexadecimal code — for example, a space becomes "%20," an at-sign becomes "%40," and the letter "A" becomes "%41." This encoding is standard and necessary in the path and query portions of a URL, where reserved characters must be escaped to avoid ambiguity.

**Why it is never legitimate in a hostname**

The hostname portion of a URL — the domain name that identifies the server — has strict rules. Domain names consist only of letters, digits, and hyphens. They never require percent encoding because none of the characters used in domain names are reserved URL characters. A percent sign in a hostname has no legitimate interpretation.

When percent encoding appears in a hostname, it serves only one purpose: to make the destination address harder to read. A link to "http://%70%61%79%70%61%6C.com/login" encodes the hostname "paypal.com" in a way that is opaque at a glance but resolved to the same destination by most browsers. An attacker uses this to display a confusing string in the email while pointing to a recognizable brand's site — or, more dangerously, to display something that resembles a known domain while actually encoding a completely different one.

Because there is no legitimate reason for a domain name to contain percent-encoded characters, any link with percent encoding in its hostname is treated as deliberate obfuscation.

---

### Page: Embedded Public Suffix

**Heading:** Embedded Public Suffix

**Subheading:** A link's domain is built to look like it belongs to a trusted namespace by hiding a real extension in the middle

---

**How domain names work**

A domain name is read from right to left: the rightmost segment is the top-level domain (TLD) — .com, .org, .gov, .edu, .uk, and so on. The segment immediately to its left is the registered domain — the part the owner paid to register. Everything further to the left consists of subdomains chosen by the domain owner. The registered domain plus the TLD together form the "root" of the address, and that root is what determines who owns and controls the server.

**The embedding trick**

An attacker can build a domain name that contains a genuine, trusted extension in the middle, making it look like the address belongs to a well-known trusted namespace. Consider "paypal.com.attacker.net." The full domain ends in "attacker.net," which is what the DNS system uses to resolve the address. But the beginning of the string — "paypal.com" — is an exact match for the PayPal domain, and many readers who scan from left to right will stop reading there.

The same technique works with institutional TLDs: "login.university.edu.attacker.com" embeds ".edu" in the middle, creating the visual impression of an educational institution's address while the actual domain is "attacker.com."

**What Forensic Email checks**

Forensic Email uses a public suffix list — the same list used by browsers to determine which domains can be registered — to identify known TLDs and multi-part extensions. It then checks whether any of these known suffixes appear in a non-terminal position within the hostname of a link. If a genuine public suffix appears in the middle of a domain (before the actual TLD), the link is flagged.

---

### Page: Excessive Subdomains

**Heading:** Excessive Subdomains

**Subheading:** One or more links have an unusually long chain of subdomains that obscures the actual destination

---

**How subdomains work**

A domain owner can add any number of subdomain labels to the left of their registered domain. For example, "mail.google.com" adds "mail" as a subdomain of "google.com." The domain owner controls all subdomain labels, and you can have multiple levels — "a.b.c.google.com" is technically valid and belongs to Google. In practice, legitimate services use at most two or three subdomain levels.

**How attackers misuse them**

An attacker who registers a domain like "attacker.net" can create arbitrarily long hostnames: "login.secure.paypal.verify.account.attacker.net." The rightmost registered domain — "attacker.net" — is what the DNS system resolves, and it belongs to the attacker. But the long chain of subdomains to the left can bury that fact under familiar-looking labels like "login," "secure," "paypal," and "verify."

A reader who scans the beginning of the URL sees a string of reassuring words and may not reach the actual domain at the end. Even security-aware users often focus on the leftmost label — which they expect to be the brand — rather than identifying the registered domain at the right end.

**What the threshold means**

Forensic Email flags links whose hostname contains four or more label segments before the true registered domain. This threshold is set to avoid flagging legitimate deeply nested subdomains (which do exist in some enterprise infrastructure) while catching the unusually long chains that serve no purpose other than misdirection.

---

### Page: Redirect Tracking URLs

**Heading:** Redirect Tracking URLs

**Subheading:** One or more links pass through a third-party tracking service before reaching their final destination

---

**What a redirect tracking URL is**

A redirect tracking URL is a link that routes your browser through an intermediate server — typically operated by an email marketing or analytics platform — before sending you on to the actual destination. The URL you see in the email contains the tracker's domain; embedded within it (usually in a query parameter) is the real destination URL.

For example: "https://click.emailplatform.com/track?url=https%3A%2F%2Fwww.targetsite.com/page"

When you click this link, your browser first contacts "click.emailplatform.com," which records that you clicked and then redirects you to "www.targetsite.com."

**Why organizations use them**

Tracking clicks is a standard practice in email marketing. Senders want to know whether their emails are being read and which links are being followed. Redirect tracking gives them that data without requiring any changes to the destination website.

**Why they matter in a security context**

Redirect tracking URLs have several properties that make them worth flagging. First, the domain you initially connect to (the tracker) is not the domain you end up at — you are trusting an intermediary you may not recognize. Second, the tracker's server logs your click, including your IP address and approximate location, without any visible notification. Third, a malicious actor could use a legitimate-looking tracker URL to route victims to a phishing page while the tracking domain itself appears harmless.

Forensic Email notes when links pass through third-party trackers so you are aware that clicks are being monitored and that the apparent destination is not the first connection made when you click. First-party redirects — where the tracker and the final destination share the same registered domain — are suppressed, as are recognized social media sharing buttons, which embed destination URLs but are not tracking redirects.

---

### Page: Unencrypted HTTP Links

**Heading:** Unencrypted HTTP Links

**Subheading:** One or more links use plain HTTP, which does not encrypt the connection between you and the website

---

**The difference between HTTP and HTTPS**

HTTP (Hypertext Transfer Protocol) and HTTPS (HTTP Secure) are the two protocols used to load web pages. The difference is encryption: HTTPS wraps the connection in TLS (Transport Layer Security), encrypting all data exchanged between your browser and the server. HTTP sends everything in plain text.

**What unencrypted HTTP means in practice**

When you connect to a website over plain HTTP, any data you send — including passwords, form submissions, and payment details — travels across the network as readable text. Anyone on the same network (on a shared Wi-Fi network, for example) or in control of any router along the path between you and the server can read that data. This is called a man-in-the-middle interception.

Modern websites universally use HTTPS. It is free to obtain a TLS certificate, and all major browsers display a security warning when sensitive forms are submitted over HTTP. A site that still uses HTTP for a login or checkout page is either very old, very poorly maintained, or deliberately set up to capture credentials without the protection that would normally apply.

**In the context of phishing**

Phishing sites sometimes use plain HTTP because setting up HTTPS requires obtaining a certificate for the domain, which leaves a registration and verification trace. A quickly-assembled phishing page on a throwaway server may skip this step. The HTTP indicator is rated low severity — some legitimate older links in legitimate emails may still use HTTP — but any site you enter sensitive information into should always use HTTPS.

---

## URGENCY LANGUAGE MODULE

---

### Page: Urgency Tactics and Urgency Signals

**Heading:** Urgency Tactics and Urgency Signals

**Subheading:** Language designed to pressure you into acting before you have time to think

---

One of the most consistent features of phishing and social engineering attacks is artificial urgency. The attacker's goal is to prevent you from pausing to verify the email's legitimacy — a moment of scrutiny that would break the illusion. Manufacturing a time-sensitive crisis achieves this by activating the same cognitive shortcuts that help humans respond quickly to real emergencies.

**Urgency Tactics**

Strong urgency language — phrases such as "immediate action required," "your account has been suspended," "verify immediately," or "respond within 24 hours" — is rarely used in legitimate automated email. Genuine service providers communicate important changes (password resets, billing issues, account alerts) in informative and professional language. They do not demand that you act within a specific number of hours or imply that failure to respond immediately will result in loss.

Forensic Email raises the Urgency Tactics indicator when it finds this type of direct, imperative pressure language in the email body. A single match is sufficient to raise the indicator because this language is specific enough to be meaningful on its own.

**Weak Urgency Signals**

Broader phrases — "act now," "action required," "expires today," "limited time offer," "last chance," "don't delay" — appear frequently in legitimate marketing and transactional email. A weekly promotional newsletter might reasonably use "last chance to claim your discount." Forensic Email treats these as weak signals: a single occurrence does not raise an indicator, but two or more weak signal matches in the same email are surfaced together as a co-occurring pattern. The reasoning is that one marketing phrase is unremarkable, but an email that combines several pressure phrases is more consistent with an attempt to manufacture urgency than with a routine promotion.

---

### Page: Threats and Intimidation

**Heading:** Threats and Intimidation

**Subheading:** Language threatening legal consequences, account termination, or law enforcement action to coerce a response

---

**What this indicator detects**

Forensic Email flags language that threatens direct consequences directed at the recipient — legal action, prosecution, criminal charges, arrest warrants, referral to debt collection, or account termination. Examples include phrases such as "legal action will be taken against you," "you will be reported to law enforcement," "your account will be terminated," "you face penalties," or "criminal charges may be filed."

**How these threats are used**

Threatening legal or law enforcement consequences is a particularly effective pressure technique because the framing bypasses rational evaluation. When a person believes they are facing imminent legal jeopardy, their first instinct is often to resolve the situation quickly and quietly — which is exactly what the attacker wants. Many people will provide payment information, personal details, or account credentials to make a perceived threat go away, even if they would otherwise recognize the message as suspicious.

Common scenarios include fake tax authority notices claiming unpaid taxes that must be resolved immediately or warrants will be issued, fake court summons or legal notices, fake utility or debt collection threats claiming service will be disconnected or legal proceedings will begin, and fake copyright infringement claims threatening legal action unless payment is made.

**Why false positives are minimized**

The word "legal action," taken alone, appears legitimately in class-action newsletters, consumer-protection content, and legal journalism. Forensic Email's detection patterns require the threatening construction specifically — phrases like "take legal action against you," "face legal action," or "legal action against your account" — rather than matching the bare phrase. Similarly, "law enforcement" must appear in proximity to second-person language (you, your) to be flagged. This distinguishes threats directed at the reader from neutral third-party references to legal proceedings.

---

### Page: Prize and Lottery Scam

**Heading:** Prize and Lottery Scam

**Subheading:** Language claiming you have won a prize, lottery, or been selected as a winner

---

**The nature of the scam**

Unsolicited prize and lottery notifications are one of the oldest and most persistent forms of fraud, predating email by decades — the same technique was used in direct mail. The mechanics are consistent: you are told you have won something valuable (a cash prize, a lottery jackpot, a sweepstakes, an inheritance), and you must take some action to claim it. That action always involves either providing personal information, paying an "administrative fee," or clicking a link that leads to a credential-harvesting page.

**Why the scam works**

The offer is designed to feel credible. The email may reference a real company, a real lottery name, or a real brand promotion. It creates positive excitement — the opposite of the fear-based tactics in threats-and-intimidation attacks — which lowers the recipient's guard. The prize amount is set high enough to feel transformative ("$850,000 unclaimed prize") but not so impossibly large that it is obviously fake.

The fundamental impossibility of the offer is easy to overlook in the moment: you cannot win a lottery or sweepstakes you never entered.

**What Forensic Email detects**

Phrases such as "you have won," "selected as a winner," "claim your prize," "lottery winner," "congratulations... prize," "unclaimed reward," and "inheritance fund" are detected directly. For lottery-context monetary amounts ("million dollars," "million prize"), Forensic Email requires prize- or lottery-related language to appear within a short window around the dollar amount, reducing false positives from legitimate large-amount references in news summaries or fundraising email.

---

### Page: Fear and Security Alerts

**Heading:** Fear and Security Alerts

**Subheading:** Language creating fear of a compromised account or security incident to prompt an urgent response

---

**What this indicator detects**

Forensic Email flags language associated with security threat notifications — phrases such as "unauthorized access detected," "suspicious activity detected," "your account has been compromised," "unusual sign-in activity," "security alert," or "data breach."

**How fear-based security alerts are used in phishing**

Impersonating a security notification from a trusted service is one of the most effective phishing techniques available. The premise is familiar — real services do send genuine security alerts — so recipients are primed to take these messages seriously. The attack exploits the legitimate habit of acting quickly on security notices to drive the victim to a fake login page where their credentials are stolen.

Typical scenarios include emails that appear to be from a bank, email provider, social media platform, or cloud service, claiming that an unauthorized login was detected and asking you to verify your identity or reset your password immediately. The email's visual design often closely mimics the real company's notification template. The link goes to a fraudulent login page.

**Why false positives are common here**

Real security services genuinely send these kinds of notifications. "Suspicious activity detected" appears in legitimate account alerts from Google, Microsoft, banks, and many others. For this reason, Forensic Email treats these phrases as weak signals: a single occurrence does not raise an indicator. Only when multiple security-alert phrases co-occur in the same email is the indicator raised, as that pattern is more consistent with a fabricated urgency narrative than a routine service notification.

Additionally, Forensic Email applies informational-context suppression: when the security-alert language is framed as a passive notification ("we detected unusual activity and wanted to let you know") rather than an active coercive demand, it is excluded. The pattern being detected is the kind of language that pressures you to act immediately, not the kind that informs you of an event.

---

### Page: Vishing and Phone-Based Fraud

**Heading:** Vishing and Phone-Based Fraud

**Subheading:** Phone numbers used to route you to an attacker-controlled call center or to bypass automated detection

---

Vishing (voice phishing) is a category of fraud that combines email with phone calls. An attacker sends an email designed to make you dial a number. When you call, you reach a fake call center staffed by the attacker, who impersonates a bank, tech support team, government agency, or similar authority and uses social engineering to extract payment, personal information, or remote access to your computer.

**Phone Number in Subject Line**

Legitimate transactional emails — order confirmations, account alerts, receipts — rarely include a support phone number in the subject line. Doing so is a deliberate tactic to make the phone number the first thing you see and to prompt an immediate call before you have read and evaluated the email's contents critically. Forensic Email flags phone numbers in subject lines unless they are preceded by a label that identifies them as a non-phone identifier (such as an order number or reference number).

**Vishing Phone Number**

When a phone number appears in the body of an email alongside language about fraud, unauthorized activity, suspicious transactions, or compromised accounts, the combination is a strong vishing signal. The email creates fear — "your account has been accessed without authorization" — and provides a number to call to resolve it. The number connects to the attacker.

**Phone Number in Transaction Details**

Legitimate payment platforms — PayPal, Venmo, bank transfer systems — send receipts that confirm a payment amount and a recipient. Attackers have learned to abuse these platforms by registering fake merchant accounts or creating fake payment requests where the "merchant name" or "payee description" contains a phone number and a fake company name. The receipt email is genuine; the phone number in the payee field is not. Forensic Email detects phone numbers appearing adjacent to transaction field language (words like "merchant," "payee," "recipient," "order," "invoice") to identify this pattern.

**Fake Customer Support Hotline**

When a phone number is explicitly labeled as a customer service, help desk, or support hotline in the email body, it may be a fake number intended to intercept support calls. Real customer support numbers for any service are published on the company's official website and can be verified there. A support number appearing in an unsolicited or suspicious email should never be trusted.

**Obfuscated Phone Number**

To evade automated phone-number detection tools, attackers sometimes replace digits with visually similar letters — the digit "1" becomes the letter "I" or "l," the digit "0" becomes the letter "O." The resulting string "I-8OO-234-56I7" looks like a phone number to a human reader but does not match standard phone number patterns that filters check. Forensic Email detects this substitution pattern separately and flags it at high severity because the deliberate obfuscation is itself evidence of an intent to evade detection.

---

## CREDENTIAL HARVESTING MODULE

---

### Page: Password Request

**Heading:** Password Request

**Subheading:** This email explicitly asks you to provide your password

---

**What this indicator detects**

Forensic Email flags language in the email body that requests your password. The detection requires an explicit request verb — such as "enter," "provide," "send," "share," "submit," "confirm," "verify," "type," or "give" — to appear in the same clause as the credential term. This reduces false positives from informational and protective language ("never share your password," "your password is protected") that mention passwords without asking for them.

**Why no legitimate service ever asks for your password**

Every security professional, every bank, every email provider, and every technology company's guidelines say the same thing: we will never ask for your password. This rule is not arbitrary — it reflects the technical design of authentication systems. A legitimate service does not need your password to verify your identity or help you log in. The service stores only a cryptographic hash of your password, not the password itself. If you need to reset access, a legitimate service sends a reset link to a verified address; it does not ask you to type your old password somewhere.

**What asking for your password actually means**

An email that asks you to provide your password is either directing you to a login page (which is not asking for your password in the email itself and is handled by the link checks), or explicitly requesting that you reply with or enter your password in a form linked from the email. The second scenario has no legitimate purpose. Anyone who has your password can authenticate as you on any service that uses that password.

The risk extends beyond the immediate service. Many people reuse passwords across multiple sites. A credential harvesting attack that captures one password often captures access to many more accounts.

---

### Page: Social Security Number Request

**Heading:** Social Security Number Request

**Subheading:** This email asks you to provide your Social Security number or equivalent national identity number

---

**What this indicator detects**

Forensic Email flags language that requests a Social Security number (SSN), Social Insurance number (SIN), national identity number, or tax identification number. As with all credential harvesting indicators, a request verb must be present — patterns that warn you to protect your SSN are excluded.

**What a Social Security number is used for**

A Social Security number is the primary identifier used by US government agencies, financial institutions, credit bureaus, healthcare providers, and employers to tie records to a specific individual. It is used to open bank accounts, apply for credit, file taxes, verify employment eligibility, and access government benefits. Unlike a password, you cannot change your SSN if it is compromised.

**What happens when an SSN is stolen**

SSN theft is identity theft. An attacker who obtains your SSN and some basic personal details (name, date of birth, address — often available from other data breaches or public records) can open credit accounts in your name, file fraudulent tax returns to redirect your refund, apply for government benefits, take out loans, and in some cases obtain medical care billed to your insurance. Recovering from SSN-based identity theft typically takes years and significant effort.

**Why no email should ever request it**

The IRS, Social Security Administration, and financial institutions that legitimately need your SSN have established, secure processes for collecting it — processes that do not involve replying to an email or entering it into a web form reached by a link in an unsolicited message. The IRS contacts individuals by postal mail, not email. Any email asking for your SSN should be treated as a fraud attempt until verified through independent, official channels.

---

### Page: Credit and Debit Card Request

**Heading:** Credit and Debit Card Request

**Subheading:** This email asks you to provide credit or debit card details

---

**What this indicator detects**

Forensic Email flags language that requests credit card or debit card information, including card numbers, expiration dates, and card verification codes (CVV or CVC — the three- or four-digit security code printed on the card).

**Why card details are a primary phishing target**

Payment card credentials enable immediate, often irreversible financial loss. Unlike account passwords, which require the attacker to log into a specific service, card details can be used directly to make purchases online, create cloned physical cards, or sell to other criminals. The window between theft and use is often measured in hours.

**How this attack typically works**

The most common delivery mechanism is a link to a fake payment page. The email itself may not contain the request — it may lead to a page that mimics a bank, an online retailer, a payment service, or a government agency. However, some attacks do ask for card details directly in a reply-to form or in a web form linked from the email body, and Forensic Email's detection of the request language covers these cases.

**The CVV specifically**

The card verification code (CVV/CVC) exists precisely to verify that a person making a purchase has the physical card in hand. Legitimate payment services store your card number (in encrypted form) but never store the CVV — storing CVVs is prohibited by payment industry rules (PCI DSS). Any service asking you to "confirm" or "re-enter" your CVV via email is operating outside normal practice and should be viewed as suspicious.

---

### Page: One-Time Password and Verification Code Request

**Heading:** One-Time Password and Verification Code Request

**Subheading:** This email asks you to share a code sent to your phone or authentication app

---

**What this indicator detects**

Forensic Email flags language requesting one-time passwords (OTPs), two-factor authentication (2FA) codes, verification codes, authentication tokens, or confirmation codes. These are the short numeric or alphanumeric codes sent via SMS or generated by an authenticator app as a second layer of account security.

**What OTPs are designed to protect against**

One-time passwords are the most widely deployed form of two-factor authentication. The underlying security principle is simple: even if an attacker steals your password, they cannot log in without also having access to your phone or authenticator app in real time. The code expires within 30–60 seconds of generation, so intercepting an old code provides no value.

**Why sharing one defeats all of that protection**

The entire security model of a one-time password depends on only you seeing it. The moment you read a code aloud to someone on the phone, type it into a form controlled by someone else, or reply to an email with it, you have handed an attacker the key that was specifically designed to protect your account even after your password was stolen.

Real-time OTP theft is a well-established attack technique. An attacker presents your stolen credentials at a legitimate login page, triggering an OTP to be sent to your phone, then simultaneously calls you or sends you an email claiming to be the service requesting the code. You see a code arrive as expected, tell them the code, and the attacker uses it within seconds to complete the login — before it expires.

No legitimate service will ever ask you to share an OTP via email or over the phone. If a code arrives that you did not request, do not share it — change your account password immediately and review your recent login activity.

---

### Page: PIN Request

**Heading:** PIN Request

**Subheading:** This email asks you to provide a personal identification number

---

**What this indicator detects**

Forensic Email flags language that explicitly requests a PIN (personal identification number). A request verb must be present, so informational references to PINs — "your PIN is protected," "never share your PIN" — are not flagged.

**What a PIN is used for**

PINs are short numeric codes used to authenticate access to financial accounts (ATM withdrawals, debit card point-of-sale transactions), phone SIM cards, encrypted devices, online banking portals, and payment apps. Unlike passwords, PINs are typically four to six digits and are designed to be entered quickly on a numeric keypad.

**Why a PIN should never be shared**

The security model for PINs is the same as for passwords and OTPs: the code is only useful in combination with the card, device, or account it protects. A PIN shared over email can be used by anyone who also has access to the associated card or account — and a phishing attack that steals both the PIN and the account credentials it protects gives an attacker everything they need.

Financial institutions universally instruct customers that staff will never ask for a PIN under any circumstances, including in fraud investigations. Any email asking for a PIN is either fraudulent or represents a severe security failure by the sender.

---

### Page: Bank Account Details Request

**Heading:** Bank Account Details Request

**Subheading:** This email asks you to provide your bank account number or routing number

---

**What this indicator detects**

Forensic Email flags language requesting bank account numbers, routing numbers, IBAN (International Bank Account Number), BSB codes, or sort codes — the identifying numbers that allow funds to be transferred into or out of a specific bank account.

**What bank account details enable**

Unlike credit card details, which are primarily used to make purchases, bank account numbers and routing numbers are used to set up direct debits, initiate wire transfers, and create automated clearing house (ACH) transactions. An attacker with your account and routing numbers can, in many systems, initiate debit transactions pulling funds directly from your account, set up fraudulent direct deposits, or transfer funds out entirely in an authorized push payment fraud.

Bank account fraud is often slower to detect than card fraud because the transactions appear as legitimate bank transfers rather than card charges, and the notification systems that flag suspicious card activity may not trigger for account-level transfers.

**How this attack is typically framed**

Common scenarios include fake invoices or payment requests asking you to "update your bank account details for direct deposit," fake HR or payroll communications requesting that you change your direct deposit bank information, and fake vendor emails asking accounts-payable staff to update payment details for a supplier. This last form — known as business email compromise (BEC) — is particularly costly and is responsible for billions of dollars in fraud annually.

No legitimate organization will ask you to provide bank account details by replying to an email or entering them in a form linked from an unsolicited message.

---

## ATTACHMENTS MODULE

---

### Page: Double Extension Trick

**Heading:** Double Extension Trick

**Subheading:** An attachment uses a second file extension to disguise an executable program as a harmless file

---

**What file extensions communicate**

A file extension — the characters after the final dot in a file name — tells your operating system what type of file it is and which program to use to open it. ".pdf" opens in a PDF reader, ".docx" opens in Word, ".jpg" opens in an image viewer, ".exe" runs as a program. Users have learned, correctly, that .exe and similar executable extensions are potentially dangerous. The double extension trick exploits this awareness.

**How the trick works**

A file named "invoice.pdf.exe" has two extensions. The actual extension — the one your operating system uses to determine the file type — is ".exe," the final one. The file is an executable program. But the visible name prominently contains ".pdf," which most people recognize as a document format. File name displays in some email clients, operating systems, and web interfaces may also truncate long file names, showing only "invoice.pdf" and cutting off the ".exe" at the end.

When you double-click the file expecting to open a PDF, you run a program instead. That program may install malware, encrypt your files for ransom, open a backdoor, or steal credentials — all while the file name suggested it was a harmless document.

**Why this specific combination is flagged at critical severity**

There is no legitimate reason for a file to have both a document extension and an executable extension. Documents are not executables. This construction serves only to deceive the recipient about what the file will do when opened. Forensic Email flags this at critical severity regardless of the document extension used — any combination of a document-type extension followed by a known executable extension (.exe, .bat, .cmd, .vbs, .ps1, .scr, .hta, .jar, .msi, .pif) is treated as deliberate deception.

---

### Page: High-Risk File Type

**Heading:** High-Risk File Type

**Subheading:** An attachment has a file extension directly associated with executable programs

---

**What makes a file type high-risk**

Executable file types are programs. When you open them, they run code on your computer. That code can do anything your user account has permission to do — install software, delete files, encrypt your drive, send emails from your account, connect to remote servers, capture keystrokes, and take screenshots. The risk is not theoretical: executable email attachments are the primary delivery mechanism for ransomware, trojans, and spyware.

**File types flagged as high-risk**

Forensic Email flags attachments with extensions including:
- .exe — Windows executable program
- .bat, .cmd — Windows command scripts
- .vbs, .js — scripting languages that execute directly in Windows
- .ps1 — PowerShell script
- .scr — Windows screensaver (treated as an executable by Windows)
- .hta — HTML application (runs with elevated privileges)
- .jar — Java archive (runs as a Java application)
- .msi — Windows installer package
- .pif — program information file (another executable format)

**When would you receive one legitimately?**

Rarely. Software developers occasionally send executable files directly, but legitimate software distribution almost universally uses a download from a known website, an app store, or a software repository — not an email attachment. Security-conscious organizations block executable attachments at the mail gateway. If you receive an executable attachment unexpectedly, even from a known sender, contact the sender by another means to verify they intended to send it before opening it — the sender's account may have been compromised.

---

### Page: Macro-Enabled Document

**Heading:** Macro-Enabled Document

**Subheading:** An attachment is an Office document capable of running programs when opened

---

**What macros are**

Microsoft Office applications — Word, Excel, and PowerPoint — include a programming environment called VBA (Visual Basic for Applications) that allows documents to contain embedded programs, called macros. Macros were originally designed for legitimate automation — for example, a spreadsheet that automatically reformats data on open, or a document that fills in a template from a database. They have the same capabilities as any other program running under your user account.

**How macro-enabled documents are used as an attack vector**

Because Office documents are everyday business files that recipients are accustomed to opening, they are an attractive vehicle for malware delivery. An attacker embeds a malicious macro in a document, attaches it to an email, and relies on the recipient opening the document in Office. The macro then runs automatically (if macros are enabled in Office settings) or prompts the user with a message like "This document requires macros to display correctly — click Enable Content."

That "Enable Content" prompt is the attack's key moment. Modern Office versions disable macros by default and warn users before enabling them. Many attacks therefore include social engineering in the document itself — fake-looking protected-document warnings, urgent messages about missing content, or branded screens mimicking security prompts — designed to persuade the user to click Enable.

**File types flagged**

The macro-enabled Office formats use an "m" suffix in their extension: .docm (Word), .xlsm (Excel), .pptm (PowerPoint), and the older binary formats .doc, .xls, .ppt which can also contain macros. Forensic Email flags all of these.

---

### Page: Archive File

**Heading:** Archive File

**Subheading:** An attachment is a compressed archive whose contents cannot be inspected before opening

---

**What archive files are**

Archive formats — .zip, .rar, .7z, .tar, .gz, .tar.gz, and similar — bundle one or more files into a single compressed package. They are used legitimately to reduce file size, combine multiple files for easy transfer, and package software installers.

**Why archives are used to deliver malware**

Archives serve as a container that hides their contents from many email security tools. Basic email scanners that check file extensions cannot inspect the files inside an archive. An executable program inside a .zip file is not detectable as an executable from the archive's own extension.

Common attack scenarios using archives include zipped executables (a .zip file containing a .exe or .bat file that runs malware when extracted and opened), password-protected archives (where the attacker provides the password in the email body, so that the archive can only be opened by the recipient — this bypasses any email security tools that would otherwise scan the archive's contents), and multi-layer archives (a .zip inside a .zip, which evades scanners that only inspect one level of compression).

**Why Forensic Email flags archives at low severity**

Archives are routinely used for entirely legitimate purposes — developers share code archives, finance teams send bundled invoice files, and project teams share multi-document packages. The low severity rating reflects this ambiguity: an archive alone is not evidence of malicious intent. The indicator is surfaced so you can approach the attachment with appropriate caution and verify with the sender before extracting and opening any files inside, particularly if other indicators in the same email suggest suspicious intent.

---

## HTML MANIPULATION MODULE

---

### Page: Hidden Text

**Heading:** Hidden Text

**Subheading:** The email's HTML contains invisible content that you are not meant to see

---

**How HTML email can contain hidden content**

HTML email is rendered by your mail client like a web page. The same techniques available to web developers for showing and hiding elements are available to email authors — and can be misused to include invisible content. Common methods include setting text color to white on a white background (visually invisible), setting font size to zero, and using CSS display:none or visibility:hidden to remove elements from the rendered layout entirely.

**Why hidden text is used in phishing**

Spam and phishing filters work partly by analyzing the words in an email's content. By injecting hidden text into the HTML — text that you never see but that the filter reads — an attacker can manipulate the content profile of the message without alerting the human recipient.

Typical uses include keyword stuffing (hiding phrases from legitimate business communications, security notices, or news content to make a phishing email look statistically similar to legitimate mail), reputation poisoning (inserting large blocks of plausible text to dilute the density of suspicious phrases), and token padding (inserting unique random strings to prevent duplicate-detection filters from recognizing mass-sent identical messages as duplicates).

**Hidden Text vs. Possible Hidden Text**

Forensic Email distinguishes between two confidence levels. The Hidden Text indicator is raised when a hidden element contains more than a threshold number of words and does not exhibit the characteristics of a legitimate accessibility pattern. Long hidden text blocks with no screen-reader or preheader explanation are unlikely to serve any legitimate purpose.

The Possible Hidden Text indicator is raised for shorter hidden elements. Short hidden elements are ambiguous: they could be invisible text injected for filter evasion, but they could also be short label elements hidden for screen-reader accessibility purposes (such as "Open menu" buttons that have a visible icon but a hidden text label for assistive technology). The indicator is surfaced at low severity so you are aware of the hidden content while reflecting that it may be benign.

**What is explicitly excluded**

Forensic Email recognizes several legitimate hiding patterns and does not flag them. Email preheaders — short invisible summaries that appear in inbox previews but not in the rendered body — are a universal email production technique and are excluded when they carry the standard preheader CSS signature. Screen-reader accessibility patterns (elements with position:absolute combined with clip or clipping-path styles, or elements with well-known accessibility class names like sr-only or visually-hidden) are also excluded, because these patterns serve real accessibility purposes and do not appear in phishing email.

---

### Page: Tracking Pixels

**Heading:** Tracking Pixels

**Subheading:** This email contains a 1×1 pixel image that silently notifies the sender when you open it

---

**What a tracking pixel is**

A tracking pixel is a tiny image — exactly one pixel wide and one pixel tall — embedded in the email's HTML. When your mail client renders the HTML and loads the image, it makes a network request to the sender's server to retrieve it. That request confirms to the server that the email was opened, and the server logs the timestamp, your approximate location (derived from your IP address), the type of device and mail client you used, and how many times the email was viewed.

**Why tracking pixels are used**

Email open tracking is a standard feature of commercial email marketing platforms. Senders want to know whether their emails are being read and by how many people. Tracking pixels provide this data automatically without requiring any action from the recipient.

**The privacy concern**

Unlike clicking a link, which involves a deliberate choice, opening an email that contains a tracking pixel is an involuntary disclosure. You have not consented to inform the sender that you have read their message, confirmed that your email address is active, or shared your approximate location and device details. This information is often used to:

- Confirm that your email address is monitored and real (making it more valuable to sell to other advertisers or, in the case of spam, more likely to receive additional phishing attempts)
- Optimize the timing of follow-up messages by knowing when you check email
- Correlate your location with your email activity

**The phishing-specific concern**

In a phishing context, tracking pixels serve an additional purpose: confirming which targets on a harvested contact list actually read the email. Senders who track opens can focus their subsequent social engineering efforts on recipients who are actively reading the messages they send.

Many mail clients (including Gmail) now proxy image requests through their own servers, which prevents your IP address from being sent directly to the tracking domain. However, this does not prevent the open itself from being recorded — only the location data from being accurate.

---

### Page: Image-Heavy Email

**Heading:** Image-Heavy Email

**Subheading:** This email delivers its content primarily through images rather than readable text

---

**What the indicator detects**

Forensic Email raises this indicator when an email contains multiple images but very few readable words in its HTML text. The word count includes alt-text descriptions attached to images (because alt text represents described content that screen readers would read aloud and that represents real communicative intent), so a well-described image-rich email is less likely to be flagged than one where images carry no descriptive alt text.

**Why attackers use image-based emails**

Text-based spam and phishing filters read the words in an email to identify suspicious patterns. An email that says "Urgent: your account has been suspended — click here to verify your identity" contains dozens of signals that filters look for. But if that same message is embedded inside a JPEG image — a screenshot of the text, rendered as a picture — the filter sees only an email with an image attachment, no readable words at all.

From your perspective as a recipient, the email looks exactly the same — you see the text of the message as it was designed to appear. But the words are not in the email's HTML; they are pixels in an image that no text scanner can read.

**The accessibility gap**

Image-based emails are also problematic for accessibility: visually impaired users relying on screen readers will receive an email that appears to have no content, unless the sender has added descriptive alt text to the images. Legitimate organizations with professional communications and accessibility standards typically include real text in their emails alongside or instead of images.

**False positives**

Some legitimate marketing emails are heavily image-based because designers prefer the visual control that images give them — custom fonts, precise layouts, and branded graphics. Forensic Email applies this indicator at medium severity and supports trust-marking for specific known senders whose image-heavy format is expected and legitimate. The indicator is one signal to weigh alongside others, not a definitive judgment.
