# TODO

## Before Beta Release
- [ ] Reword "No Authentication Headers" indicator — needs an explanation that will make sense to a layman
- [ ] Reword "DKIM Missing" indicator — needs clarification
- [ ] Reword "DMARC Not Configured" indicator — needs clarification
- [ ] Reword "Complete Authentication Failure" indicator — needs editing
- [ ] Investigate adding documentation links to indicator descriptions
- [ ] Reword "IP Address Links" indicator — needs clarification
- [ ] Reword "Homograph / Punycode Domains" indicator — needs clarification
- [ ] Reword "Redirect Tracking URLs" indicator — needs clarification
- [ ] Reword "Urgency Tactics" indicator — needs clarification
- [ ] Reword "Threats & Intimidation" indicator — needs clarification
- [ ] Reword "Prize / Lottery Scam" indicator — needs clarification
- [ ] Reword "Fear / Security Alert" indicator — needs clarification
- [ ] Reword "Password Request" indicator — needs clarification
- [ ] Reword "SSN Request" indicator — needs clarification
- [ ] Reword "Credit / Debit Card Request" indicator — needs clarification
- [ ] Reword "OTP / Verification Code Request" indicator — needs clarification
- [ ] Reword "PIN Request" indicator — needs clarification
- [ ] Reword "Bank Account Request" indicator — needs clarification
- [ ] Review "High-Risk File Type" indicator — check scope of the executable extensions list

## Before GA Release
- [ ] Enlarge the brand name list (KNOWN_BRANDS / PHISHING_TARGET_DOMAINS)
- [ ] Generate analysis email

## Post GA / Backlog

### New module: Header Analysis

- [ ] **Routing anomalies — private IP in Received chain**: Flag RFC-1918 addresses
      (10.x, 172.16–31.x, 192.168.x) appearing as a sending host in `Received:`
      headers where a public server is expected; suggests relaying through a
      compromised internal host.
- [ ] **Routing anomalies — Received timestamp inversion**: Each `Received:` hop
      should add time; a timestamp that goes backwards indicates header forgery.
- [ ] **Routing anomalies — excessive hop count**: Flag emails with 10 or more
      `Received:` headers; unusual for legitimate mail.
- [ ] **Envelope sender mismatch**: Flag when the `Return-Path:` domain differs
      from the `From:` domain — the bounce address doesn't match the claimed sender,
      a classic phishing signal distinct from Reply-To abuse.
- [ ] **Message-ID / From domain mismatch**: Flag when the domain in `Message-ID:`
      doesn't match the `From:` domain; bulk/phishing tools often generate IDs with
      their own infrastructure domain.
- [ ] **Message-ID uses raw IP address**: Flag `Message-ID:` values of the form
      `<...@[1.2.3.4]>`; legitimate user-generated mail uses hostnames.
- [ ] **Missing Message-ID**: RFC 5322 requires `Message-ID:` for user-generated
      mail; its absence is a signal of automated or forged sending.
- [ ] **Compromised-server indicator — PHP mailer headers**: Flag presence of
      `X-PHP-Originating-Script:` or `X-Script-Filename:` headers, which are
      injected by PHP mailers on compromised web servers and never appear in
      legitimate corporate email.
- [ ] **Compromised-server indicator — known spam X-Mailer values**: Maintain a
      list of `X-Mailer:` strings associated with known spam/phishing toolkits and
      flag matches.
- [ ] **Thread hijacking**: Flag emails where `References:` or `In-Reply-To:` is
      present but the subject line lacks a `Re:` or `Fwd:` prefix — forged thread
      context to appear part of a trusted conversation.
- [ ] **BCC-only delivery**: Flag when the recipient's address appears in neither
      `To:` nor `Cc:`; phishing campaigns commonly BCC mass targets.
- [ ] **Mailer inconsistency**: Flag when `X-Mailer:` claims a GUI client (Outlook,
      Apple Mail, etc.) but the `Received:` chain shows origination from a cloud VPS
      or PHP script.
- [ ] **X-Priority / Importance abuse**: Flag emails with `X-Priority: 1` (Highest)
      or `Importance: High` combined with financial keywords in the subject or body.
      Scammers set these headers to force a high-priority icon in the inbox, creating
      false urgency.
- [ ] **Date header timezone mismatch**: Compare the timezone offset in the `Date:`
      header against the claimed sending organization. For example, an email
      purporting to be from a US company (Intuit, PayPal, etc.) but bearing a +0530
      UTC offset is suspicious. Flag when a recognized brand name is present and the
      offset is inconsistent with that brand's known headquarters region.
