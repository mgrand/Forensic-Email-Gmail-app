# TODO

## Chrome Web Store Approval (Fix 2 — OAuth restricted-scope verification)

Store submission was rejected because the reviewer couldn't sign in. Fix 1 (OAuth
Item ID / manifest key alignment to `mnpkjckk…`) is done. Fix 2 below is the
remaining blocker: the consent screen is External + Testing, so only allowlisted
test users can sign in. `gmail.readonly` is a restricted scope, so going to
production requires Google verification (~4–8 weeks). See
`apps/chrome-extension/store/web_dashboards.md` and
`apps/chrome-extension/store/demo-video-script.md`.

- [x] Fix 1 — align OAuth client Item ID and manifest `key` to the Web Store
      extension ID (`mnpkjckk…`); sign-in verified locally on the published ID.
- [x] Tidy authorized domains on the consent screen — removed `google.com`.
      Kept `markgrand.com` and `forensic-email.com`.
- [x] Record the demo video following `store/demo-video-script.md` (must show install
      with version number, consent screen with `gmail.readonly`, grant, working risk card).
- [x] Upload the video to YouTube as **Unlisted**.
- [x] Remove the leftover `gmail.addons.current.message.*` add-on scopes; only
      `gmail.readonly` remains on the consent screen.
- [x] Publish the OAuth consent screen to production ("In production").
- [x] Submit for restricted-scope verification — attached the scope justification
      (from `web_dashboards.md`) and the demo video link.
- [ ] Respond promptly to Google's verification emails; be ready to argue against a
      CASA security assessment using the on-device / no-transmission rationale.
- [ ] After Google marks the scope **Verified**: bump `version` in `manifest.json`
      (`0.10.0` → next), run `npm run package`.
- [ ] Resubmit to the Chrome Web Store with the video link and a note explaining the
      prior "Access blocked" was due to the unverified Testing-status consent screen,
      now resolved.

## Before Beta Release
- [x] Reword "No Authentication Headers" indicator — needs an explanation that will make sense to a layman
- [x] Reword "DKIM Missing" indicator — needs clarification
- [x] Reword "DMARC Not Configured" indicator — needs clarification
- [x] Reword "Complete Authentication Failure" indicator — needs editing
- [x] Investigate adding documentation links to indicator descriptions — concluded:
      link belongs in the ⓘ popover, not the core description strings (those are
      shared with the CLI and must stay plain text). See the "Learn more links"
      entry under Ideas Backlog → Sidebar UX for the implementation task.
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

## Ideas Backlog

Speculative improvements and new features not yet committed to a release milestone.

### Sidebar UX

- [ ] **Learn more links per indicator**: Add an `INDICATOR_DOC_LINKS` table
      (per-category URL) alongside `INDICATOR_EXPLANATIONS` in
      `indicator-explanations.cjs`, and have `buildExplanationPanel` in
      `sidebar.js` append a "Learn more →" anchor (`target="_blank"
      rel="noopener"`) when a URL exists for the category. Point URLs at a
      new "Indicator reference" page on forensic-email.markgrand.com with
      one heading per category (new Google Sites auto-generates heading
      anchors, so per-category deep links work). The approved popover texts
      from the beta reword pass can seed the page content. A user-initiated
      click preserves the no-data-leaves-your-machine posture — just never
      prefetch.
- [x] **Learn-more popovers per indicator**: Done — the risk card now has a
      "Hide explanations" compact mode; each indicator gets a ⓘ popover with a
      per-category "What this means" text (see
      `apps/chrome-extension/content/sidebar/indicator-explanations.cjs`). The
      pending indicator-reword pass (see "Before Beta Release") can now be done
      by editing that explanation table and/or the core description strings.
- [x] **"Copy report" button**: Done — one-click plain-text export of the full
      risk rating, summary, indicator list, and all expanded detail data
      (links, hidden elements, tracking pixels, addressees) to the clipboard
      (see `apps/chrome-extension/content/sidebar/report-text.cjs`). Gated as
      a paid feature behind the interim `fe_paid_features` switch in
      `shared/entitlements.js` — a real licensing mechanism will replace the
      body of `isFeatureAvailable()` in a future release.

### Detection engine

- [ ] **Anchor Text Mismatch — Punycode-aware compare**: Compare eTLD+1 after
      IDNA normalization on both the displayed anchor text and the resolved
      href, so `https://xn--pypal-4ve.com` shown as `paypal.com` still trips
      the anchor-mismatch flag.
- [ ] **Typosquatting — dictionary expansion + user-added brands**: Combine
      with the existing "Enlarge the brand name list" GA item. Also add a
      small "user-added brand" list in the Options page so power users can
      extend `KNOWN_BRANDS` / `PHISHING_TARGET_DOMAINS` without a code change.
- [ ] **HTML — quoted-reply zone tagging**: Attackers occasionally slip hidden
      text into a quoted-reply chain. Either strip `blockquote.gmail_quote`
      before hidden-text scoring, or score the two zones separately and tag
      which zone flagged in the indicator description.
- [ ] **Attachments — filename Unicode confusables**: Extend the existing
      confusables set (used for domain checks) to attachment filenames. The
      current double-extension check catches `invoice.pdf.exe`, but not
      right-to-left-override tricks like `invoice.pdf‮exe.doc`.
- [ ] **Config profile presets (Strict / Balanced / Relaxed)**: Add an Options
      dropdown that flips module toggles and threshold constants together as a
      single preset. Currently the only tuning is per-module on/off.

### Testing / dev workflow

- [ ] **`npm run corpus-stats`**: A small script that dumps total emails, count
      by risk rating, indicator hit counts, and false-positive rate on
      `test-emails/legitimate/`. Catches drift that isn't a spec-level
      regression (e.g. a tweak that quietly raises FP rate across the corpus).
- [ ] **MIME parser boundary fuzz fixtures**: Add a couple of malformed
      multipart / malformed-header `.eml` fixtures with a "must not throw"
      assertion. Malformed headers are a common crash vector for MIME parsers.

### Content-script lifecycle

- [ ] **Orphan teardown on extension reload/update**: When the extension is
      reloaded, updated, or re-enabled over a live Gmail tab, the old content
      script is orphaned — its `chrome.*` APIs are dead but its MutationObservers
      and risk-button code keep running. The startup injection sweep is therefore
      restricted to `chrome.runtime.onStartup` (commit `1758103`), so mid-session
      updates still require a manual Gmail refresh. Enhancement: on initialization,
      have `content/main.js` dispatch a DOM `CustomEvent` (visible across isolated
      worlds) that any older copy listens for and responds to by tearing itself
      down completely — disconnect the state-detector, inline-icons, and
      risk-button observers, remove the button and sidebar, stop the modifiers.
      With that in place the sweep can safely run on every service-worker start
      again, making extension reloads and Web Store updates seamless over open
      Gmail tabs.

### Extension packaging

- [ ] **CSP tightening in `manifest.json`**: Pin an explicit
      `content_security_policy` block — no `wasm-unsafe-eval`, explicit
      `object-src 'none'`. Defense-in-depth over the MV3 defaults.
- [ ] **Storage schema versioning**: Add a `version:` field to the
      `chrome.storage.sync` payloads (module settings, trust state). Costs
      nothing now and avoids a migration headache the first time either shape
      changes.

### New features

- [ ] **"Explain this email" export button**: A one-click composed report —
      headers of interest, the indicator list, and a plain-language summary —
      that opens as a downloadable `.txt` file. Directly useful for forwarding
      a suspicious message to an IT/security team without a screenshot.
- [ ] **Attachment sandbox preview**: For `.pdf`, `.docx`, and similar formats,
      surface risky metadata without opening the file: PDF `/OpenAction`,
      embedded JavaScript, embedded files; DOCX external template references;
      Office macro presence. All parseable client-side via `pdf.js` / `JSZip`.
      No new permissions; no cloud upload.
- [ ] **VirusTotal / URLhaus lookup (opt-in per link)**: Keep the default
      zero-external-call posture, but let the user click a per-link action in
      the sidebar to consult a URL reputation service. Because the call is
      user-initiated per link, the "no data leaves your machine" claim remains
      accurate for the default configuration.
- [ ] **Enterprise policy JSON (managed storage)**: Read module toggles and
      trust-state defaults from `chrome.storage.managed` so admins can
      pre-configure the extension via a Group Policy / MDM JSON. Small change,
      opens SMB/enterprise deployment.
- [ ] **Periodic re-scan of trusted senders**: Trust decisions become stale —
      a trusted vendor's domain gets compromised and the extension silently
      ignores it. Once a month, quietly re-run analysis on messages from
      trusted domains and downgrade or flag trust entries when new indicators
      appear.
