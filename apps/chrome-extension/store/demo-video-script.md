# Demo Video Script — OAuth Verification & Functionality

Shot-by-shot script for the demo video required by **both** Google's restricted-scope
verification (gmail.readonly) **and** the Chrome Web Store reviewer (who requested
"video evidence starting from the installation, showing the rejected version number").
Record one continuous 1080p screen capture, ~2.5–3 minutes, and upload to YouTube as
**Unlisted**. Use the same link in both submissions.

## Pre-recording checklist

- Use a clean Chrome profile signed into a Google account that **is** a test user (so
  sign-in completes), but is **not** the developer account, to show the real end-user flow.
- Have the `dist/` folder (or packaged zip) ready to load.
- Have a Gmail inbox open in another tab with at least one email that produces a visible
  risk result.
- Close unrelated tabs/extensions to keep the frame clean.

---

## Shot 1 — Intro (0:00–0:12)

**On screen:** Chrome with a single blank tab.

**Narration:**
> "This is a functionality demo for Forensic Email, a Chrome extension that analyzes Gmail
> messages for phishing and other threats. All analysis runs locally in the browser — no
> message content is ever sent to our servers or any third party. I'll show installation,
> the Google sign-in and consent flow, and the extension working on a live message."

---

## Shot 2 — Installation, showing the version number (0:12–0:35)

**On screen:** Navigate to `chrome://extensions`. Enable Developer mode if needed. Click
**Load unpacked** and select the `dist` folder. The Forensic Email card appears.

**Action:** Zoom in / pause on the extension card so the version number (`0.9.0`) and the
extension ID are clearly readable for several seconds.

**Narration:**
> "I'm installing the extension from chrome://extensions. You can see the extension card
> here — note the version number, zero-point-nine-point-zero, and the extension ID. This is
> the version currently under review."

*Satisfies the Chrome reviewer's explicit request: "video evidence starting from the
installation, showing the rejected version number."*

---

## Shot 3 — Initiate sign-in (0:35–0:50)

**On screen:** Click the Forensic Email toolbar icon. The popup opens showing "Not signed
in" with a **Sign in with Google** button. Click it.

**Narration:**
> "Clicking the extension icon opens the popup. The user is not signed in yet. I'll click
> 'Sign in with Google' to begin the OAuth flow."

---

## Shot 4 — The consent screen, showing the scope (0:50–1:15)

**On screen:** Google's OAuth consent screen appears. Pause and let it stay on screen. Make
sure the app name **"Forensic Email"** and the requested permission — **"Read your email
messages and settings"** (the `gmail.readonly` scope) — are both clearly visible.

**Action:** Briefly hover or highlight the scope line.

**Narration:**
> "Here is the Google consent screen. It shows the app name, Forensic Email, and the single
> permission the extension requests: read-only access to Gmail messages and settings — the
> gmail.readonly scope. The extension never requests permission to send, modify, or delete
> email. It only reads."

---

## Shot 5 — Grant access (1:15–1:30)

**On screen:** Select the account, click through **Continue / Allow**. Control returns to
Gmail/Chrome. The extension popup now shows **"Signed in"** with the account email.

**Narration:**
> "I'll grant access. Control returns to the browser, and the extension popup now shows the
> signed-in account. The OAuth token is held by Chrome's identity service and used only to
> call the Gmail API."

---

## Shot 6 — The extension working on a real message (1:30–2:20)

**On screen:** Switch to the Gmail tab. Open an email that yields a clear result. The risk
assessment pop-up card appears alongside the message, populated with indicators. Scroll the
card to show the detail.

**Action:** Optionally open the inbox list view briefly to show the inline risk dots on rows.

**Narration:**
> "Now the extension is working on a live message. Opening this email, Forensic Email fetches
> its raw content through the gmail.readonly scope and analyzes it on-device. The risk
> assessment card shows the findings — authentication results, suspicious links, and other
> indicators. In the inbox, each row gets a colored risk dot from the same on-device
> analysis. The message content is read, analyzed in the browser, and never transmitted off
> the device."

---

## Shot 7 — Closing statement (2:20–2:40)

**On screen:** Back on the risk card or a clean frame.

**Narration:**
> "To summarize: Forensic Email uses gmail.readonly solely to read the message the user is
> viewing, runs all analysis locally in the browser, and transmits no message content to any
> server. Thank you for reviewing."

---

## Post-recording

- Trim dead air; keep it under ~3 minutes.
- Upload to YouTube as **Unlisted**.
- Use that one link in **both** the Google restricted-scope verification form **and** the
  Chrome Web Store reviewer notes.
