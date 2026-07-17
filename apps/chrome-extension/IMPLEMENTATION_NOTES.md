# Chrome Extension — Implementation Notes

Tribal knowledge worth preserving outside the codebase: Gmail DOM patterns the content scripts rely on, and pitfalls accumulated during the initial implementation. The selectors are deliberately under-documented in code so the rationale lives here.

## Gmail DOM selectors and quirks

Gmail's classes are obfuscated and change occasionally, so query selectors must be defensive. Known stable patterns as of 2026:

| Target              | Selector (use as starting point, not gospel)        |
|---------------------|-----------------------------------------------------|
| Inbox thread row    | `tr.zA` (also `tr[role="row"]` inside `[role="main"]`) |
| Thread ID on a row  | Read from anchor `href` matching `#inbox/[a-f0-9]+` or `data-thread-id` |
| Open email body     | `div.a3s` (one or more — multi-message threads have one per message) |
| Right rail (sidebar)| `[role="complementary"]` or the DOM sibling of `[role="main"]` |
| URL hash for open   | `window.location.hash` matches `#inbox/THREAD_ID` or `#label/.../THREAD_ID` |
| Pagination "n of m" | No stable class. Recognized by a **locale-independent text pattern** (`looksLikePaginationText` in `content/risk-button/pagination-anchor.cjs`), not a selector — see below |

### Minimized "Risk Analysis" button and the "n of m" anchor

`content/risk-button/risk-button.js` shows a colored "Risk Analysis" pill just
left of Gmail's per-email pagination indicator (the "1 of 50" / "1–50 of 200"
range shown top-right while reading an email). Because Gmail exposes **no stable
selector, id, aria-label, or `gh` attribute** for that indicator, the anchor is
found structurally:

- **Overlay, not injection.** The button is a `position:fixed` element in
  `document.body`, positioned from the pagination indicator's `getBoundingClientRect()`.
  **Do not insert it into Gmail's toolbar:** an earlier version inserted it as a
  sibling of the count, which disturbed Gmail's width-managed pagination
  container and *clipped the "n of m" count*. Reading the rect (never writing to
  Gmail's DOM) keeps the count intact.
- **Finding the anchor (Tier 1, primary):** scan `span, div` for a small,
  **displayed** element whose trimmed text matches the pagination pattern in
  `pagination-anchor.cjs`. The pattern matches a number (or `start–end` range) +
  a short 1–5-char separator token + a total, so it works across localizations
  (`of` / `von` / `de` / `/`) and copy tweaks without depending on the English
  word "of". Gmail keeps the inbox-list toolbar (with its own count) in the page
  as a `display:none` subtree while an email is open, so matches **must** be
  filtered by `isDisplayed()` or the button anchors to an invisible element.
- **Graceful degradation:** if no displayed anchor is found, the button pins to
  the top-right corner so it never disappears; a one-time `console.warn` fires so
  selector drift is noticeable.
- **Gmail only renders the "n of m" count when an email is opened *from the
  list*.** Deep-linking or reloading directly into an email URL (no list
  context) shows just the ‹ › arrows with no count — so the button legitimately
  uses the top-right fallback in that case. This is expected, not a bug.
- Repositioned on each debounced (150 ms) `MutationObserver` pass and on
  `window` resize. The `document.querySelectorAll('span, div')` sweep is cheap
  (early length/regex rejects) and bounded by the debounce.
- All work is wrapped in try/catch so an unexpected DOM shape can never crash the
  content script.

**If Gmail changes this UI, `findPaginationAnchor()` in `risk-button.js` is the
single place to update.**

Implementation guidance:

- Use a single top-level `MutationObserver` on `document.body` with `subtree: true, childList: true`. Debounce its callback (50–100 ms) before doing any work — Gmail mutates aggressively during loads.
- Don't trust the URL hash alone for "email open" — Gmail sometimes shows a thread overlay without changing the URL. Check both: hash matches `#.+/[a-f0-9]+$` AND `document.querySelector('div.a3s')` exists.
- When pixel-removing or link-rewriting, watch each `div.a3s` with its own scoped MutationObserver — Gmail can lazy-render embedded image content after the initial DOM is built.
- The thread ID in the URL is the *thread* ID; `users.messages.list` with `q=rfc822msgid:` or `users.threads.get` is needed to map it to individual messages. For single-message threads, the thread ID = the message ID for our purposes; for multi-message threads, fetch all messages in the thread and analyze the latest, or analyze each.

## Common pitfalls to avoid

1. **Don't put the engine in the content script.** Keeps the page fast and avoids running 11 files of detection logic in every Gmail tab. Service worker is the right home.
2. **Don't run `analyzeEmailLocally` on every keystroke or scroll.** Debounce, cache by message ID, and only analyze on URL hash change or new visible row.
3. **`chrome.identity.getAuthToken` returns the same token until expiry; on 401 from the Gmail API, call `chrome.identity.removeCachedAuthToken` then retry once.**
4. **postal-mime's `parsed.from` may be undefined for malformed messages — guard every header access.**
5. **The bundle's globals collide with anything else loaded in the service worker** — give the bundle its own scope or accept the collision and don't use generic names like `_` in your wrapper code.
6. **Gmail uses iframes for some image-heavy emails.** When walking the email body, also iterate `document.querySelectorAll('iframe')` inside `div.a3s` and walk their `contentDocument` if same-origin (they usually are; Gmail uses about:blank iframes).
7. **MV3 `host_permissions` are NOT inferred from `oauth2.scopes`** — you must declare `https://gmail.googleapis.com/*` separately.
8. **`chrome.storage.sync` total quota is 102,400 bytes and per-item 8,192 bytes.** Trust-state can grow large for power users — fall back to `chrome.storage.local` if you exceed quota.
