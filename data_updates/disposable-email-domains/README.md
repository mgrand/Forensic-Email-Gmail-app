# Disposable email providers — extraction

Extracts a curated list of disposable / temporary email providers (mailinator,
guerrillamail, 10minutemail, etc.) from the upstream
[disposable-email-domains/disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains)
repository (MIT license), for inclusion in
`DISPOSABLE_EMAIL_PROVIDERS_SET` in `src/core/Config.js`.

## Upstream

- Blocklist:
  https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf

Upstream is MIT-licensed. Redistribution within this project is permitted;
attribution is preserved in the Config.js source-comment and in this README.

**False-positive handling upstream:** the project does not publish a
separate allowlist file. Removals are handled by community PRs against
the blocklist directly. If we notice a domain in the fetched list that
we know to be legitimate, the correct fix is a PR to the upstream repo.

**Local override:** as a stop-gap, `extract.py` looks for an optional
`allowlist-local.txt` next to itself (one domain per line, `#` comments
allowed). Any listed domain is filtered from the final output. Use this
only when a bad entry blocks progress and remove it once upstream is
fixed.

## Files in this directory

| File | Committed? | Purpose |
|---|---|---|
| `README.md` | yes | This file. |
| `extract.py` | yes | The extraction script (Python 3.9+, stdlib only). |
| `disposable-domains.txt` | yes | Flat sorted list, DNS-verified. The auditable diff target across refreshes. |
| `SUMMARY.md` | yes | Counts, source URLs, `Last-Modified` timestamps, DNS-verification stats, diff-vs-previous. |
| `disposable-domains-set.js.txt` | no (gitignored) | Ready-to-paste IIFE for Config.js. Transient once landed. |
| `dns-cache.json` | no (gitignored) | Per-user cache of `{domain: {resolvable, checked}}` — makes refresh runs fast. |

## Running the extraction

```bash
cd data_updates/disposable-email-domains
python extract.py
```

The script uses only the Python standard library (`urllib.request`,
`socket`, `concurrent.futures`). No `pip install`, no clone.

**Timing.** The first run — or any run after deleting `dns-cache.json` —
DNS-verifies all ~7,800 domains and takes roughly 5–10 minutes. Subsequent
runs within `DNS_CACHE_TTL_DAYS` (default 180) reuse cached results and
finish in seconds.

Output goes to `disposable-domains.txt`, `SUMMARY.md`, and
`disposable-domains-set.js.txt`. `SUMMARY.md` reports added/removed
counts against the prior `disposable-domains.txt` and the DNS-verification
tally; the git diff on `disposable-domains.txt` is the review artifact.

## DNS verification step

Every candidate domain that survives the local-allowlist filter is
looked up via `socket.getaddrinfo` (A/AAAA, OS resolver). Two attempts
per domain; a domain that fails both attempts is dropped. Results are
cached in `dns-cache.json` (gitignored, per-user state) with an ISO
timestamp so refresh runs skip unchanged entries.

**Why this step exists:** the upstream blocklist accumulates historical
throwaway hosts, many of which are long dead. A domain that returns
NXDOMAIN can't receive mail and shouldn't consume space in
`DISPOSABLE_EMAIL_PROVIDERS_SET`. Filtering here keeps the shipped set
lean and evidence-based.

**Force re-verification:** `del data_updates\disposable-email-domains\dns-cache.json`
(PowerShell) or `rm data_updates/disposable-email-domains/dns-cache.json`
(bash), then re-run `python extract.py`.

**Tuning knobs (in `extract.py`):** `DNS_TIMEOUT_SEC` (default 5),
`DNS_WORKERS` (default 25), `DNS_CACHE_TTL_DAYS` (default 180). Lower
`DNS_WORKERS` if the local resolver rate-limits.

**Caveat:** if the machine's DNS is misconfigured or offline, this step
will incorrectly mark most domains unresolvable. Confirm the network
is up before running — spot-check that a well-known disposable domain
like `mailinator.com` survives.

## Refresh procedure

1. `cd data_updates/disposable-email-domains && python extract.py`
   - Fetches upstream, DNS-verifies each candidate, writes outputs.
   - Fast if `dns-cache.json` exists and entries are fresh.
2. `git diff data_updates/disposable-email-domains/` — review the delta.
   `SUMMARY.md` has the added/removed lists as expandable sections.
3. Open `disposable-domains-set.js.txt` and replace the corresponding
   `DISPOSABLE_EMAIL_PROVIDERS_SET` block in `src/core/Config.js`.
4. `cd tests && npm test` — confirm no regressions.
5. Commit `data_updates/disposable-email-domains/disposable-domains.txt`,
   `data_updates/disposable-email-domains/SUMMARY.md`, and
   `src/core/Config.js` together.

## Design notes

**Why alphabetical grouping by first letter in the snippet?** The existing
`MARKETING_ESPS_SET` and `EMAIL_CLICK_TRACKING_DOMAINS_SET` in `Config.js`
group by ESP company (`// Mailchimp`, `// SendGrid`, etc.) because those
sets are curated per-vendor. Disposable providers are largely unbranded
throwaways with no natural semantic grouping, so first-letter sections
(`// A`, `// B`, ...) are the closest readable analogue.

**Why the `Object.create(null)` pattern?** Matches
`EMAIL_CLICK_TRACKING_DOMAINS_SET` (`Config.js:530`) — a listed domain
that matches an `Object.prototype` property name cannot resolve to the
inherited function via prototype lookup.

**Why fetch instead of clone?** The blocklist is a single file, few tens
of KB. `urllib.request` avoids the Windows-reserved-name pitfalls that
have hit clones of larger upstream repos in this project.
