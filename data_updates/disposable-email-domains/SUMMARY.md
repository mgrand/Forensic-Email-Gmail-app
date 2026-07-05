# Disposable Email Providers — extraction summary

Extracted: 2026-07-05T02:52:25+00:00

## Source

- blocklist: https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf
  - upstream `Last-Modified`: ``
- local allowlist: `allowlist-local.txt` (not present)

## Counts

- Blocklist entries fetched: **7860**
- Local allowlist entries: **0**
- Blocklist entries suppressed by local allowlist: **0**
- After allowlist, before DNS check: **7860**
- Dropped as unresolvable by DNS: **4540**
- Final list length: **3320**

## Diff vs previous run

- Added: **0**
- Removed: **0**

For the full delta, run `git diff data_updates/disposable-email-domains/disposable-domains.txt`.

## Sample (first 20)

- `0-mail.com`
- `0-mailer.dynv6.net`
- `000000000000000.theworkpc.com`
- `000webmail.ddnss.de`
- `01022.hk`
- `01130.hk`
- `0815.ru`
- `092088.xyz`
- `0box.eu`
- `0cd.cn`
- `0clickemail.com`
- `0rg.fr`
- `0w.ro`
- `0wnd.net`
- `0wnd.org`
- `1-mintue-mail.ddnsgeek.com`
- `1-tm.com`
- `10inbox.online`
- `10mail.com`
- `10mail.org`

## Data-shape notes for downstream integration

- **Entries containing subdomains (2+ dots): 264 of 3,320.** Upstream lists
  many entries as FQDNs (`0-mailer.dynv6.net`, `000000000000000.theworkpc.com`), not registered
  domains. If the consumer reduces sender domain via
  `_registeredDomain()` before lookup, most of these
  will never match. The lookup should try the full
  hostname first, then optionally fall back to the
  registered domain.
- **Snippet file size: 59,313 bytes.** Larger
  than initially estimated. Inline paste into Config.gs
  will materially bloat the file; consider a separate
  `src/core/DisposableDomains.gs` for review ergonomics.
