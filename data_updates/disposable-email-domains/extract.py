#!/usr/bin/env python3
"""
Extract the disposable / temporary email provider list from
github.com/disposable-email-domains/disposable-email-domains (MIT).

Pipeline:
    1. Fetch upstream blocklist.
    2. Apply optional local allowlist (allowlist-local.txt).
    3. DNS-verify every remaining domain; drop any that does not
       resolve to at least one IP after two attempts.  Results are
       cached in dns-cache.json to make refresh runs fast.
    4. Write outputs.

Outputs (all next to this script):
    disposable-domains.txt         Flat one-per-line sorted list.
                                   The auditable artifact for diff review.
    disposable-domains-set.js.txt  Ready-to-paste IIFE block for Config.gs.
                                   Transient; gitignored.
    SUMMARY.md                     Counts, source URLs, diff-vs-previous run.
    dns-cache.json                 Per-domain resolvability + last-check
                                   timestamp.  Gitignored (per-user state).

Usage:
    python extract.py

Refresh: re-run the script; review the diff on disposable-domains.txt;
replace the corresponding block in src/core/Config.gs.  The first run
does ~7,800 DNS queries and takes ~5-10 minutes; later runs within
DNS_CACHE_TTL_DAYS reuse cached results and finish in seconds.
"""

from __future__ import annotations

import concurrent.futures
import datetime as _dt
import json
import socket
import sys
import urllib.request
from pathlib import Path

BLOCKLIST_URL = (
    "https://raw.githubusercontent.com/"
    "disposable-email-domains/disposable-email-domains/main/"
    "disposable_email_blocklist.conf"
)

# Local override. The upstream repo has no allowlist file — false-positive
# corrections are made by PR to the upstream blocklist directly.  This
# optional local file exists as an escape hatch: if we notice a domain we
# know to be legitimate has slipped into the upstream list, drop it here
# (one per line, comments with '#') until upstream fixes it.
LOCAL_ALLOWLIST = Path(__file__).parent / "allowlist-local.txt"

HERE = Path(__file__).parent
FLAT_OUT    = HERE / "disposable-domains.txt"
SNIPPET_OUT = HERE / "disposable-domains-set.js.txt"
SUMMARY_OUT = HERE / "SUMMARY.md"
DNS_CACHE   = HERE / "dns-cache.json"

# DNS-verification parameters.  Tunable if the local resolver
# rate-limits or the run is unacceptably slow.
DNS_TIMEOUT_SEC     = 5.0
DNS_WORKERS         = 25
DNS_CACHE_TTL_DAYS  = 180  # Longer than any reasonable refresh cadence.


def fetch(url: str) -> tuple[str, str]:
    """Return (body, last_modified) for a raw upstream file."""
    req = urllib.request.Request(url, headers={"User-Agent": "forensic-email/extract.py"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        body = resp.read().decode("utf-8")
        last_modified = resp.headers.get("Last-Modified", "") or ""
    return body, last_modified


def parse_conf(body: str) -> set[str]:
    """Extract lowercased domains from a .conf file.  Strips comments,
    whitespace, and blank lines."""
    out: set[str] = set()
    for raw in body.splitlines():
        line = raw.split("#", 1)[0].strip().lower()
        if line:
            out.add(line)
    return out


def format_snippet(domains: list[str]) -> str:
    """Alphabetical-by-first-character grouping, matching the readable
    style of MARKETING_ESPS_SET / EMAIL_CLICK_TRACKING_DOMAINS_SET.
    Disposable providers have no natural semantic grouping, so first-
    character sections are the closest analogue."""
    groups: dict[str, list[str]] = {}
    for d in domains:
        key = d[0].upper() if d and d[0].isalnum() else "#"
        groups.setdefault(key, []).append(d)

    lines: list[str] = []
    lines.append("// DISPOSABLE_EMAIL_PROVIDERS_SET — O(1) lookup set of disposable /")
    lines.append("// temporary email provider domains.  Entries are a mix of registered")
    lines.append("// domains ('mailinator.com') and specific FQDNs")
    lines.append("// ('0-mailer.dynv6.net' — where the reg domain 'dynv6.net' is a")
    lines.append("// legitimate DDNS provider we do not want to flag).  Consumers must")
    lines.append("// therefore try the full sender hostname first, and fall back to")
    lines.append("// _registeredDomain(host) only if that misses.")
    lines.append("//")
    lines.append("// Sourced from github.com/disposable-email-domains/disposable-email-domains")
    lines.append("// (MIT), DNS-verified locally.  Refresh procedure:")
    lines.append("// data_updates/disposable-email-domains/README.md.")
    lines.append("var DISPOSABLE_EMAIL_PROVIDERS_SET = (function () {")
    lines.append("  var s = [")

    for key in sorted(groups):
        lines.append(f"    // {key}")
        row: list[str] = []
        col = 4  # two spaces indent + start of quoted domain
        for d in groups[key]:
            token = f"'{d}',"
            # Wrap at ~78 chars for readable rows.
            if row and col + 1 + len(token) > 78:
                lines.append("    " + " ".join(row))
                row = []
                col = 4
            row.append(token)
            col += 1 + len(token)
        if row:
            lines.append("    " + " ".join(row))

    # Trim trailing comma on the very last domain literal to keep the
    # source strictly ES5-comma-free (var s = [ ..., 'zz.com' ]).
    for i in range(len(lines) - 1, -1, -1):
        stripped = lines[i].rstrip()
        if stripped.endswith("',"):
            lines[i] = stripped[:-1]  # drop the trailing comma
            break

    lines.append("  ];")
    lines.append("  // Object.create(null) so a listed domain that matches an")
    lines.append("  // Object.prototype property name cannot resolve to the inherited")
    lines.append("  // function via prototype lookup.")
    lines.append("  var set = Object.create(null);")
    lines.append("  s.forEach(function (v) { set[v] = true; });")
    lines.append("  return set;")
    lines.append("}());")
    lines.append("")
    return "\n".join(lines)


def _resolve_once(domain: str) -> bool:
    """One DNS lookup attempt (A/AAAA via the OS resolver).  Returns True
    if any address is returned.  Does not distinguish NXDOMAIN from
    SERVFAIL — the caller retries once before deciding."""
    try:
        socket.setdefaulttimeout(DNS_TIMEOUT_SEC)
        socket.getaddrinfo(domain, None)
        return True
    except (socket.gaierror, OSError):
        return False


def _resolve_with_retry(domain: str) -> bool:
    return _resolve_once(domain) or _resolve_once(domain)


def _load_dns_cache() -> dict:
    if not DNS_CACHE.exists():
        return {}
    try:
        return json.loads(DNS_CACHE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def verify_dns(domains: list[str]) -> tuple[set[str], set[str]]:
    """Split `domains` into (resolvable, unresolvable) sets.

    Uses and updates DNS_CACHE.  Cached results within DNS_CACHE_TTL_DAYS
    are reused; older entries are re-checked.  Delete the cache file to
    force a full re-check."""
    cache = _load_dns_cache()
    now = _dt.datetime.now(_dt.timezone.utc)
    ttl = _dt.timedelta(days=DNS_CACHE_TTL_DAYS)

    decided: dict[str, bool] = {}
    need_check: list[str] = []
    for d in domains:
        entry = cache.get(d)
        if entry:
            try:
                checked = _dt.datetime.fromisoformat(entry.get("checked", ""))
            except ValueError:
                checked = None
            if checked and (now - checked) < ttl:
                decided[d] = bool(entry.get("resolvable"))
                continue
        need_check.append(d)

    print(f"DNS: {len(decided)} cached, {len(need_check)} to check "
          f"(cache TTL {DNS_CACHE_TTL_DAYS} days)", file=sys.stderr)

    if need_check:
        with concurrent.futures.ThreadPoolExecutor(max_workers=DNS_WORKERS) as ex:
            futs = {ex.submit(_resolve_with_retry, d): d for d in need_check}
            for i, fut in enumerate(concurrent.futures.as_completed(futs), 1):
                d = futs[fut]
                try:
                    res = fut.result()
                except Exception:
                    res = False
                decided[d] = res
                cache[d] = {
                    "resolvable": res,
                    "checked":    now.isoformat(timespec="seconds"),
                }
                if i % 500 == 0 or i == len(need_check):
                    print(f"DNS: checked {i}/{len(need_check)}", file=sys.stderr)

        DNS_CACHE.write_text(
            json.dumps(cache, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    resolvable   = {d for d, ok in decided.items() if ok}
    unresolvable = {d for d, ok in decided.items() if not ok}
    return resolvable, unresolvable


def load_previous(path: Path) -> set[str]:
    if not path.exists():
        return set()
    return {ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()}


def main() -> None:
    print(f"fetching {BLOCKLIST_URL}", file=sys.stderr)
    block_body, block_lm = fetch(BLOCKLIST_URL)

    block = parse_conf(block_body)

    if LOCAL_ALLOWLIST.exists():
        allow = parse_conf(LOCAL_ALLOWLIST.read_text(encoding="utf-8"))
        print(f"applied local allowlist: {len(allow)} entries", file=sys.stderr)
    else:
        allow = set()

    after_allow = sorted(block - allow)
    removed_by_allow = sorted(block & allow)

    resolvable, unresolvable = verify_dns(after_allow)
    filtered = sorted(resolvable)

    previous = load_previous(FLAT_OUT)
    added   = sorted(set(filtered) - previous)
    removed = sorted(previous - set(filtered))

    FLAT_OUT.write_text("\n".join(filtered) + "\n", encoding="utf-8")
    SNIPPET_OUT.write_text(format_snippet(filtered), encoding="utf-8")

    lines = []
    lines.append("# Disposable Email Providers — extraction summary")
    lines.append("")
    lines.append(f"Extracted: {_dt.datetime.now(_dt.timezone.utc).isoformat(timespec='seconds')}")
    lines.append("")
    lines.append("## Source")
    lines.append("")
    lines.append(f"- blocklist: {BLOCKLIST_URL}")
    lines.append(f"  - upstream `Last-Modified`: `{block_lm}`")
    lines.append(f"- local allowlist: `{LOCAL_ALLOWLIST.name}` "
                 f"({'present' if LOCAL_ALLOWLIST.exists() else 'not present'})")
    lines.append("")
    lines.append("## Counts")
    lines.append("")
    lines.append(f"- Blocklist entries fetched: **{len(block)}**")
    lines.append(f"- Local allowlist entries: **{len(allow)}**")
    lines.append(f"- Blocklist entries suppressed by local allowlist: **{len(removed_by_allow)}**")
    lines.append(f"- After allowlist, before DNS check: **{len(after_allow)}**")
    lines.append(f"- Dropped as unresolvable by DNS: **{len(unresolvable)}**")
    lines.append(f"- Final list length: **{len(filtered)}**")
    lines.append("")
    lines.append("## Diff vs previous run")
    lines.append("")
    # Cap the added/removed listings so a large diff (e.g. the one-time
    # jump when the DNS-verification step is first introduced) doesn't
    # bloat SUMMARY.md into a 100 KB dump.  The authoritative diff is
    # `git diff disposable-domains.txt`.
    DIFF_LIST_CAP = 50
    if not previous:
        lines.append("_First run — no previous list to compare against._")
    else:
        lines.append(f"- Added: **{len(added)}**")
        lines.append(f"- Removed: **{len(removed)}**")
        lines.append("")
        lines.append("For the full delta, run "
                     "`git diff data_updates/disposable-email-domains/disposable-domains.txt`.")

        def _dump(section: str, items: list[str]) -> None:
            if not items:
                return
            lines.append("")
            shown = items[:DIFF_LIST_CAP]
            more  = len(items) - len(shown)
            summary = f"{section} (showing {len(shown)}"
            summary += f" of {len(items)}" if more else ""
            summary += ")"
            lines.append(f"<details><summary>{summary}</summary>")
            lines.append("")
            for d in shown:
                lines.append(f"- `{d}`")
            if more:
                lines.append(f"- ...and {more:,} more (see `disposable-domains.txt` diff).")
            lines.append("")
            lines.append("</details>")

        _dump("Added domains", added)
        _dump("Removed domains", removed)
    lines.append("")
    lines.append("## Sample (first 20)")
    lines.append("")
    for d in filtered[:20]:
        lines.append(f"- `{d}`")
    lines.append("")
    lines.append("## Data-shape notes for downstream integration")
    lines.append("")
    fqdn_count = sum(1 for d in filtered if d.count(".") >= 2)
    snippet_bytes = SNIPPET_OUT.stat().st_size if SNIPPET_OUT.exists() else 0
    lines.append(f"- **Entries containing subdomains (2+ dots): "
                 f"{fqdn_count:,} of {len(filtered):,}.** Upstream lists")
    lines.append(f"  many entries as FQDNs (`0-mailer.dynv6.net`, "
                 f"`000000000000000.theworkpc.com`), not registered")
    lines.append(f"  domains. If the consumer reduces sender domain via")
    lines.append(f"  `_registeredDomain()` before lookup, most of these")
    lines.append(f"  will never match. The lookup should try the full")
    lines.append(f"  hostname first, then optionally fall back to the")
    lines.append(f"  registered domain.")
    lines.append(f"- **Snippet file size: {snippet_bytes:,} bytes.** Larger")
    lines.append(f"  than initially estimated. Inline paste into Config.gs")
    lines.append(f"  will materially bloat the file; consider a separate")
    lines.append(f"  `src/core/DisposableDomains.gs` for review ergonomics.")
    lines.append("")
    SUMMARY_OUT.write_text("\n".join(lines), encoding="utf-8")

    print(f"wrote {FLAT_OUT}")
    print(f"wrote {SNIPPET_OUT}")
    print(f"wrote {SUMMARY_OUT}")
    print(f"final entry count: {len(filtered)}")


if __name__ == "__main__":
    main()
