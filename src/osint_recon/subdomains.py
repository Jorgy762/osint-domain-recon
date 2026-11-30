"""
Subdomain enumeration: passive discovery via Certificate Transparency
logs, plus a short check of predictable hostnames.

How it works, in order:
  1. Query crt.sh for every certificate issued to *.{domain}. Each
     certificate lists one or more hostnames. This step is passive:
     the request goes to crt.sh, never to the target.
  2. Probe a random, nonsense hostname under the target. If it resolves,
     the domain has wildcard DNS, and any guessed name would "resolve"
     falsely. Results are flagged accordingly.
  3. Resolve the discovered names (plus a short list of common names
     like www and mail) to IPv4 addresses, in parallel and capped, so
     the report shows which hosts are still live.

Design notes:
  - Everything that decides what gets reported (scope filtering,
    current-vs-historical labels, resolution order, wildcard matching)
    lives in pure functions with no network access, so the test suite
    can exercise it with canned crt.sh responses.
  - No wordlist brute forcing. The common-name list is ten entries,
    which is indistinguishable from ordinary DNS traffic.
"""

import secrets
import time
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

import dns.exception
import dns.resolver
import requests

from .constants import (
    COMMON_SUBDOMAINS,
    CRTSH_MAX_ATTEMPTS,
    CRTSH_RETRY_DELAY_SECONDS,
    CRTSH_RETRYABLE_STATUSES,
    CRTSH_TIMEOUT_SECONDS,
    CRTSH_URL,
    DNS_TIMEOUT_SECONDS,
    DOMAIN_REGEX,
    SUBDOMAIN_RESOLVE_CAP,
    SUBDOMAIN_RESOLVE_WORKERS,
)
from .utils import _describe_subdomain, _plural

# Identify the tool to crt.sh. Being an identifiable, well-behaved client
# is good practice when using a free community service.
_HTTP_HEADERS: dict[str, str] = {
    "User-Agent": "osint-domain-recon (+https://github.com/Jorgy762/osint-domain-recon)",
}


# ============================================================================
# CERTIFICATE TRANSPARENCY: FETCH
# ============================================================================

def _query_crtsh_once(domain: str) -> tuple[list[dict[str, Any]] | None, bool]:
    """
    Make a single crt.sh request.

    Returns (data, retryable):
      data       the parsed JSON list on success, None on failure
      retryable  True if the failure looks temporary (timeout, dropped
                 connection, rate limit, overload) and is worth one more try
    """
    # requests URL-encodes the "%" wildcard to "%25" automatically.
    params = {"q": f"%.{domain}", "output": "json"}
    try:
        response = requests.get(
            CRTSH_URL, params=params, headers=_HTTP_HEADERS, timeout=CRTSH_TIMEOUT_SECONDS
        )
    # Order matters: a connect timeout is both a Timeout and a
    # ConnectionError, and the most specific message should win.
    except requests.exceptions.Timeout:
        print(f"    [!] crt.sh did not respond within {CRTSH_TIMEOUT_SECONDS} seconds")
        return None, True
    except requests.exceptions.ConnectionError as e:
        print(f"    [!] crt.sh connection failed ({type(e).__name__})")
        return None, True
    except requests.exceptions.RequestException as e:
        # Anything else (an invalid URL, for example) will not fix itself.
        print(f"    [!] crt.sh request failed ({type(e).__name__})")
        return None, False

    if response.status_code != 200:
        print(f"    [!] crt.sh returned HTTP {response.status_code}")
        return None, response.status_code in CRTSH_RETRYABLE_STATUSES

    # Under load crt.sh sometimes returns an HTML error page with a 200
    # status, so the body still has to be validated as JSON.
    try:
        data = response.json()
    except ValueError:
        print("    [!] crt.sh returned a non-JSON response")
        return None, False

    if not isinstance(data, list):
        print("    [!] crt.sh returned an unexpected response format")
        return None, False
    return data, False


def _fetch_crtsh(domain: str) -> list[dict[str, Any]] | None:
    """
    Query crt.sh for every certificate issued to subdomains of the domain,
    retrying temporary failures up to CRTSH_MAX_ATTEMPTS times in total.

    Returns the parsed JSON list on success (an empty list means crt.sh
    has no certificates for the domain). Returns None if the lookup
    itself failed, so callers can tell "no results" apart from "could
    not check".
    """
    for attempt in range(1, CRTSH_MAX_ATTEMPTS + 1):
        data, retryable = _query_crtsh_once(domain)
        if data is not None or not retryable:
            return data
        if attempt < CRTSH_MAX_ATTEMPTS:
            print(f"    [*] Retrying crt.sh in {CRTSH_RETRY_DELAY_SECONDS} seconds "
                  f"(attempt {attempt + 1} of {CRTSH_MAX_ATTEMPTS})...")
            # Called as time.sleep (not an imported sleep) so tests can
            # replace it and run without waiting.
            time.sleep(CRTSH_RETRY_DELAY_SECONDS)
    return None


# ============================================================================
# CERTIFICATE TRANSPARENCY: PARSE (pure functions, no network)
# ============================================================================

def _in_scope(name: str, domain: str, allow_apex: bool = False) -> bool:
    """
    Decide whether a hostname belongs to the target domain.

    "dev.example.com" is in scope for "example.com". "example.com.evil.net"
    and "notexample.com" are not. The apex itself only counts when
    allow_apex is set (used for wildcard certificates like *.example.com).
    """
    if name == domain:
        return allow_apex
    return name.endswith("." + domain) and DOMAIN_REGEX.match(name) is not None


def _cert_is_current(entry: dict[str, Any], now: datetime) -> bool:
    """
    Return True if the certificate's not_after date is still in the future.

    crt.sh dates look like "2027-02-14T23:59:59" with no timezone; CT
    timestamps are UTC. A missing or unparseable date counts as not
    current, so a name is only labelled current on positive evidence.
    """
    raw = entry.get("not_after")
    if not raw:
        return False
    try:
        expiry = datetime.fromisoformat(str(raw))
    except ValueError:
        return False
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    return expiry > now


def _parse_ct_entries(
    entries: list[Any], domain: str, now: datetime
) -> tuple[dict[str, bool], set[str]]:
    """
    Turn raw crt.sh results into a clean set of in-scope hostnames.

    Returns (names, wildcard_certs):
      names          maps each hostname to True if at least one unexpired
                     certificate covers it, False if it only appears on
                     expired certificates (historical).
      wildcard_certs is the set of wildcard entries (e.g. "*.example.com"),
                     kept separate because they name no specific host.
    """
    names: dict[str, bool] = {}
    wildcard_certs: set[str] = set()

    for entry in entries:
        # Defensive: skip anything that is not a certificate object.
        if not isinstance(entry, dict):
            continue
        current = _cert_is_current(entry, now)

        # name_value holds the certificate's names, newline-separated.
        # common_name usually repeats one of them; including it catches
        # the occasional certificate where it does not.
        raw_names = str(entry.get("name_value") or "").split("\n")
        raw_names.append(str(entry.get("common_name") or ""))

        for raw in raw_names:
            name = raw.strip().lower().rstrip(".")
            if not name:
                continue
            if name.startswith("*."):
                if _in_scope(name[2:], domain, allow_apex=True):
                    wildcard_certs.add(name)
                continue
            # _in_scope also rejects email addresses and other non-hostname
            # strings that sometimes appear in certificate subjects.
            if not _in_scope(name, domain):
                continue
            # A name is current if ANY certificate covering it is current.
            names[name] = names.get(name, False) or current

    return names, wildcard_certs


# ============================================================================
# RESOLUTION PLANNING (pure functions, no network)
# ============================================================================

def _select_for_resolution(
    ct_names: dict[str, bool], common_labels: Iterable[str], domain: str, cap: int
) -> tuple[list[str], list[str]]:
    """
    Order the names to resolve and split them at the cap.

    Priority order: common names first (they only mean anything if
    resolved), then names backed by current certificates, then
    historical names. Returns (to_resolve, skipped_over_cap).
    """
    common = [f"{label}.{domain}" for label in common_labels]
    current = sorted(name for name, is_current in ct_names.items() if is_current)
    historical = sorted(name for name, is_current in ct_names.items() if not is_current)
    # dict.fromkeys dedupes while keeping the priority order.
    ordered = list(dict.fromkeys(common + current + historical))
    return ordered[:cap], ordered[cap:]


def _is_wildcard_match(ips: list[str] | None, wildcard_ips: list[str]) -> bool:
    """
    Return True if a name resolved only to the wildcard DNS addresses.

    Under wildcard DNS every hostname resolves, so an answer identical to
    the wildcard answer proves nothing about whether the host exists.
    """
    return bool(ips) and bool(wildcard_ips) and set(ips) <= set(wildcard_ips)


# ============================================================================
# DNS RESOLUTION
# ============================================================================

def _resolve_a(name: str) -> list[str]:
    """
    Resolve a hostname's A records. Returns a sorted list of IPv4
    addresses, or an empty list if the name does not resolve.
    """
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = DNS_TIMEOUT_SECONDS
        resolver.lifetime = DNS_TIMEOUT_SECONDS
        return sorted(str(r) for r in resolver.resolve(name, "A"))
    except dns.exception.DNSException:
        # Covers NXDOMAIN, NoAnswer, timeouts, and missing resolver config.
        return []


def _detect_wildcard_dns(domain: str) -> list[str]:
    """
    Check whether the domain answers for hostnames that do not exist.

    Resolves a random label that no real host would use. Returns the
    addresses it resolves to (wildcard DNS is on) or an empty list
    (wildcard DNS is off).
    """
    probe = f"wildcard-check-{secrets.token_hex(6)}.{domain}"
    return _resolve_a(probe)


# ============================================================================
# STAGE COORDINATOR
# ============================================================================

def get_subdomains(domain: str) -> dict[str, Any]:
    """
    Run subdomain enumeration for the domain and return the results.

    Returned dict keys:
      ct_status         "ok" or "failed" (crt.sh lookup outcome)
      ct_name_count     unique in-scope names found in CT logs
      wildcard_certs    sorted wildcard certificate names
      wildcard_dns_ips  addresses a random label resolved to ([] = no wildcard)
      findings          list of dicts: name, sources, cert_status, ips,
                        wildcard_match
      skipped_over_cap  number of names not resolved because of the cap
    """
    print("\n[*] Enumerating Subdomains...")

    # Step 1: Certificate Transparency.
    print("    [*] Querying certificate transparency logs (crt.sh)...")
    entries = _fetch_crtsh(domain)
    if entries is None:
        ct_status = "failed"
        ct_names: dict[str, bool] = {}
        wildcard_certs: set[str] = set()
        print("    [-] Continuing with common-name checks only")
    else:
        ct_status = "ok"
        ct_names, wildcard_certs = _parse_ct_entries(entries, domain, datetime.now(timezone.utc))
        current_count = sum(ct_names.values())
        print(f"    [+] {_plural(len(ct_names), 'unique name')} in CT logs "
              f"({current_count} current, {len(ct_names) - current_count} historical)")
        if wildcard_certs:
            print(f"    [+] Wildcard certificates: {', '.join(sorted(wildcard_certs))}")

    # Step 2: wildcard DNS check, before trusting any resolution result.
    wildcard_ips = _detect_wildcard_dns(domain)
    if wildcard_ips:
        print(f"    [!] Wildcard DNS detected ({', '.join(wildcard_ips)}). "
              "Names resolving only to these addresses are unreliable.")
    else:
        print("    [+] No wildcard DNS detected")

    # Step 3: resolve, in parallel, up to the cap.
    to_resolve, skipped = _select_for_resolution(
        ct_names, COMMON_SUBDOMAINS, domain, SUBDOMAIN_RESOLVE_CAP
    )
    # Common names go first in to_resolve, so everything after them came
    # from CT (a CT name that is also a common name is counted once).
    print(f"    [*] Resolving {_plural(len(to_resolve), 'name')} "
          f"({len(COMMON_SUBDOMAINS)} common, "
          f"{len(to_resolve) - len(COMMON_SUBDOMAINS)} additional from CT)...")
    if skipped:
        print(f"    [!] {_plural(len(skipped), 'name')} over the cap of {SUBDOMAIN_RESOLVE_CAP} "
              "will be listed but not resolved")
    with ThreadPoolExecutor(max_workers=SUBDOMAIN_RESOLVE_WORKERS) as pool:
        resolved = dict(zip(to_resolve, pool.map(_resolve_a, to_resolve), strict=True))

    # Step 4: build findings. CT names are always reported (the certificate
    # is evidence on its own). Common names are reported only when they
    # resolve to something other than the wildcard answer.
    common_fqdns = {f"{label}.{domain}" for label in COMMON_SUBDOMAINS}
    findings: list[dict[str, Any]] = []
    for name in sorted(set(ct_names) | common_fqdns):
        in_ct = name in ct_names
        ips = resolved.get(name)
        wildcard_match = _is_wildcard_match(ips, wildcard_ips)
        if not in_ct and (not ips or wildcard_match):
            continue
        sources = [s for s, hit in (("ct", in_ct), ("common", name in common_fqdns)) if hit]
        findings.append({
            "name": name,
            "sources": sources,
            "cert_status": ("current" if ct_names[name] else "historical") if in_ct else None,
            "ips": ips,
            "wildcard_match": wildcard_match,
        })

    # Print one aligned line per finding.
    if findings:
        width = min(max(len(f["name"]) for f in findings), 45)
        for f in findings:
            marker, address = _describe_subdomain(f)
            tags = ", ".join(f["sources"] + ([f["cert_status"]] if f["cert_status"] else []))
            print(f"    [{marker}] {f['name']:<{width}}  {address}  ({tags})")
    else:
        print("    [-] No subdomains found")

    return {
        "ct_status": ct_status,
        "ct_name_count": len(ct_names),
        "wildcard_certs": sorted(wildcard_certs),
        "wildcard_dns_ips": wildcard_ips,
        "findings": findings,
        "skipped_over_cap": len(skipped),
    }
