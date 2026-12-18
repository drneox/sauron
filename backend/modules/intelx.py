# Copyright 2026 Carlos Ganoza
# SPDX-License-Identifier: Apache-2.0
"""
IntelX (intelx.io): which emails of a domain are known to it, and which of
those appear in its leak / paste sources.

  1. Phonebook search -> the email selectors IntelX holds for the domain.
  2. One search per email (capped) over the sources the key can read -> how many
     records, in which buckets, which collections and when.

A scan reads record metadata only, with one bounded exception: a third-party
host that carries the brand (`acme.zendesk.com`) is confirmed as "used by the
organization" only if a leaked line holds that host next to an address of the
domain — a few records are streamed, one yes/no is kept, and no line, URL or
password is stored. Credentials are shown only when a user asks (lookup).

Needs INTELX_API_KEY. INTELX_API_URL selects the plan's host (default
https://2.intelx.io; free keys use https://free.intelx.io). Switched on/off and
capped from Settings (set_config), and skipped without a key.
"""
from __future__ import annotations

import logging
import os
import re
import time
from typing import Any
from urllib.parse import urlparse

import httpx

logger = logging.getLogger(__name__)

DEFAULT_URL = "https://2.intelx.io"
DEFAULT_MAX_EMAILS = 20
PHONEBOOK_LIMIT = 1000
PHONEBOOK_DEADLINE = 30     # seconds waiting for the phonebook
SEARCH_DEADLINE = 15        # seconds waiting for one email's search
RECORDS_PER_EMAIL = 25

_config = {"enabled": True, "max_emails": DEFAULT_MAX_EMAILS}


def set_config(settings: dict | None) -> None:
    """Called by the scan runner with the app settings."""
    s = settings or {}
    enabled, cap = s.get("intelx_enabled"), s.get("intelx_max_emails")
    _config["enabled"] = enabled if isinstance(enabled, bool) else True
    _config["max_emails"] = cap if isinstance(cap, int) and 1 <= cap <= 100 else DEFAULT_MAX_EMAILS


def api_key() -> str:
    return os.getenv("INTELX_API_KEY", "").strip()


def base_url() -> str:
    return os.getenv("INTELX_API_URL", DEFAULT_URL).strip().rstrip("/") or DEFAULT_URL


class IntelXError(Exception):
    pass


def _call(http: httpx.Client, method: str, path: str, **kw) -> dict:
    resp = http.request(method, f"{base_url()}{path}", headers={"x-key": api_key()}, **kw)
    if resp.status_code == 401:
        raise IntelXError("IntelX rejected the API key (401)")
    if resp.status_code == 402:
        raise IntelXError("IntelX credits are exhausted (402)")
    if resp.status_code == 429:
        raise IntelXError("IntelX rate limit reached (429)")
    resp.raise_for_status()
    return resp.json() if resp.content else {}


def _poll(http: httpx.Client, path: str, search_id: str, deadline: int, key: str) -> list[dict]:
    """Collect `key` rows of a search until IntelX says it is done (status 1 or
    2) or the deadline passes. status 0 = rows now, 3 = nothing yet."""
    rows: list[dict] = []
    end = time.monotonic() + deadline
    while time.monotonic() < end:
        data = _call(http, "GET", path, params={"id": search_id, "limit": PHONEBOOK_LIMIT, "offset": -1})
        rows += data.get(key) or []
        if data.get("status") in (1, 2):
            break
        time.sleep(1)
    return rows


PHONEBOOK_DOMAINS, PHONEBOOK_EMAILS, PHONEBOOK_URLS = 1, 2, 3


def _phonebook(http: httpx.Client, domain: str, target: int) -> set[str]:
    """Selector values IntelX indexes for `domain` (target: 1 domains, 2 emails, 3 URLs)."""
    start = _call(http, "POST", "/phonebook/search", json={
        "term": domain, "maxresults": PHONEBOOK_LIMIT, "media": 0, "target": target, "terminate": [], "timeout": 20})
    rows = _poll(http, "/phonebook/search/result", start["id"], PHONEBOOK_DEADLINE, "selectors")
    return {str(r.get("selectorvalue") or "").strip().lower() for r in rows} - {""}


def phonebook_emails(http: httpx.Client, domain: str) -> list[str]:
    """Addresses of the domain. Leak data is untrusted text that ends up in
    reports and in what the assistants read, so only a plain mailbox syntax
    gets through: no spaces, quotes or free text, 64 characters at most."""
    ok = re.compile(r"^[a-z0-9._%+\-]{1,64}@" + re.escape(domain.lower()) + "$")
    return sorted(e for e in _phonebook(http, domain, PHONEBOOK_EMAILS) if ok.match(e))


_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def hostname_of(value: str) -> str | None:
    """The plain hostname inside a URL or bare host (scheme, user:pass@, port,
    path and query dropped), or None if it is not a DNS name (IPs included)."""
    value = (value or "").strip().lower()
    if not value or len(value) > 2048:
        return None
    if "://" not in value:
        value = "//" + value.lstrip("/")
    try:
        host = (urlparse(value).hostname or "").rstrip(".")
    except ValueError:
        return None
    return host if _HOST_RE.match(host) else None


def in_domain(host: str, domain: str) -> bool:
    domain = domain.lower()
    return host == domain or host.endswith("." + domain)


def host_of(value: str, domain: str) -> str | None:
    """The hostname inside a URL or bare host, if it is `domain` or one of its
    subdomains. Leak data is untrusted: `acme.com.evil.com`, `evilacme.com` and
    anything that is not a plain hostname are refused."""
    host = hostname_of(value)
    return host if host and in_domain(host, domain) else None


def relation_of(host: str, domain: str) -> str:
    """Why a host outside `domain` turned up next to it:
    - `tenant`: the brand is a whole label in front of someone else's domain
      (`acme.zendesk.com`, `acme.eu.atlassian.net`), the shape of a SaaS tenant.
      Only a candidate: `acme.evil.com` has the same shape, so it becomes
      `used_by_org` only once a leaked line ties it to an address of the domain
      (confirm_used_by_org);
    - `similar_name`: the name contains the brand in another way (`acme-login.net`,
      `evilacme.com`, or the full domain inside someone else's, `acme.com.evil.com`);
    - `mentioned`: the leak only mentions the domain somewhere in the URL."""
    apex = domain.lower()
    brand = apex.split(".")[0]
    if len(brand) < 4 or brand not in host:
        return "mentioned"
    labels = host.split(".")
    if apex not in host and brand in labels[:-2]:
        return "tenant"
    return "similar_name"


CONFIRM_HOSTS = 5           # tenant candidates checked per scan
CONFIRM_RECORDS = 3         # records read per candidate
CONFIRM_READ_BYTES = 1024 * 1024


def _links_host_to_domain(chunks, host: str, domain: str) -> bool:
    """True if some line holds `host` and an address of `domain`. Streams; keeps
    nothing from the lines."""
    needle = host.lower().encode()
    email = re.compile(r"(?<![\w.%+\-])[\w.%+\-]+@(?:[\w\-]+\.)*" + re.escape(domain.lower()) + r"(?![\w\-])(?!\.\w)",
                       re.IGNORECASE)

    def hit(raw: bytes) -> bool:
        return needle in raw.lower() and email.search(raw.decode("utf-8", errors="replace")) is not None

    tail = b""
    for chunk in chunks:
        *lines, tail = (tail + chunk).split(b"\n")
        if any(hit(raw) for raw in lines):
            return True
    return hit(tail)


def confirm_used_by_org(http: httpx.Client, host: str, domain: str) -> bool:
    """Does any leaked record tie `host` to an address of `domain`? Never raises."""
    try:
        start = _call(http, "POST", "/intelligent/search", json={
            "term": host, "buckets": [], "lookuplevel": 0, "maxresults": CONFIRM_RECORDS, "timeout": 5,
            "datefrom": "", "dateto": "", "sort": 4, "media": 0, "terminate": []})
        records = _poll(http, "/intelligent/search/result", start["id"], SEARCH_DEADLINE, "records")
        for rec in records[:CONFIRM_RECORDS]:
            if not rec.get("storageid"):
                continue
            params = {"type": 0, "storageid": rec.get("storageid"), "bucket": rec.get("bucket")}
            with http.stream("GET", f"{base_url()}/file/read", params=params, headers={"x-key": api_key()}) as resp:
                if resp.status_code != 200:
                    continue

                def chunks():
                    read = 0
                    for part in resp.iter_bytes(64 * 1024):
                        read += len(part)
                        yield part
                        if read >= CONFIRM_READ_BYTES:
                            return
                if _links_host_to_domain(chunks(), host, domain):
                    return True
    except (IntelXError, httpx.HTTPError, KeyError, ValueError) as e:
        logger.warning(f"[intelx] confirm {host}: {type(e).__name__}")
    return False


RELATED_LIMIT = 50


def leaked_hosts(domain: str) -> dict[str, Any]:
    """Hostnames IntelX has seen in leaked data around `domain`:
    {"subdomains": {...}, "related": {host: relation}}.

    `subdomains` are names under the domain (candidates: the subdomain module
    still resolves each one in DNS). `related` are other hosts the same records
    mention — lookalikes, sister domains, third-party sites — kept as inventory
    only: never resolved, scanned or visited. Only the hostname is kept (never
    the URL, which may carry credentials). Leaked content is read only to
    confirm a tenant-shaped host (confirm_used_by_org), capped and keeping a yes/no."""
    out: dict[str, Any] = {"subdomains": set(), "related": {}}
    if not _config["enabled"] or not api_key():
        return out
    apex = domain.lower()
    try:
        with httpx.Client(timeout=20, follow_redirects=True) as http:
            for target in (PHONEBOOK_DOMAINS, PHONEBOOK_URLS):
                for value in sorted(_phonebook(http, domain, target)):
                    host = hostname_of(value)
                    if not host or host == apex:
                        continue
                    if in_domain(host, apex):
                        out["subdomains"].add(host)
                    elif len(out["related"]) < RELATED_LIMIT:
                        out["related"][host] = relation_of(host, apex)
            tenants = sorted(h for h, r in out["related"].items() if r == "tenant")
            for i, host in enumerate(tenants):
                confirmed = i < CONFIRM_HOSTS and confirm_used_by_org(http, host, apex)
                out["related"][host] = "used_by_org" if confirmed else "similar_name"
    except (IntelXError, httpx.HTTPError, KeyError, ValueError) as e:
        logger.warning(f"[intelx] hosts of {domain}: {type(e).__name__}")
    return out


def _kind(bucket: str) -> str:
    bucket = (bucket or "").lower()
    if bucket.startswith("leaks"):
        return "leak"
    return "paste" if bucket.startswith("pastes") else "other"


def leaks_of(http: httpx.Client, email: str) -> dict | None:
    """Summary of the records IntelX holds for one email, or None if none."""
    start = _call(http, "POST", "/intelligent/search", json={
        "term": email, "buckets": [], "lookuplevel": 0, "maxresults": RECORDS_PER_EMAIL, "timeout": 5,
        "datefrom": "", "dateto": "", "sort": 4, "media": 0, "terminate": []})
    records = _poll(http, "/intelligent/search/result", start["id"], SEARCH_DEADLINE, "records")
    try:
        _call(http, "GET", "/intelligent/search/terminate", params={"id": start["id"]})
    except (IntelXError, httpx.HTTPError):
        pass  # it ends by itself
    if not records:
        return None
    dates = sorted(str(r["date"])[:10] for r in records if r.get("date"))
    sources = sorted({r.get("bucket") for r in records if r.get("bucket")})
    return {
        "email": email,
        "records": len(records),
        "kinds": sorted({_kind(s) for s in sources}),
        "sources": sources[:6],
        "names": [str(r["name"])[:80] for r in records if r.get("name")][:3],
        "first": dates[0] if dates else None,
        "last": dates[-1] if dates else None,
    }


# ── On-demand lookup of one email (the operator pressed "view") ───────────────
# Reads the leaked records themselves, so it is never called from a scan and its
# result is never stored: the caller shows it and drops it.
LOOKUP_RECORDS = 5               # records opened per email
LOOKUP_READ_BYTES = 8 * 1024 * 1024   # bytes scanned per record (files can be 100 MB)
LOOKUP_LINES = 5                 # matching lines kept per record
LOOKUP_LINE_CHARS = 300
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}$")


def _site_of(prefix: str) -> str | None:
    """Hostname if `prefix` is a single URL or host token (the site a leaked
    credential belongs to); otherwise None. Only the hostname is returned: the
    URL's userinfo, port, path and query are dropped."""
    prefix = prefix.strip()
    if not prefix or re.search(r"\s", prefix):
        return None
    candidate = prefix if "://" in prefix else "//" + prefix
    try:
        host = (urlparse(candidate).hostname or "").rstrip(".").lower()
    except ValueError:
        return None
    return host if _HOST_RE.match(host) else None


def _matching_lines(chunks, email: str) -> list[dict]:
    """Lines of a record that contain exactly `email`, as {line, host, secret}.

    The address must stand alone: `bana@x.com` or `ana@x.com.br` are other
    people, and `ana@x.com Ana Perez` or a CSV row is not a credential. A secret
    is taken only in the combo-list shapes: glued to the address by : ; or |
    (`email:pass`), or, when a site precedes the address, one token separated by
    spaces (`panel.acme.com admin@acme.com 123456`). `host` is the site that
    precedes the address (`url:email:pass`, `url email pass`) when there is one."""
    boundary = r"(?<![\w.%+\-])" + re.escape(email) + r"(?![\w\-])(?!\.\w)"
    match = re.compile(boundary, re.IGNORECASE)
    needle = email.lower().encode()
    found: list[dict] = []
    seen: set[str] = set()

    def parse(text: str) -> dict | None:
        m = match.search(text)
        if not m:
            return None
        before, after = text[:m.start()], text[m.end():]
        host = _site_of(re.sub(r"[\s:;|]+$", "", before)) if re.search(r"[\s:;|]$", before) else None
        secret = None
        glued = re.match(r"[:;|](.+)$", after)
        if glued:
            secret = glued.group(1).strip()
        elif host:
            spaced = re.match(r"\s+(\S+)$", after)
            if spaced:
                secret = spaced.group(1)
        return {"line": text, "host": host, "secret": secret or None}

    def take(raw: bytes) -> bool:
        """True once enough lines were collected."""
        if needle not in raw.lower():
            return False
        text = raw.decode("utf-8", errors="replace").strip()[:LOOKUP_LINE_CHARS]
        if text in seen:
            return False
        item = parse(text)
        if item is None:
            return False
        seen.add(text)
        found.append(item)
        return len(found) >= LOOKUP_LINES

    tail = b""
    for chunk in chunks:
        *lines, tail = (tail + chunk).split(b"\n")
        for raw in lines:
            if take(raw):
                return found
    take(tail)  # a last line with no trailing newline
    return found


def _read_lines(http: httpx.Client, record: dict, email: str) -> list[dict]:
    params = {"type": 0, "storageid": record.get("storageid"), "bucket": record.get("bucket")}
    with http.stream("GET", f"{base_url()}/file/read", params=params, headers={"x-key": api_key()}) as resp:
        if resp.status_code != 200:
            return []
        def chunks():
            read = 0
            for part in resp.iter_bytes(64 * 1024):
                read += len(part)
                yield part
                if read >= LOOKUP_READ_BYTES:
                    return
        return _matching_lines(chunks(), email)


def lookup(email: str) -> dict[str, Any]:
    """{status, records:[{source, name, date, lines:[{line, secret}]}]}; never raises."""
    email = (email or "").strip()
    if not _EMAIL_RE.match(email):
        return {"status": "error", "error": "invalid_term"}
    if not api_key():
        return {"status": "not_configured"}
    try:
        with httpx.Client(timeout=30, follow_redirects=True) as http:
            start = _call(http, "POST", "/intelligent/search", json={
                "term": email, "buckets": [], "lookuplevel": 0, "maxresults": LOOKUP_RECORDS, "timeout": 5,
                "datefrom": "", "dateto": "", "sort": 4, "media": 0, "terminate": []})
            found = _poll(http, "/intelligent/search/result", start["id"], SEARCH_DEADLINE, "records")
            records = []
            for rec in found[:LOOKUP_RECORDS]:
                lines = _read_lines(http, rec, email) if rec.get("storageid") else []
                records.append({
                    "source": rec.get("bucket"),
                    "name": str(rec.get("name") or "")[:120],
                    "date": str(rec.get("date") or "")[:10] or None,
                    "lines": lines,
                })
            return {"status": "ok", "found": len(found), "records": records}
    except IntelXError as e:
        return {"status": "error", "error": str(e)}
    except (httpx.HTTPError, KeyError, ValueError) as e:
        logger.warning(f"[intelx] lookup failed: {type(e).__name__}")
        return {"status": "error", "error": "request_failed"}


def run(domain: str) -> dict[str, Any]:
    """{checked, emails, searched, leaked:[...], error?, note?}; never raises."""
    out: dict[str, Any] = {"checked": False, "emails": [], "searched": 0, "leaked": [], "truncated": False}
    if not _config["enabled"]:
        out["note"] = "IntelX is turned off in Settings"
        return out
    if not api_key():
        out["note"] = "IntelX skipped: INTELX_API_KEY not configured"
        return out
    try:
        with httpx.Client(timeout=20, follow_redirects=True) as http:
            emails = phonebook_emails(http, domain)
            out.update(checked=True, emails=emails)
            cap = _config["max_emails"]
            out["truncated"] = len(emails) > cap
            for email in emails[:cap]:
                found = leaks_of(http, email)
                out["searched"] += 1
                if found:
                    out["leaked"].append(found)
    except IntelXError as e:
        out["error"] = str(e)
    except (httpx.HTTPError, KeyError, ValueError) as e:
        logger.warning(f"[intelx] {domain}: {type(e).__name__}: {e}")
        out["error"] = f"IntelX request failed ({type(e).__name__})"
    out["leaked"].sort(key=lambda r: -r["records"])
    return out
