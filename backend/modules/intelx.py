# Copyright 2026 Carlos Ganoza
# SPDX-License-Identifier: Apache-2.0
"""
IntelX (intelx.io): which emails of a domain are known to it, and which of
those appear in its leak / paste sources.

  1. Phonebook search -> the email selectors IntelX holds for the domain.
  2. One search per email (capped) over the sources the key can read -> how many
     records, in which buckets, which collections and when.

Only record metadata is read. The content of a leak (passwords, dumps) is never
requested, so nothing sensitive is downloaded or stored.

Needs INTELX_API_KEY. INTELX_API_URL selects the plan's host (default
https://2.intelx.io; free keys use https://free.intelx.io). Switched on/off and
capped from Settings (set_config), and skipped without a key.
"""
from __future__ import annotations

import logging
import os
import time
from typing import Any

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


def phonebook_emails(http: httpx.Client, domain: str) -> list[str]:
    start = _call(http, "POST", "/phonebook/search", json={
        "term": domain, "maxresults": PHONEBOOK_LIMIT, "media": 0, "target": 2, "terminate": [], "timeout": 20})
    rows = _poll(http, "/phonebook/search/result", start["id"], PHONEBOOK_DEADLINE, "selectors")
    suffix = "@" + domain.lower()
    found = {str(r.get("selectorvalue") or "").strip().lower() for r in rows}
    return sorted(e for e in found if e.endswith(suffix))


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
