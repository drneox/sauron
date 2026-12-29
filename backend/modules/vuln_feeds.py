# Copyright 2026 Carlos Ganoza
# SPDX-License-Identifier: Apache-2.0
"""
Public vulnerability feeds and how to read them: CISA KEV (what is exploited),
NVD (what was just published, CVSS), CVE.org (affected products and version
ranges, filled by the vendor the same day) and FIRST EPSS (likelihood).

Only public data is downloaded; nothing about the inventory is sent out.

Version matching is deterministic on purpose: the LLM summarizes advisories,
it never decides which assets are affected.
"""
from __future__ import annotations

import asyncio
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from modules import manifests
from modules.kev_check import parse_version

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_URL = "https://cveawg.mitre.org/api/cve/"
EPSS_URL = "https://api.first.org/data/v1/epss"

CRITICAL_SCORE = 9.0
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")

# (vendor regex, product regex, detected technologies, can a detected version
# be compared with the advisory's versions?). ".NET Framework 4.8" and IIS
# patch levels are not visible from outside: those are never comparable.
PRODUCTS: list[tuple[str, str, tuple[str, ...], bool]] = [
    (r"php", r"^php$", ("PHP",), True),
    (r"apache", r"^(apache )?http server$", ("Apache",), True),
    (r"apache", r"^(apache )?tomcat$", ("Tomcat",), True),
    (r"f5|nginx", r"^nginx( open source)?$", ("Nginx",), True),
    (r"openresty", r"^openresty$", ("OpenResty",), True),
    (r"litespeed", r"litespeed", ("LiteSpeed",), False),
    (r"microsoft", r"internet information services|^iis\b", ("IIS",), False),
    (r"microsoft", r"asp\.net|\.net framework|\.net( core)? \d|^(microsoft )?\.net$", ("ASP.NET", "IIS"), False),
    # "Microsoft-HTTPAPI/2.0" is HTTP.sys answering, which says nothing about IIS (it
    # is also WinRM, WCF, SSRS...), so it matches only advisories that name HTTP.sys
    (r"microsoft", r"http\.sys|http protocol stack|httpapi", ("Microsoft HTTPAPI",), False),
    (r"wordpress", r"^(wordpress( core)?|core)$", ("WordPress",), True),
    (r"drupal", r"^(drupal( core)?|core)$", ("Drupal",), True),
    (r"joomla", r"joomla", ("Joomla",), True),
    (r"adobe|magento", r"magento|adobe commerce", ("Magento",), True),
    (r"laravel", r"^(laravel( framework)?|framework)$", ("Laravel",), True),
    (r"expressjs|openjs", r"^express$", ("Express.js",), True),
    (r"django", r"^django$", ("Django",), True),
    (r"rails", r"^(ruby on )?rails$", ("Ruby on Rails",), True),
    (r"vercel", r"^next(\.js)?$", ("Next.js",), True),
]

_PLUGIN_TECH = re.compile(r"^(?P<slug>[\w\-]+) \(WP (?:plugin|theme)\)$")


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (text or "").lower())


_REGISTRIES = {"npm": "npmjs", "composer": "packagist"}


def _dependency_matches(name: str, ecosystem: str, vendor: str, product: str,
                        package: str, collection: str) -> bool:
    """A manifest package ("laravel/framework", "lodash") is the advisory's product when the
    advisory names the same package in its registry, or (composer) the same vendor/product pair."""
    registry = _REGISTRIES.get(ecosystem, "")
    if package and _norm(package) == _norm(name) and (not collection or registry in collection.lower()):
        return True
    if ecosystem == "composer" and "/" in name:
        pkg_vendor, pkg_product = name.split("/", 1)
        return _norm(vendor) == _norm(pkg_vendor) and _norm(product) == _norm(pkg_product)
    # npm advisories often give only the product: an unscoped package of that same name
    return ecosystem == "npm" and "/" not in name and len(_norm(name)) >= 4 and _norm(product) == _norm(name)


def match_product(vendor: str, product: str, techs: set[str],
                  package: str = "", collection: str = "") -> list[tuple[str, bool]]:
    """[(technology, comparable)] of `techs` that this advisory product is."""
    vendor, product = (vendor or "").strip().lower(), (product or "").strip().lower()
    out: dict[str, bool] = {}
    for vendor_re, product_re, names, comparable in PRODUCTS:
        if re.search(vendor_re, vendor) and re.search(product_re, product):
            out.update({t: comparable for t in names if t in techs})
    for tech in techs:
        dependency = manifests.parse_tech(tech)
        if dependency:
            if _dependency_matches(dependency[0], dependency[1], vendor, product, package, collection):
                out[tech] = True
            continue
        plugin = _PLUGIN_TECH.match(tech)
        if plugin:
            slug = plugin.group("slug")
            if ("wordpress.org" in (collection or "") and _norm(package) == _norm(slug)) \
                    or _norm(product) == _norm(slug):
                out[tech] = True
        # any other detected name that is literally the product (jQuery, Ghost…)
        elif tech not in out and len(_norm(tech)) >= 4 and _norm(product) == _norm(tech) \
                and not any(re.search(p, product) for _, p, names, _ in PRODUCTS if tech in names):
            out[tech] = True
    return sorted(out.items())


def affected_entries(record: dict, techs: set[str]) -> list[dict]:
    """The affected-product blocks of a CVE.org record that concern `techs`:
    [{tech, comparable, product, default, versions}]."""
    out: list[dict] = []
    containers = record.get("containers") or {}
    for block in [containers.get("cna") or {}, *(containers.get("adp") or [])]:
        for item in block.get("affected") or []:
            for tech, comparable in match_product(
                    item.get("vendor"), item.get("product"), techs,
                    item.get("packageName") or "", item.get("collectionURL") or ""):
                out.append({
                    "tech": tech, "comparable": comparable,
                    "product": item.get("product") or tech,
                    "default": item.get("defaultStatus") or "unknown",
                    "versions": [
                        {k: v.get(k) for k in ("version", "lessThan", "lessThanOrEqual") if v.get(k)}
                        for v in item.get("versions") or []
                        if v.get("status") == "affected" and v.get("versionType") != "git"
                    ][:40],
                })
    return out


_PLAIN_VERSION = re.compile(r"v?\d+(\.\d+)*")


def _strict(raw: str):
    """A version only when the whole string is one ("2.4.0 through 2.4.6" isn't)."""
    raw = (raw or "").strip()
    return parse_version(raw) if _PLAIN_VERSION.fullmatch(raw) else None


def _partial_of(version, bound) -> bool:
    """"8.2" against 8.2.37: the patch level is unknown, not older."""
    n = len(version.release)
    return n < len(bound.release) and bound.release[:n] == version.release


_COMPARATOR = re.compile(r"(<=|>=|==|=|<|>)?\s*(v?\d+(?:\.\d+)*)")


def _constraints(text: str) -> list[tuple[str, str]] | None:
    """">= 11.1.4, < 12.3.5" -> [(">=", "11.1.4"), ("<", "12.3.5")]. None when any part is
    something else (a range in words, a wildcard...): that cannot be settled."""
    out: list[tuple[str, str]] = []
    for part in text.split(","):
        m = _COMPARATOR.fullmatch(part.strip())
        if not m:
            return None
        out.append((m.group(1) or "=", m.group(2)))
    return out


def _in_expression(version, text: str) -> bool | None:
    """A version against a comparator expression. A bound that only matches the version's
    first digits ("14.2" against 14.2.25) cannot decide; a bound it clearly misses can."""
    cons = _constraints(text)
    if not cons:
        return None
    verdicts: list[bool | None] = []
    for op, raw in cons:
        bound = _strict(raw)
        if bound is None:
            return None
        if _partial_of(version, bound):
            verdicts.append(None)
            continue
        verdicts.append({"<": version < bound, "<=": version <= bound, ">": version > bound,
                         ">=": version >= bound, "=": version == bound, "==": version == bound}[op])
    if False in verdicts:
        return False
    return None if None in verdicts else True


def _in_range(version, rng: dict) -> bool | None:
    """True/False, or None when the range or the detected version can't decide."""
    low = (rng.get("version") or "").strip()
    below, upto = rng.get("lessThan"), rng.get("lessThanOrEqual")
    if not below and not upto and "," in low:
        return _in_expression(version, low)           # ">= 11.1.4, < 12.3.5"
    if not below and not upto and re.match(r"(>=|>)", low):
        return _in_expression(version, low)           # ">= 2.0"
    if low.startswith("<="):
        low, upto = "", low[2:].strip()
    elif low.startswith("<"):
        low, below = "", low[1:].strip()
    if low in ("0", "*", "n/a", "unspecified"):
        low = "" if below or upto else low
    low_v = _strict(low) if low else None
    if low and low_v is None:
        return None
    if not below and not upto:
        if low_v is None:
            return None
        return None if _partial_of(version, low_v) else version == low_v
    if low_v is not None and version < low_v:
        return None if _partial_of(version, low_v) else False
    for raw, inclusive in ((below, False), (upto, True)):
        if not raw or raw == "*":
            continue
        high = _strict(raw)
        if high is None or _partial_of(version, high):
            return None
        if version > high or (version == high and not inclusive):
            return False
    return True


def classify(detected: str | None, entries: list[dict]) -> str:
    """affected | verify | not_affected, for one technology on one host.
    Anything the data cannot settle is "verify", never "not_affected"."""
    version = parse_version(detected)
    if version is None or not entries or not all(e["comparable"] for e in entries):
        return "verify"
    unsure = False
    for entry in entries:
        if not entry["versions"] or entry["default"] == "affected":
            unsure = True
        for rng in entry["versions"]:
            inside = _in_range(version, rng)
            if inside:
                return "affected"
            unsure = unsure or inside is None
    return "verify" if unsure else "not_affected"


def cvss_of(metrics: Any) -> float | None:
    """Highest base score in either an NVD metrics object or a CVE.org list."""
    scores: list[float] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            score = node.get("baseScore")
            if isinstance(score, (int, float)):
                scores.append(float(score))
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(metrics)
    return max(scores) if scores else None


def record_summary(record: dict) -> dict:
    """title / description / cvss / published of a CVE.org record."""
    containers = record.get("containers") or {}
    cna = containers.get("cna") or {}
    descriptions = cna.get("descriptions") or []
    text = next((d.get("value") for d in descriptions if (d.get("lang") or "").startswith("en")),
                descriptions[0].get("value") if descriptions else "")
    blocks = [cna, *(containers.get("adp") or [])]
    return {
        "title": cna.get("title") or "",
        "description": text or "",
        "cvss": cvss_of([b.get("metrics") for b in blocks]),
        "published": (record.get("cveMetadata") or {}).get("datePublished"),
        "rejected": (record.get("cveMetadata") or {}).get("state") == "REJECTED",
    }


# ── network ──────────────────────────────────────────────────────────────────

def client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=120, follow_redirects=True,
                             headers={"User-Agent": "sauron-asm-vuln-feed", "Accept": "application/json"})


async def fetch_kev(http: httpx.AsyncClient) -> dict[str, dict]:
    resp = await http.get(KEV_URL)
    resp.raise_for_status()
    return {v["cveID"]: v for v in resp.json().get("vulnerabilities") or [] if v.get("cveID")}


async def fetch_recent_critical(http: httpx.AsyncClient, days: int) -> dict[str, float]:
    """{cve_id: score} of CVEs published in the last `days` with a score >= 9.
    NVD's own severity filter misses vendor-scored CVSS v4 entries, so every
    recent CVE is downloaded and filtered here."""
    now = datetime.now(timezone.utc)
    params = {
        "pubStartDate": (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000"),
        "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": 2000,
    }
    key = os.getenv("NVD_API_KEY", "").strip()
    headers = {"apiKey": key} if key else {}
    out: dict[str, float] = {}
    start = 0
    while True:
        resp = await http.get(NVD_URL, params={**params, "startIndex": start}, headers=headers)
        resp.raise_for_status()
        data = resp.json()
        page = data.get("vulnerabilities") or []
        for row in page:
            cve = row.get("cve") or {}
            score = cvss_of(cve.get("metrics"))
            if score and score >= CRITICAL_SCORE and cve.get("vulnStatus") != "Rejected":
                out[cve["id"]] = score
        start += len(page)
        if not page or start >= data.get("totalResults", 0):
            return out
        await asyncio.sleep(1 if key else 7)  # NVD rate limit


async def fetch_record(http: httpx.AsyncClient, cve_id: str) -> dict | None:
    resp = await http.get(CVE_URL + cve_id)
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    return resp.json()


async def fetch_epss(http: httpx.AsyncClient, cve_ids: list[str]) -> dict[str, float]:
    out: dict[str, float] = {}
    for i in range(0, len(cve_ids), 80):
        resp = await http.get(EPSS_URL, params={"cve": ",".join(cve_ids[i:i + 80])})
        resp.raise_for_status()
        for row in resp.json().get("data") or []:
            out[row["cve"]] = float(row["epss"])
    return out
