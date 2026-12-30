# Copyright 2026 Carlos Ganoza
# SPDX-License-Identifier: Apache-2.0
"""The current state of the findings, at every level: one host, one domain, one company.

One source for every report that describes "how things are now" (the company report and
its PDF, the host PDF, the analytics, the host inventory): the tracked findings, not the
lines of one scan. The report of a scan stays the picture of what that scan saw.

Rules, the same at every level:
  * open findings count (totals, grade); accepted ones are listed as accepted and do not
    count; offline ones (host down) are listed greyed and do not count. False positives,
    fixed and retired ones are not part of the current state (remediation keeps them).
  * every finding has ONE owner, so the totals add up without counting anything twice:
    a host (or IP) for what was found on it, or the domain itself for what is about the
    domain as a whole (mail, whois, leaks, its list of subdomains, apps, archives).
    A domain-level finding that names a host shows on that host as "related", uncounted.
  * the grade of every level is the scoring model of a scan (scoring.score_findings)
    applied to the open findings of that level.

Pure functions only: main.py reads the rows."""
from __future__ import annotations

from typing import Any, Iterable

from scoring import score_findings

CURRENT_STATUSES = ("open", "accepted", "offline")
SEVERITIES = ("critical", "high", "medium", "low", "info")
SCORED_CATEGORIES = ("vulnerability", "misconfiguration", "exposure")

# Modules whose findings are about the domain as a whole, never about one host
DOMAIN_MODULES = frozenset({
    "whois", "email", "dnssec", "breach", "mobile_apps", "subdomains", "wayback", "cloud_storage",
})


def owner(module: str, host: str | None, apex: str) -> str | None:
    """Who a finding belongs to: None for the domain itself, else the host (lowercase).
    A domain-level module filed on the apex is the domain's; subdomain_eval's summary lines
    (no host of their own) are the domain's too. Everything else belongs to its host."""
    h = (host or "").strip().lower()
    a = (apex or "").strip().lower()
    if h in ("", a) and (module in DOMAIN_MODULES or module == "subdomain_eval"):
        return None
    return h or a


def scores(row: dict) -> bool:
    """Whether an open finding weighs on the grade. A feed CVE counts only once the host is
    confirmed affected (by version or by a person): "to verify" says nothing yet, the same
    rule a scan's grade follows (main._alert_score_module)."""
    if row["module"] == "vuln_alert":
        return ((row.get("evidence") or {}).get("state") == "affected"
                and row["risk"] in ("critical", "high", "medium"))
    return True


def summarize(rows: Iterable[dict], evaluated: bool = True) -> dict:
    """Counts and grade of a set of findings. `open` by severity counts; `accepted` and
    `offline` are only tallied. With nothing evaluated (never scanned and nothing found)
    the grade is None: "not evaluated" must not read as a clean A."""
    rows = list(rows)
    open_rows = [r for r in rows if r["status"] == "open"]
    counts = {s: 0 for s in SEVERITIES}
    by_category = {c: 0 for c in SCORED_CATEGORIES}
    for r in open_rows:
        if r["risk"] in counts:
            counts[r["risk"]] += 1
        if r.get("category") in by_category:
            by_category[r["category"]] += 1
    out: dict[str, Any] = {
        "open": counts,
        "open_total": sum(counts.values()),
        "accepted": sum(1 for r in rows if r["status"] == "accepted"),
        "offline": sum(1 for r in rows if r["status"] == "offline"),
        "by_category": by_category,
        "score": None, "grade": None, "overall_risk": None,
    }
    if evaluated or rows:
        sc = score_findings((r["module"], r["risk"], r.get("category")) for r in open_rows if scores(r))
        out.update(score=sc["score"], grade=sc["grade"], overall_risk=sc["overall_risk"])
    return out


def build(domains: list[dict], rows: list[dict], host_scans: dict[int, dict[str, Any]] | None = None,
          domain_scans: dict[int, Any] | None = None) -> dict:
    """The consolidated tree of a company.

    `domains`: [{"id", "domain", "holder"}] (holder = the hidden domain that owns the IPs
    no name points to: listed as "IPs without a host", not as a domain).
    `rows`: the findings in CURRENT_STATUSES, dicts with id, domain_id, module, text, risk,
    category, status, host (and anything else the caller wants carried along).
    `host_scans`: {domain_id: {host: when its last host scan completed}};
    `domain_scans`: {domain_id: when its last full scan completed}. A host or a domain that
    was really scanned gets a grade even with no findings (the apex's own is its full scan).

    Returns {"summary", "domains": [{"domain", "holder", "summary", "domain_findings",
    "hosts": [{"host", "summary", "findings", "related"}]}]}; every row gets "owner"."""
    host_scans = host_scans or {}
    domain_scans = domain_scans or {}
    apex_of = {d["id"]: d["domain"].lower() for d in domains}
    named = sorted(((d["domain"].lower(), d["id"]) for d in domains if not d.get("holder")),
                   key=lambda x: -len(x[0]))

    def home(host: str, fallback: int) -> int:
        """The domain a host belongs to by its name (longest apex it falls under), so one
        asset is ONE row even when a scan filed it under another domain of the company."""
        for apex, did in named:
            if host == apex or host.endswith("." + apex):
                return did
        return fallback

    own: dict[int, list[dict]] = {d["id"]: [] for d in domains}
    hosts: dict[int, dict[str, list[dict]]] = {d["id"]: {} for d in domains}
    for r in rows:
        if r["domain_id"] not in own:
            continue
        o = owner(r["module"], r.get("host"), apex_of[r["domain_id"]])
        r["owner"] = o
        if o is None:
            own[r["domain_id"]].append(r)
        else:
            hosts[home(o, r["domain_id"])].setdefault(o, []).append(r)
    scanned: dict[int, dict[str, Any]] = {d["id"]: {} for d in domains}
    for did, per_host in host_scans.items():
        if did not in scanned:
            continue
        for k, when in (per_host or {}).items():
            if not when:
                continue
            k = k.lower()
            bucket = scanned[home(k, did)]
            bucket[k] = max(when, bucket[k]) if bucket.get(k) else when
    for d in domains:
        full_at = domain_scans.get(d["id"])
        if full_at and not d.get("holder"):
            apex, bucket = apex_of[d["id"]], scanned[d["id"]]
            bucket[apex] = max(full_at, bucket[apex]) if bucket.get(apex) else full_at
    all_own = [r for d in domains for r in own[d["id"]]]

    out_domains = []
    for d in domains:
        did = d["id"]
        apex = apex_of[did]
        dh, ds = hosts[did], scanned[did]
        for name in ds:
            dh.setdefault(name, [])
        host_items = []
        for name in sorted(dh, key=lambda h: (h != apex, h)):
            related = [r for r in all_own if name != apex_of[r["domain_id"]] and name in (r.get("text") or "").lower()]
            host_items.append({
                "host": name,
                "summary": summarize(dh[name], evaluated=bool(ds.get(name))),
                "findings": dh[name],
                "related": related,
                "evaluated_at": ds.get(name),
            })
        full_at = domain_scans.get(did)
        domain_eval = full_at or max(
            (h["evaluated_at"] for h in host_items if h["evaluated_at"]), default=None)
        mine = own[did] + [r for h in host_items for r in h["findings"]]
        out_domains.append({
            "domain": d["domain"],
            "domain_id": did,
            "holder": bool(d.get("holder")),
            "summary": summarize(mine, evaluated=bool(domain_eval)),
            "domain_findings": own[did],
            "hosts": host_items,
            "evaluated_at": domain_eval,
        })
    any_eval = any(x["evaluated_at"] for x in out_domains)
    return {"summary": summarize(rows, evaluated=any_eval), "domains": out_domains}


def host_view(tree: dict, host: str) -> dict | None:
    """One host out of the tree: its own findings (they count) and the related ones."""
    key = host.strip().lower()
    for d in tree["domains"]:
        for h in d["hosts"]:
            if h["host"] == key:
                return {**h, "domain": d["domain"]}
    return None
