# Copyright 2026 Carlos Ganoza
# SPDX-License-Identifier: Apache-2.0
"""Which host an asset belongs to.

`Asset.domain` is the company's apex row. A subdomain, ip, port, app or
neighbor already names its host in `value`; the types below do not ("WordPress",
"/.env"), so they carry `Asset.host` — the host they were observed on.
"""
from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Callable

from tortoise.transactions import in_transaction

from db import Asset, Domain, Scan

logger = logging.getLogger(__name__)

HOST_SCOPED_TYPES = ("technology", "endpoint", "exposed_file", "admin_panel")


def on_subdomain(asset: Any, apex: str) -> bool:
    """A host-scoped asset seen on something other than the apex: the apex's
    full scans never look there, so only that host's own scans can retire it."""
    return asset.type in HOST_SCOPED_TYPES and bool(asset.host) and asset.host != (apex or "").lower()


def label(asset: Any, apex: str, shown: str) -> str:
    """Display value in change lists, where the same path or technology can
    now appear once per host."""
    return f"{shown} ({asset.host})" if on_subdomain(asset, apex) else shown


async def host_scan_times(domain_ids: list[int], until: datetime | None = None) -> dict[tuple[int, str], list[datetime]]:
    """{(domain_id, host): completion times of its host scans, newest first}."""
    if not domain_ids:
        return {}
    qs = Scan.filter(domain_id__in=domain_ids, status="completed", kind="host")
    if until is not None:
        qs = qs.filter(completed_at__lte=until)
    times: dict[tuple[int, str], list[datetime]] = {}
    for row in await qs.order_by("-completed_at").values("domain_id", "scan_target", "completed_at"):
        if row["scan_target"] and row["completed_at"]:
            times.setdefault((row["domain_id"], row["scan_target"].lower()), []).append(row["completed_at"])
    return times


async def current_assets(assets: list[Asset], domains: list[Domain],
                         domain_thresholds: dict[int, datetime]) -> list[Asset]:
    """The current surface. An asset is hidden when its last sighting predates
    the 2nd-last completed scan that could have seen it: the domain's full or
    discover scans, or — for a technology, path... of a subdomain — that host's
    own scans. A subdomain that left takes its technologies and paths with it."""
    apex = {d.id: d.domain.lower() for d in domains}
    scans = await host_scan_times(list(apex))

    def stale(a: Asset, threshold: datetime | None) -> bool:
        return bool(threshold and a.last_seen_at and a.last_seen_at < threshold
                    and not (a.metadata or {}).get("manual"))

    gone_hosts = {(a.domain_id, a.value.lower()) for a in assets
                  if a.type == "subdomain" and stale(a, domain_thresholds.get(a.domain_id))}
    current: list[Asset] = []
    for a in assets:
        if on_subdomain(a, apex.get(a.domain_id, "")):
            times = scans.get((a.domain_id, a.host), [])
            if (a.domain_id, a.host) in gone_hosts or stale(a, times[1] if len(times) >= 2 else None):
                continue
        elif stale(a, domain_thresholds.get(a.domain_id)):
            continue
        current.append(a)
    return current


# ── Rows stored before Asset.host existed ─────────────────────────────────────

async def _observations(dom: Domain, extract: Callable, wanted: set[tuple[str, str]]) -> dict:
    """{(type, value): {host: sighting}} replayed from the stored scan results."""
    seen: dict[tuple[str, str], dict[str, dict]] = {}
    scans = await Scan.filter(domain_id=dom.id, status="completed") \
        .order_by("completed_at").values("id", "completed_at")
    for row in scans:  # one result in memory at a time
        result = (await Scan.filter(id=row["id"]).values("result"))[0]["result"]
        if not result or not row["completed_at"]:
            continue
        for (atype, value, host), meta in extract(dom, result).items():
            key = (atype, value[:1024])
            if key not in wanted or not host:
                continue
            sighting = seen.setdefault(key, {}).setdefault(
                host[:255], {"first_at": row["completed_at"], "first_scan": row["id"]})
            sighting.update(last_at=row["completed_at"], last_scan=row["id"], meta=meta)
    return seen


async def backfill(extract: Callable) -> dict[str, int]:
    """Give every host-scoped row without a host the host(s) it was really seen
    on, splitting rows that had merged several subdomains into the apex. Rows no
    stored scan explains stay on the apex. Idempotent: only host="" rows."""
    stats = {"assigned": 0, "split": 0}
    legacy: dict[int, list[Asset]] = {}
    for a in await Asset.filter(type__in=list(HOST_SCOPED_TYPES), host=""):
        legacy.setdefault(a.domain_id, []).append(a)
    for domain_id, rows in legacy.items():
        dom = await Domain.get(id=domain_id)
        apex = dom.domain.lower()
        seen = await _observations(dom, extract, {(a.type, a.value) for a in rows})
        async with in_transaction():
            for a in rows:
                hosts = seen.get((a.type, a.value)) or {}
                stats["assigned"] += 1
                if len(hosts) <= 1:
                    # queryset update(): save() would stamp last_seen_at "now"
                    await Asset.filter(id=a.id).update(host=next(iter(hosts), apex), last_seen_at=a.last_seen_at)
                    continue
                primary = apex if apex in hosts else min(hosts, key=lambda h: hosts[h]["first_at"])
                for host, s in hosts.items():
                    values = {"host": host, "metadata": s["meta"],
                              "first_seen_at": s["first_at"], "first_seen_scan_id": s["first_scan"],
                              "last_seen_at": s["last_at"], "last_seen_scan_id": s["last_scan"]}
                    if host == primary:
                        await Asset.filter(id=a.id).update(**values)
                        continue
                    new = await Asset.create(domain_id=domain_id, type=a.type, value=a.value, host=host,
                                             first_seen_scan_id=s["first_scan"], last_seen_scan_id=s["last_scan"])
                    await Asset.filter(id=new.id).update(**values)
                    stats["split"] += 1
    return stats
