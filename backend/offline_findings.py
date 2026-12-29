# Copyright 2026 Carlos Ganoza
# SPDX-License-Identifier: Apache-2.0
"""When a host is down, its findings that need the host to answer are put on hold as
"offline": no scan can re-check them, so they are neither open (a defect someone has to
fix) nor fixed (nothing was fixed). They leave the backlog, the score and the CVE progress,
and go back to the status they had the moment the host answers again.

Only a confirmed outage counts: CONFIRM_CHECKS probes in a row that got no answer, or a
first failed probe that nobody contradicted for CONFIRM_HOURS. A host down for RETIRE_DAYS
or whose name no longer resolves is suggested for retirement; retiring is a person's call
(the findings close as "retired", never as "fixed").

Pure rules only: the database side lives in main.py."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

OFFLINE = "offline"
RETIRED = "retired"
# What a finding may have been when its host went down, and goes back to
HOLDABLE = ("open", "accepted")

CONFIRM_CHECKS = 2
CONFIRM_HOURS = 24
RETIRE_DAYS = 30

# Findings that only exist while the host answers: what its web server, TLS, pages and
# software say. A leaked secret (js_secrets, secret_verification) stays valid with the
# host down, and DNS, mail, breach, blacklist, app or cloud findings never needed it.
HOST_MODULES = frozenset({
    "headers", "cookies", "tls", "ssl", "waf", "cors", "admin", "exposed", "robots",
    "api_exposure", "smart_fuzz", "frontend_cve", "vuln_alert", "tech", "kev", "agent",
    "nuclei", "subdomain_eval",
})
# With no DNS at all nothing is left listening either
NO_DNS_MODULES = HOST_MODULES | {"ports"}


def _parse(value) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def next_record(prev: dict | None, alive: bool, at: str) -> dict:
    """The outage bookkeeping of a new verdict: when the host went down and how many probes
    in a row found it so. An answer clears both."""
    if alive:
        return {"down_since": None, "down_checks": 0}
    prev = prev if isinstance(prev, dict) else {}
    if prev.get("at") is not None and not prev.get("alive"):
        since = prev.get("down_since") or prev.get("at")
        checks = int(prev.get("down_checks") or 1)
        # The same verdict told twice (a scan and the coverage pass at once) is still one probe
        if (prev.get("at") or "") != at:
            checks += 1
        return {"down_since": min(since, at), "down_checks": checks}
    return {"down_since": at, "down_checks": 1}


def down_since(rec: dict | None) -> str | None:
    if not isinstance(rec, dict) or rec.get("at") is None or rec.get("alive"):
        return None
    return rec.get("down_since") or rec.get("at")


def confirmed_down(rec: dict | None, now: datetime | None = None) -> bool:
    since = _parse(down_since(rec))
    if since is None:
        return False
    if int(rec.get("down_checks") or 1) >= CONFIRM_CHECKS:
        return True
    return (now or datetime.now(timezone.utc)) - since >= timedelta(hours=CONFIRM_HOURS)


def retire_suggested(rec: dict | None, now: datetime | None = None) -> bool:
    if not confirmed_down(rec, now):
        return False
    if rec.get("reason") == "no_dns":
        return True
    since = _parse(down_since(rec))
    return since is not None and (now or datetime.now(timezone.utc)) - since >= timedelta(days=RETIRE_DAYS)


def applies(module: str | None, reason: str | None) -> bool:
    """Whether a finding of this module goes on hold when its host is down for this reason."""
    return (module or "") in (NO_DNS_MODULES if reason == "no_dns" else HOST_MODULES)


def outage(rec: dict | None, now: datetime | None = None) -> dict | None:
    """What the UI shows about a host that is confirmed down; None otherwise."""
    if not confirmed_down(rec, now):
        return None
    return {"since": down_since(rec), "reason": rec.get("reason"), "checked_at": rec.get("at"),
            "retire_suggested": retire_suggested(rec, now)}


def plan(findings, records: dict[str, dict], now: datetime | None = None) -> tuple[list, list]:
    """(to_hold, to_restore) out of findings ({id, host, module, status}-like objects) and the
    alive records per host. A finding is held when its host is confirmed down and its module
    needs the host; a held one goes back when that is no longer true."""
    hold, restore = [], []
    for f in findings:
        rec = records.get((f.host or "").strip().lower())
        down = confirmed_down(rec, now) and applies(f.module, (rec or {}).get("reason"))
        if f.status in HOLDABLE and down:
            hold.append(f)
        elif f.status == OFFLINE and not down:
            restore.append(f)
    return hold, restore
