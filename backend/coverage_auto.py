"""Automatic coverage scan: planning only (no I/O).

Hosts that never got a scan of their own pile up because fan-out is capped and
only looks at what is new or changed. This decides, from what the inventory
already knows, which hosts a background pass should probe and which it should
scan, inside the maintenance window the admin configured. main.py does the
queueing and keeps the counters; everything here is a pure function so the
rules can be tested without a database."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Iterable
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DEFAULT_WINDOW_START = "22:00"
DEFAULT_WINDOW_END = "06:00"
DEFAULT_DAILY_CAP = 150
DEFAULT_BATCH = 3
DEFAULT_STALE_DAYS = 30
DEFAULT_RECHECK_DOWN_DAYS = 7
PROBES_PER_TICK = 25


def parse_hhmm(value: Any, fallback: str) -> tuple[int, int]:
    """'22:30' -> (22, 30); anything else reads as the fallback."""
    for candidate in (value, fallback):
        try:
            h, m = str(candidate).strip().split(":")
            h, m = int(h), int(m)
            if 0 <= h <= 23 and 0 <= m <= 59:
                return h, m
        except (ValueError, TypeError):
            continue
    return 0, 0


def valid_hhmm(value: Any) -> bool:
    try:
        h, m = str(value).strip().split(":")
        return len(m) == 2 and 0 <= int(h) <= 23 and 0 <= int(m) <= 59
    except (ValueError, TypeError):
        return False


def valid_timezone(name: Any) -> bool:
    try:
        ZoneInfo(str(name))
        return True
    except (ZoneInfoNotFoundError, ValueError, TypeError, OSError):
        return False


def _local(now: datetime, tz_name: str) -> datetime:
    try:
        zone = ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError, TypeError, OSError):
        zone = timezone.utc
    return now.astimezone(zone)


def in_window(now: datetime, start: str, end: str, tz_name: str) -> bool:
    """Inside [start, end) in the configured timezone; a window that ends before it
    starts crosses midnight. start == end means the whole day."""
    local = _local(now, tz_name)
    s, e = parse_hhmm(start, DEFAULT_WINDOW_START), parse_hhmm(end, DEFAULT_WINDOW_END)
    cur = (local.hour, local.minute)
    if s == e:
        return True
    if s < e:
        return s <= cur < e
    return cur >= s or cur < e


def window_day(now: datetime, start: str, end: str, tz_name: str) -> str:
    """The date a night's quota belongs to: the early hours after midnight still
    count for the day the window opened."""
    local = _local(now, tz_name)
    s, e = parse_hhmm(start, DEFAULT_WINDOW_START), parse_hhmm(end, DEFAULT_WINDOW_END)
    if s > e and (local.hour, local.minute) < e:
        local = local - timedelta(days=1)
    return local.date().isoformat()


def _parse_dt(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str) and value:
        try:
            dt = datetime.fromisoformat(value)
        except ValueError:
            return None
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return None


def _interleave(groups: dict[Any, list[str]]) -> list[str]:
    """One host of each company in turn, so a company with hundreds of hosts does not
    keep the others waiting."""
    out: list[str] = []
    queues = [list(v) for _k, v in sorted(groups.items(), key=lambda kv: str(kv[0]))]
    while any(queues):
        for q in queues:
            if q:
                out.append(q.pop(0))
    return out


def plan(
    hosts: Iterable[dict],
    *,
    alive: dict[str, dict],
    done: dict[str, datetime],
    now: datetime,
    stale_days: int = DEFAULT_STALE_DAYS,
    recheck_days: int = DEFAULT_RECHECK_DOWN_DAYS,
    in_flight: set[str] = frozenset(),
    include_ips: bool = False,
    by_company: dict[Any, int] | None = None,
    company_cap: int = 0,
    scan_budget: int = 0,
    probe_budget: int = PROBES_PER_TICK,
) -> dict:
    """What to do next, and what is left.

    hosts: dicts with value, kind ("subdomain" | "ip"), company_id.
    alive: host -> {"alive": bool, "at": iso} from earlier probes.
    done: host -> when its latest completed host scan finished.

    Returns {"probe": [...], "scan": [...], "pending": {...}}. A subdomain is scanned
    only once a probe said it answers; one that does not is left alone and looked at
    again every recheck_days. `pending` counts what is still to do, ignoring budgets."""
    by_company = by_company or {}
    stale_before = now - timedelta(days=stale_days)
    recheck_before = now - timedelta(days=recheck_days)
    probe: list[str] = []
    never: dict[Any, list[str]] = {}
    stale: dict[Any, list[tuple[datetime, str]]] = {}
    counts = {"never": 0, "stale": 0, "unprobed": 0, "down": 0, "fresh": 0, "loose_ips": 0}
    company_of: dict[str, Any] = {}

    for h in hosts:
        value = (h.get("value") or "").lower()
        if not value:
            continue
        kind = h.get("kind", "subdomain")
        company = h.get("company_id")
        company_of[value] = company
        if kind == "ip":
            if not include_ips:
                continue
            counts["loose_ips"] += 1
            known = True
        else:
            info = alive.get(value)
            probed_at = _parse_dt((info or {}).get("at"))
            if info is None or probed_at is None:
                counts["unprobed"] += 1
                if value not in in_flight:
                    probe.append(value)
                continue
            if info.get("alive") is False:
                counts["down"] += 1
                if probed_at <= recheck_before and value not in in_flight:
                    probe.append(value)
                continue
            known = True
        if not known:
            continue
        last = done.get(value)
        if last is None:
            counts["never"] += 1
            never.setdefault(company, []).append(value)
        elif last <= stale_before:
            counts["stale"] += 1
            stale.setdefault(company, []).append((last, value))
        else:
            counts["fresh"] += 1

    # Never scanned first, then the stalest; each in company rotation
    ordered = _interleave({c: sorted(v) for c, v in never.items()}) + _interleave(
        {c: [name for _t, name in sorted(v)] for c, v in stale.items()})
    chosen: list[str] = []
    taken: dict[Any, int] = dict(by_company)
    for value in ordered:
        if len(chosen) >= max(scan_budget, 0):
            break
        if value in in_flight:
            continue
        company = company_of.get(value)
        if company_cap and taken.get(company, 0) >= company_cap:
            continue
        chosen.append(value)
        taken[company] = taken.get(company, 0) + 1
    return {"probe": probe[:max(probe_budget, 0)], "scan": chosen, "pending": counts}


def eta_hours(pending_scans: int, workers: int, avg_seconds: float) -> float:
    """Hours the pending scans take with `workers` running side by side."""
    if pending_scans <= 0 or workers <= 0 or avg_seconds <= 0:
        return 0.0
    return round(pending_scans * avg_seconds / workers / 3600, 1)
