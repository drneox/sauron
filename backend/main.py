# Copyright 2026 Carlos Ganoza
# SPDX-License-Identifier: Apache-2.0
"""
ASM (Attack Surface Management) - FastAPI Backend
Main application entry point
"""
import asyncio
import httpx
import csv
import hashlib
import ipaddress
import asset_import
import io
import json
import logging
import math
import os
import re
import time
import uuid
from contextlib import asynccontextmanager
from datetime import date as _date, datetime, timedelta, timezone
from typing import Any, Callable, Literal
from urllib.parse import quote, urlparse

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from tortoise.expressions import Q
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel, Field, field_validator

load_dotenv()

# Modules
from modules import pdf_report
from version import __version__
from host_priority import host_priority
import finding_scope
import asset_hosts
import vuln_alerts
import domain_merge
import finding_fingerprint
import learned_paths
import coverage_auto
import offline_findings
import consolidated
from scoring import (
    CATEGORY_SCORE_WEIGHT,
    DEFAULT_FINDING_CATEGORY,
    FINDING_CATEGORIES,
    MODULE_FINDING_CATEGORY,
    FINDING_RISK_LEVELS,
    RISK_ORDER,
    finding_category as _finding_category,
    finding_risk,
    line_risk,
    grade_of_score as _grade_of_score,
    max_risk as _max_risk,
    overall_score as _overall_score,
)
from modules import (
    attack_chains,
    attack_map,
    chain_review,
    whois_lookup,
    dns_enum,
    subdomain_enum,
    port_scan,
    ssl_check,
    headers_check,
    email_security,
    tech_fingerprint,
    alive as alive_probe,
    breach_check,
    intelx,
    exposed_files,
    blacklist_check,
    cors_check,
    cookie_security,
    js_secrets,
    secret_verification,
    waf_detect,
    robots_sitemap,
    dnssec_check,
    admin_discovery,
    tls_audit,
    frontend_cve,
    cloud_metadata,
    api_exposure,
    wayback_secrets,
    nuclei_integration,
    kev_check,
    subdomain_eval,
    smart_fuzz,
    ai_summary,
    audit_log,
    tools_runner,
    agent_scan,
    chat_assistant,
    chat_guardrails,
    domain_discovery,
    mobile_apps,
    reverse_ip,
    notify,
    proxy_pool,
)

from db import AppSetting, Asset, AssetHistory, AuditEvent, Company, Domain, Endpoint, Finding, LearnedPath, Scan, Schedule, Subdomain, User, VulnAlert, VulnCheckResult, close_db, init_db
from modules import compliance
from modules import manifests
from modules import triage
from modules.common import (
    DEFAULT_USER_AGENT, MAX_USER_AGENT_LEN, clean_user_agent, set_user_agent,
)
from scan_queue import ScanQueue
from auth import (
    AUTH_ENABLED,
    AuthMiddleware,
    bearer_token,
    current_user,
    hash_legacy_tokens,
    hash_password,
    issue_token,
    require_role,
    resolve_token_user,
    revoke_token,
    revoke_user_tokens,
    user_id_of,
    verify_password,
    ROLES,
    DEV_USER,
)

# ── Logging ────────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("asm")

# ── In-memory live-progress store ─────────────────────────────────────────────
# Only scans in flight (queued/running) live here; completed scans are persisted
# to the DB and removed from this dict.
SCANS: dict[str, dict] = {}

# Ephemeral store for company-name -> domain discovery jobs (never persisted).
DISCOVERIES: dict[str, dict] = {}

scan_queue = ScanQueue()

# ── Rate limiting (POST /api/scan): 10 requests/minute per IP ─────────────────
RATE_LIMIT_MAX = 10
RATE_LIMIT_WINDOW = 60.0
_rate_hits: dict[str, list[float]] = {}

# ── Rate limiting (POST /api/discover): per-IP, env-tunable ──────────────────
DISCOVER_RATE_LIMIT_MAX = int(os.getenv("DISCOVER_RATE_LIMIT_MAX", "30"))
_discover_rate_hits: dict[str, list[float]] = {}

# ── Rate limiting (POST /api/chat): soft, 10 messages/minute per IP ──────────
CHAT_RATE_LIMIT_MAX = 10
_chat_rate_hits: dict[str, list[float]] = {}


def _rate_limit_ok(ip: str) -> bool:
    return _rate_limit_check(ip, _rate_hits, RATE_LIMIT_MAX)


def _discover_rate_limit_ok(ip: str) -> bool:
    return _rate_limit_check(ip, _discover_rate_hits, DISCOVER_RATE_LIMIT_MAX)


def _chat_rate_limit_ok(ip: str) -> bool:
    return _rate_limit_check(ip, _chat_rate_hits, CHAT_RATE_LIMIT_MAX)


def _rate_limit_check(ip: str, hits_store: dict[str, list[float]], max_hits: int) -> bool:
    now = time.time()
    hits = [t for t in hits_store.get(ip, []) if now - t < RATE_LIMIT_WINDOW]
    if len(hits) >= max_hits:
        hits_store[ip] = hits
        return False
    hits.append(now)
    hits_store[ip] = hits
    return True


async def _recover_interrupted_scans() -> list[tuple[str, str, int | None]]:
    """Startup sweep for scans the previous process left queued/running.

    The queue lives in memory, so a restart (deploy, crash) loses them. Each one
    is marked interrupted WITH the reason recorded, and full/host/discover scans
    from the last 24h are re-queued once automatically — otherwise a scheduled
    scan lost to a restart would not run again until its next interval. A scan
    that is itself an automatic retry is never re-queued (no crash loops).
    Returns (new_scan_id, target, domain_id) for the caller to enqueue once the
    workers are up."""
    rows = await Scan.filter(status__in=["queued", "running"]).select_related("domain")
    if not rows:
        return []
    now = datetime.now(timezone.utc)
    requeue: list[tuple[str, str, int | None]] = []
    for row in rows:
        was = row.status
        info = {
            "was": was,
            "at": now.isoformat(),
            "reason": ("the backend restarted before the scan started" if was == "queued"
                       else "the backend restarted while the scan was running"),
            "requeued_as": None,
        }
        is_recent = row.started_at is not None and now - row.started_at < timedelta(hours=24)
        if row.kind in ("full", "host", "discover") and is_recent:
            already_retry = await Scan.filter(result__contains={"interrupted": {"requeued_as": row.id}}).exists()
            if not already_retry:
                target = row.scan_target or row.domain.domain
                new_id = _create_scan_entry(target, row.domain_id, kind=row.kind, created_by=row.created_by)
                await _insert_queued_scan(new_id, target, row.domain_id)
                requeue.append((new_id, target, row.domain_id))
                info["requeued_as"] = new_id
        row.status = "interrupted"
        row.result = {"interrupted": info}
        await row.save()
    logger.info(f"Recovered {len(rows)} leftover scan(s): marked interrupted, {len(requeue)} re-queued automatically")
    return requeue


# ── Lifespan: DB, queue workers, scheduler ─────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    upgraded = await hash_legacy_tokens()
    if upgraded:
        logger.info(f"Migrated {upgraded} legacy plaintext auth token(s) to sha256 at rest")
    try:
        await finding_fingerprint.ensure_current()
    except Exception:
        logger.exception("Finding fingerprint re-keying failed (will retry on next start)")
    try:
        stats = await asset_hosts.backfill(_extract_asset_candidates)
        if stats["assigned"]:
            logger.info(f"Assets attributed to their host: {stats}")
    except Exception:
        logger.exception("Attributing assets to hosts failed (will retry on next start)")
    try:
        await _apply_scoring_model()
    except Exception:
        logger.exception("Applying the scoring model failed (will retry on next start)")
    try:
        await _rescore_alert_scores(force=True)     # grades follow the confirmed CVE findings
    except Exception:
        logger.exception("Re-scoring with the alert findings failed (will retry on next start)")
    to_requeue = await _recover_interrupted_scans()
    await scan_queue.start(_run_and_persist_scan)
    for new_id, target, domain_id in to_requeue:
        await scan_queue.enqueue(new_id, target, domain_id)
    scheduler = asyncio.create_task(_scheduler_loop())
    yield
    scheduler.cancel()
    await asyncio.gather(scheduler, return_exceptions=True)
    await scan_queue.stop()
    await close_db()


# ── FastAPI App ────────────────────────────────────────────────────────────────
app = FastAPI(
    title="Sauron API",
    description="Sauron — attack surface management with AI agent",
    version=__version__,
    lifespan=lifespan,
)

SLOW_REQUEST_SECONDS = float(os.getenv("SLOW_REQUEST_SECONDS", "1") or 1)


class TimingMiddleware:
    """How long each API answer took: a Server-Timing header (the browser's Network tab shows
    it) and a log line for the slow ones, to find what is slow on a big instance. Only the path
    is logged, never the query or the body. Plain ASGI, so streamed answers are untouched."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        start = time.perf_counter()
        status = {"code": 0}

        async def send_timed(message):
            if message["type"] == "http.response.start":
                status["code"] = message.get("status", 0)
                ms = (time.perf_counter() - start) * 1000
                message = {**message, "headers": [*message.get("headers", []),
                                                  (b"server-timing", f"app;dur={ms:.0f}".encode())]}
            await send(message)

        try:
            await self.app(scope, receive, send_timed)
        finally:
            took = time.perf_counter() - start
            if took >= SLOW_REQUEST_SECONDS:
                logger.warning("Slow request: %s %s -> %s in %.2fs",
                               scope.get("method"), scope.get("path"), status["code"], took)


# Innermost: it times the handler, not the gates in front of it
app.add_middleware(TimingMiddleware)

# Baseline auth gate (no-op unless AUTH_ENABLED=true). Registered before CORS
# so CORSMiddleware stays outermost and decorates its 401 responses too.
app.add_middleware(AuthMiddleware)

# Edge gate (IP whitelist + HTTP Basic, no-op unless configured). Runs inside
# CORS but BEFORE the Bearer auth middleware.
from edge_gate import EdgeGateMiddleware
app.add_middleware(EdgeGateMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:5174", "http://localhost:3000",
                   "http://127.0.0.1:5173", "http://127.0.0.1:5174"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)


def _public_ipv4(v: str) -> str | None:
    """The address if `v` is a public IPv4, else None. Private, loopback,
    link-local and reserved ranges are never scannable from here."""
    try:
        ip = ipaddress.ip_address(v.strip())
    except ValueError:
        return None
    return str(ip) if ip.version == 4 and ip.is_global else None


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _normalize_host_target(v: str) -> str:
    """A hostname (as _normalize_domain) or a public IPv4 for an IP scan."""
    bare = v.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    if _is_ip(bare):
        ip = _public_ipv4(bare)
        if ip is None:
            raise ValueError(f"'{bare}' is not a public IPv4 address")
        return ip
    return _normalize_domain(v)


def _normalize_domain(v: str) -> str:
    v = v.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    if not DOMAIN_RE.match(v):
        raise ValueError(f"'{v}' is not a valid domain name")
    return v


# ── Models ─────────────────────────────────────────────────────────────────────
def _validate_modules_allowlist(v: list[str] | None, allowed: set[str]) -> list[str] | None:
    if v is None:
        return v
    if not v:
        raise ValueError("modules must not be empty")
    if len(v) > MODULE_SCAN_MAX:
        raise ValueError(f"modules accepts at most {MODULE_SCAN_MAX} entries")
    unknown = sorted(set(v) - allowed)
    if unknown:
        raise ValueError(f"Unknown or non-runnable module(s): {', '.join(unknown)}")
    return v


class ScanRequest(BaseModel):
    domain: str
    company_name: str | None = None
    # None = not specified → falls back to the agent_mode_default setting
    agent_mode: bool | None = None
    # True = vulnerability-only scan: skip pure discovery modules and evaluate
    # the already-inventoried assets as-is. None = use the settings default.
    skip_discovery: bool | None = None
    # Manual module scan: run ONLY these modules (kind="module").
    modules: list[str] | None = None

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, v: str) -> str:
        return _normalize_domain(v)

    @field_validator("modules")
    @classmethod
    def validate_modules(cls, v: list[str] | None) -> list[str] | None:
        return _validate_modules_allowlist(v, set(MODULE_SCANNABLE))


class AgentScanRequest(BaseModel):
    domain: str
    company_name: str | None = None
    max_steps: int | None = None
    # "deep": full deterministic scan, then the agent (default).
    # "recon": agent only, from scratch (kind="agent": no score, no rating).
    mode: str = "deep"

    @field_validator("mode")
    @classmethod
    def validate_mode(cls, v: str) -> str:
        if v not in ("deep", "recon"):
            raise ValueError("mode must be 'deep' or 'recon'")
        return v

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, v: str) -> str:
        return _normalize_domain(v)

    @field_validator("max_steps")
    @classmethod
    def validate_max_steps(cls, v: int | None) -> int | None:
        if v is not None and v < 1:
            raise ValueError("max_steps must be >= 1")
        return v


class ScanResponse(BaseModel):
    scan_id: str
    domain: str
    message: str


class CompanyCreateRequest(BaseModel):
    name: str

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Company name cannot be empty")
        return v


class DomainCreateRequest(BaseModel):
    domain: str

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, v: str) -> str:
        return _normalize_domain(v)


class ScheduleRequest(BaseModel):
    # All fields optional: None means "leave unchanged". Clients changing the
    # vuln scan track send interval_hours/enabled/agent_mode; discovery-only
    # updates send just the discover_* fields so per-domain vuln schedules
    # are not clobbered (e.g. company-wide "schedule discovery for all").
    interval_hours: int | None = None
    enabled: bool | None = None
    agent_mode: bool | None = None
    discover_enabled: bool | None = None
    discover_interval_hours: int | None = None

    @field_validator("interval_hours", "discover_interval_hours")
    @classmethod
    def validate_interval(cls, v: int | None) -> int | None:
        if v is not None and v < 1:
            raise ValueError("interval hours must be >= 1")
        return v


class DiscoverRequest(BaseModel):
    company_name: str

    @field_validator("company_name")
    @classmethod
    def validate_company_name(cls, v: str) -> str:
        v = v.strip()
        if not (2 <= len(v) <= 100):
            raise ValueError("company_name must be between 2 and 100 characters")
        return v


# Scoring model (categories, weights, score formula, grade caps) lives in scoring.py


# ── Scanner orchestrator (sync — runs in a worker thread) ──────────────────────
# Modules whose results feed the asset inventory; after each of them finishes,
# the assets it produces are upserted immediately (incremental inventory).
ASSET_PRODUCING_MODULES = {
    "subdomains", "dns", "ports", "js_secrets", "tech",
    "admin", "exposed", "mobile_apps", "reverse_ip", "smart_fuzz",
}

# Lightweight discovery pass: builds the full asset inventory (subdomains, IPs,
# ports, endpoints/paths via fuzzing + JS mining, tech, apps, neighbors) without
# the risk-evaluation modules (ssl/tls/blacklist/breach/nuclei...).
DISCOVER_MODULES = {
    "whois", "dns", "subdomains", "reverse_ip",
    "tech", "robots", "js_secrets", "exposed", "admin", "api_exposure",
    "mobile_apps", "smart_fuzz",   # path fuzzing IS surface mapping
}

# Pure surface-mapping modules skipped when a scan runs with skip_discovery
# (vulnerability-only mode: evaluate the inventoried assets as-is).
SKIP_ON_VULN_ONLY = {"whois", "subdomains", "reverse_ip", "mobile_apps"}

# Host scan (kind="host", launched per-asset via POST /api/host-scan): only
# modules that evaluate a single host. Discovery-scope modules (subdomain enum,
# whois, email, mobile apps, leaks, wayback...) don't apply to one host, and
# the chained subdomain_eval step is skipped (host scans discover nothing new).
# An IP has no name to resolve, no TLS name, no virtual host: only the modules
# that work on the address itself make sense.
IP_SCAN_MODULES = {"ports", "blacklist"}

# An IP can also serve web on its own (a default site, an admin panel by address),
# with no hostname involved. These modules probe http(s)://<ip> on the default
# ports, so they run only after `ports` saw 80 or 443 open. ssl and tls are left
# out: they judge the certificate against a hostname, and an IP has none, so every
# certificate would read as "rejected".
IP_WEB_MODULES = {
    "headers", "cors", "cookies", "tech", "waf", "robots", "admin", "exposed",
    "frontend_cve", "js_secrets", "api_exposure", "nuclei", "kev",
}
IP_ALL_MODULES = IP_SCAN_MODULES | IP_WEB_MODULES
DEFAULT_WEB_PORTS = (80, 443)   # what a bare http(s)://<ip> reaches
# Ports of the scanner's list that speak HTTP(S), and any other port whose banner
# opens like an HTTP response, are web too: they get their own pass as ip:port
WEB_LIKE_PORTS = {3000, 4848, 5601, 7474, 8080, 8443, 8888, 9000, 9200, 15672, 28017}
MAX_EXTRA_WEB_PORTS = 4


def _web_targets(ip: str, ports_result: Any) -> list[str]:
    """Where the web modules should look on `ip`: the bare IP when 80 or 443 is open
    (modules try https, then http), plus `ip:port` for each other web port. Empty
    when nothing web is open. Unknown (the ports module did not run or failed) is
    the bare IP: the modules fail fast if nothing answers."""
    if not isinstance(ports_result, dict) or ports_result.get("status") in (None, "error", "skipped"):
        return [ip]
    targets: list[str] = []
    extra: list[int] = []
    for p in ports_result.get("open_ports") or []:
        if not isinstance(p, dict) or not isinstance(p.get("port"), int):
            continue
        port = p["port"]
        if port in DEFAULT_WEB_PORTS:
            if not targets:
                targets.append(ip)
        elif port in WEB_LIKE_PORTS or str(p.get("banner") or "").upper().startswith("HTTP/"):
            extra.append(port)
    return targets + [f"{ip}:{port}" for port in sorted(extra)[:MAX_EXTRA_WEB_PORTS]]


def _run_on_web_targets(func, targets: list[str]) -> dict:
    """One module over every web target of an IP, as a single result: findings of a
    non-default port carry `[port N]`, lists are joined, the risk is the highest."""
    runs: list[tuple[str, dict]] = []
    last_error: Exception | None = None
    for target in targets:
        try:
            res = func(target)
        except Exception as e:   # one port failing must not lose the others
            last_error = e
            continue
        if isinstance(res, dict):
            runs.append((target, res))
    if not runs:
        if last_error is not None:
            raise last_error
        return {"status": "error", "error": "no result", "findings": [], "risk": "low"}

    def tagged(target: str, res: dict) -> list:
        port = target.rpartition(":")[2] if ":" in target else None
        return [f"{f} [port {port}]" if port and isinstance(f, str) else f for f in res.get("findings") or []]

    merged = dict(runs[0][1])
    merged["findings"] = tagged(*runs[0])
    risks = [merged.get("risk", "low")]
    ok = merged.get("status") not in ("error", "skipped")
    for target, res in runs[1:]:
        merged["findings"] += tagged(target, res)
        risks.append(res.get("risk", "low"))
        ok = ok or res.get("status") not in ("error", "skipped")
        for key, value in res.items():
            if key in ("findings", "risk", "status"):
                continue
            if isinstance(value, list) and isinstance(merged.get(key), list):
                merged[key] = merged[key] + [v for v in value if v not in merged[key]]
            elif key not in merged:
                merged[key] = value
    merged["risk"] = _max_risk(*risks)
    if ok and merged.get("status") in ("error", "skipped"):
        merged["status"] = "ok"
    merged["web_targets"] = [t for t, _ in runs]
    return merged

HOST_SCAN_MODULES = {
    "dns", "ssl", "tls", "headers", "cors", "cookies",
    "alive", "tech", "waf", "robots", "admin", "frontend_cve",
    "js_secrets", "secret_verification", "smart_fuzz", "blacklist",
    "exposed", "api_exposure", "ports", "reverse_ip", "nuclei", "kev",
}

# Every module the orchestrator can run, in execution order. Used by the
# settings API (enabled_modules map) and its validation.
SCAN_MODULE_NAMES = [
    "whois", "dns", "dnssec", "subdomains", "ssl", "tls", "headers", "cors",
    "cookies", "email", "alive", "tech", "mobile_apps", "waf", "robots", "admin",
    "frontend_cve", "js_secrets", "secret_verification", "smart_fuzz", "blacklist",
    "exposed", "breach", "cloud_storage", "api_exposure", "wayback", "ports",
    "reverse_ip", "nuclei", "kev", "subdomain_eval",
]

# Modules runnable standalone via a manual module scan (kind="module").
# subdomain_eval is chained to the subdomains module and cannot run alone.
MODULE_SCANNABLE = [n for n in SCAN_MODULE_NAMES if n != "subdomain_eval"]
MODULE_SCAN_MAX = 5

# ── App settings (admin-editable, persisted in app_settings) ──────────────────
SETTINGS_KEYS = ("enabled_modules", "agent_default_steps", "default_interval_hours",
                 "chain_eval_enabled", "chain_eval_max_targets",
                 "chain_eval_fuzz", "chain_eval_scope",
                 "fanout_enabled", "fanout_max_targets", "fanout_scope", "fanout_ips_with_host",
                 "agent_mode_default", "auto_discover_domains",
                 "smart_fuzz_enabled", "smart_fuzz_max_requests",
                 "tools_subfinder", "tools_httpx", "tools_katana",
                 "tools_naabu", "tools_trufflehog",
                 "discovery_enabled", "vuln_scan_enabled",
                 "default_discover_interval_hours", "skip_discovery_default",
                 "ai_domain_suggestions", "constellation_enabled", "user_agent", "mobile_apps_by_name",
                 "browser_detect_enabled",
                 "audit_retention_days", "triage_enabled", "learned_auto_approve",
                 "vuln_feed_interval_hours", "vuln_verify_enabled", "vuln_verify_auto",
                 "intelx_enabled", "intelx_max_emails", "breach_sources",
                 "coverage_auto_enabled", "coverage_window_start", "coverage_window_end",
                 "coverage_timezone", "coverage_daily_cap", "coverage_batch", "coverage_stale_days",
                 "coverage_include_ips", "coverage_recheck_down_days", "coverage_company_cap")
DEFAULT_AGENT_STEPS = 15
DEFAULT_INTERVAL_HOURS = 24
DEFAULT_AUDIT_RETENTION_DAYS = 90
DEFAULT_VULN_FEED_HOURS = 6
DEFAULT_DISCOVER_INTERVAL_HOURS = 720  # 30 days
DEFAULT_CHAIN_EVAL_MAX = 10
DEFAULT_FANOUT_MAX = 5
# Cap on modules running concurrently against one target within a single
# scan — stays polite to the target (no unbounded burst of ~28 simultaneous
# requests) while still gaining most of the parallel-execution speedup.
# Compounds with SCAN_WORKERS (how many whole scans run at once): worst case
# is SCAN_WORKERS * MODULE_CONCURRENCY simultaneous requests system-wide,
# converging on one target if those scans happen to share a domain (e.g. a
# full scan plus the host scans fan-out queued for its subdomains).
MODULE_CONCURRENCY = int(os.getenv("MODULE_CONCURRENCY", "6"))
DEFAULT_SMART_FUZZ_MAX_REQUESTS = 2000
SMART_FUZZ_MAX_REQUESTS_CAP = 10000


def _int_in(value: Any, low: int, high: int, default: int) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and low <= value <= high else default


def _default_timezone() -> str:
    name = os.getenv("TZ", "").strip()
    return name if name and coverage_auto.valid_timezone(name) else "UTC"


def _default_enabled_modules() -> dict[str, bool]:
    return {name: True for name in SCAN_MODULE_NAMES}


def _merge_settings(stored: dict[str, Any]) -> dict[str, Any]:
    """Stored rows over defaults; unknown/garbage values fall back to defaults."""
    enabled = _default_enabled_modules()
    saved = stored.get("enabled_modules")
    if isinstance(saved, dict):
        for name, flag in saved.items():
            if name in enabled:
                enabled[name] = bool(flag)
    steps = stored.get("agent_default_steps")
    interval = stored.get("default_interval_hours")
    chain_enabled = stored.get("chain_eval_enabled")
    chain_max = stored.get("chain_eval_max_targets")
    chain_fuzz = stored.get("chain_eval_fuzz")
    chain_scope = stored.get("chain_eval_scope")
    fanout_enabled = stored.get("fanout_enabled")
    fanout_max = stored.get("fanout_max_targets")
    fanout_scope = stored.get("fanout_scope")
    agent_mode_default = stored.get("agent_mode_default")
    auto_discover = stored.get("auto_discover_domains")
    fuzz_enabled = stored.get("smart_fuzz_enabled")
    fuzz_max = stored.get("smart_fuzz_max_requests")
    discovery_enabled = stored.get("discovery_enabled")
    vuln_scan_enabled = stored.get("vuln_scan_enabled")
    discover_interval = stored.get("default_discover_interval_hours")
    skip_discovery_default = stored.get("skip_discovery_default")
    ai_domain_suggestions = stored.get("ai_domain_suggestions")
    tools = {
        name: stored.get(f"tools_{name}") if isinstance(stored.get(f"tools_{name}"), bool) else True
        for name in tools_runner.TOOLS
    }
    return {
        "enabled_modules": enabled,
        "agent_default_steps": steps if isinstance(steps, int) and steps >= 1 else DEFAULT_AGENT_STEPS,
        "default_interval_hours": interval if isinstance(interval, int) and interval >= 1 else DEFAULT_INTERVAL_HOURS,
        "chain_eval_enabled": chain_enabled if isinstance(chain_enabled, bool) else True,
        "chain_eval_max_targets": chain_max if isinstance(chain_max, int) and 1 <= chain_max <= 50 else DEFAULT_CHAIN_EVAL_MAX,
        "chain_eval_fuzz": chain_fuzz if isinstance(chain_fuzz, bool) else True,
        "chain_eval_scope": chain_scope if chain_scope in ("new", "all") else "new",
        # Fan-out: after a full scan, automatically queue deep host scans
        # (kind="host", the full HOST_SCAN_MODULES set) for qualifying
        # subdomains — closes the loop between discovery and deep evaluation.
        # Off by default: unlike chain_eval's light inline probe, this queues
        # full separate scans and meaningfully increases scan volume.
        "fanout_enabled": fanout_enabled if isinstance(fanout_enabled, bool) else False,
        "fanout_max_targets": fanout_max if isinstance(fanout_max, int) and 1 <= fanout_max <= 30 else DEFAULT_FANOUT_MAX,
        "fanout_scope": fanout_scope if fanout_scope in ("new", "changed", "new_or_changed", "all_alive") else "new_or_changed",
        # Fan-out also scans IPs: always the ones no hostname points to; with this on,
        # the ones that have a hostname too (their hostname is scanned on its own already)
        "fanout_ips_with_host": stored.get("fanout_ips_with_host") is True,
        "agent_mode_default": agent_mode_default if isinstance(agent_mode_default, bool) else False,
        "auto_discover_domains": auto_discover if isinstance(auto_discover, bool) else False,
        "smart_fuzz_enabled": fuzz_enabled if isinstance(fuzz_enabled, bool) else True,
        "smart_fuzz_max_requests": fuzz_max if isinstance(fuzz_max, int) and 1 <= fuzz_max <= SMART_FUZZ_MAX_REQUESTS_CAP else DEFAULT_SMART_FUZZ_MAX_REQUESTS,
        "discovery_enabled": discovery_enabled if isinstance(discovery_enabled, bool) else True,
        "vuln_scan_enabled": vuln_scan_enabled if isinstance(vuln_scan_enabled, bool) else True,
        "default_discover_interval_hours": discover_interval if isinstance(discover_interval, int) and discover_interval >= 1 else DEFAULT_DISCOVER_INTERVAL_HOURS,
        "skip_discovery_default": skip_discovery_default if isinstance(skip_discovery_default, bool) else False,
        "ai_domain_suggestions": ai_domain_suggestions if isinstance(ai_domain_suggestions, bool) else False,
        # Mobile apps: add what a store search by the brand name finds (on), or
        # only the catalogs of developers a person confirmed (off)
        "mobile_apps_by_name": stored.get("mobile_apps_by_name") is not False,
        "browser_detect_enabled": stored.get("browser_detect_enabled") is True,   # opt-in
        # AI triage of path findings after each scan (suggestions only). Off by
        # default: it sends short redacted response snippets to the AI provider.
        "triage_enabled": stored.get("triage_enabled") is True,
        # Learned paths proven generic skip the approval queue. Off: a person
        # approves what gets probed against every client.
        "learned_auto_approve": stored.get("learned_auto_approve") is True,
        "constellation_enabled": stored.get("constellation_enabled") is True,
        # Days audit events are kept before the scheduler purges them
        "audit_retention_days": stored.get("audit_retention_days")
            if isinstance(stored.get("audit_retention_days"), int) and stored.get("audit_retention_days") >= 1
            else DEFAULT_AUDIT_RETENTION_DAYS,
        # AI-written, person-approved read-only checks against exposed hosts. Off:
        # it sends requests to the clients' hosts.
        "vuln_verify_enabled": stored.get("vuln_verify_enabled") is True,
        # Also write and approve the checks by itself (the validator is the only
        # gate). Off: a person approves each template. Needs vuln_verify_enabled.
        "vuln_verify_auto": stored.get("vuln_verify_auto") is True,
        # How often the vulnerability feeds are queried; 0 = only by hand
        "vuln_feed_interval_hours": stored.get("vuln_feed_interval_hours")
            if isinstance(stored.get("vuln_feed_interval_hours"), int) and 0 <= stored.get("vuln_feed_interval_hours") <= 168
            else DEFAULT_VULN_FEED_HOURS,
        # IntelX leak lookup (needs INTELX_API_KEY too) and how many of the
        # domain's emails it searches one by one (each search spends credits)
        "intelx_enabled": stored.get("intelx_enabled") is not False,
        "intelx_max_emails": stored.get("intelx_max_emails")
            if isinstance(stored.get("intelx_max_emails"), int) and 1 <= stored.get("intelx_max_emails") <= 100
            else intelx.DEFAULT_MAX_EMAILS,
        # Which breach/leak sources a scan may contact (all on unless switched off)
        "breach_sources": {
            name: not (isinstance(stored.get("breach_sources"), dict)
                       and stored["breach_sources"].get(name) is False)
            for name in breach_check.SOURCES},
        # Automatic coverage scan: in the maintenance window, host scans for the hosts that
        # never had one (or not for a while). Off: it queues scans by itself.
        "coverage_auto_enabled": stored.get("coverage_auto_enabled") is True,
        "coverage_window_start": stored.get("coverage_window_start")
            if coverage_auto.valid_hhmm(stored.get("coverage_window_start")) else coverage_auto.DEFAULT_WINDOW_START,
        "coverage_window_end": stored.get("coverage_window_end")
            if coverage_auto.valid_hhmm(stored.get("coverage_window_end")) else coverage_auto.DEFAULT_WINDOW_END,
        "coverage_timezone": stored.get("coverage_timezone")
            if coverage_auto.valid_timezone(stored.get("coverage_timezone")) else _default_timezone(),
        "coverage_daily_cap": _int_in(stored.get("coverage_daily_cap"), 1, 5000, coverage_auto.DEFAULT_DAILY_CAP),
        "coverage_batch": _int_in(stored.get("coverage_batch"), 1, 30, coverage_auto.DEFAULT_BATCH),
        "coverage_stale_days": _int_in(stored.get("coverage_stale_days"), 1, 365, coverage_auto.DEFAULT_STALE_DAYS),
        "coverage_include_ips": stored.get("coverage_include_ips") is True,
        "coverage_recheck_down_days": _int_in(stored.get("coverage_recheck_down_days"), 1, 90,
                                              coverage_auto.DEFAULT_RECHECK_DOWN_DAYS),
        "coverage_company_cap": _int_in(stored.get("coverage_company_cap"), 0, 5000, 0),
        # "" = the built-in default; anything invalid also falls back to it
        "user_agent": clean_user_agent(stored.get("user_agent")) or "",
        **{f"tools_{name}": flag for name, flag in tools.items()},
    }


async def _load_settings() -> dict[str, Any]:
    rows = await AppSetting.all()
    return _merge_settings({row.key: row.value for row in rows})


def _settings_payload(settings: dict[str, Any]) -> dict[str, Any]:
    ai_configured = bool(os.getenv("AI_API_KEY", "").strip())
    proxy_on = proxy_pool.enabled()
    return settings | {
        "user_agent_default": DEFAULT_USER_AGENT,
        "ai": {
            "configured": ai_configured,
            "model": os.getenv("AI_MODEL", "gpt-4o-mini") if ai_configured else None,
        },
        "proxy": {
            "enabled": proxy_on,
            "pool_size": len(proxy_pool._configured_proxies()) if proxy_on else 0,
        },
        "notify": {"configured": bool(os.getenv("NOTIFY_WEBHOOK_URL", "").strip())},
        "leakcheck": {"configured": bool(os.getenv("LEAKCHECK_API_KEY", "").strip())},
        "intelx": {"configured": bool(intelx.api_key())},
        # Per source: does it need a key, and is one set? (LeakCheck works without
        # one; the key only adds the on-demand per-email lookup.)
        "breach_providers": {
            "hibp": {"needs_key": True, "configured": bool(os.getenv("HIBP_API_KEY", "").strip())},
            "hunter": {"needs_key": True, "configured": bool(os.getenv("HUNTER_API_KEY", "").strip())},
            "leakcheck": {"needs_key": False, "configured": bool(os.getenv("LEAKCHECK_API_KEY", "").strip())},
            "proxynova": {"needs_key": False, "configured": True},
            "crtsh": {"needs_key": False, "configured": True},
            "grepapp": {"needs_key": False, "configured": True},
        },
    }


class _ScanStopped(Exception):
    """Raised inside _run_scan when the user requested a stop."""


def _chained_eval_step(scan_id: str, domain: str, subdomains_result: dict,
                       settings: dict | None, enabled_modules: dict) -> dict:
    """Chained evaluation of subdomains (full scans only).

    Target selection: with chain_eval_scope="new" (default), scans after the
    first evaluate only subdomains absent from the previous completed scan
    (SCANS[scan_id]["prev_subdomains"], loaded by _run_and_persist_scan). On
    the FIRST scan of a domain everything would be "new" (hundreds of targets),
    so instead we evaluate only the hosts already proven active by DNS
    resolution, capped at chain_eval_max_targets. With chain_eval_scope="all"
    every DNS-active subdomain is re-evaluated each scan (same cap). Either
    way the module re-probes each target for HTTP aliveness before evaluating,
    and chain_eval_fuzz gates the light fuzz step (exposed files + admin
    panels) per alive host.
    """
    settings = settings or {}
    if not settings.get("chain_eval_enabled", True):
        return subdomain_eval.skipped("chain_eval_enabled is off in settings")
    if enabled_modules.get("subdomain_eval") is False:
        return subdomain_eval.skipped("module disabled in settings")
    cap = settings.get("chain_eval_max_targets") or DEFAULT_CHAIN_EVAL_MAX
    entries = (subdomains_result or {}).get("subdomains") or []
    current = [s["subdomain"] for s in entries if isinstance(s, dict) and s.get("subdomain")]
    active = [s["subdomain"] for s in entries
              if isinstance(s, dict) and s.get("status") == "active" and s.get("subdomain")]
    if settings.get("chain_eval_scope", "new") == "all":
        # Re-evaluate every DNS-active subdomain each scan, capped.
        candidates = active
    else:
        prev = SCANS[scan_id].get("prev_subdomains") or []
        if prev:
            known = set(prev)
            candidates = [s for s in current if s not in known]
        else:
            # First scan: cap over the alive (DNS-active) subdomains only.
            candidates = active
    # The cap keeps the likeliest-weak hosts (stable sort: ties keep list order).
    entry_by_host = {s["subdomain"]: s for s in entries if isinstance(s, dict) and s.get("subdomain")}
    candidates = sorted(candidates, key=lambda h: -host_priority(h, domain, entry_by_host.get(h)))
    targets = candidates[:cap]
    if not targets:
        return subdomain_eval.skipped("no new subdomains")
    SCANS[scan_id]["current_module"] = "subdomain_eval"
    SCANS[scan_id]["progress"] = 19
    fuzz = settings.get("chain_eval_fuzz", True)
    logger.info(f"[{scan_id}] Running module: subdomain_eval ({len(targets)} target(s), fuzz={fuzz})")
    start = time.time()
    try:
        result = subdomain_eval.run(domain, targets, fuzz=fuzz)
        logger.info(f"[{scan_id}] subdomain_eval completed in {round(time.time() - start, 2)}s")
        return result
    except Exception as e:
        logger.error(f"[{scan_id}] Module subdomain_eval crashed: {e}")
        return {"status": "error", "error": str(e), "evaluated": [], "evaluated_count": 0,
                "alive_count": 0, "secret_verification": None, "risk": "low", "findings": []}


async def _run_scan(scan_id: str, domain: str, on_module_done=None, settings: dict | None = None) -> dict:
    SCANS[scan_id]["status"] = "running"
    kind = SCANS[scan_id].get("kind", "full")
    enabled_modules = (settings or {}).get("enabled_modules") or {}
    ip_target = _is_ip(domain)
    host_modules = IP_ALL_MODULES if ip_target else HOST_SCAN_MODULES
    # Snapshot tools_* flags for this scan (context-local — safe with
    # SCAN_WORKERS > 1); modules consult them via tools_runner.tool_enabled().
    tools_runner.set_tool_flags(settings)
    set_user_agent((settings or {}).get("user_agent"))
    intelx.set_config(settings)
    breach_check.set_config(settings)
    results: dict[str, Any] = {}
    # Handoff channel for full candidate key values extracted by js_secrets.
    # js_secrets.pop("_raw") fills it; secret_verification reads it via closure.
    handoff: dict[str, Any] = {}

    def _secret_verification_run(d: str) -> dict:
        return secret_verification.run(d, handoff.get("raw"))

    def _mobile_apps_run(d: str) -> dict:
        return mobile_apps.run(d, app_developers=SCANS[scan_id].get("app_developers"),
                               by_name=(settings or {}).get("mobile_apps_by_name", True))

    def _smart_fuzz_run(d: str) -> dict:
        # Manual module scans are explicit intent: the settings toggle does
        # not apply when smart_fuzz was explicitly requested.
        if kind != "module" and not (settings or {}).get("smart_fuzz_enabled", True):
            return {"status": "skipped", "reason": "smart_fuzz_enabled is off in settings",
                    "wordlist_used": [], "requests_made": 0, "paths_found": [],
                    "waf_blocked": False, "risk": "low", "findings": []}
        tech = results.get("tech") or {}
        tech_hints = tech.get("technologies") or []
        endpoints = (results.get("js_secrets") or {}).get("endpoints") or []
        known = [e.get("path") or e.get("endpoint") for e in endpoints if isinstance(e, dict)]
        known = [p for p in known if p]
        max_req = (settings or {}).get("smart_fuzz_max_requests") or DEFAULT_SMART_FUZZ_MAX_REQUESTS
        return smart_fuzz.run(d, wordlist="auto", max_requests=max_req,
                              tech_hints=tech_hints, known_endpoints=known[:50],
                              extra_paths=(settings or {}).get("learned_paths") or None)

    # Tier 0: every module here is independent of every other — none reads
    # another module's `results` entry — so they can all run concurrently.
    # Tier 1 (below) reads tier-0 output (tech/js_secrets) and must wait for
    # tier 0 to fully finish first. Within a tier, order is irrelevant.
    modules = [
        ("whois",      whois_lookup.run),
        ("dns",        dns_enum.run),
        ("dnssec",     dnssec_check.run),
        ("subdomains", subdomain_enum.run),   # triggers chained subdomain_eval on completion
        ("ssl",        ssl_check.run),
        ("tls",        tls_audit.run),
        ("headers",    headers_check.run),
        ("cors",       cors_check.run),
        ("cookies",    cookie_security.run),
        ("email",      email_security.run),
        ("alive",      alive_probe.run),
        ("tech",       tech_fingerprint.run),
        ("mobile_apps", _mobile_apps_run),
        ("waf",        waf_detect.run),
        ("robots",     robots_sitemap.run),
        ("admin",        admin_discovery.run),
        ("frontend_cve", frontend_cve.run),
        ("js_secrets",   js_secrets.run),
        ("blacklist",  blacklist_check.run),
        ("exposed",    exposed_files.run),
        ("breach",        breach_check.run),
        ("cloud_storage", cloud_metadata.run),
        ("api_exposure",  api_exposure.run),
        ("wayback",       wayback_secrets.run),
        ("ports",         port_scan.run),
        ("reverse_ip",    reverse_ip.run),
        ("nuclei",        nuclei_integration.run),
        ("kev",           kev_check.run),
    ]
    tier1_modules = [
        ("secret_verification", _secret_verification_run),   # needs js_secrets
        ("smart_fuzz",          _smart_fuzz_run),             # needs tech + js_secrets
    ]
    if kind == "agent":
        modules, tier1_modules = [], []   # agent-only recon: no deterministic pipeline
    if ip_target:
        # Web checks go after `ports`, which says whether there is any web to check
        web = [m for m in modules + tier1_modules if m[0] in IP_WEB_MODULES]
        modules = [m for m in modules if m[0] not in IP_WEB_MODULES]
        tier1_modules = web
    all_modules = modules + tier1_modules

    module_allowlist = SCANS[scan_id].get("modules_allowlist") or []
    # Planned module list — what this scan will actually run, so the progress
    # UI can show exactly these (no ghost rows for modules that don't apply).
    planned: list[str] = []
    for name, _func in all_modules:
        if kind == "discover" and name not in DISCOVER_MODULES:
            continue
        if kind == "host" and name not in host_modules:
            continue
        if kind == "module" and name not in module_allowlist:
            continue
        if SCANS[scan_id].get("skip_discovery") and name in SKIP_ON_VULN_ONLY:
            continue
        if kind != "module" and enabled_modules.get(name) is False:
            continue
        planned.append(name)
        if name == "subdomains" and kind == "full":
            planned.append("subdomain_eval")
    if SCANS[scan_id].get("agent_mode"):
        planned.append("agent")
    SCANS[scan_id]["planned_modules"] = planned
    # AI work that follows the modules, so the progress view can say up front
    # what will happen (the summary is part of the scan; triage runs in the
    # background once the scan is saved).
    post_steps: list[str] = []
    if os.getenv("AI_API_KEY", "").strip():
        if kind == "full" or (kind == "host" and SCANS[scan_id].get("agent_mode")):
            post_steps.append("ai_summary")
        if (settings or {}).get("triage_enabled"):
            post_steps.append("triage")
    SCANS[scan_id]["post_steps"] = post_steps

    # Concurrency cap: modules probe the SAME target, so an unbounded burst of
    # ~28 simultaneous requests would be both impolite and WAF-bait. This caps
    # how many modules are in flight at once — still a large win over strictly
    # sequential execution, since most modules are I/O-bound (network calls).
    semaphore = asyncio.Semaphore(MODULE_CONCURRENCY)

    async def run_module(name: str, func) -> None:
        if kind == "discover" and name not in DISCOVER_MODULES:
            return
        # Host scans evaluate a single host: skip discovery-scope modules.
        if kind == "host" and name not in host_modules:
            return
        # Module scans run only the explicitly requested modules.
        if kind == "module" and name not in module_allowlist:
            return
        # Vulnerability-only scan: skip pure surface-mapping modules
        if SCANS[scan_id].get("skip_discovery") and name in SKIP_ON_VULN_ONLY:
            results[name] = {"status": "skipped", "reason": "skip_discovery", "findings": [], "risk": "low"}
            return
        # The enabled_modules settings filter does NOT apply to module scans:
        # the user's explicit request is the intent (a module that cannot run
        # at all, e.g. missing nuclei binary, still degrades to "skipped"
        # inside the module itself).
        if kind != "module" and enabled_modules.get(name) is False:
            logger.info(f"[{scan_id}] Module {name} disabled in settings — skipped")
            results[name] = {"status": "skipped", "findings": [], "risk": "low"}
            return
        if SCANS[scan_id].get("stop_requested"):
            return
        web_targets = _web_targets(domain, results.get("ports")) if ip_target and name in IP_WEB_MODULES else None
        if web_targets is not None and not web_targets:
            results[name] = {"status": "skipped", "reason": "no_web_port", "findings": [], "risk": "low"}
            SCANS[scan_id].setdefault("modules_done", []).append(
                {"name": name, "status": "skipped", "findings": 0, "risk": "low", "duration": 0})
            return
        async with semaphore:
            if SCANS[scan_id].get("stop_requested"):
                return  # waited for a slot while the stop arrived: don't start now
            SCANS[scan_id].setdefault("current_modules", set()).add(name)
            SCANS[scan_id]["current_module"] = name  # best-effort single-name label; see current_modules for the full set
            start = time.time()
            try:
                logger.info(f"[{scan_id}] Running module: {name}")
                if web_targets:
                    results[name] = await asyncio.to_thread(_run_on_web_targets, func, web_targets)
                else:
                    results[name] = await asyncio.to_thread(func, domain)
                if name == "js_secrets":
                    handoff["raw"] = results[name].pop("_raw", None)
                elapsed = round(time.time() - start, 2)
                logger.info(f"[{scan_id}] {name} completed in {elapsed}s")
            except Exception as e:
                logger.error(f"[{scan_id}] Module {name} crashed: {e}")
                results[name] = {"status": "error", "error": str(e)}
            SCANS[scan_id]["current_modules"].discard(name)
            # Live feed for the progress UI: one entry per finished module.
            mod_res = results.get(name) or {}
            done = SCANS[scan_id].setdefault("modules_done", [])
            done.append({
                "name": name,
                "status": mod_res.get("status", "ok"),
                "findings": len(mod_res.get("findings") or []),
                "risk": mod_res.get("risk", "low"),
                "duration": round(time.time() - start, 2),
            })
            # Count-based progress: module weights only made sense for strictly
            # sequential execution. Capped below 100 — the final jump to 100
            # happens once the whole scan (agent phase included) is done.
            SCANS[scan_id]["progress"] = min(98, round(len(done) / max(len(planned), 1) * 100))
            if on_module_done is not None and name in ASSET_PRODUCING_MODULES:
                try:
                    await on_module_done(name, dict(results))
                except Exception:
                    logger.exception(f"[{scan_id}] Incremental asset upsert failed after {name}")
            # Chained evaluation: right after enumeration, give the newly discovered
            # subdomains a light eval (full scans only; see _chained_eval_step).
            if name == "subdomains" and kind == "full" and not SCANS[scan_id].get("stop_requested"):
                results["subdomain_eval"] = await asyncio.to_thread(
                    _chained_eval_step, scan_id, domain, results["subdomains"], settings, enabled_modules)

    if SCANS[scan_id].get("stop_requested"):
        logger.info(f"[{scan_id}] Stop requested — halting before tier 0")
        raise _ScanStopped()
    await asyncio.gather(*(run_module(name, func) for name, func in modules))

    if SCANS[scan_id].get("stop_requested"):
        logger.info(f"[{scan_id}] Stop requested — halting before tier 1")
        raise _ScanStopped()
    await asyncio.gather(*(run_module(name, func) for name, func in tier1_modules))

    if SCANS[scan_id].get("stop_requested"):
        logger.info(f"[{scan_id}] Stop requested — halting before the summary")
        raise _ScanStopped()

    # The technology fingerprint also knows WAFs and CDNs: a vendor it names
    # that the WAF probe missed must not leave the host reported as unprotected.
    waf_detect.reconcile_with_tech(results)
    _fill_tech_versions(results)
    await _waf_shared_front(SCANS[scan_id].get("domain_id"), domain, results)

    # Aggregate summary — each step degrades independently instead of killing the scan
    all_findings = []
    for mod_name, mod_result in results.items():
        if not isinstance(mod_result, dict):
            continue
        for finding in mod_result.get("findings") or []:
            category = _finding_category(mod_name, finding)
            all_findings.append({
                "module": mod_name,
                "finding": finding,
                "risk": finding_risk(mod_result.get("risk", "low"), category, finding),
                "category": category,
            })

    # Discovery passes build inventory only — no rating, no grade: they never
    # ran the evaluation modules, so a score would be misleading.
    if kind == "discover":
        scorecard = {"score": None, "grade": None, "overall_risk": "low",
                     "note": "discovery pass — inventory only, no evaluation"}
    elif kind == "agent":
        scorecard = {"score": None, "grade": None, "overall_risk": "low",
                     "note": "agent-only reconnaissance — no evaluation, no domain rating"}
    elif kind == "module":
        # Module scans are partial by definition: no score/grade (they would
        # not be comparable to a full evaluation), but the worst module risk
        # is still surfaced. Excluded from domain ratings by the kind filters
        # on every latest-scan query.
        risks = [m.get("risk", "low") for m in results.values() if isinstance(m, dict)]
        scorecard = {"score": None, "grade": None,
                     "overall_risk": _max_risk(*risks) if risks else "low",
                     "note": "module scan — partial evaluation, no domain rating"}
    else:
        try:
            dismissed = await _dismissed_lines(SCANS[scan_id].get("domain_id"), results, domain)
            scorecard = _overall_score(results, dismissed)
        except Exception as e:
            logger.exception(f"[{scan_id}] Scorecard computation failed — degraded result")
            scorecard = {"score": None, "grade": None, "overall_risk": "low",
                         "error": f"scorecard failed: {e}"}

    result = {
        "domain": domain,
        "kind": kind,
        "scanned_at": SCANS[scan_id]["started_at"],
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "scorecard": scorecard,
        "findings": sorted(all_findings, key=lambda f: RISK_ORDER.get(f["risk"], 0), reverse=True),
        "modules": results,
    }

    # Optional AI layer — after the scorecard, never part of the score,
    # and never allowed to break the scan. Discovery scans skip it; host
    # scans only get it in agent_mode.
    if SCANS[scan_id].get("stop_requested"):
        raise _ScanStopped()
    if kind == "full" or (kind == "host" and SCANS[scan_id].get("agent_mode")):
        try:
            result["ai_summary"] = await asyncio.to_thread(ai_summary.run, result)
        except Exception as e:
            logger.error(f"[{scan_id}] ai_summary crashed: {e}")
            result["ai_summary"] = {"status": "error", "error": str(e)}

    # Optional agent phase — LLM investigates the deterministic results.
    # Status stays "running" with current_module="agent" until it ends.
    # Agent findings are appended to result["findings"] with module="agent"
    # and may raise scorecard.overall_risk, but NEVER the numeric score/grade
    # (the scorecard remains purely deterministic).
    if SCANS[scan_id].get("stop_requested"):
        raise _ScanStopped()
    if SCANS[scan_id].get("agent_mode"):
        SCANS[scan_id].update({"current_module": "agent", "progress": 99, "agent_steps": []})
        try:
            agent_result = await asyncio.to_thread(
                agent_scan.run,
                domain,
                result,
                # The agent_default_steps setting is tuned for deep mode (the agent
                # builds on full scan results); recon starts from nothing and needs more.
                max_steps=SCANS[scan_id].get("max_steps")
                    or (agent_scan.RECON_MAX_STEPS if kind == "agent"
                        else (settings or {}).get("agent_default_steps") or agent_scan.DEFAULT_MAX_STEPS),
                extra_allowed=set(SCANS[scan_id].get("extra_allowed") or []),
                recon=(kind == "agent"),
                on_step=lambda step: SCANS[scan_id]["agent_steps"].append(step),
            )
        except Exception as e:
            logger.exception(f"[{scan_id}] agent_scan crashed")
            agent_result = {"status": "error", "steps": [], "summary": "",
                            "findings": [], "assets_discovered": 0, "error": str(e)}
        result["agent_steps"] = agent_result["steps"]
        result["agent_summary"] = agent_result["summary"]
        result["agent_status"] = agent_result["status"]
        result["assets_discovered"] = agent_result["assets_discovered"]
        if agent_result.get("error"):
            result["agent_error"] = agent_result["error"]
        if agent_result["findings"]:
            for f in agent_result["findings"]:
                # Agent findings are appended after the scorecard; tag them and
                # keep findings_by_category coherent (score/grade untouched —
                # the scorecard remains purely deterministic).
                f["category"], f["risk"] = _agent_line_class(f)
            result["findings"] = sorted(
                result["findings"] + agent_result["findings"],
                key=lambda f: RISK_ORDER.get(f["risk"], 0), reverse=True,
            )
            by_cat = result["scorecard"].setdefault("findings_by_category",
                {"vulnerability": 0, "misconfiguration": 0, "exposure": 0, "info": 0})
            for f in agent_result["findings"]:
                by_cat[f["category"]] = by_cat.get(f["category"], 0) + 1
            result["scorecard"]["overall_risk"] = _max_risk(
                result["scorecard"]["overall_risk"],
                *(f["risk"] for f in agent_result["findings"]),
            )
        # The agent phase runs after the deterministic pipeline, so the scan's
        # completed_at must reflect its real end.
        result["completed_at"] = datetime.now(timezone.utc).isoformat()

    SCANS[scan_id].update(
        {
            "status": "completed",
            "progress": 100,
            "current_module": None,
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "result": result,
        }
    )
    return result


# ── Persistence & diffing (async — runs in the queue worker context) ───────────
async def _run_and_persist_scan(scan_id: str, domain: str, domain_id: int | None) -> None:
    # The Scan row already exists (created as "queued" at enqueue time).
    # A scan stopped while queued was already persisted as interrupted (see
    # stop_scan): the worker must not flip it back to "running".
    stopped_row = await Scan.get_or_none(id=scan_id)
    if SCANS.get(scan_id, {}).get("stop_requested") or (stopped_row and stopped_row.status == "interrupted"):
        if stopped_row and stopped_row.status != "interrupted":
            await Scan.filter(id=scan_id).update(
                status="interrupted", current_module=None,
                result={"interrupted": {"was": "queued", "reason": "stopped by the user before it started",
                                        "at": datetime.now(timezone.utc).isoformat(), "requeued_as": None}},
            )
        SCANS.pop(scan_id, None)
        logger.info(f"[{scan_id}] Skipped (stopped while queued)")
        return
    await Scan.filter(id=scan_id).update(status="running", current_module=None)
    # Resolve the domain row up-front so the scanner thread can push
    # incremental asset upserts back onto this loop after each module.
    dom = await Domain.get_or_none(id=domain_id) if domain_id is not None else None
    if dom is None:
        dom = await _get_or_create_domain(None, domain)
    # Settings and per-domain config are read here (async) and handed to the
    # sync orchestrator thread, which has no DB access.
    settings = await _load_settings()
    try:
        settings["learned_paths"] = await learned_paths.approved_paths()
    except Exception:
        logger.exception(f"[{scan_id}] Could not load learned paths (scanning without them)")
        settings["learned_paths"] = []
    if scan_id in SCANS:
        SCANS[scan_id]["app_developers"] = dom.app_developers or []
        # Baseline for chained evaluation: subdomains seen by the last completed
        # scan of this domain. None completed yet → [] (first-scan behavior:
        # subdomain_eval caps over DNS-active hosts only, see _chained_eval_step).
        # Host scans never qualify as the baseline (they enumerate nothing).
        prev = await Scan.filter(domain_id=dom.id, status="completed",
                                 kind__in=["full", "discover"]) \
            .order_by("-completed_at", "-started_at").first()
        SCANS[scan_id]["prev_subdomains"] = (
            sorted(_extract_subdomains(prev.result)) if prev and prev.result else []
        )
    async def on_module_done(module_name: str, results_so_far: dict) -> None:
        try:
            await _upsert_assets_incremental(dom, results_so_far, scan_id, domain)
        except Exception:
            logger.exception(f"[{scan_id}] Incremental asset upsert failed after {module_name}")

    # Skip scans that were stopped while still in the queue
    if SCANS.get(scan_id, {}).get("stop_requested"):
        await Scan.filter(id=scan_id).update(
            status="interrupted", current_module=None,
            result={"interrupted": {"was": "queued", "reason": "stopped by the user before it started",
                                    "at": datetime.now(timezone.utc).isoformat(), "requeued_as": None}},
        )
        SCANS.pop(scan_id, None)
        logger.info(f"[{scan_id}] Skipped (stopped while queued)")
        return

    try:
        result = await _run_scan(scan_id, domain, on_module_done, settings)
    except _ScanStopped:
        logger.info(f"[{scan_id}] Scan stopped by user")
        await Scan.filter(id=scan_id).update(
            status="interrupted",
            current_module=None,
            completed_at=datetime.now(timezone.utc),
            result={"interrupted": {"was": "running", "reason": "stopped by the user",
                                    "at": datetime.now(timezone.utc).isoformat(), "requeued_as": None}},
        )
        SCANS.pop(scan_id, None)
        return
    except Exception as e:
        logger.exception(f"[{scan_id}] Scan crashed")
        if scan_id in SCANS:
            SCANS[scan_id]["status"] = "failed"
        try:
            await _persist_failed_scan(scan_id, domain, domain_id, str(e))
        except Exception:
            logger.exception(f"[{scan_id}] Failed to persist failed scan")
        SCANS.pop(scan_id, None)
        return
    try:
        await _persist_completed_scan(scan_id, domain, domain_id, result)
        SCANS.pop(scan_id, None)  # completed scans live in the DB from now on
    except Exception:
        # Keep the completed scan in memory so it stays reachable until restart
        logger.exception(f"[{scan_id}] Persistence failed — keeping result in memory only")
    # AI domain suggestions (post-completion, best-effort): neighbors and
    # brand-attributed domains from reverse_ip judged by the LLM; high
    # confidence ones are registered as company domains with origin="ai".
    try:
        kind = (result or {}).get("kind", "full")
        if kind in ("full", "discover"):
            await _ai_domain_suggestions(dom, result, settings)
    except Exception:
        logger.exception(f"[{scan_id}] AI domain suggestions failed (non-fatal)")


async def _get_or_create_company(name: str) -> Company:
    company = await Company.get_or_none(name=name)
    if company is None:
        company = await Company.create(name=name)
    return company


async def _get_or_create_domain(company_id: int | None, domain: str) -> Domain:
    existing = await Domain.get_or_none(company_id=company_id, domain=domain)
    if existing is not None:
        return existing
    # A quick scan may have parked this domain in an orphan row (no company).
    # Adopt it instead of creating a duplicate with split history.
    orphan = await Domain.get_or_none(company_id=None, domain=domain)
    if orphan is not None and company_id is not None:
        orphan.company_id = company_id
        await orphan.save()
        logger.info(f"Adopted orphan domain row {orphan.id} for {domain} into company {company_id}")
        return orphan
    if company_id is None:
        # Quick scan of a domain that already belongs to a company: reuse that
        # row so scans and assets share one inventory.
        linked = await Domain.filter(domain=domain).first()
        if linked is not None:
            return linked
    return await Domain.create(company_id=company_id, domain=domain)


async def _resolve_host_domain(host: str, company_id: int | None = None) -> Domain | None:
    """The Domain row that owns `host` — as an apex itself, or via a
    subdomain Asset of it. When duplicate rows exist for the same string
    (an orphan quick scan alongside a company-owned one — see
    _get_or_create_domain), prefers the company-owned row: picking either
    one arbitrarily can attach a fresh scan's results to the orphan, where
    no company view (Remediation, the report, the PDF) will ever show them."""
    candidates = list(await Domain.filter(domain=host))
    if not candidates:
        assets = await Asset.filter(type__in=["ip" if _is_ip(host) else "subdomain"], value=host).prefetch_related("domain")
        candidates = [a.domain for a in assets]
    if not candidates:
        return None
    # The same host in two companies: the scan belongs to the one it was launched from. Without
    # that, the newest row won, and the other company kept showing it as never scanned while its
    # findings landed somewhere it does not look.
    if company_id is not None:
        mine = [d for d in candidates if d.company_id == company_id]
        if mine:
            candidates = mine
    owned = [d for d in candidates if d.company_id is not None]
    return max(owned or candidates, key=lambda d: d.id)


def _extract_subdomains(result: dict) -> set[str]:
    subs = (result.get("modules", {}).get("subdomains") or {}).get("subdomains") or []
    return {s.get("subdomain") for s in subs if isinstance(s, dict) and s.get("subdomain")}


def _extract_endpoints(result: dict) -> dict[str, str]:
    modules = result.get("modules", {})
    eps = (modules.get("js_secrets") or {}).get("endpoints") or []
    out: dict[str, str] = {}
    for ep in eps:
        if not isinstance(ep, dict):
            continue
        path = ep.get("path") or ep.get("endpoint")
        if path:
            out.setdefault(path, ep.get("source") or "")
    # smart_fuzz hits also enter the endpoint inventory (source "smart_fuzz")
    for hit in (modules.get("smart_fuzz") or {}).get("paths_found") or []:
        if isinstance(hit, dict) and hit.get("path"):
            out.setdefault(hit["path"], "smart_fuzz")
    return out


def _extract_findings(result: dict) -> set[str]:
    return {
        f.get("finding")
        for f in result.get("findings", [])
        if isinstance(f, dict) and f.get("finding")
    }


# ── Persistent findings (remediation tracking) ────────────────────────────────
def _finding_text(finding) -> str:
    """Stable string form of a raw finding (usually a string, sometimes a dict)."""
    if isinstance(finding, str):
        return finding
    try:
        return json.dumps(finding, sort_keys=True, ensure_ascii=False, default=str)
    except Exception:
        return str(finding)


def _finding_fingerprint(host: str, module: str, text: str) -> str:
    """Stable identity of a finding across scans (see finding_fingerprint):
    the host it is about, the module, and what it says without the details
    that change run to run (severity tag, LLM-directed marker, byte size)."""
    return finding_fingerprint.fingerprint(host, module, text)


_PATH_IN_TEXT_RE = re.compile(r"(/[\w\-./%]+)")


def _match_path_entry(text: str, entries: list) -> dict | None:
    """The dict in `entries` (each carrying a "path") whose path is the one
    named in `text` — modules report one line per path, but only the path
    itself, never the HTTP status/size/snippet that came with it."""
    if not entries:
        return None
    m = _PATH_IN_TEXT_RE.search(text)
    if not m:
        return None
    path = m.group(1)
    for e in entries:
        if isinstance(e, dict) and e.get("path") == path:
            return e
    return None


def _path_evidence(text: str, mod: dict, list_keys: tuple[str, ...]) -> dict | None:
    entries: list = []
    for key in list_keys:
        v = mod.get(key)
        if isinstance(v, list):
            entries.extend(v)
    match = _match_path_entry(text, entries)
    if not match:
        return None
    out: dict[str, Any] = {}
    if match.get("status") is not None:
        out["http_status"] = match["status"]
    if match.get("size") is not None:
        out["size_bytes"] = match["size"]
    snippet = match.get("evidence") or match.get("snippet")
    if snippet:
        out["snippet"] = str(snippet)[:200]
    return out or None


def _breach_evidence(text: str, mod: dict) -> dict | None:
    if text.startswith("IntelX:"):
        leaked = (mod.get("intelx") or {}).get("leaked") or []
        out: dict[str, Any] = {}
        if leaked:
            out["leaked_emails"] = [r["email"] for r in leaked[:25] if r.get("email")]
            sources = sorted({s for r in leaked for s in r.get("sources") or []})
            if sources:
                out["source"] = ", ".join(sources[:6])
        return out or None
    if text.startswith("LeakCheck:"):
        lc = mod.get("leakcheck") or {}
        out: dict[str, Any] = {}
        sources = [s.get("name") or s.get("title") or str(s) if isinstance(s, dict) else str(s)
                  for s in (lc.get("sources") or [])]
        if sources:
            out["source"] = ", ".join(sources)
        if lc.get("fields"):
            out["leaked_fields"] = ", ".join(lc["fields"])
        return out or None
    m = re.match(r"^Breach '(.+)' \((.+)\):", text)
    if m:
        title = m.group(1)
        for b in mod.get("breaches") or []:
            if isinstance(b, dict) and b.get("title") == title:
                out = {"breach_date": b.get("breach_date")}
                if b.get("pwn_count"):
                    out["records"] = f"{b['pwn_count']:,}"
                if b.get("domain"):
                    out["source_domain"] = b["domain"]
                return out
    if "combo lists" in text:
        samples = mod.get("combo_samples") or []
        if samples:
            return {"sample": ", ".join(str(s) for s in samples[:3])}
    return None


_JS_SECRET_LINES = (
    (re.compile(r"^(?:\[[A-Z]+\]\s*)?\d+ critical secret\(s\) found in JS files"), "critical"),
    (re.compile(r"^(?:\[[A-Z]+\]\s*)?\d+ high-severity secret\(s\) found in JS files"), "high"),
    (re.compile(r"^(?:\[[A-Z]+\]\s*)?\d+ potential secret\(s\) \(medium\) found in JS files"), "medium"),
)
MAX_SECRET_EVIDENCE = 25


def _js_secret_lines_evidence(text: str, mod: dict) -> dict | None:
    """Which secrets, where: one 'type · redacted value · file:line' per secret of
    the severity the line counts. Only the redacted snippet is kept — the full
    `value` stays in the scan result, never in the finding."""
    severity = next((sev for rx, sev in _JS_SECRET_LINES if rx.match(text)), None)
    candidates = text.endswith("found near APIM-related keywords")
    if severity is None and not candidates:
        return None
    rows = [x for x in mod.get("secrets_found") or [] if isinstance(x, dict)
            and (("candidate" in str(x.get("type")).lower()) if candidates else x.get("severity") == severity)]
    if not rows:
        return None
    lines = []
    for x in rows[:MAX_SECRET_EVIDENCE]:
        where = f"{x.get('file') or '?'}" + (f":{x['line']}" if x.get("line") else "")
        lines.append(f"{x.get('type') or 'Secret'} · {x.get('snippet') or '***'} · {where}")
    return {"secrets": lines}


def _js_secrets_evidence(text: str, mod: dict) -> dict | None:
    if not re.match(r"^JS bundle exposes \d+ API endpoints and \d+ cloud gateway hosts$", text):
        return _js_secret_lines_evidence(text, mod)
    out: dict[str, Any] = {}
    # Lists, not a pre-joined/truncated string: js_secrets already caps these at
    # MAX_ENDPOINTS (50), so the full list is small enough to keep — the UI
    # decides how much to show up front and expands to the rest on click.
    paths = [e.get("path") for e in mod.get("endpoints") or [] if isinstance(e, dict) and e.get("path")]
    if paths:
        out["endpoints"] = paths
    cloud = sorted({h.get("host") for h in mod.get("hosts") or []
                   if isinstance(h, dict) and h.get("kind") == "cloud" and h.get("host")})
    if cloud:
        out["cloud_hosts"] = cloud
    return out or None


# Per-module extractors for the structured context behind a one-line finding
# (the persisted Finding.text is just that line). Each receives the line and
# the module's own full result dict; None means "nothing extra to show".
FINDING_EVIDENCE_RULES: dict[str, Callable[[str, dict], dict | None]] = {
    "breach": _breach_evidence,
    "smart_fuzz": lambda text, mod: _path_evidence(text, mod, ("paths_found",)),
    "admin": lambda text, mod: _path_evidence(text, mod, ("found", "restricted")),
    "exposed": lambda text, mod: _path_evidence(text, mod, ("exposed",)),
    "js_secrets": _js_secrets_evidence,
}

# The agent tags each finding with the tool that produced it ("[mine_js] JS
# bundle exposes..."), and that tool's own result — the only place the
# structured data behind the line lives — is never persisted anywhere except
# a bounded copy the agent stashes on its own step (see agent_scan._step_evidence).
# Reuses the same rules a direct module run would use, since the tools wrap
# those same modules (mine_js -> js_secrets, fuzz_paths -> smart_fuzz, ...).
_AGENT_FINDING_RE = re.compile(r"^\[(\w+)\] (.*)$", re.DOTALL)
_AGENT_TOOL_EVIDENCE_RULES: dict[str, Callable[[str, dict], dict | None]] = {
    "mine_js": _js_secrets_evidence,
    "fuzz_paths": lambda text, mod: _path_evidence(text, mod, ("paths_found",)),
    "probe_sensitive_files": lambda text, mod: _path_evidence(text, mod, ("exposed", "admin_panels")),
}


def _agent_line_class(f: dict) -> tuple[str, str]:
    """(category, risk) of one agent finding line. A tool that wraps ONE module
    reports the line that module would have reported, so it gets that module's
    category and per-line risk: "Sensitive subdomain exposed: x" is inventory
    (info) from the subdomains module, and must not read as HIGH only because
    the agent step inherited the tool's worst risk. Other tools keep the agent's
    own category and the step's risk."""
    text = f.get("finding") or ""
    m = _AGENT_FINDING_RE.match(text)
    modules = agent_scan._TOOL_MODULES.get(m.group(1)) if m else None
    if modules and len(modules) == 1:
        rest = m.group(2)
        category = _finding_category(modules[0], rest)
        return category, finding_risk(f.get("risk") or "low", category, rest)
    return _finding_category("agent", text), f.get("risk") or "low"


def _agent_step_for(text: str, result: dict) -> tuple[str, dict] | None:
    """(tool, step) for the agent step that produced this exact finding line,
    or None if the line isn't agent-tagged or its step wasn't kept."""
    m = _AGENT_FINDING_RE.match(text)
    if not m:
        return None
    tool, rest = m.group(1), m.group(2)
    for step in result.get("agent_steps") or []:
        if step.get("tool") == tool and rest in (step.get("new_findings") or []):
            return tool, step
    return None


def _agent_finding_evidence(text: str, result: dict) -> dict | None:
    found = _agent_step_for(text, result)
    if found is None:
        return None
    tool, step = found
    rule = _AGENT_TOOL_EVIDENCE_RULES.get(tool)
    if rule is None:
        return None
    rest = _AGENT_FINDING_RE.match(text).group(2)
    return rule(rest, step.get("evidence_source") or {})


def _finding_evidence(module: str, text: str, result: dict) -> dict | None:
    try:
        if module == "agent":
            return _agent_finding_evidence(text, result)
        rule = FINDING_EVIDENCE_RULES.get(module)
        if rule is None:
            return None
        mod = (result.get("modules") or {}).get(module) or {}
        return rule(text, mod)
    except Exception:
        logger.debug(f"Evidence extraction failed for {module}", exc_info=True)
        return None


# subdomain_eval prefixes each sub-finding with the specific host it came from
# ("[carreras.example.com] Path discovered: ..."), unlike every other module,
# which reports against the scan's own target — see _finding_host.
_BRACKETED_HOST_RE = re.compile(
    r"^\[([a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)+)\] "
)


def _finding_host(module: str, text: str, scan_target: str | None, result: dict | None = None) -> str | None:
    """The specific host a finding is about, when it can be told apart from
    `dom.domain` (the apex row it's filed under) — e.g. a fanned-out host scan's
    target, a subdomain_eval line's own bracketed host, or the target the
    agent pointed a tool at. None when a finding isn't about one particular
    host (a "[secret verification] ..." line, or subdomain_eval's own summary
    lines)."""
    if module == "subdomain_eval":
        m = _BRACKETED_HOST_RE.match(text)
        return m.group(1) if m else None
    if module == "agent" and result is not None:
        found = _agent_step_for(text, result)
        if found is not None:
            return found[1].get("target") or scan_target or None
    return scan_target or None


# Statuses a person set on purpose; their lines no longer count in the score.
DISMISSED_STATUSES = ("accepted", "false_positive")
# A down host's findings are on hold (offline) or closed with it (retired): no grade counts them,
# except the grade of that host's own scan, which keeps its last value to show next to the outage.
HELD_STATUSES = (offline_findings.OFFLINE, offline_findings.RETIRED)


async def _score_excluded_fps(domain_id: int | None, scan_target: str | None) -> set[str]:
    """Fingerprints whose lines a scan's score leaves out (see DISMISSED_STATUSES / HELD_STATUSES)."""
    if domain_id is None:
        return set()
    fps = set(await Finding.filter(domain_id=domain_id, status__in=list(DISMISSED_STATUSES))
              .values_list("fingerprint", flat=True))
    own = (scan_target or "").strip().lower()
    for fp, host in await Finding.filter(domain_id=domain_id, status__in=list(HELD_STATUSES)) \
            .values_list("fingerprint", "host"):
        if (host or "").strip().lower() != own:
            fps.add(fp)
    return fps


async def _dismissed_lines(domain_id: int | None, modules: dict, scan_target: str | None) -> dict[str, set[int]]:
    """{module: indexes of its finding lines} that a person accepted or marked
    as false positive (or whose host is down: HELD_STATUSES), matched by the
    same fingerprint the Finding rows use."""
    if domain_id is None:
        return {}
    fps = await _score_excluded_fps(domain_id, scan_target)
    if not fps:
        return {}
    dom = await Domain.get_or_none(id=domain_id)
    fallback = dom.domain if dom is not None else ""
    ctx = {"domain": scan_target, "modules": modules}
    out: dict[str, set[int]] = {}
    for name, mod in modules.items():
        if not isinstance(mod, dict):
            continue
        for i, finding in enumerate(mod.get("findings") or []):
            text = _finding_text(finding)
            host = _finding_host(name, text, scan_target, ctx) or fallback
            if _finding_fingerprint(host, name, text) in fps:
                out.setdefault(name, set()).add(i)
    return out


async def _rescore_scan(scan: Scan) -> bool:
    """Recompute a stored scan's scorecard now that findings were accepted or
    dismissed. Module scans carry no score. Returns whether it changed."""
    result = scan.result or {}
    modules = result.get("modules")
    if not isinstance(modules, dict) or result.get("kind") == "module":
        return False
    old = result.get("scorecard") or {}
    if old.get("score") is None and old.get("error"):
        return False
    dismissed = await _dismissed_lines(scan.domain_id, modules, result.get("domain"))
    # The domain's latest evaluation also carries its confirmed CVE findings
    alert_mod = None
    if scan.kind in ("full", "discover"):
        latest = await Scan.filter(domain_id=scan.domain_id, status="completed", kind__in=["full", "discover"]) \
            .order_by("-completed_at", "-started_at").first()
        if latest is not None and latest.id == scan.id:
            alert_mod = await _alert_score_module(scan.domain_id)
    new = _overall_score({**modules, VULN_ALERT_MODULE: alert_mod} if alert_mod else modules, dismissed)
    if alert_mod:
        # overall_score reads the risk of its fixed module list only; the cap on the letter already saw this one
        new["overall_risk"] = _max_risk(new["overall_risk"], alert_mod["risk"])
    # Agent findings are appended after the deterministic score and only ever
    # raise overall_risk / the category tally (never the number): keep that.
    agent_lines = [f for f in result.get("findings") or [] if isinstance(f, dict) and f.get("module") == "agent"]
    if agent_lines:
        fps = await _score_excluded_fps(scan.domain_id, result.get("domain"))
        dom = await Domain.get_or_none(id=scan.domain_id)
        live = [f for f in agent_lines
                if _finding_fingerprint(
                    _finding_host("agent", _finding_text(f.get("finding")), result.get("domain"), result)
                    or (dom.domain if dom else ""),
                    "agent", _finding_text(f.get("finding"))) not in fps]
        for f in live:
            cat = f.get("category") or _finding_category("agent", f.get("finding"))
            new["findings_by_category"][cat] = new["findings_by_category"].get(cat, 0) + 1
        new["overall_risk"] = _max_risk(new["overall_risk"], *(f["risk"] for f in live if f.get("risk") in RISK_ORDER))
    merged = {**old, **new}
    # Lines show their own severity too (see scoring.line_risk).
    relabeled = False
    for f in result.get("findings") or []:
        if isinstance(f, dict) and f.get("category") != "info" and f.get("risk") in RISK_ORDER:
            own = line_risk(f["risk"], f.get("finding"))
            if own != f["risk"]:
                f["risk"], relabeled = own, True
    if merged == old and not relabeled:
        return False
    result["scorecard"] = merged
    await Scan.filter(id=scan.id).update(scorecard=merged, result=result)
    return True


SCORING_MODEL_VERSION = 2   # 2 = per-line severity + dismissed lines out of the score
_SCORING_VERSION_KEY = "scoring_model_version"


async def _apply_scoring_model() -> dict[str, int]:
    """Once per SCORING_MODEL_VERSION: relabel stored findings with their own
    severity and recompute the latest scorecard of every domain / host so the
    dashboards follow the current rules right away (older history keeps the
    scores it was given at the time)."""
    row = await AppSetting.get_or_none(key=_SCORING_VERSION_KEY)
    if row is not None and row.value == SCORING_MODEL_VERSION:
        return {}
    stats = {"findings": 0, "scans": 0}
    for rec in await Finding.exclude(category="info"):
        own = line_risk(rec.risk, rec.text)
        if own != rec.risk:
            await Finding.filter(id=rec.id).update(risk=own)
            stats["findings"] += 1
    # Keys first (results are large): only the newest scan per domain / host.
    latest: dict[tuple, str] = {}
    for sc in await Scan.filter(status="completed", kind__in=["full", "discover", "host"]) \
            .order_by("-completed_at").values("id", "domain_id", "kind", "scan_target"):
        latest.setdefault((sc["domain_id"], "host" if sc["kind"] == "host" else "domain", sc["scan_target"]), sc["id"])
    for scan_id in latest.values():
        scan = await Scan.get_or_none(id=scan_id)
        if scan is not None and await _rescore_scan(scan):
            stats["scans"] += 1
    await AppSetting.update_or_create(key=_SCORING_VERSION_KEY, defaults={"value": SCORING_MODEL_VERSION})
    logger.info(f"Scoring model v{SCORING_MODEL_VERSION} applied: {stats}")
    return stats


async def _rescore_after_status_change(rec: Finding) -> None:
    """The scans whose grade a status change can affect: the domain's latest
    evaluation and the latest host scan of the finding's host."""
    latest_domain = await Scan.filter(domain_id=rec.domain_id, status="completed",
                                      kind__in=["full", "discover"]).order_by("-completed_at").first()
    targets = [latest_domain] if latest_domain else []
    if rec.host:
        host_scan = await Scan.filter(domain_id=rec.domain_id, status="completed", kind="host",
                                      scan_target=rec.host).order_by("-completed_at").first()
        if host_scan:
            targets.append(host_scan)
    for sc in targets:
        await _rescore_scan(sc)


async def _upsert_findings(dom: Domain, result: dict, scan_id: str) -> None:
    """Upsert the scan's aggregated findings as persistent Finding rows and
    auto-resolve whatever this scan re-checked and no longer sees — scoped to
    the hosts it covered and the modules that ran (finding_scope). Discovery
    passes don't run the evaluation modules and are skipped entirely."""
    kind = result.get("kind", "full")
    if kind not in ("full", "host", "module"):
        return
    now = datetime.now(timezone.utc)
    scan_target = result.get("domain")
    seen_fps: set[str] = set()
    for f in result.get("findings") or []:
        if not isinstance(f, dict):
            continue
        text = _finding_text(f.get("finding"))
        if not text:
            continue
        module = f.get("module") or "unknown"
        host = _finding_host(module, text, scan_target, result)
        # The fingerprint identifies a finding by the host it is actually
        # about (falling back to the apex domain when no host is known) so
        # that two different fanned-out hosts reporting the identical text
        # (e.g. both missing the same header) are tracked as separate findings
        # instead of collapsing into one row that only remembers the last host.
        host = host or dom.domain          # the host anchors the finding: never NULL
        fp = _finding_fingerprint(host, module, text)
        seen_fps.add(fp)
        risk = f.get("risk") if f.get("risk") in FINDING_RISK_LEVELS else "low"
        category = f.get("category") or _finding_category(module, f.get("finding"))
        frameworks = compliance.frameworks_for(module, text)
        evidence = _finding_evidence(module, text, result)
        existing = await Finding.get_or_none(domain_id=dom.id, fingerprint=fp)
        if existing is None:
            await Finding.create(
                domain_id=dom.id, fingerprint=fp, module=module, text=text, host=host,
                risk=risk, category=category, frameworks=frameworks, evidence=evidence,
                status="open",
                first_seen_scan_id=scan_id, last_seen_scan_id=scan_id,
                first_seen_at=now, last_seen_at=now,
            )
            continue
        existing.last_seen_scan_id = scan_id
        existing.last_seen_at = now
        existing.risk = risk
        existing.category = category
        existing.frameworks = frameworks
        existing.host = host
        existing.evidence = evidence
        if existing.status in ("fixed", offline_findings.RETIRED):
            # A finding that was resolved (manually or automatically), or closed with its
            # retired host, is back in the scan output — reopen it.
            existing.status = "open"
            existing.fixed_at = None
            logger.info(f"[{scan_id}] Finding #{existing.id} reopened (reappeared in scan)")
        elif existing.status == offline_findings.OFFLINE:
            # The scan saw it, so the host answers: back to what it was before the outage
            existing.status = existing.status_before if existing.status_before in offline_findings.HOLDABLE \
                else "open"
        if existing.status != offline_findings.OFFLINE:
            existing.status_before, existing.offline_since = None, None
        await existing.save()
    # Sweep: an open finding this scan was entitled to re-check and did not see
    # is gone — auto-resolve it. "Entitled" is per host and per module (see
    # finding_scope): a full scan no longer closes the findings of subdomains
    # only their own host scans re-check, and a host/module scan now closes the
    # ones it re-verified (otherwise a fix on a subdomain was only ever noticed
    # by the wrong scan). Accepted findings keep their status (an operator
    # decision, not a presence signal).
    ran = finding_scope.modules_that_ran(result)
    if not ran:
        return
    candidates = await Finding.filter(domain_id=dom.id, status="open", module__in=sorted(ran))
    stale = finding_scope.stale_findings(candidates, seen_fps, result, dom.domain)
    if stale:
        for rec in stale:
            rec.status = "fixed"
            rec.fixed_at = now
            await rec.save()
        logger.info(
            f"[{scan_id}] Auto-fixed {len(stale)} finding(s) no longer detected "
            f"for {dom.domain}: ids {[r.id for r in stale]}"
        )


def _compute_changes(prev_result: dict | None, cur_result: dict, prev_scan_id: str | None) -> dict:
    if not prev_result:
        return {
            "new_subdomains": [],
            "new_endpoints": [],
            "new_findings": [],
            "score_delta": None,
            "previous_grade": None,
            "previous_scan_id": None,
        }
    prev_subs, cur_subs = _extract_subdomains(prev_result), _extract_subdomains(cur_result)
    prev_eps, cur_eps = _extract_endpoints(prev_result), _extract_endpoints(cur_result)
    prev_findings, cur_findings = _extract_findings(prev_result), _extract_findings(cur_result)
    prev_score = (prev_result.get("scorecard") or {}).get("score")
    cur_score = (cur_result.get("scorecard") or {}).get("score")
    return {
        "new_subdomains": sorted(cur_subs - prev_subs),
        "new_endpoints": [
            {"path": p, "source": cur_eps[p]} for p in sorted(set(cur_eps) - set(prev_eps))
        ],
        "new_findings": sorted(cur_findings - prev_findings),
        "score_delta": (cur_score - prev_score) if prev_score is not None and cur_score is not None else None,
        "previous_grade": (prev_result.get("scorecard") or {}).get("grade"),
        "previous_scan_id": prev_scan_id,
    }


async def _upsert_subdomains(domain_id: int, result: dict, scan_id: str) -> None:
    names = sorted(_extract_subdomains(result))
    if not names:
        return
    existing = await Subdomain.filter(domain_id=domain_id, subdomain__in=names)
    seen = {e.subdomain: e for e in existing}
    for name in names:
        if name in seen:
            rec = seen[name]
            rec.last_seen_scan_id = scan_id
            await rec.save()
        else:
            await Subdomain.create(
                domain_id=domain_id, subdomain=name,
                first_seen_scan_id=scan_id, last_seen_scan_id=scan_id,
            )


async def _upsert_endpoints(domain_id: int, result: dict, scan_id: str) -> None:
    endpoints = _extract_endpoints(result)
    if not endpoints:
        return
    existing = await Endpoint.filter(domain_id=domain_id, path__in=list(endpoints))
    seen = {e.path: e for e in existing}
    for path, source in endpoints.items():
        if path in seen:
            rec = seen[path]
            rec.last_seen_scan_id = scan_id
            await rec.save()
        else:
            await Endpoint.create(
                domain_id=domain_id, path=path, source=source,
                first_seen_scan_id=scan_id, last_seen_scan_id=scan_id,
            )


# ── Asset inventory (upsert on scan completion) ───────────────────────────────
# Coarse category map for tech_fingerprint's technology names; the module
# itself does not categorize. Unknown names fall back to "other".
TECH_CATEGORIES = {
    "Apache": "server", "Nginx": "server", "IIS": "server", "Microsoft HTTPAPI": "server",
    "LiteSpeed": "server", "OpenResty": "server",
    "PHP": "language", "ASP.NET": "framework", "Express.js": "framework",
    "Ruby on Rails": "framework", "Next.js": "framework",
    "React": "framework", "Vue.js": "framework", "Angular": "framework",
    "Nuxt.js": "framework",
    "Cloudflare": "cdn", "Fastly": "cdn", "Varnish": "cdn", "AWS CloudFront": "cdn",
    "reCAPTCHA": "security", "hCaptcha": "security",
    "WordPress": "cms", "Drupal": "cms", "Joomla": "cms", "Ghost": "cms",
    "Shopify": "cms", "Magento": "cms", "Wix": "cms", "Squarespace": "cms",
    "Google Analytics": "analytics", "Google Tag Manager": "analytics",
    "Facebook Pixel": "analytics",
    "jQuery": "library", "Bootstrap": "library", "Font Awesome": "library",
    "Tomcat": "server", "Kestrel": "server", "Gunicorn": "server", "Caddy": "server",
    "Envoy": "server", "Amazon S3": "server",
    "Laravel": "framework", "Django": "framework", "Java": "language",
    "Azure Front Door": "cdn", "Akamai": "cdn", "Vercel": "cdn", "Netlify": "cdn",
    "TYPO3": "cms", "PrestaShop": "cms",
}


def _tech_category(name: str) -> str:
    """WordPress plugins/themes arrive as "<slug> (WP plugin)"."""
    if name.endswith((" (WP plugin)", " (WP theme)")):
        return "plugin"
    if manifests.parse_tech(name):
        return "dependency"
    return TECH_CATEGORIES.get(name, "other")


def _extract_asset_candidates(dom: Domain, result: dict) -> dict[tuple[str, str, str], dict]:
    """Pull unified asset candidates {(type, value, host): metadata} out of a
    completed scan result. Fed from: subdomains, dns, ports, js_secrets,
    tech, admin, exposed, mobile_apps, reverse_ip and subdomain_eval modules.
    host is "" for the types whose value already names it (asset_hosts)."""
    modules = result.get("modules", {})
    subs_mod = modules.get("subdomains") or {}
    dns_mod = modules.get("dns") or {}
    ports_mod = modules.get("ports") or {}
    tech_mod = modules.get("tech") or {}
    admin_mod = modules.get("admin") or {}
    exposed_mod = modules.get("exposed") or {}
    apps_mod = modules.get("mobile_apps") or {}
    reverse_mod = modules.get("reverse_ip") or {}

    wanted: dict[tuple[str, str, str], dict] = {}

    # ip -> hostnames that resolve to it (apex A records + subdomain IPs).
    # For host scans result["domain"] is the host itself (dom.domain stays the
    # parent apex), so its A records attribute to the right hostname.
    target = result.get("domain") or dom.domain
    target_host = target.lower()
    ip_hosts: dict[str, set[str]] = {}
    sub_entries = [s for s in (subs_mod.get("subdomains") or []) if isinstance(s, dict) and s.get("subdomain")]
    for entry in sub_entries:
        for ip in entry.get("ips") or []:
            ip_hosts.setdefault(ip, set()).add(entry["subdomain"])
    for ip in (dns_mod.get("records") or {}).get("A") or []:
        ip_hosts.setdefault(ip, set()).add(target)

    # port_scan only probes the apex IP
    apex_ip = ports_mod.get("ip")
    open_ports = [p for p in (ports_mod.get("open_ports") or []) if isinstance(p, dict) and p.get("port")]
    ports_by_ip: dict[str, list[dict]] = {}
    if apex_ip and open_ports:
        ports_by_ip[apex_ip] = [{"port": p["port"], "service": p.get("service")} for p in open_ports]
        for p in ports_by_ip[apex_ip]:
            wanted[("port", f"{apex_ip}:{p['port']}", "")] = {"service": p.get("service")}

    for entry in sub_entries:
        wanted[("subdomain", entry["subdomain"], "")] = {
            "ips": sorted(entry.get("ips") or []),  # sorted: stable metadata, no order-flip history noise
            "http_status": None,  # subdomain_enum does not probe HTTP
            "status": entry.get("status"),
            "sensitive": bool(entry.get("sensitive")),
            "sources": sorted(entry.get("sources") or []),
        }

    # Hosts outside the domain that the same leaks mention (lookalikes, sister
    # domains, third-party sites): inventory only, filed with the neighbors but
    # with no shared IP. Never resolved or scanned.
    for rel in (subs_mod.get("related_hosts") or []):
        if isinstance(rel, dict) and rel.get("host"):
            wanted.setdefault(("neighbor", rel["host"], ""), {
                "ip": None,
                "neighbor_of": dom.domain,
                "relation": rel.get("relation") or "mentioned",
                "source": rel.get("source") or "intelx",
            })

    # Host scans refresh the scanned host's own subdomain asset in place
    # (fresh IPs from its DNS records; enum/merge blocks only run on full scans).
    if result.get("kind") == "host" and target != dom.domain and not _is_ip(target):
        key = ("subdomain", target, "")
        meta = wanted.get(key)
        host_ips = sorted((dns_mod.get("records") or {}).get("A") or [])
        if meta is None:
            wanted[key] = {
                "ips": host_ips,
                "http_status": None,
                "status": "active" if host_ips else None,
                "sensitive": False,
                "sources": ["host_scan"],
            }
        else:
            ips = set(meta.get("ips") or []) | set(host_ips)
            meta["ips"] = sorted(ips)
            sources = set(meta.get("sources") or [])
            sources.add("host_scan")
            meta["sources"] = sorted(sources)

    # An IP scan names no hostnames; keep the IP asset's own (see _upsert_assets).
    if _is_ip(target) and apex_ip == target:
        ip_hosts.setdefault(target, set())

    for ip, hosts in ip_hosts.items():
        wanted[("ip", ip, "")] = {
            "domains": sorted(hosts),
            "open_ports": ports_by_ip.get(ip, []),
            # port_scan only probes the apex IP: other IPs' open_ports would
            # be wiped to [] on every refresh, so flag which IP was scanned
            # and let _upsert_assets preserve the rest.
            "ports_scanned": bool(apex_ip and ip == apex_ip),
        }

    for path, source in _extract_endpoints(result).items():
        wanted[("endpoint", path, target_host)] = {"source": source}

    # Hosts the page's own JavaScript talks to. Under the company's domain they are subdomains the
    # enumeration may have missed; cloud gateways and non-production hosts elsewhere are third parties
    # the organisation uses (neighbors, "used_by_org") — inventory only, never resolved or scanned.
    # Generic third parties (fonts, analytics, social pixels) stay out: they say nothing about the company.
    apex = dom.domain.lower()
    for entry in (modules.get("js_secrets") or {}).get("hosts") or []:
        if not isinstance(entry, dict) or not entry.get("host"):
            continue
        host, kind = str(entry["host"]).lower(), entry.get("kind")
        if host == apex or _is_ip(host):
            continue
        if host.endswith("." + apex):
            wanted.setdefault(("subdomain", host, ""), {
                "ips": [], "http_status": None, "status": None, "sensitive": False, "sources": ["js"]})
        elif kind in ("cloud", "internal-env"):
            wanted.setdefault(("neighbor", host, ""), {
                "ip": None, "neighbor_of": dom.domain, "relation": "used_by_org",
                "source": "js_secrets", "kind": kind})

    def add_tech(host: str, mod: dict, fallback: dict[str, str] | None = None) -> None:
        versions = mod.get("versions") or {}
        sources = mod.get("sources") or {}
        for tech in mod.get("technologies") or []:
            if isinstance(tech, str) and tech:
                meta = {"category": _tech_category(tech)}
                if sources.get(tech):
                    meta["detected_by"] = list(sources[tech])
                # Only when known, so assets without a version keep their metadata unchanged.
                # The fingerprint wins; what the page's JS files said fills in when it had none.
                version = versions.get(tech) or (fallback or {}).get(_tech_key(tech))
                if version:
                    meta["version"] = version
                wanted.setdefault(("technology", tech, host), meta)

    def add_admin(host: str, mod: dict) -> None:
        for panel in mod.get("found") or []:
            if not isinstance(panel, dict):
                continue
            url = panel.get("url") or panel.get("path")
            if url:
                wanted.setdefault(("admin_panel", url, host), {
                    "http_status": panel.get("status"),
                    "severity": panel.get("severity"),
                })

    def add_exposed(host: str, mod: dict) -> None:
        for exposed in mod.get("exposed") or []:
            if not isinstance(exposed, dict) or not exposed.get("path"):
                continue
            wanted.setdefault(("exposed_file", exposed["path"], host), {
                "risk": exposed.get("severity") or "low",
                "url": exposed.get("url"),
                "description": exposed.get("description"),
            })

    def add_versioned(host: str, name: str, version: str | None, category: str, source: str) -> None:
        """A technology another module named (a service banner, a manifest); its version
        fills in one the web fingerprint left empty, never replaces one it read."""
        meta = wanted.setdefault(("technology", name, host), {"category": category})
        if source not in meta.setdefault("detected_by", []):
            meta["detected_by"].append(source)
        if version and not meta.get("version"):
            meta["version"] = version
            meta["source"] = source

    add_tech(target_host, tech_mod, _frontend_versions(modules.get("frontend_cve")))
    add_admin(target_host, admin_mod)
    add_exposed(target_host, exposed_mod)
    # What the open ports' services say about themselves (OpenSSH_8.9p1, Exim 4.94…)
    for svc in ports_mod.get("services") or []:
        if isinstance(svc, dict) and svc.get("product"):
            category = _tech_category(svc["product"])
            add_versioned(target_host, svc["product"], svc.get("version"),
                          "service" if category == "other" else category, svc.get("source") or "banner")
    # The exact dependency versions of a manifest the site serves (composer.lock, package-lock.json…)
    for exposed in exposed_mod.get("exposed") or []:
        for pkg in (exposed.get("packages") or []) if isinstance(exposed, dict) else []:
            if isinstance(pkg, dict) and pkg.get("package"):
                add_versioned(target_host, manifests.tech_name(pkg["package"], pkg.get("ecosystem") or "npm"),
                              pkg.get("version"), "dependency", exposed.get("path") or "manifest")
    # The chained evaluation looks at other hosts than the scan's target.
    for entry in (modules.get("subdomain_eval") or {}).get("evaluated") or []:
        if not isinstance(entry, dict) or not entry.get("subdomain"):
            continue
        host = entry["subdomain"].lower()
        add_tech(host, entry.get("tech") or {})
        add_admin(host, entry.get("admin") or {})
        add_exposed(host, entry.get("exposed") or {})

    # Apps rejected in the review workflow never come back (rejection memory).
    rejected_apps = {
        (r.get("store"), r.get("name"))
        for r in (dom.app_rejections or [])
        if isinstance(r, dict)
    }
    for app_entry in (apps_mod.get("apps") or []) + (apps_mod.get("suspicious") or []):
        if not isinstance(app_entry, dict) or not app_entry.get("name"):
            continue
        if (app_entry.get("store"), app_entry["name"]) in rejected_apps:
            continue
        # The LLM already judged this app unrelated to the brand — never
        # persist it (not even as suspicious): it's review noise.
        if app_entry.get("llm_verdict") == "unrelated":
            continue
        # Reported as a finding only (name search is off): not an asset
        if app_entry.get("inventory") is False:
            continue
        # Identity is store-scoped: "Instagram" on Google Play and "Instagram" on
        # the App Store are DIFFERENT assets (the value carries a "store:" prefix
        # that the API serializers strip before display).
        store = app_entry.get("store") or "unknown"
        wanted[("app", f"{store}:{app_entry['name']}", "")] = {
            "name": app_entry["name"],
            "store": app_entry.get("store"),
            "os": app_entry.get("os"),
            "version": app_entry.get("version"),
            "developer": app_entry.get("developer"),
            "url": app_entry.get("url"),
            "updated": app_entry.get("updated"),
            "llm_verdict": app_entry.get("llm_verdict"),
            "official_developer": bool(app_entry.get("official_developer")),
            "suspicious": app_entry in (apps_mod.get("suspicious") or []),
        }

    for neighbor in reverse_mod.get("neighbors") or []:
        if not isinstance(neighbor, dict) or not neighbor.get("domain"):
            continue
        wanted[("neighbor", neighbor["domain"], "")] = {
            "ip": neighbor.get("ip"),
            "neighbor_of": neighbor.get("neighbor_of"),
        }

    # Reverse-IP attributed hosts that are subdomains of the apex join the
    # subdomain inventory (merge IPs/sources if the enum already saw them)
    for attr in reverse_mod.get("attributed") or []:
        if not isinstance(attr, dict) or not attr.get("domain"):
            continue
        if attr.get("kind") != "subdomain":
            continue
        host = attr["domain"]
        key = ("subdomain", host, "")
        meta = wanted.get(key)
        if meta is None:
            wanted[key] = {
                "ips": sorted([attr["ip"]] if attr.get("ip") else []),
                "http_status": None,
                "status": None,
                "sensitive": False,
                "sources": ["reverse_ip"],
            }
        else:
            ips = set(meta.get("ips") or [])
            if attr.get("ip"):
                ips.add(attr["ip"])
            meta["ips"] = sorted(ips)
            sources = set(meta.get("sources") or [])
            sources.add("reverse_ip")
            meta["sources"] = sorted(sources)

    return {key: meta for key, meta in wanted.items() if key[1]}


def _fill_tech_versions(results: dict) -> None:
    """The tech module's own report gets the versions frontend_cve read in the JS files for the
    technologies it found without one (versions_from says where each came from)."""
    tech, found = results.get("tech"), _frontend_versions(results.get("frontend_cve"))
    if not isinstance(tech, dict) or not found:
        return
    versions = tech.setdefault("versions", {})
    for name in tech.get("technologies") or []:
        if isinstance(name, str) and not versions.get(name) and found.get(_tech_key(name)):
            versions[name] = found[_tech_key(name)]
            tech.setdefault("versions_from", {})[name] = "frontend_cve"


def _tech_key(name: str) -> str:
    """"Next.js", "nextjs" and "next-js" are the same technology to compare by name."""
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def _frontend_versions(mod: dict | None) -> dict[str, str]:
    """{tech key: version} the frontend_cve module read in the page's JS files (it often knows a
    framework's version when the fingerprint does not, e.g. nextjs 12.0.2 from a chunk)."""
    out: dict[str, str] = {}
    for item in (mod or {}).get("detected") or []:
        if not isinstance(item, dict):
            continue
        version = str(item.get("version") or "").strip()
        if not version or version.lower() == "unknown" or not re.match(r"^\d+(\.\d+)*", version):
            continue
        for name in (item.get("name"), item.get("npm")):
            if isinstance(name, str) and name:
                out.setdefault(_tech_key(name), version)
    return out


async def _upsert_assets(dom: Domain, result: dict, scan_id: str) -> None:
    candidates = _extract_asset_candidates(dom, result)
    if not candidates:
        return
    existing = await Asset.filter(domain_id=dom.id)
    seen = {(a.type, a.value, a.host): a for a in existing}
    created = updated = 0
    for (atype, value, host), meta in candidates.items():
        key = (atype, value[:1024], host[:255])
        rec = seen.get(key)
        if rec is not None and (meta.get("sources") == ["js"] or meta.get("source") == "js_secrets"):
            # A host only the page's JS mentioned: it must not overwrite what a better source already knew
            rec.last_seen_scan_id = scan_id
            await rec.save()
            updated += 1
            continue
        if rec is not None:
            if rec.type == "ip" and not meta.get("domains"):
                meta = meta | {"domains": (rec.metadata or {}).get("domains") or []}
            if rec.type == "ip" and not meta.get("ports_scanned"):
                old_ports = (rec.metadata or {}).get("open_ports")
                if old_ports:
                    meta = meta | {"open_ports": old_ports}
            if rec.type == "neighbor" and (rec.metadata or {}).get("relation") == "used_by_org":
                # Confirmed from a leaked credential line: a scan's guess never downgrades it
                meta = meta | {"relation": "used_by_org", "source": (rec.metadata or {}).get("source") or "intelx"}
            if (rec.metadata or {}).get("manual"):
                # Added by hand: a scan may refresh its data but never un-approve it
                meta = meta | {"manual": True, "suspicious": False, "llm_verdict": "official"}
            if (rec.metadata or {}) != meta:
                # Record only meaningful metadata changes; ports_scanned is
                # internal bookkeeping that flips within a single scan.
                # Incremental upserts may chain several rows per scan — the
                # diff endpoint collapses them to earliest-old -> latest-new.
                changed_fields = {
                    f for f in set(rec.metadata or {}) | set(meta)
                    if (rec.metadata or {}).get(f) != meta.get(f)
                } - {"ports_scanned", "detected_by"}   # who saw a technology is not a change of it
                if changed_fields:
                    await AssetHistory.create(
                        asset=rec, scan_id=scan_id,
                        old_metadata=rec.metadata, new_metadata=meta,
                    )
            rec.last_seen_scan_id = scan_id
            rec.metadata = meta
            await rec.save()
            updated += 1
        else:
            await Asset.create(
                domain_id=dom.id, type=key[0], value=key[1], host=key[2], metadata=meta,
                first_seen_scan_id=scan_id, last_seen_scan_id=scan_id,
            )
            created += 1
    logger.info(f"[{scan_id}] Assets upserted for {dom.domain}: {created} new, {updated} refreshed")


async def _upsert_assets_incremental(dom: Domain, results_so_far: dict, scan_id: str, target: str) -> None:
    """Incremental inventory: upsert assets right after each asset-producing
    module so the inventory is live while the scan is still running."""
    partial_result = {"domain": target, "modules": results_so_far}
    await _upsert_assets(dom, partial_result, scan_id)


def _sanitize_json(obj: Any) -> Any:
    """Postgres JSONB rejects NUL bytes and lone UTF-16 surrogates (asyncpg
    raises 'unsupported Unicode escape sequence'). Strip them recursively so a
    weird byte in a scanned page never kills persistence of the whole scan."""
    if isinstance(obj, str):
        return obj.replace("\x00", "").encode("utf-8", "ignore").decode("utf-8")
    if isinstance(obj, dict):
        return {_sanitize_json(k): _sanitize_json(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize_json(v) for v in obj]
    return obj


async def _fanout_host_scans(scan_id: str, dom: Domain, result: dict) -> None:
    """After a full scan completes, automatically queue deep host scans
    (kind="host", the full HOST_SCAN_MODULES set — ~19 modules) for
    qualifying subdomains. Closes the loop between discovery (a full scan
    finds/updates hosts) and deep per-host evaluation, which today only
    happens when someone clicks "host scan" by hand on one asset at a time.
    The apex domain itself is never a fan-out target — the full scan that
    just ran already covers it at HOST_SCAN_MODULES-equivalent depth.

    Eligibility is always gated on "alive" (DNS-active per this scan's fresh
    subdomain enumeration); within that, fanout_scope narrows to the hosts
    actually worth a fresh deep look:
      - "new":            hosts this scan discovered for the first time
                           (Asset.first_seen_scan_id == this scan) PLUS any alive
                           host that has never had a deep host scan. The second
                           part matters because assets are upserted incrementally:
                           an interrupted/restarted scan marks them "first seen"
                           before the completed scan runs, which would otherwise
                           leave them without a host scan forever.
      - "changed":         hosts whose Asset metadata changed this scan
                           (new IP, new open port, new http_status…) — the
                           same AssetHistory rows that power the company
                           assets-diff view, so "changed" means the same
                           thing here as it does in that UI
      - "new_or_changed":  union of both (default)
      - "all_alive":       every DNS-active host, every full scan
    Capped at fanout_max_targets; hosts already queued/running are skipped
    so a burst of rescans never piles up duplicate host scans.
    """
    if result.get("kind") != "full" or result.get("status") == "error":
        return
    settings = await _load_settings()
    if not settings.get("fanout_enabled", False):
        return

    subdomains_result = (result.get("modules") or {}).get("subdomains") or {}
    entries = subdomains_result.get("subdomains") or []
    alive = {
        s["subdomain"] for s in entries
        if isinstance(s, dict) and s.get("status") == "active" and s.get("subdomain")
    }
    alive.discard(dom.domain)
    if not alive:
        return

    scope = settings.get("fanout_scope", "new_or_changed")
    if scope == "all_alive":
        targets = set(alive)
    else:
        new_set: set[str] = set()
        changed_set: set[str] = set()
        if scope in ("new", "new_or_changed"):
            new_rows = await Asset.filter(domain_id=dom.id, type="subdomain", first_seen_scan_id=scan_id)
            new_set = {a.value for a in new_rows}
            deep_scanned = set(await Scan.filter(
                domain_id=dom.id, kind="host", status__in=["completed", "queued", "running"],
            ).values_list("scan_target", flat=True))
            new_set |= alive - deep_scanned
        if scope in ("changed", "new_or_changed"):
            history_rows = await AssetHistory.filter(scan_id=scan_id).select_related("asset")
            changed_set = {h.asset.value for h in history_rows if h.asset.type == "subdomain"}
        targets = (new_set | changed_set) & alive

    if not targets:
        logger.info(f"[{scan_id}] Fan-out: no eligible hosts for {dom.domain} (scope={scope}, {len(alive)} alive)")
        return

    cap = settings.get("fanout_max_targets") or DEFAULT_FANOUT_MAX
    in_flight = {s.get("domain") for s in SCANS.values() if s.get("status") in ("queued", "running")}
    # The cap must not starve anyone: hosts that never had a deep scan go first,
    # then the least recently scanned. (A fixed order would re-pick the same
    # first N hosts on every full scan and never reach the rest.)
    last_deep: dict[str, datetime] = {}
    for target, done_at in await Scan.filter(
        domain_id=dom.id, kind="host", status="completed",
    ).values_list("scan_target", "completed_at"):
        if done_at and (target not in last_deep or done_at > last_deep[target]):
            last_deep[target] = done_at
    oldest = datetime.min.replace(tzinfo=timezone.utc)
    # Among equally (un)scanned hosts the likeliest-weak ones go first (non-prod
    # environments, admin-like names, hosts the light evaluation flagged).
    entry_by_host = {s["subdomain"]: s for s in entries if isinstance(s, dict) and s.get("subdomain")}
    eval_rows = ((result.get("modules") or {}).get("subdomain_eval") or {}).get("evaluated") or []
    eval_by_host = {e["subdomain"]: e for e in eval_rows if isinstance(e, dict) and e.get("subdomain")}
    prio = {h: host_priority(h, dom.domain, entry_by_host.get(h), eval_by_host.get(h)) for h in targets}
    ordered = sorted(targets, key=lambda h: (h in last_deep, last_deep.get(h, oldest), -prio[h], h))
    queued = 0
    for host in ordered:
        if queued >= cap:
            break
        if host in in_flight:
            continue
        host_scan_id = _create_scan_entry(host, dom.id, kind="host")
        await _insert_queued_scan(host_scan_id, host, dom.id)
        await scan_queue.enqueue(host_scan_id, host, dom.id)
        queued += 1
    if queued:
        left = len([h for h in ordered if h not in in_flight]) - queued
        logger.info(
            f"[{scan_id}] Fan-out: queued {queued} host scan(s) for {dom.domain} "
            f"(scope={scope}, {len(targets)} eligible, cap={cap}, {max(left, 0)} left for the next scan)"
        )


async def _fanout_ip_scans(scan_id: str, dom: Domain, result: dict) -> None:
    """After a full scan, queue an asset scan for the domain's IPs (and the company's
    holder IPs: those no domain owns), the way _fanout_host_scans does for its
    subdomains. An IP that a hostname points to is
    covered when that hostname is scanned, so by default only the loose ones (no
    hostname, anywhere in the inventory) are queued; fanout_ips_with_host adds the
    rest. Same scope and cap as the subdomain fan-out, counted separately so a
    long list of subdomains never starves the IPs. Public IPv4 only."""
    if result.get("kind") != "full" or result.get("status") == "error":
        return
    settings = await _load_settings()
    if not settings.get("fanout_enabled", False):
        return

    # The IPs a company keeps with no domain hang from its holder; any full scan of the
    # company serves them, since nothing ever scans the holder itself
    owners = {dom.id: dom}
    holder = await _holder_domain(dom.company_id) if dom.company_id else None
    if holder is not None and holder.id != dom.id:
        owners[holder.id] = holder
    rows: dict[str, Asset] = {}
    for a in await Asset.filter(domain_id__in=list(owners), type="ip").order_by("domain_id"):
        if _public_ipv4(a.value):
            rows.setdefault(a.value, a)
    if not rows:
        return
    # Loose = nothing resolves to it under ANY domain: the same IP can sit under several
    hostnames: dict[str, int] = {}
    for value, meta in await Asset.filter(type="ip", value__in=list(rows)).values_list("value", "metadata"):
        hostnames[value] = hostnames.get(value, 0) + len((meta or {}).get("domains") or [])
    with_host = settings.get("fanout_ips_with_host", False)
    eligible = {ip for ip in rows if with_host or hostnames.get(ip, 0) == 0}
    if not eligible:
        return

    scope = settings.get("fanout_scope", "new_or_changed")
    scans = await Scan.filter(domain_id__in=list(owners), kind="host").values_list("scan_target", "status", "completed_at")
    scanned = {t for t, st, _ in scans if st in ("completed", "queued", "running")}
    if scope == "all_alive":
        targets = set(eligible)
    else:
        new_set: set[str] = set()
        changed_set: set[str] = set()
        if scope in ("new", "new_or_changed"):
            new_set = {ip for ip in eligible if rows[ip].first_seen_scan_id == scan_id} | (eligible - scanned)
        if scope in ("changed", "new_or_changed"):
            history = await AssetHistory.filter(scan_id=scan_id).select_related("asset")
            changed_set = {h.asset.value for h in history if h.asset.type == "ip"}
        targets = (new_set | changed_set) & eligible
    if not targets:
        return

    cap = settings.get("fanout_max_targets") or DEFAULT_FANOUT_MAX
    in_flight = {s.get("domain") for s in SCANS.values() if s.get("status") in ("queued", "running")}
    last_done: dict[str, datetime] = {}
    for target, status, done_at in scans:
        if status == "completed" and done_at and (target not in last_done or done_at > last_done[target]):
            last_done[target] = done_at
    oldest = datetime.min.replace(tzinfo=timezone.utc)
    # Never scanned first, then the longest ago; the loose ones before the rest
    ordered = sorted(targets, key=lambda ip: (ip in last_done, hostnames.get(ip, 0) > 0, last_done.get(ip, oldest), ip))
    queued = 0
    for ip in ordered:
        if queued >= cap:
            break
        if ip in in_flight:
            continue
        # Results are saved under the domain the IP hangs from
        owner_id = rows[ip].domain_id
        ip_scan_id = _create_scan_entry(ip, owner_id, kind="host")
        await _insert_queued_scan(ip_scan_id, ip, owner_id)
        await scan_queue.enqueue(ip_scan_id, ip, owner_id)
        queued += 1
    if queued:
        logger.info(f"[{scan_id}] IP fan-out: queued {queued} asset scan(s) for {dom.domain} "
                    f"(scope={scope}, {len(targets)} eligible, cap={cap}, with_host={with_host})")


async def _persist_completed_scan(scan_id: str, domain: str, domain_id: int | None, result: dict) -> None:
    result = _sanitize_json(result)
    dom = await Domain.get_or_none(id=domain_id) if domain_id is not None else None
    if dom is None:
        dom = await _get_or_create_domain(None, domain)

    # Diff baseline: host scans diff against the previous HOST scan of the same
    # target, module scans against the previous MODULE scan of the same target;
    # full/discover scans against the previous full/discover scan — either way
    # a host/module scan never becomes the domain's "latest scan".
    kind = result.get("kind", "full")
    if kind in ("host", "module", "agent"):
        prev = await Scan.filter(domain_id=dom.id, status="completed",
                                 kind=kind, scan_target=domain) \
            .order_by("-completed_at", "-started_at").first()
    else:
        prev = await Scan.filter(domain_id=dom.id, status="completed",
                                 kind__in=["full", "discover"]) \
            .order_by("-completed_at", "-started_at").first()
    result["changes"] = _compute_changes(prev.result if prev else None, result, prev.id if prev else None)

    await _upsert_subdomains(dom.id, result, scan_id)
    await _upsert_endpoints(dom.id, result, scan_id)
    await _upsert_assets(dom, result, scan_id)
    # Up / down first: a host that answers again gets its held findings back before
    # the sweep below decides which of them this scan no longer sees.
    try:
        await _record_alive_from_scan(result)
    except Exception:
        logger.exception(f"[{scan_id}] Recording the host status failed")
    # Persistent findings (remediation tracking) — best-effort, must never
    # break scan persistence.
    try:
        await _upsert_findings(dom, result, scan_id)
    except Exception:
        logger.exception(f"[{scan_id}] Findings upsert failed")
    else:
        _spawn(_triage_after_scan(dom.id))
    try:        # the scan may have found technologies an alert applies to
        if await VulnAlert.filter(dismissed=False).exists():
            await _sync_alert_findings()
    except Exception:
        logger.exception(f"[{scan_id}] Alert findings sync failed")
    try:
        auto = bool((await _load_settings()).get("learned_auto_approve"))
        await learned_paths.record_hits(result, smart_fuzz.known_wordlist_paths(), auto_approve=auto)
    except Exception:
        logger.exception(f"[{scan_id}] Recording learned paths failed")

    values = {
        "domain_id": dom.id,
        "status": "completed",
        "progress": 100,
        "current_module": None,
        "started_at": datetime.fromisoformat(result["scanned_at"]),
        "completed_at": datetime.fromisoformat(result["completed_at"]),
        "scorecard": result["scorecard"],
        "result": result,
    }
    # The row was inserted as "queued" at enqueue time; update it in place.
    updated = await Scan.filter(id=scan_id).update(**values)
    if not updated:
        entry = SCANS.get(scan_id, {})
        values["kind"] = entry.get("kind", "full")
        values["scan_target"] = domain
        values["created_by"] = entry.get("created_by")
        await Scan.create(id=scan_id, **values)
    logger.info(f"[{scan_id}] Scan persisted (domain_id={dom.id})")
    if kind in ("full", "discover"):
        try:        # its grade was computed from the scan alone: add the domain's CVE findings
            await _rescore_alert_scores([dom.id], force=True)
        except Exception:
            logger.exception(f"[{scan_id}] Re-scoring with the alert findings failed")

    # Delta notifications — best-effort, must never break the pipeline.
    try:
        await asyncio.to_thread(notify.notify_scan_completed, result, result.get("changes"))
    except Exception:
        logger.exception(f"[{scan_id}] Notification step failed")

    # Fan-out — best-effort, must never break the pipeline. Runs after
    # persistence so the AssetHistory rows for "changed" detection exist.
    try:
        await _fanout_host_scans(scan_id, dom, result)
    except Exception:
        logger.exception(f"[{scan_id}] Fan-out step failed")
    try:
        await _fanout_ip_scans(scan_id, dom, result)
    except Exception:
        logger.exception(f"[{scan_id}] IP fan-out step failed")


async def _persist_failed_scan(scan_id: str, domain: str, domain_id: int | None, error: str) -> None:
    dom = await Domain.get_or_none(id=domain_id) if domain_id is not None else None
    if dom is None:
        dom = await _get_or_create_domain(None, domain)
    entry = SCANS.get(scan_id, {})
    values = {
        "domain_id": dom.id,
        "status": "failed",
        "progress": entry.get("progress", 0),
        "current_module": None,
        "started_at": datetime.fromisoformat(entry.get("started_at", datetime.now(timezone.utc).isoformat())),
        "completed_at": datetime.now(timezone.utc),
        "scorecard": None,
        "result": {"error": error},
    }
    updated = await Scan.filter(id=scan_id).update(**values)
    if not updated:
        values["kind"] = entry.get("kind", "full")
        values["scan_target"] = domain
        values["created_by"] = entry.get("created_by")
        await Scan.create(id=scan_id, **values)


def _create_scan_entry(
    domain: str,
    domain_id: int | None,
    agent_mode: bool = False,
    max_steps: int | None = None,
    extra_allowed: list[str] | None = None,
    created_by: int | None = None,
    kind: str = "full",
    skip_discovery: bool = False,
    modules: list[str] | None = None,
) -> str:
    scan_id = str(uuid.uuid4())
    SCANS[scan_id] = {
        "scan_id": scan_id,
        "domain": domain,
        "domain_id": domain_id,
        "status": "queued",
        "progress": 0,
        "current_module": None,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "completed_at": None,
        "result": None,
        "agent_mode": agent_mode,
        "max_steps": max_steps,
        "extra_allowed": extra_allowed or [],
        "created_by": created_by,
        "kind": kind,
        "skip_discovery": skip_discovery,
        "modules_allowlist": modules,
    }
    return scan_id


async def _insert_queued_scan(scan_id: str, domain: str, domain_id: int | None) -> None:
    """Persist the Scan row as 'queued' the moment it is enqueued, so a crash
    mid-scan leaves a trace the startup sweep can mark as 'interrupted'."""
    dom = await Domain.get_or_none(id=domain_id) if domain_id is not None else None
    if dom is None:
        dom = await _get_or_create_domain(None, domain)
    entry = SCANS[scan_id]
    await Scan.create(
        id=scan_id,
        domain=dom,
        kind=entry.get("kind", "full"),
        scan_target=domain,
        status="queued",
        progress=0,
        current_module=None,
        started_at=datetime.fromisoformat(entry["started_at"]),
        created_by=entry.get("created_by"),
    )


def _domains_in_flight() -> set[int]:
    return {s.get("domain_id") for s in SCANS.values()
            if s.get("status") in ("queued", "running") and s.get("domain_id") is not None}


async def _merge_duplicate_domains() -> list[dict]:
    """Fold company-less Domain rows into the company-owned row of the same
    name (see domain_merge). Skips a pair while either row has a scan in
    flight; the next pass picks it up."""
    done: list[dict] = []
    busy = _domains_in_flight()
    for orphan, owned in await domain_merge.find_orphan_merges():
        if orphan.id in busy or owned.id in busy:
            logger.info(f"Domain merge {orphan.id}->{owned.id} ({owned.domain}) postponed: scan in flight")
            continue
        try:
            stats = await domain_merge.merge_domain_into(orphan, owned)
        except Exception:
            logger.exception(f"Domain merge {orphan.id}->{owned.id} ({owned.domain}) failed")
            continue
        detail = {"merged_row": orphan.id, "into_row": owned.id, **stats}
        await audit_log.record("domain.merge", None, target=f"domain:{owned.domain}", detail=detail)
        done.append({"domain": owned.domain, **detail})
    return done


# ── Scheduler ──────────────────────────────────────────────────────────────────
# Audit retention purge and the duplicate-domain merge run at most once every
# 24 h, on the scheduler tick.
_last_audit_purge: datetime | None = None
_last_domain_merge: datetime | None = None


# ── Automatic coverage scan ───────────────────────────────────────────────────
# A background pass that, inside the maintenance window, probes the hosts nobody has
# looked at and queues host scans for the ones that answer and never had one (or not
# for coverage_stale_days). Everything it needs is a setting; the planning rules live
# in coverage_auto.py. Its only memory is two small AppSetting rows (today's counters
# and the last alive/down verdict per host), so a restart simply resumes.
COVERAGE_STATE_KEY = "coverage_auto_state"
COVERAGE_ALIVE_KEY = "coverage_alive"
COVERAGE_PROBE_CONCURRENCY = 8
_coverage_lock = asyncio.Lock()


def _scan_workers() -> int:
    try:
        return max(1, int(os.getenv("SCAN_WORKERS", "1")))
    except ValueError:
        return 1


async def _coverage_json(key: str) -> dict:
    row = await AppSetting.get_or_none(key=key)
    value = row.value if row else None
    return value if isinstance(value, dict) else {}


async def _coverage_save(key: str, value: dict) -> None:
    await AppSetting.update_or_create(key=key, defaults={"value": value})


async def _record_alive_verdicts(verdicts: dict[str, dict]) -> None:
    """Remember the latest up/down verdict of hosts (host -> alive-module result)."""
    if not verdicts:
        return
    async with _coverage_lock:
        stored = await _coverage_json(COVERAGE_ALIVE_KEY)
        for host, res in verdicts.items():
            key = host.lower()
            alive = bool(res.get("alive"))
            at = res.get("checked_at") or datetime.now(timezone.utc).isoformat()
            stored[key] = {"alive": alive, "at": at, "reason": res.get("reason"),
                           "http_status": res.get("http_status"),
                           **offline_findings.next_record(stored.get(key), alive, at)}
        await _coverage_save(COVERAGE_ALIVE_KEY, stored)
    try:
        await _sync_offline_findings({h.lower() for h in verdicts})
    except Exception:
        logger.exception("Putting the findings of down hosts on hold failed")


async def _record_alive_from_scan(result: dict) -> None:
    """A finished host scan that ran the alive module also tells whether the host is up, and so
    does a module scan aimed at one host (the CVE re-scans run alive, tech and waf)."""
    alive_res = (result.get("modules") or {}).get("alive")
    host = (result.get("domain") or "").strip().lower()
    if result.get("kind") in ("host", "module") and host and isinstance(alive_res, dict) \
            and alive_res.get("status") == "ok":
        await _record_alive_verdicts({host: alive_res})


async def _coverage_inventory(include_ips: bool) -> list[dict]:
    """Subdomains (and the IPs no hostname points to, when asked) of every company's domains."""
    domains = {d.id: d for d in _real(await Domain.filter(company_id__not_isnull=True))}
    if not domains:
        return []
    out: dict[str, dict] = {}
    ip_names: dict[str, int] = {}
    ip_rows: list[Asset] = []
    for a in await Asset.filter(domain_id__in=list(domains), type__in=["subdomain", "ip"]):
        dom = domains.get(a.domain_id)
        if dom is None:
            continue
        key = a.value.strip().lower()
        if a.type == "subdomain":
            if key != dom.domain.lower():
                out.setdefault(key, {"value": key, "kind": "subdomain", "company_id": dom.company_id,
                                     "domain_id": dom.id})
        else:
            ip_names[key] = ip_names.get(key, 0) + len((a.metadata or {}).get("domains") or [])
            ip_rows.append(a)
    if include_ips:
        for a in ip_rows:
            key = a.value.strip().lower()
            if ip_names.get(key, 0) == 0:
                out.setdefault(key, {"value": key, "kind": "ip", "company_id": domains[a.domain_id].company_id,
                                     "domain_id": a.domain_id})
    return list(out.values())


def _in_flight_hosts() -> set[str]:
    return {(s.get("domain") or "").lower() for s in SCANS.values() if s.get("status") in ("queued", "running")}


async def _average_host_scan_seconds() -> float:
    rows = await Scan.filter(kind="host", status="completed", started_at__not_isnull=True,
                             completed_at__not_isnull=True).order_by("-completed_at").limit(200) \
        .values_list("started_at", "completed_at")
    secs = sorted((c - st).total_seconds() for st, c in rows if c and st and c > st)
    return secs[len(secs) // 2] if secs else 600.0


async def _coverage_auto_tick(settings: dict, now: datetime | None = None) -> dict | None:
    """One pass of the automatic coverage scan; returns what it did (None when idle)."""
    if not settings.get("coverage_auto_enabled"):
        return None
    now = now or datetime.now(timezone.utc)
    start, end, tz = settings["coverage_window_start"], settings["coverage_window_end"], settings["coverage_timezone"]
    if not coverage_auto.in_window(now, start, end, tz):
        return None
    async with _coverage_lock:
        state = await _coverage_json(COVERAGE_STATE_KEY)
    day = coverage_auto.window_day(now, start, end, tz)
    if state.get("day") != day:
        state = {**state, "day": day, "count": 0, "by_company": {}}

    inventory = await _coverage_inventory(settings["coverage_include_ips"])
    if not inventory:
        return None
    alive = await _coverage_json(COVERAGE_ALIVE_KEY)
    host_done, _apex = await _scan_done_maps(list({h["domain_id"] for h in inventory}))
    flight = _in_flight_hosts()
    queued = sum(1 for s in SCANS.values() if s.get("status") == "queued")
    running = sum(1 for s in SCANS.values() if s.get("status") == "running")
    cap_left = max(0, settings["coverage_daily_cap"] - int(state.get("count") or 0))
    # Top up idle workers only: never pile work behind what people or schedules queued
    slots = 0 if queued else max(0, min(settings["coverage_batch"], _scan_workers() - running))
    by_company = {int(k): v for k, v in (state.get("by_company") or {}).items()}
    decision = coverage_auto.plan(
        inventory, alive=alive, done=host_done, now=now,
        stale_days=settings["coverage_stale_days"], recheck_days=settings["coverage_recheck_down_days"],
        in_flight=flight, include_ips=settings["coverage_include_ips"],
        by_company=by_company, company_cap=settings["coverage_company_cap"],
        scan_budget=min(slots, cap_left),
    )

    if decision["probe"]:
        sem = asyncio.Semaphore(COVERAGE_PROBE_CONCURRENCY)

        async def probe(host: str) -> tuple[str, dict]:
            async with sem:
                return host, await asyncio.to_thread(alive_probe.run, host)

        results = await asyncio.gather(*(probe(h) for h in decision["probe"]), return_exceptions=True)
        await _record_alive_verdicts({h: r for h, r in (x for x in results if not isinstance(x, BaseException))})

    by_value = {h["value"]: h for h in inventory}
    queued_now: list[str] = []
    for host in decision["scan"]:
        info = by_value[host]
        scan_id = _create_scan_entry(host, info["domain_id"], kind="host")
        await _insert_queued_scan(scan_id, host, info["domain_id"])
        await scan_queue.enqueue(scan_id, host, info["domain_id"])
        queued_now.append(host)
        cid = str(info["company_id"])
        state["by_company"][cid] = int(state["by_company"].get(cid, 0)) + 1
    if queued_now:
        state["count"] = int(state.get("count") or 0) + len(queued_now)
        state["last_host"], state["last_at"] = queued_now[-1], now.isoformat()
        logger.info(f"Coverage auto: queued {len(queued_now)} host scan(s) "
                    f"({state['count']}/{settings['coverage_daily_cap']} today, {decision['pending']['never']} never scanned)")
    async with _coverage_lock:
        await _coverage_save(COVERAGE_STATE_KEY, state)
    return {"probed": len(decision["probe"]), "queued": queued_now}


@app.get("/api/coverage/auto")
async def coverage_auto_status():
    """State of the automatic coverage scan: the schedule, today's progress and what is left."""
    settings = await _load_settings()
    now = datetime.now(timezone.utc)
    start, end, tz = settings["coverage_window_start"], settings["coverage_window_end"], settings["coverage_timezone"]
    state = await _coverage_json(COVERAGE_STATE_KEY)
    day = coverage_auto.window_day(now, start, end, tz)
    today = int(state.get("count") or 0) if state.get("day") == day else 0
    inventory = await _coverage_inventory(settings["coverage_include_ips"])
    alive = await _coverage_json(COVERAGE_ALIVE_KEY)
    host_done, _apex = await _scan_done_maps(list({h["domain_id"] for h in inventory})) if inventory else ({}, {})
    decision = coverage_auto.plan(
        inventory, alive=alive, done=host_done, now=now, stale_days=settings["coverage_stale_days"],
        recheck_days=settings["coverage_recheck_down_days"], include_ips=settings["coverage_include_ips"],
        scan_budget=0, probe_budget=0)
    pending = decision["pending"]
    to_scan = pending["never"] + pending["stale"]
    avg = await _average_host_scan_seconds()
    return {
        "enabled": settings["coverage_auto_enabled"],
        "in_window": coverage_auto.in_window(now, start, end, tz),
        "window": {"start": start, "end": end, "timezone": tz},
        "today": today,
        "daily_cap": settings["coverage_daily_cap"],
        "pending": pending,
        "to_scan": to_scan,
        "avg_scan_seconds": round(avg),
        "eta_hours": coverage_auto.eta_hours(to_scan, _scan_workers(), avg),
        "last_host": state.get("last_host"),
        "last_at": state.get("last_at"),
    }


_last_offline_sync: datetime | None = None
OFFLINE_SYNC_EVERY = timedelta(minutes=15)


async def _scheduler_loop() -> None:
    global _last_audit_purge, _last_domain_merge, _last_offline_sync
    while True:
        try:
            now = datetime.now(timezone.utc)
            settings = await _load_settings()
            if _last_audit_purge is None or now - _last_audit_purge >= timedelta(hours=24):
                await audit_log.purge(settings["audit_retention_days"])
                _last_audit_purge = now
            if _last_domain_merge is None or now - _last_domain_merge >= timedelta(hours=24):
                await _merge_duplicate_domains()
                _last_domain_merge = now
            # An outage becomes confirmed with time alone (offline_findings.CONFIRM_HOURS)
            if _last_offline_sync is None or now - _last_offline_sync >= OFFLINE_SYNC_EVERY:
                _last_offline_sync = now
                try:
                    await _sync_offline_findings()
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception("Offline findings sync failed")
            if await vuln_alerts.due(settings["vuln_feed_interval_hours"]):
                await vuln_alerts.request_refresh(scan_queue)
            if settings.get("vuln_scan_enabled", True):
                due = await Schedule.filter(enabled=True, next_run_at__lte=now).select_related("domain")
                for sched in due:
                    company_domains = []
                    if sched.domain.company_id is not None:
                        company_domains = [
                            d.domain for d in await Domain.filter(company_id=sched.domain.company_id)
                        ]
                    scan_id = _create_scan_entry(
                        sched.domain.domain, sched.domain.id,
                        agent_mode=sched.agent_mode, extra_allowed=company_domains,
                    )
                    sched.last_run_at = now
                    sched.next_run_at = now + timedelta(hours=sched.interval_hours)
                    await sched.save()
                    await _insert_queued_scan(scan_id, sched.domain.domain, sched.domain.id)
                    await scan_queue.enqueue(scan_id, sched.domain.domain, sched.domain.id)
                    logger.info(f"Scheduler enqueued scan {scan_id} for {sched.domain.domain}")
            try:
                await _coverage_auto_tick(settings, now)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Coverage auto tick failed")
            if settings.get("discovery_enabled", True):
                due_discover = await Schedule.filter(
                    discover_enabled=True,
                    discover_interval_hours__not_isnull=True,
                    next_discover_at__lte=now,
                ).select_related("domain")
                for sched in due_discover:
                    in_flight = any(
                        s.get("domain_id") == sched.domain.id and s["status"] in ("queued", "running")
                        for s in SCANS.values()
                    )
                    if in_flight:
                        # Don't pile up scans: push the next occurrence out and retry then.
                        sched.next_discover_at = now + timedelta(hours=sched.discover_interval_hours)
                        await sched.save()
                        continue
                    scan_id = _create_scan_entry(sched.domain.domain, sched.domain.id, kind="discover")
                    sched.next_discover_at = now + timedelta(hours=sched.discover_interval_hours)
                    await sched.save()
                    await _insert_queued_scan(scan_id, sched.domain.domain, sched.domain.id)
                    await scan_queue.enqueue(scan_id, sched.domain.domain, sched.domain.id)
                    logger.info(f"Scheduler enqueued discovery scan {scan_id} for {sched.domain.domain}")
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.error(f"Scheduler iteration failed: {e}")
        await asyncio.sleep(60)


# ── Endpoints ──────────────────────────────────────────────────────────────────
@app.get("/health")
def health():
    return {"status": "ok", "version": __version__}


# ── Auth & users (RBAC) ────────────────────────────────────────────────────────
# Role matrix (enforced with AUTH_ENABLED=true; dev mode passes as admin):
#   viewer:   read-only — all GET endpoints (gated by AuthMiddleware)
#   operator: viewer + launch scans/discoveries, manage companies/domains/schedules
#   admin:    operator + deletes + /api/users CRUD
LOGIN_RATE_LIMIT_MAX = 10
_login_rate_hits: dict[str, list[float]] = {}

# Precomputed hash verified against when the account doesn't exist, so the
# login response time doesn't reveal whether the email is registered.
_DUMMY_PASSWORD_HASH = hash_password("timing-equalizer-not-a-real-password")


def _login_rate_limit_ok(ip: str) -> bool:
    return _rate_limit_check(ip, _login_rate_hits, LOGIN_RATE_LIMIT_MAX)


EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _normalize_email(v: str) -> str:
    v = v.strip().lower()
    if not EMAIL_RE.match(v):
        raise ValueError("invalid email address")
    return v


def _validate_password(v: str) -> str:
    if len(v) < 8:
        raise ValueError("password must be at least 8 characters")
    return v


class LoginRequest(BaseModel):
    email: str
    password: str

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        return _normalize_email(v)


class BootstrapRequest(BaseModel):
    email: str
    password: str

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        return _normalize_email(v)

    @field_validator("password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        return _validate_password(v)


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, v: str) -> str:
        return _validate_password(v)


class UserCreateRequest(BaseModel):
    email: str
    password: str
    role: str

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        return _normalize_email(v)

    @field_validator("password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        return _validate_password(v)

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: str) -> str:
        if v not in ROLES:
            raise ValueError(f"role must be one of {', '.join(ROLES)}")
        return v


class UserUpdateRequest(BaseModel):
    role: str | None = None
    active: bool | None = None
    password: str | None = None

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: str | None) -> str | None:
        if v is not None and v not in ROLES:
            raise ValueError(f"role must be one of {', '.join(ROLES)}")
        return v

    @field_validator("password")
    @classmethod
    def validate_password(cls, v: str | None) -> str | None:
        return _validate_password(v) if v is not None else None


def _user_payload(user: User) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "role": user.role,
        "active": user.active,
        "created_at": user.created_at.isoformat() if user.created_at else None,
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
    }


def _session_payload(user: User, token: str) -> dict:
    return {"token": token, "user": {"id": user.id, "email": user.email, "role": user.role}}


async def _active_admin_count(exclude_id: int | None = None) -> int:
    qs = User.filter(role="admin", active=True)
    if exclude_id is not None:
        qs = qs.exclude(id=exclude_id)
    return await qs.count()


@app.post("/api/auth/login")
async def login(request: LoginRequest, req: Request):
    client_ip = req.client.host if req.client else "unknown"
    if not _login_rate_limit_ok(client_ip):
        raise HTTPException(status_code=429, detail="Rate limit exceeded: max 10 logins per minute")
    user = await User.get_or_none(email=request.email)
    if user is None or not user.active:
        verify_password(request.password, _DUMMY_PASSWORD_HASH)  # timing equalizer
        await audit_log.record("auth.login_failed", detail={"email": request.email}, ip=client_ip)
        raise HTTPException(status_code=401, detail="Invalid credentials")
    if not verify_password(request.password, user.password_hash):
        await audit_log.record("auth.login_failed", user, detail={"email": request.email}, ip=client_ip)
        raise HTTPException(status_code=401, detail="Invalid credentials")
    user.last_login_at = datetime.now(timezone.utc)
    await user.save()
    token = await issue_token(user)
    logger.info(f"User {user.email} logged in")
    await audit_log.record("auth.login", user, ip=client_ip)
    return _session_payload(user, token)


@app.post("/api/auth/logout")
async def logout(req: Request):
    token = bearer_token(req.headers)
    if token:
        user = await resolve_token_user(token)
        await revoke_token(token)
        await audit_log.record("auth.logout", user,
                               ip=req.client.host if req.client else None)
    return {"message": "Logged out"}


PASSWORD_CHANGE_RATE_MAX = 5
_password_change_hits: dict[str, list[float]] = {}


@app.post("/api/auth/change-password")
async def change_password(request: ChangePasswordRequest, req: Request, user=Depends(current_user)):
    """A user changes their OWN password (any role). Needs the current one, so a
    stolen session alone cannot lock the owner out. Every session is revoked and
    a fresh token comes back for this one. Wrong-password answers are 400, never
    401: the client treats 401 as "session expired" and would log the user out."""
    if not isinstance(user, User):
        raise HTTPException(status_code=400, detail="Password change is not available when authentication is disabled")
    if not _rate_limit_check(f"user:{user.id}", _password_change_hits, PASSWORD_CHANGE_RATE_MAX):
        raise HTTPException(status_code=429, detail="Too many attempts: try again in a minute")
    ip = req.client.host if req.client else None
    if not verify_password(request.current_password, user.password_hash):
        await audit_log.record("auth.password_change_failed", user, ip=ip)
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    if request.new_password == request.current_password:
        raise HTTPException(status_code=400, detail="The new password must be different from the current one")
    user.password_hash = hash_password(request.new_password)
    await user.save()
    await revoke_user_tokens(user.id)          # every other session is gone
    token = await issue_token(user)
    await audit_log.record("auth.password_change", user, ip=ip)   # the password itself is never logged
    return _session_payload(user, token)


@app.get("/api/auth/me")
async def me(user=Depends(current_user)):
    if isinstance(user, User):
        return {"id": user.id, "email": user.email, "role": user.role}
    return DEV_USER  # dev mode: local admin


@app.get("/api/auth/bootstrap")
async def bootstrap_status():
    return {"needed": await User.all().count() == 0}


# Serializes the count-check + create so two concurrent bootstrap requests
# can't both pass the "no users yet" gate (single-process app: a lock suffices).
_bootstrap_lock = asyncio.Lock()


@app.post("/api/auth/bootstrap")
async def bootstrap(request: BootstrapRequest):
    async with _bootstrap_lock:
        if await User.all().count() > 0:
            raise HTTPException(status_code=403, detail="Bootstrap not available: users already exist")
        user = await User.create(
            email=request.email,
            password_hash=hash_password(request.password),
            role="admin",
        )
        token = await issue_token(user)
    logger.info(f"Bootstrap: created first admin {user.email}")
    await audit_log.record("auth.bootstrap", user)
    return _session_payload(user, token)


# ── User management (admin only) ───────────────────────────────────────────────
@app.get("/api/users", dependencies=[Depends(require_role("admin"))])
async def list_users():
    users = await User.all().order_by("id")
    return [_user_payload(u) for u in users]


@app.post("/api/users", status_code=201)
async def create_user(request: UserCreateRequest, current=Depends(require_role("admin"))):
    if await User.get_or_none(email=request.email) is not None:
        raise HTTPException(status_code=409, detail="Email already registered")
    user = await User.create(
        email=request.email,
        password_hash=hash_password(request.password),
        role=request.role,
    )
    await audit_log.record("user.create", current, target=f"user:{user.email}",
                           detail={"role": request.role})
    return _user_payload(user)


@app.patch("/api/users/{user_id}")
async def update_user(user_id: int, request: UserUpdateRequest, current=Depends(require_role("admin"))):
    user = await User.get_or_none(id=user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    strips_admin = (
        (request.role is not None and request.role != "admin")
        or request.active is False
    )
    if strips_admin and user.role == "admin" and user.active \
            and await _active_admin_count(exclude_id=user.id) == 0:
        raise HTTPException(status_code=400, detail="Cannot demote or deactivate the last admin")
    changed: dict[str, Any] = {}
    if request.role is not None and request.role != user.role:
        changed["role"] = f"{user.role} → {request.role}"
        user.role = request.role
    if request.active is not None and request.active != user.active:
        changed["active"] = f"{user.active} → {request.active}"
        user.active = request.active
    if request.password is not None:
        changed["password"] = "reset"  # the hash is never logged
        user.password_hash = hash_password(request.password)
    await user.save()
    if request.password is not None or request.active is False:
        # Password change or deactivation invalidates existing sessions.
        await revoke_user_tokens(user.id)
    if changed:
        await audit_log.record("user.update", current, target=f"user:{user.email}",
                               detail=changed)
    return _user_payload(user)


@app.delete("/api/users/{user_id}")
async def delete_user(user_id: int, current=Depends(require_role("admin"))):
    if user_id_of(current) == user_id:
        raise HTTPException(status_code=400, detail="Cannot delete yourself")
    user = await User.get_or_none(id=user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    if user.role == "admin" and user.active and await _active_admin_count(exclude_id=user.id) == 0:
        raise HTTPException(status_code=400, detail="Cannot delete the last admin")
    await user.delete()  # FK cascade removes their tokens
    await audit_log.record("user.delete", current, target=f"user:{user.email}",
                           detail={"role": user.role})
    return {"message": "Deleted"}


@app.post("/api/scan", response_model=ScanResponse)
async def start_scan(request: ScanRequest, req: Request, user=Depends(require_role("operator", "admin"))):
    client_ip = req.client.host if req.client else "unknown"
    if not _rate_limit_ok(client_ip):
        raise HTTPException(status_code=429, detail="Rate limit exceeded: max 10 scans per minute")
    if request.modules and request.agent_mode:
        raise HTTPException(status_code=422, detail="agent_mode is not allowed for module scans")

    domain_id = None
    extra_allowed: list[str] = []
    company_name = (request.company_name or "").strip()
    if company_name:
        company = await _get_or_create_company(company_name)
        dom = await _get_or_create_domain(company.id, request.domain)
        domain_id = dom.id
        extra_allowed = [d.domain for d in await Domain.filter(company_id=company.id)]

    settings = await _load_settings()
    kind = "module" if request.modules else "full"
    scan_id = _create_scan_entry(
        request.domain, domain_id,
        # Module scans never run the agent phase, regardless of the default.
        agent_mode=False if request.modules else
            (request.agent_mode
             if request.agent_mode is not None
             else settings["agent_mode_default"]),
        extra_allowed=extra_allowed,
        created_by=user_id_of(user),
        kind=kind,
        skip_discovery=(request.skip_discovery
            if request.skip_discovery is not None
            else settings["skip_discovery_default"]) if not request.modules else False,
        modules=request.modules,
    )
    await _insert_queued_scan(scan_id, request.domain, domain_id)
    await scan_queue.enqueue(scan_id, request.domain, domain_id)
    await audit_log.record("scan.start", user, target=f"domain:{request.domain}",
                           detail={"scan_id": scan_id, "kind": kind,
                                   "modules": request.modules or None},
                           ip=client_ip)
    return ScanResponse(
        scan_id=scan_id,
        domain=request.domain,
        message="Scan started. Poll /api/scan/{scan_id} for status.",
    )


# ── Agent scan (sugar over POST /api/scan with agent_mode=true) ──────────────
@app.post("/api/agent-scan")
async def start_agent_scan(request: AgentScanRequest, req: Request, user=Depends(require_role("operator", "admin"))):
    if not os.getenv("AI_API_KEY"):
        raise HTTPException(status_code=503, detail="AI not configured — set AI_API_KEY")
    client_ip = req.client.host if req.client else "unknown"
    if not _rate_limit_ok(client_ip):
        raise HTTPException(status_code=429, detail="Rate limit exceeded: max 10 scans per minute")

    domain_id = None
    extra_allowed: list[str] = []
    company_name = (request.company_name or "").strip()
    if company_name:
        company = await _get_or_create_company(company_name)
        dom = await _get_or_create_domain(company.id, request.domain)
        domain_id = dom.id
        extra_allowed = [d.domain for d in await Domain.filter(company_id=company.id)]

    scan_id = _create_scan_entry(
        request.domain, domain_id,
        agent_mode=True, max_steps=request.max_steps, extra_allowed=extra_allowed,
        created_by=user_id_of(user),
        kind="agent" if request.mode == "recon" else "full",
    )
    await _insert_queued_scan(scan_id, request.domain, domain_id)
    await scan_queue.enqueue(scan_id, request.domain, domain_id)
    await audit_log.record("scan.start", user, target=f"domain:{request.domain}",
                           detail={"scan_id": scan_id, "kind": "agent", "mode": request.mode},
                           ip=client_ip)
    return {"agent_scan_id": scan_id, "status": "running"}


# ── Host scan (manual, per inventoried host) ─────────────────────────────────
class HostScanRequest(BaseModel):
    host: str
    # The company it is launched from: decides which domain owns it when it is in two companies
    company_id: int | None = None
    agent_mode: bool = False
    # Optional module allowlist (⊆ HOST_SCAN_MODULES) → kind="module" scan of
    # the host instead of the full host subset.
    modules: list[str] | None = None

    @field_validator("host")
    @classmethod
    def validate_host(cls, v: str) -> str:
        # Garbage fails the hostname regex → 422 before we hit the DB; public
        # IPv4s pass and get the IP module subset (see IP_SCAN_MODULES).
        return _normalize_host_target(v)

    @field_validator("modules")
    @classmethod
    def validate_modules(cls, v: list[str] | None) -> list[str] | None:
        return _validate_modules_allowlist(v, HOST_SCAN_MODULES)


@app.post("/api/host-scan", response_model=ScanResponse)
async def start_host_scan(request: HostScanRequest, req: Request, user=Depends(require_role("operator", "admin"))):
    client_ip = req.client.host if req.client else "unknown"
    if not _rate_limit_ok(client_ip):
        raise HTTPException(status_code=429, detail="Rate limit exceeded: max 10 scans per minute")
    if request.modules and request.agent_mode:
        raise HTTPException(status_code=422, detail="agent_mode is not allowed for module scans")
    host = request.host
    if _is_ip(host):
        if request.agent_mode:
            raise HTTPException(status_code=422, detail="agent_mode is not available for IP scans")
        extra = sorted(set(request.modules or []) - IP_ALL_MODULES)
        if extra:
            raise HTTPException(status_code=422, detail=f"Not available for IP scans: {', '.join(extra)}")
    dom = await _resolve_host_domain(host, request.company_id)
    if dom is None:
        raise HTTPException(status_code=404, detail="Unknown host: not an inventoried domain, subdomain or IP")
    scan_id = _create_scan_entry(
        host, dom.id,
        agent_mode=False if request.modules else request.agent_mode,
        created_by=user_id_of(user),
        kind="module" if request.modules else "host",
        modules=request.modules,
    )
    await _insert_queued_scan(scan_id, host, dom.id)
    await scan_queue.enqueue(scan_id, host, dom.id)
    logger.info(f"[{scan_id}] Host scan queued for {host} (parent domain {dom.domain})")
    await audit_log.record("scan.start", user, target=f"host:{host}",
                           detail={"scan_id": scan_id, "kind": "module" if request.modules else "host",
                                   "modules": request.modules or None},
                           ip=client_ip)
    return ScanResponse(
        scan_id=scan_id,
        domain=host,
        message="Host scan started. Poll /api/scan/{scan_id} for status.",
    )


def _agent_scan_payload(scan_id: str, domain: str, status: str, started_at: str | None,
                        result: dict | None, live_steps: list | None,
                        completed_at: str | None, error: str | None) -> dict:
    base = {
        "agent_scan_id": scan_id,
        "domain": domain,
        "started_at": started_at,
        "steps": live_steps if live_steps is not None else (result or {}).get("agent_steps", []),
    }
    if status in ("queued", "running"):
        return base | {"status": "running"}
    if status == "completed":
        result = result or {}
        return base | {
            "status": "completed",
            "final_summary": result.get("agent_summary"),
            "findings": [f for f in result.get("findings", []) if f.get("module") == "agent"],
            "assets_discovered": result.get("assets_discovered", 0),
            "completed_at": completed_at or result.get("completed_at"),
        }
    return base | {"status": "error", "error": error or f"scan {status}"}


@app.get("/api/agent-scan/{agent_scan_id}")
async def get_agent_scan(agent_scan_id: str):
    entry = SCANS.get(agent_scan_id)
    if entry is not None:
        return _agent_scan_payload(
            agent_scan_id, entry["domain"], entry["status"], entry["started_at"],
            entry.get("result"), entry.get("agent_steps"), entry.get("completed_at"),
            (entry.get("result") or {}).get("error") if entry["status"] == "failed" else None,
        )
    row = await Scan.filter(id=agent_scan_id).select_related("domain").first()
    if row is None:
        raise HTTPException(status_code=404, detail="Agent scan not found")
    result = row.result or {}
    return _agent_scan_payload(
        agent_scan_id, row.domain.domain, row.status,
        row.started_at.isoformat() if row.started_at else None,
        result, None,
        row.completed_at.isoformat() if row.completed_at else None,
        result.get("error") or result.get("agent_error") if row.status != "completed" else None,
    )


def _strip_secret_values(node: Any) -> Any:
    """Copy `node` dropping the full secret `value` from every secret object
    (they always carry a redacted `snippet` alongside). Used to serve scan
    results — including PDF exports — to viewers; operators/admins and dev
    mode keep the full values. Returns new structures — the input is never
    mutated."""
    if isinstance(node, dict):
        return {
            k: _strip_secret_values(v)
            for k, v in node.items()
            if not (k == "value" and "snippet" in node)
        }
    if isinstance(node, list):
        return [_strip_secret_values(item) for item in node]
    return node


async def _scan_result_for_role(result: dict, req: Request) -> dict:
    """Scan result shaped for the caller's role. Viewers (and unresolvable
    users — fail closed) get secret values stripped; operators/admins and
    dev mode (AUTH_ENABLED=false) get the full result."""
    if not AUTH_ENABLED:
        return result
    token = bearer_token(req.headers)
    user = await resolve_token_user(token) if token else None
    role = getattr(user, "role", None)
    if role in ("operator", "admin"):
        return result
    return _strip_secret_values(result)


async def _hide_dismissed(result: dict, domain_id: int | None) -> dict:
    """The scan's report minus the findings a person accepted or marked as
    false positive (same rule as the company report), plus how many were
    hidden. The stored scan is untouched: this only shapes the response.
    A line whose host is down (offline) or retired stays, marked as such."""
    if domain_id is None or not isinstance(result, dict) or not result.get("findings"):
        return result
    fps = set(await Finding.filter(domain_id=domain_id, status__in=list(DISMISSED_STATUSES))
              .values_list("fingerprint", flat=True))
    held = {fp: {"status": st, "since": since.isoformat() if since else None}
            for fp, st, since in await Finding.filter(domain_id=domain_id, status__in=list(HELD_STATUSES))
            .values_list("fingerprint", "status", "offline_since")}
    if not fps and not held:
        return result
    dom = await Domain.get_or_none(id=domain_id)
    fallback = dom.domain if dom is not None else ""
    target = result.get("domain")
    kept = []
    for f in result["findings"]:
        if isinstance(f, dict):
            text = _finding_text(f.get("finding"))
            module = f.get("module") or "unknown"
            host = _finding_host(module, text, target, result) or fallback
            fp = _finding_fingerprint(host, module, text) if text else None
            if fp in fps:
                continue
            if fp in held:
                f = {**f, "offline": held[fp]}
        kept.append(f)
    hidden = len(result["findings"]) - len(kept)
    out = result | {"findings": kept}
    return out | {"dismissed_findings": hidden} if hidden else out


async def _company_link(domain_id: int | None) -> dict:
    """{"company_id": n} when the scan's domain belongs to a company, so the
    report can link to that company's remediation view."""
    if domain_id is None:
        return {}
    dom = await Domain.get_or_none(id=domain_id)
    return {"company_id": dom.company_id} if dom is not None and dom.company_id else {}


@app.get("/api/scan/{scan_id}")
async def get_scan(scan_id: str, req: Request):
    scan = SCANS.get(scan_id)
    if scan is not None:
        if scan["status"] != "completed":
            payload = {
                "scan_id": scan_id,
                "domain": scan["domain"],
                "status": scan["status"],
                "progress": scan["progress"],
                "current_module": scan["current_module"],
                "phase": "agent" if scan["current_module"] == "agent" else "scan",
                "kind": scan.get("kind", "full"),
            }
            if scan.get("started_at"):
                payload["started_at"] = scan["started_at"]
            if scan.get("planned_modules") is not None:
                payload["planned_modules"] = scan["planned_modules"]
            if scan.get("post_steps") is not None:
                payload["post_steps"] = scan["post_steps"]
            if scan.get("modules_done") is not None:
                payload["modules_done"] = scan["modules_done"]
            if scan.get("agent_steps") is not None:
                payload["agent_steps"] = scan["agent_steps"]
            return payload
        result = await _hide_dismissed(await _scan_result_for_role(scan["result"], req), scan.get("domain_id"))
        return result | {"scan_id": scan_id, "status": "completed"} | await _company_link(scan.get("domain_id"))

    row = await Scan.filter(id=scan_id).select_related("domain").first()
    if row is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if row.status == "completed" and row.result:
        result = await _hide_dismissed(await _scan_result_for_role(row.result, req), row.domain_id)
        return result | {"scan_id": scan_id, "status": "completed"} | await _company_link(row.domain_id)
    return {
        "scan_id": scan_id,
        "domain": row.domain.domain,
        "status": row.status,
        "progress": row.progress,
        "current_module": row.current_module,
    }


def _scan_row_db(s: Scan) -> dict:
    target = s.scan_target or s.domain.domain
    row = {
        "scan_id": s.id,
        "domain": s.domain.domain,
        "target": target,
        "status": s.status,
        "progress": s.progress,
        "started_at": s.started_at.isoformat() if s.started_at else None,
        "completed_at": s.completed_at.isoformat() if s.completed_at else None,
        "grade": (s.scorecard or {}).get("grade"),
        "kind": s.kind or (s.result or {}).get("kind", "full"),
        "note": ((s.result or {}).get("interrupted") or {}).get("reason"),
        "requeued_as": ((s.result or {}).get("interrupted") or {}).get("requeued_as"),
        "domain_id": s.domain_id,
    }
    # A scan that just ended is done in memory (its report is served from there) while its
    # row still says "running" at 0% until the post-processing writes it (findings, alerts,
    # learned paths): the history shows what the memory says, not the stale row.
    mem = SCANS.get(s.id)
    if mem is not None and mem.get("status") == "completed" and s.status in ("queued", "running"):
        row.update(status="completed", progress=100, completed_at=mem.get("completed_at"),
                   grade=((mem.get("result") or {}).get("scorecard") or {}).get("grade"))
    return row


def _scan_row_live(s: dict) -> dict:
    return {
        "scan_id": s["scan_id"],
        "domain": s["domain"],
        "domain_id": s.get("domain_id"),
        "target": s["domain"],
        "status": s["status"],
        "progress": s["progress"],
        "started_at": s["started_at"],
        "completed_at": s.get("completed_at"),
        "grade": None,
        "kind": s.get("kind", "full"),
        "stopping": bool(s.get("stop_requested")),
    }


def _live_scans(wanted: str | None) -> list[dict]:
    live = [s for s in SCANS.values() if s["status"] in ("queued", "running")
            and not (wanted and s["domain"].lower() != wanted)]
    return sorted(live, key=lambda s: s["started_at"], reverse=True)


@app.get("/api/scans")
async def list_scans(
    response: Response,
    domain: str | None = Query(default=None),
    limit: int | None = Query(default=None, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    active: bool = Query(default=False),
):
    """Scan history, newest first, in-flight scans on top.

    With `active=true` only the scans queued or running right now (from memory, no
    database read): what the dashboard polls to know whether to refresh.

    With `limit` it returns one page and the total in the X-Total-Count header
    (the History view). Without it the whole list comes back, which the
    dashboard and the host detail still rely on."""
    wanted = domain.strip().lower() if domain else None

    if active is True:   # (a direct call without it gets the Query default, not False)
        return [_scan_row_live(s) for s in _live_scans(wanted)]

    if limit is not None:
        live = _live_scans(wanted)
        qs = Scan.exclude(id__in=[s["scan_id"] for s in live])
        if wanted:
            # Host/module scans carry the host in scan_target; legacy rows fall back to the apex
            qs = qs.filter(Q(scan_target__iexact=wanted)
                           | (Q(scan_target__isnull=True) | Q(scan_target="")) & Q(domain__domain__iexact=wanted))
        total = len(live) + await qs.count()
        response.headers["X-Total-Count"] = str(total)
        rows = [_scan_row_live(s) for s in live[offset:offset + limit]]
        room = limit - len(rows)
        if room > 0:
            db_offset = max(0, offset - len(live))
            page = await qs.select_related("domain").order_by("-started_at").offset(db_offset).limit(room)
            rows += [_scan_row_db(s) for s in page]
        return rows

    rows: dict[str, dict] = {}
    for s in await Scan.all().select_related("domain").order_by("-started_at"):
        target = s.scan_target or s.domain.domain
        # ?domain=<host> filters by actual scan target (host scans carry the
        # host in scan_target; legacy rows fall back to the apex domain).
        if wanted and target.lower() != wanted:
            continue
        rows[s.id] = _scan_row_db(s)
    # Overlay in-flight scans (live progress)
    for s in _live_scans(wanted):
        rows[s["scan_id"]] = _scan_row_live(s)
    return list(rows.values())


@app.post("/api/scan/{scan_id}/stop")
async def stop_scan(scan_id: str, user=Depends(require_role("operator", "admin"))):
    """Request a graceful stop: the orchestrator checks the flag between modules
    and persists partial results as 'interrupted'. Queued scans are skipped by
    the worker when they surface."""
    scan = SCANS.get(scan_id)
    if scan is not None:
        if scan["status"] not in ("queued", "running"):
            raise HTTPException(status_code=409, detail="Scan is not running")
        scan["stop_requested"] = True
        logger.info(f"[{scan_id}] Stop requested by user")
        await audit_log.record("scan.stop", user, target=f"scan:{scan_id}",
                               detail={"domain": scan["domain"]})
        if scan["status"] == "queued":
            # Not started: nothing to wait for. Persist it now; the worker skips
            # it when it surfaces (waiting there could take hours behind a long queue).
            await Scan.filter(id=scan_id).update(
                status="interrupted", current_module=None,
                result={"interrupted": {"was": "queued", "reason": "stopped by the user before it started",
                                        "at": datetime.now(timezone.utc).isoformat(), "requeued_as": None}},
            )
            SCANS.pop(scan_id, None)
            return {"message": "Scan stopped", "stopped": True}
        return {"message": "Stop requested — no new module will start; the ones already running finish first",
                "stopped": False}
    row = await Scan.get_or_none(id=scan_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if row.status in ("queued", "running"):
        was = row.status
        row.status = "interrupted"
        row.result = {"interrupted": {"was": was, "reason": "marked as stopped by the user (no live process)",
                                      "at": datetime.now(timezone.utc).isoformat(), "requeued_as": None}}
        await row.save()
        return {"message": "Scan marked as interrupted"}
    raise HTTPException(status_code=409, detail="Scan is not running")


@app.post("/api/scan/{scan_id}/restart")
async def restart_scan(scan_id: str, user=Depends(require_role("operator", "admin"))):
    """Enqueue a fresh scan with the same scope: a domain scan again, or the same host, or the same
    modules on the same host (a module scan never turns into a full one)."""
    mem = SCANS.get(scan_id)
    row = await Scan.filter(id=scan_id).select_related("domain").first()
    if mem is None and row is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    kind = (mem.get("kind") if mem else row.kind) or "full"
    if kind in ("host", "module"):
        domain = mem["domain"] if mem else (row.scan_target or row.domain.domain)
    else:
        domain = mem["domain"] if mem else row.domain.domain
    domain_id = (mem.get("domain_id") if mem else None) or (row.domain_id if row else None)
    agent_mode = bool(mem.get("agent_mode")) if mem else bool((row.result or {}).get("agent_steps"))
    extra_allowed = list(mem.get("extra_allowed") or []) if mem else []
    modules = None
    if kind == "module":
        ran = (mem.get("modules_allowlist") if mem else None) or list(((row.result or {}).get("modules") or {}))
        modules = [m for m in ran if m in MODULE_SCANNABLE]
        if not modules:
            raise HTTPException(status_code=409, detail="This module scan has no modules to repeat")
        agent_mode = False
    new_id = _create_scan_entry(domain, domain_id, agent_mode=agent_mode, extra_allowed=extra_allowed,
                                created_by=user_id_of(user), kind=kind, modules=modules,
                                skip_discovery=bool(mem.get("skip_discovery")) if mem else False)
    await _insert_queued_scan(new_id, domain, domain_id)
    await scan_queue.enqueue(new_id, domain, domain_id)
    logger.info(f"[{scan_id}] restarted as {new_id}")
    await audit_log.record("scan.restart", user, target=f"{'host' if kind in ('host', 'module') else 'domain'}:{domain}",
                           detail={"scan_id": scan_id, "requeued_as": new_id, "kind": kind, "modules": modules})
    return ScanResponse(scan_id=new_id, domain=domain, message="Scan restarted. Poll /api/scan/{scan_id} for status.")


@app.delete("/api/scan/{scan_id}")
async def delete_scan(scan_id: str, user=Depends(require_role("admin"))):
    if scan_id in SCANS:
        del SCANS[scan_id]
        await audit_log.record("scan.delete", user, target=f"scan:{scan_id}")
        return {"message": "Deleted"}
    row = await Scan.get_or_none(id=scan_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    await row.delete()
    await audit_log.record("scan.delete", user, target=f"scan:{scan_id}")
    return {"message": "Deleted"}


@app.get("/api/scan/{scan_id}/report.pdf")
async def download_pdf(scan_id: str, req: Request):
    """Generate and return a PDF report for a completed scan."""
    result = None
    domain = None
    domain_id = None
    scan = SCANS.get(scan_id)
    if scan is not None:
        if scan["status"] == "completed" and scan.get("result"):
            result = scan["result"]
            domain = scan["domain"]
            domain_id = scan.get("domain_id")
    else:
        row = await Scan.filter(id=scan_id).select_related("domain").first()
        if row is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        if row.status == "completed" and row.result:
            result = row.result
            domain = row.domain.domain
            domain_id = row.domain_id
    if result is None:
        raise HTTPException(status_code=409, detail="Scan not completed yet")
    result = await _hide_dismissed(await _scan_result_for_role(result, req), domain_id)
    try:
        report_data = result | {"scan_id": scan_id, "status": "completed"}
        pdf_bytes = pdf_report.generate_pdf(report_data)
        filename = f"sauron_{(domain or 'unknown').replace('/', '_')}.pdf"
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    except Exception as e:
        logger.error(f"PDF generation error for {scan_id}: {e}")
        raise HTTPException(status_code=500, detail="PDF generation failed")


# ── Domain discovery (company name -> candidate domains) ─────────────────────
async def _run_discovery(discovery_id: str, company_name: str) -> None:
    try:
        # Independent lookups: run domain and app discovery at the same time.
        candidates, apps = await asyncio.gather(
            domain_discovery.run(company_name),
            domain_discovery.discover_apps(company_name),
        )
        DISCOVERIES[discovery_id].update(
            {
                "status": "completed",
                "company_name": company_name,
                "candidates": candidates,
                "apps": apps,
                "searched_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        await _auto_register_discovered_domains(company_name, candidates)
    except Exception as e:
        logger.exception(f"[{discovery_id}] Discovery crashed for '{company_name}'")
        DISCOVERIES[discovery_id].update({"status": "error", "error": str(e)})


async def _register_domain_with_schedule(company_id: int, domain: str, origin: str, settings: dict) -> Domain | None:
    """Create a company domain with the default vuln/discovery schedules.
    Returns the domain row, or None if it already exists / is invalid."""
    if not domain or not DOMAIN_RE.match(domain):
        return None
    if await Domain.get_or_none(company_id=company_id, domain=domain) is not None:
        return None
    dom = await Domain.create(company_id=company_id, domain=domain, origin=origin)
    interval = settings["default_interval_hours"]
    discover_on = settings["discovery_enabled"]
    discover_interval = settings["default_discover_interval_hours"]
    await Schedule.create(
        domain_id=dom.id,
        interval_hours=interval,
        enabled=True,
        agent_mode=settings["agent_mode_default"],
        next_run_at=datetime.now(timezone.utc) + timedelta(hours=interval),
        discover_enabled=discover_on,
        discover_interval_hours=discover_interval if discover_on else None,
        next_discover_at=datetime.now(timezone.utc) + timedelta(hours=discover_interval) if discover_on else None,
    )
    logger.info(f"Registered domain {domain} (origin={origin}) for company {company_id} "
                f"with default schedule every {interval}h")
    return dom


async def _auto_register_discovered_domains(company_name: str, candidates: list[dict]) -> None:
    """Post-discovery hook for auto_discover_domains: when a company was just
    created (name match, <5 min old) register its high-confidence candidates as
    company domains, each with the default schedule. Best-effort — never breaks
    the discovery itself."""
    try:
        settings = await _load_settings()
        if not settings["auto_discover_domains"]:
            return
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=5)
        company = await Company.get_or_none(name=company_name, created_at__gte=cutoff)
        if company is None:
            return
        for cand in candidates or []:
            if not isinstance(cand, dict) or cand.get("confidence") != "high":
                continue
            domain = (cand.get("domain") or "").strip().lower()
            await _register_domain_with_schedule(company.id, domain, "ai", settings)
    except Exception:
        logger.exception(f"Auto-registration of discovered domains failed for '{company_name}'")


_AI_DOMAIN_SUGGEST_SYSTEM = (
    "Eres un analista de attack surface management. Dado el nombre de una empresa, su dominio "
    "principal y una lista de dominios encontrados compartiendo su infraestructura (misma IP) o "
    "con nombre similar, decide cuáles pertenecen legítimamente a la empresa. Responde SOLO con "
    'JSON: {"suggestions": [{"domain": "...", "confidence": "high|medium|low", "reason": "..."}]}. '
    "Marca confidence=high solo con evidencia fuerte (nombre de marca, razón social, o servicio "
    "conocido de la empresa). CDN/hosting/parking/terceros = low. Si ninguno aplica, devuelve "
    '{"suggestions": []}.'
)


async def _ai_domain_suggestions(dom: Domain, result: dict, settings: dict) -> None:
    """Post-scan hook (setting ai_domain_suggestions): the LLM judges reverse-IP
    neighbors / brand-attributed domains; high-confidence ones are registered as
    company domains (origin="ai", default schedule). Best-effort, capped, and the
    LLM may only pick from the candidate list — never invent domains."""
    if not settings.get("ai_domain_suggestions") or dom.company_id is None:
        return
    api_key = os.getenv("AI_API_KEY", "").strip()
    if not api_key:
        return
    reverse = ((result or {}).get("modules") or {}).get("reverse_ip") or {}
    apex = dom.domain
    raw: list[str] = []
    for a in reverse.get("attributed") or []:
        if isinstance(a, dict) and a.get("kind") == "brand" and a.get("domain"):
            raw.append(a["domain"])
    for n in reverse.get("neighbors") or []:
        if isinstance(n, dict) and n.get("domain"):
            raw.append(n["domain"])
    existing = {d.domain for d in await Domain.filter(company_id=dom.company_id)}
    candidates: list[str] = []
    seen: set[str] = set()
    for c in raw:
        c = c.strip().lower()
        if not c or c in seen or c in existing or c == apex or c.endswith("." + apex):
            continue
        if not DOMAIN_RE.match(c):
            continue
        seen.add(c)
        candidates.append(c)
    if not candidates:
        return
    candidates = candidates[:25]
    company = await Company.get_or_none(id=dom.company_id)
    base_url = os.getenv("AI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    model = os.getenv("AI_MODEL", "gpt-4o-mini")
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": _AI_DOMAIN_SUGGEST_SYSTEM},
            {"role": "user", "content": json.dumps({
                "empresa": company.name if company else "",
                "dominio_principal": apex,
                "candidatos": candidates,
            }, ensure_ascii=False)},
        ],
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
    }

    def _call() -> dict:
        with httpx.Client(timeout=ai_summary.TIMEOUT) as client:
            data = ai_summary._chat_request(client, base_url, api_key, payload)
        return json.loads(data["choices"][0]["message"]["content"])

    parsed = await asyncio.to_thread(_call)
    added = 0
    for s in parsed.get("suggestions", []):
        if not isinstance(s, dict) or s.get("confidence") != "high":
            continue
        dname = str(s.get("domain") or "").strip().lower()
        if dname not in seen or added >= 10:
            continue
        if await _register_domain_with_schedule(dom.company_id, dname, "ai", settings):
            added += 1
    if added:
        logger.info(f"AI domain suggestions: +{added} domain(s) for company "
                    f"{dom.company_id} from scan of {apex}")


@app.post("/api/discover")
async def start_discovery(request: DiscoverRequest, req: Request, user=Depends(require_role("operator", "admin"))):
    client_ip = req.client.host if req.client else "unknown"
    if not _discover_rate_limit_ok(client_ip):
        raise HTTPException(status_code=429, detail=f"Rate limit exceeded: max {DISCOVER_RATE_LIMIT_MAX} discoveries per minute")

    discovery_id = str(uuid.uuid4())
    DISCOVERIES[discovery_id] = {
        "discovery_id": discovery_id,
        "status": "running",
        "company_name": request.company_name,
        "candidates": None,
        "searched_at": None,
        "created_by": user_id_of(user),
    }
    asyncio.create_task(_run_discovery(discovery_id, request.company_name))
    logger.info(f"[{discovery_id}] Discovery started for '{request.company_name}'")
    return {"discovery_id": discovery_id, "status": "running"}


@app.get("/api/discover/{discovery_id}")
async def get_discovery(discovery_id: str):
    discovery = DISCOVERIES.get(discovery_id)
    if discovery is None:
        raise HTTPException(status_code=404, detail="Discovery not found")
    if discovery["status"] == "running":
        return {"discovery_id": discovery_id, "status": "running"}
    if discovery["status"] == "error":
        return {"discovery_id": discovery_id, "status": "error", "error": discovery.get("error")}
    return {
        "discovery_id": discovery_id,
        "status": "completed",
        "company_name": discovery["company_name"],
        "candidates": discovery["candidates"],
        "apps": discovery.get("apps") or [],
        "searched_at": discovery["searched_at"],
    }


# ── Companies & domains ────────────────────────────────────────────────────────
@app.post("/api/companies")
async def create_company(request: CompanyCreateRequest, user=Depends(require_role("operator", "admin"))):
    existing = await Company.get_or_none(name=request.name)
    if existing is not None:
        raise HTTPException(status_code=409, detail="Company already exists")
    company = await Company.create(name=request.name)
    await audit_log.record("company.create", user, target=f"company:{company.name}")
    settings = await _load_settings()
    discovery_id = None
    if settings["auto_discover_domains"]:
        # Same flow as POST /api/discover; on completion the post-discovery hook
        # auto-registers high-confidence candidates as this company's domains.
        discovery_id = str(uuid.uuid4())
        DISCOVERIES[discovery_id] = {
            "discovery_id": discovery_id,
            "status": "running",
            "company_name": request.name,
            "candidates": None,
            "searched_at": None,
            "created_by": None,
        }
        asyncio.create_task(_run_discovery(discovery_id, request.name))
        logger.info(f"[{discovery_id}] Auto-discovery started for new company '{request.name}'")
    return {"id": company.id, "name": company.name, "created_at": company.created_at,
            "discovery_id": discovery_id}


@app.get("/api/companies")
async def list_companies():
    companies = await Company.all().order_by("-created_at")
    out = []
    for c in companies:
        domains = _real(await Domain.filter(company_id=c.id).order_by("domain"))
        dom_list = []
        for d in domains:
            latest = await Scan.filter(domain_id=d.id, status="completed",
                                       kind__in=["full", "discover"]) \
                .order_by("-completed_at", "-started_at").first()
            schedule = await Schedule.get_or_none(domain_id=d.id)
            dom_list.append({
                "id": d.id,
                "domain": d.domain,
                "created_at": d.created_at,
                "app_developers": d.app_developers or [],
                "origin": d.origin or "manual",
                "last_grade": (latest.scorecard or {}).get("grade") if latest else None,
                "last_scan_at": latest.completed_at if latest else None,
                "schedule": {
                    "interval_hours": schedule.interval_hours,
                    "enabled": schedule.enabled,
                    "agent_mode": schedule.agent_mode,
                    "next_run_at": schedule.next_run_at,
                    "discover_enabled": schedule.discover_enabled,
                    "discover_interval_hours": schedule.discover_interval_hours,
                    "next_discover_at": schedule.next_discover_at,
                } if schedule else None,
            })
        out.append({
            "id": c.id,
            "name": c.name,
            "created_at": c.created_at,
            "domains": dom_list,
            "assets_count": await Asset.filter(domain_id__in=[d.id for d in domains]).count() if domains else 0,
        })
    return out


HOLDER_ORIGIN = "holder"   # Domain.origin of the hidden holder domain (asset_import.HOLDER_DOMAIN)


def _real(domains) -> list:
    """Only the domains a person registered: the hidden holder of loose IPs is no domain
    to list, scan, schedule or report on."""
    return [d for d in domains if d.origin != HOLDER_ORIGIN]


async def _holder_domain(company_id: int, create: bool = False) -> Domain | None:
    """The company's hidden holder of IPs that no domain owns. It never gets a schedule
    or a scan of its own: a full scan of it would have no DNS to resolve."""
    holder = await Domain.get_or_none(company_id=company_id, origin=HOLDER_ORIGIN)
    if holder is None and create:
        holder = await Domain.create(company_id=company_id, domain=asset_import.HOLDER_DOMAIN,
                                     origin=HOLDER_ORIGIN)
    return holder


async def _register_company_domain(company: Company, domain: str) -> Domain:
    """Adds `domain` to `company` with the default recurrence from settings."""
    # Adopts an orphan row (a prior no-company quick scan) instead of creating
    # a second Domain for the same string — two rows for "example.com" used to
    # split its scan/asset history in two, with the orphan half invisible in
    # every company view (Remediation, the report, the PDF) since they all
    # query by company_id.
    dom = await _get_or_create_domain(company.id, domain)
    adopted = await Schedule.filter(domain_id=dom.id).exists()

    # New domains inherit the default recurrence from settings so the whole
    # fleet is scheduled by default (editable per domain afterwards). An
    # adopted orphan keeps whatever schedule it already had, if any.
    settings = await _load_settings()
    interval = settings["default_interval_hours"]
    discover_on = settings["discovery_enabled"]
    discover_interval = settings["default_discover_interval_hours"]
    now = datetime.now(timezone.utc)
    if not adopted:
        await Schedule.create(
            domain_id=dom.id,
            interval_hours=interval,
            enabled=True,
            agent_mode=settings["agent_mode_default"],
            next_run_at=now + timedelta(hours=interval),
            discover_enabled=discover_on,
            discover_interval_hours=discover_interval if discover_on else None,
            next_discover_at=now + timedelta(hours=discover_interval) if discover_on else None,
        )
    logger.info(f"Domain {dom.domain} added to company {company.id}"
                + ("" if adopted else f" with default schedule every {interval}h"
                   f" (agent_mode={settings['agent_mode_default']}, discovery={discover_on} every {discover_interval}h)"))
    return dom


@app.post("/api/companies/{company_id}/domains")
async def create_domain(company_id: int, request: DomainCreateRequest,
                        user=Depends(require_role("operator", "admin"))):
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    existing = await Domain.get_or_none(company_id=company.id, domain=request.domain)
    if existing is not None:
        raise HTTPException(status_code=409, detail="Domain already registered for this company")
    dom = await _register_company_domain(company, request.domain)
    await audit_log.record("domain.create", user, target=f"domain:{dom.domain}",
                           detail={"company": company.name})
    return {"id": dom.id, "company_id": company.id, "domain": dom.domain, "created_at": dom.created_at}


_MANUAL_SCAN = "manual"   # first/last_seen_scan_id of what a person added


async def _company_asset_state(company: Company) -> dict:
    """What the company already has, in the shapes asset_import.plan wants."""
    domain_rows = _real(await Domain.filter(company_id=company.id).order_by("id"))
    state = {"domain_rows": domain_rows, "domains": {d.domain for d in domain_rows},
             "known_ips": set(), "known_subdomains": set(), "known_paths": set()}
    for atype, value, host in await Asset.filter(
            domain__company_id=company.id, type__in=["ip", "subdomain", "endpoint"],
    ).values_list("type", "value", "host"):
        if atype == "ip":
            state["known_ips"].add(value)
        elif atype == "subdomain":
            state["known_subdomains"].add(value)
        else:
            state["known_paths"].add((host, value))
    return state


async def _plan_company_assets(company: Company, parsed: list) -> list[dict]:
    st = await _company_asset_state(company)
    rows = asset_import.plan(parsed, domains=st["domains"],
                             known_ips=st["known_ips"], known_subdomains=st["known_subdomains"],
                             known_paths=st["known_paths"])
    # The path/host a path row needs to be created, kept next to the plan
    for row, src in zip(rows, parsed):
        if row["kind"] == "path":
            row["host"], row["path"] = src.host, src.path
    return rows


async def _apply_company_assets(company: Company, rows: list[dict]) -> None:
    """Creates what `rows` plan as new. Nothing is scanned. One failing row is
    marked and does not undo the others."""
    def fail(row: dict, e: Exception) -> None:
        logger.warning(f"Manual add: could not add {row['kind']} {row['value']}: {e}")
        row["status"], row["error"] = "error", "failed"

    # Apex domains first: the rest may hang from one created just now
    for row in rows:
        if row["status"] == "new" and row["kind"] == "domain":
            try:
                await _register_company_domain(company, row["value"])
            except Exception as e:
                fail(row, e)
    parents = {d.domain: d for d in await Domain.filter(company_id=company.id)}
    for row in rows:
        if row["status"] != "new" or row["kind"] == "domain":
            continue
        if row["kind"] == "ip" and row["parent"] not in parents:
            parents[row["parent"]] = await _holder_domain(company.id, create=True)
        parent = parents.get(row["parent"])
        try:
            if parent is None:
                raise LookupError(f"no domain {row['parent']}")
            if row["kind"] == "ip":
                await Asset.create(
                    domain_id=parent.id, type="ip", value=row["value"],
                    metadata={"domains": [], "open_ports": [], "ports_scanned": False,
                              "sources": ["manual"], "manual": True},
                    first_seen_scan_id=_MANUAL_SCAN, last_seen_scan_id=_MANUAL_SCAN)
            elif row["kind"] == "subdomain":
                await Asset.create(
                    domain_id=parent.id, type="subdomain", value=row["value"],
                    metadata={"ips": [], "http_status": None, "status": None, "sensitive": False,
                              "sources": ["manual"], "manual": True},
                    first_seen_scan_id=_MANUAL_SCAN, last_seen_scan_id=_MANUAL_SCAN)
            else:  # path
                await Asset.create(
                    domain_id=parent.id, type="endpoint", value=row["path"], host=row["host"],
                    metadata={"source": "manual", "manual": True},
                    first_seen_scan_id=_MANUAL_SCAN, last_seen_scan_id=_MANUAL_SCAN)
        except Exception as e:
            fail(row, e)


def _import_summary(rows: list[dict]) -> dict:
    summary = {k: sum(1 for r in rows if r["status"] == k) for k in ("new", "exists", "error")}
    for kind in ("domain", "subdomain", "ip", "path"):
        summary[kind + "s"] = sum(1 for r in rows if r["status"] == "new" and r["kind"] == kind)
    return summary


class HostCreateRequest(BaseModel):
    value: str

    @field_validator("value")
    @classmethod
    def validate_value(cls, v: str) -> str:
        v = v.strip()
        if not v or len(v) > 1024:
            raise ValueError("Enter an IP, a domain, a subdomain or a path (host/path)")
        return v


@app.post("/api/companies/{company_id}/hosts")
async def create_company_host(company_id: int, request: HostCreateRequest,
                              user=Depends(require_role("operator", "admin"))):
    """Adds one asset by hand: a public IPv4, a domain, a subdomain of one of the
    company's domains, or a path on one of its hosts (`app.example.com/admin`)."""
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    parsed = asset_import.parse_value(1, request.value, None, _normalize_domain, _public_ipv4)
    (row,) = await _plan_company_assets(company, [parsed])
    if row["status"] == "error":
        raise HTTPException(status_code=422, detail={"code": row["error"]})
    if row["status"] == "exists":
        raise HTTPException(status_code=409, detail={"code": "exists"})
    await _apply_company_assets(company, [row])
    if row["status"] == "error":
        raise HTTPException(status_code=500, detail={"code": row["error"]})
    await audit_log.record("asset.create", user, target=f"{row['kind']}:{row['value']}",
                           detail={"company": company.name, "type": row["kind"]})
    return {"company_id": company.id, "kind": row["kind"], "value": row["value"], "parent": row["parent"]}


class AssetImportRequest(BaseModel):
    csv: str
    # False: only report what would happen. True: do it.
    apply: bool = False

    @field_validator("csv")
    @classmethod
    def validate_csv(cls, v: str) -> str:
        if len(v) > asset_import.MAX_CHARS:
            raise ValueError("File too large")
        return v


@app.post("/api/companies/{company_id}/assets/import")
async def import_company_assets(company_id: int, request: AssetImportRequest,
                                user=Depends(require_role("operator", "admin"))):
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    try:
        parsed = asset_import.parse(request.csv, _normalize_domain, _public_ipv4)
    except asset_import.TooManyRows as e:
        raise HTTPException(status_code=422, detail=str(e))
    rows = await _plan_company_assets(company, parsed)
    if request.apply:
        await _apply_company_assets(company, rows)
    summary = _import_summary(rows)
    if request.apply:
        await audit_log.record("assets.import", user, target=f"company:{company.name}",
                               detail={"rows": len(rows), **summary})
    return {"applied": request.apply, "rows": rows, "summary": summary}


def _serialize_learned(row: LearnedPath) -> dict:
    return {
        "id": row.id, "path": row.path, "status": row.status,
        "hosts": len(row.hosts or []), "hits": row.hits, "last_status": row.last_status,
        "ai_verdict": row.ai_verdict, "candidate": learned_paths.is_candidate(row),
        "decided_by": row.decided_by,
        "decided_at": row.decided_at.isoformat() if row.decided_at else None,
    }


@app.get("/api/learned-paths")
async def list_learned_paths(user=Depends(require_role("admin"))):
    """Paths the LLM found that no wordlist has: candidates awaiting a decision
    (generic across hosts) plus what was approved or rejected."""
    rows = await LearnedPath.all().order_by("-hits", "path")
    return {
        "candidates": [_serialize_learned(r) for r in rows if learned_paths.is_candidate(r)],
        "approved": [_serialize_learned(r) for r in rows if r.status == "approved"],
        "rejected": [_serialize_learned(r) for r in rows if r.status == "rejected"],
        "seen": sum(1 for r in rows if r.status == "seen" and not learned_paths.is_candidate(r)),
    }


@app.post("/api/learned-paths/{path_id}/{action}")
async def decide_learned_path(path_id: int, action: str, user=Depends(require_role("admin"))):
    """approve = probe it in every scan from now on; reject = never offer it
    again; reset = back to the queue. Approval is for all clients."""
    status = {"approve": "approved", "reject": "rejected", "reset": "seen"}.get(action)
    if status is None:
        raise HTTPException(status_code=400, detail="action must be approve, reject or reset")
    row = await LearnedPath.get_or_none(id=path_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Learned path not found")
    if status == "approved" and not learned_paths.is_safe_path(row.path):
        raise HTTPException(status_code=400, detail="This path is not safe to probe on every target")
    who = user.get("email") if isinstance(user, dict) else getattr(user, "email", None)
    await learned_paths.decide(row, status, who or "dev")
    await audit_log.record("learned_path." + action, user, target=f"path:{row.path}",
                           detail={"hosts": len(row.hosts or []), "hits": row.hits})
    return _serialize_learned(row)


@app.post("/api/domains/{source_id}/merge-into/{target_id}")
async def merge_domains(source_id: int, target_id: int, user=Depends(require_role("admin"))):
    """Fold a duplicate Domain row (source) into the one that stays (target):
    scans, inventory and findings move over, conflicts keep the newest
    observation (domain_merge). Only an orphan — or a row of the same company —
    can be the source; a different company's domain is never taken away."""
    source = await Domain.get_or_none(id=source_id)
    target = await Domain.get_or_none(id=target_id)
    if source is None or target is None:
        raise HTTPException(status_code=404, detail="Domain not found")
    busy = _domains_in_flight()
    if source.id in busy or target.id in busy:
        raise HTTPException(status_code=409, detail="A scan is running for one of these domains — wait for it")
    try:
        stats = await domain_merge.merge_domain_into(source, target)
    except domain_merge.MergeRefused as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_log.record("domain.merge", user, target=f"domain:{target.domain}",
                           detail={"merged_row": source_id, "into_row": target_id, **stats})
    return {"merged": source_id, "into": target_id, "domain": target.domain, **stats}


@app.delete("/api/domains/{domain_id}")
async def delete_domain(domain_id: int, user=Depends(require_role("admin"))):
    dom = await Domain.get_or_none(id=domain_id)
    if dom is None:
        raise HTTPException(status_code=404, detail="Domain not found")
    await dom.delete()  # FK cascade removes schedules/scans/subdomains/endpoints
    await audit_log.record("domain.delete", user, target=f"domain:{dom.domain}")
    return {"message": "Deleted"}


@app.delete("/api/companies/{company_id}")
async def delete_company(company_id: int, user=Depends(require_role("admin"))):
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    # Refuse to delete while any of its domains has a scan in flight
    busy = [s["domain"] for s in SCANS.values()
            if s["status"] in ("queued", "running") and s.get("domain_id")
            and await Domain.filter(id=s["domain_id"], company_id=company_id).exists()]
    if busy:
        raise HTTPException(status_code=409, detail=f"Scans in flight for: {', '.join(busy)} — wait or delete them first")
    await company.delete()  # FK cascade removes domains → scans/assets/schedules
    logger.info(f"Company {company_id} ({company.name}) deleted")
    await audit_log.record("company.delete", user, target=f"company:{company.name}")
    return {"message": "Deleted"}


CONSOLIDATED_FIELDS = ("id", "domain_id", "module", "text", "risk", "category", "status", "host", "evidence",
                       "offline_since", "status_before", "first_seen_at", "last_seen_at")


async def _consolidated_tree(company: Company) -> tuple[dict, dict[int, str]]:
    """The current state of a company (consolidated.build) and, per domain, its latest
    completed full scan (the link to "the full report of the last scan")."""
    domains = list(await Domain.filter(company_id=company.id).order_by("domain"))
    ids = [d.id for d in domains]
    rows = [dict(r) for r in await Finding.filter(domain_id__in=ids, status__in=list(consolidated.CURRENT_STATUSES))
            .values(*CONSOLIDATED_FIELDS)] if ids else []
    host_scans: dict[int, dict[str, datetime]] = {}
    domain_scans: dict[int, datetime] = {}
    last_full: dict[int, tuple[datetime, str]] = {}
    if ids:
        for did, target, done in await Scan.filter(domain_id__in=ids, kind="host", status="completed") \
                .values_list("domain_id", "scan_target", "completed_at"):
            if target and done:
                cur = host_scans.setdefault(did, {})
                key = target.strip().lower()
                if key not in cur or done > cur[key]:
                    cur[key] = done
        for sid, did, done in await Scan.filter(domain_id__in=ids, kind="full", status="completed") \
                .values_list("id", "domain_id", "completed_at"):
            if done and (did not in domain_scans or done > domain_scans[did]):
                domain_scans[did] = done
                last_full[did] = (done, sid)
    tree = consolidated.build(
        [{"id": d.id, "domain": d.domain, "holder": d.origin == HOLDER_ORIGIN} for d in domains],
        rows, host_scans, domain_scans)
    return tree, {did: sid for did, (_, sid) in last_full.items()}


def _consolidated_row(r: dict, related: bool = False) -> dict:
    """One finding as the reports show it."""
    row = {"id": r["id"], "module": r["module"], "finding": r["text"], "risk": r["risk"],
           "category": r.get("category"), "host": r.get("owner") or r.get("host"), "status": r["status"],
           # about the domain as a whole (consolidated.owner): belongs to no host
           "domain_level": "owner" in r and r["owner"] is None,
           "evidence": r.get("evidence"),
           "first_seen_at": r["first_seen_at"].isoformat() if r.get("first_seen_at") else None}
    if r["status"] == offline_findings.OFFLINE:
        row["offline"] = {"since": r["offline_since"].isoformat() if r.get("offline_since") else None,
                          "status_before": r.get("status_before")}
    if related:
        row["related"] = True
    return row


def _iso(v) -> str | None:
    return v.isoformat() if isinstance(v, datetime) else v


def _summary_out(sm: dict) -> dict:
    return {"grade": sm["grade"], "score": sm["score"], "overall_risk": sm["overall_risk"],
            "open": sm["open"], "open_total": sm["open_total"], "accepted": sm["accepted"],
            "offline": sm["offline"], "by_category": sm["by_category"]}


_RISK_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


async def _host_current_findings(company: Company, key: str) -> tuple[list[dict], list[dict]]:
    """(own, related) findings of one host, as the reports show them: own ones by what
    counts first (open by severity, then accepted, then offline), related ones after."""
    tree, _last = await _consolidated_tree(company)
    view = consolidated.host_view(tree, key)
    if view is None:
        return [], []
    order = {"open": 0, "accepted": 1, "offline": 2}
    own = sorted(view["findings"], key=lambda r: (order.get(r["status"], 9), _RISK_RANK.get(r["risk"], 9)))
    related = sorted(view["related"], key=lambda r: _RISK_RANK.get(r["risk"], 9))
    return [_consolidated_row(r) for r in own], [_consolidated_row(r, related=True) for r in related]


async def _build_company_findings(company: Company, host: str | None = None) -> dict:
    """The company report: the consolidated current state of all its assets (see
    consolidated). Per domain: its grade over its own findings plus its hosts', the findings
    (domain-level and of every host) and a summary row per host. With `host`, only that
    asset: its own findings (they count) and the domain-level ones that name it (related,
    they do not)."""
    tree, last_full = await _consolidated_tree(company)
    host = (host or "").strip().lower() or None
    out_domains: list[dict] = []
    summary = tree["summary"]
    for d in tree["domains"]:
        if d["holder"] and not d["hosts"] and not d["domain_findings"]:
            continue        # the holder of loose IPs, with nothing on any of them
        hosts = d["hosts"]
        if host:
            hosts = [h for h in hosts if h["host"] == host]
            if not hosts:
                continue
            h = hosts[0]
            findings = [_consolidated_row(r) for r in h["findings"]] + \
                [_consolidated_row(r, related=True) for r in h["related"]]
            sm, evaluated_at = h["summary"], h["evaluated_at"]
            summary = sm
        else:
            findings = [_consolidated_row(r) for r in d["domain_findings"]] + \
                [_consolidated_row(r) for h in hosts for r in h["findings"]]
            sm, evaluated_at = d["summary"], d["evaluated_at"]
        out_domains.append({
            "domain": d["domain"],
            "holder": d["holder"],
            "scan_id": last_full.get(d["domain_id"]),
            "grade": sm["grade"], "score": sm["score"], "overall_risk": sm["overall_risk"],
            "completed_at": _iso(evaluated_at),
            "summary": _summary_out(sm),
            "domain_findings": 0 if host else len(d["domain_findings"]),
            "hosts": [{"host": h["host"], **_summary_out(h["summary"]),
                       "evaluated_at": _iso(h["evaluated_at"])} for h in hosts],
            "findings": findings,
        })
    return {
        "company_id": company.id,
        "company_name": company.name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "host": host,
        "summary": _summary_out(summary),
        "totals": summary["open"],
        "category_totals": summary["by_category"],
        "offline_total": summary["offline"],
        "accepted_total": summary["accepted"],
        "domains": out_domains,
    }


@app.get("/api/companies/{company_id}/findings")
async def company_findings(company_id: int, host: str | None = None):
    """The company report: the consolidated current state of every asset (see
    _build_company_findings), with the latest full scan of each domain to drill into."""
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    return await _build_company_findings(company, host)


# ── Remediation tracking & compliance mapping ─────────────────────────────────
# open → still to handle; accepted → real, risk knowingly accepted; false_positive
# → not a problem (the scanner or the AI triage misjudged it, or it is public by
# design); fixed → gone. accepted and false_positive are operator decisions that
# survive re-detection; neither counts as an open defect.
FINDING_STATUSES = {"open", "accepted", "fixed", "false_positive"}


_FRONTEND_CVE_LINE = re.compile(r"^\[[A-Z]+\]\s+(\S+)\s+(\S+):\s+(.*)$", re.S)


def _frontend_cve_info(text: str) -> dict | None:
    """Library, detected version, CVE id and fixed version of a `frontend_cve` line
    ("[HIGH] nextjs 12.2.2: CVE-2024-1 — summary (fix: 14.2.15)"). The finding keeps only the text."""
    m = _FRONTEND_CVE_LINE.match((text or "").strip())
    if not m:
        return None
    rest = m.group(3)
    cve = re.search(r"CVE-\d{4}-\d{4,}", rest)
    fix = re.search(r"\(fix(?:ed)?:\s*([^)]+)\)\s*$", rest)
    return {"cve": cve.group(0) if cve else None, "technology": m.group(1), "version": m.group(2),
            "fix": fix.group(1).strip() if fix else None}


def _serialize_finding(rec: Finding) -> dict:
    return {
        "id": rec.id,
        "module": rec.module,
        "text": rec.text,
        "host": rec.host,
        "evidence": rec.evidence,
        "triage": rec.triage,
        "risk": rec.risk,
        "category": rec.category,
        "frameworks": rec.frameworks or [],
        "status": rec.status,
        "notes": rec.notes or "",
        "first_seen_scan_id": rec.first_seen_scan_id,
        "last_seen_scan_id": rec.last_seen_scan_id,
        "first_seen_at": rec.first_seen_at.isoformat() if rec.first_seen_at else None,
        "last_seen_at": rec.last_seen_at.isoformat() if rec.last_seen_at else None,
        "fixed_at": rec.fixed_at.isoformat() if rec.fixed_at else None,
        "status_before": rec.status_before,
        "offline_since": rec.offline_since.isoformat() if rec.offline_since else None,
    }


async def _company_findings_records(company_id: int) -> tuple[list[Domain], list[Finding]]:
    domains = list(await Domain.filter(company_id=company_id).order_by("domain"))
    if not domains:
        return [], []
    records = await Finding.filter(domain_id__in=[d.id for d in domains])
    # The holder of loose IPs is listed only once something was found on one of them
    with_findings = {r.domain_id for r in records}
    return [d for d in domains if d.origin != HOLDER_ORIGIN or d.id in with_findings], records


# ── AI triage of path findings (suggestions only — see modules/triage) ────────
TRIAGE_STATE: dict[int, dict[str, Any]] = {}      # company_id -> running/pending/done
_triage_lock = asyncio.Lock()
_background_tasks: set[asyncio.Task] = set()


def _spawn(coro) -> None:
    task = asyncio.create_task(coro)
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)


async def _attach_alert_context(findings: list[Finding]) -> None:
    """The feed CVEs are judged from the alert's own description and conditions, which
    live on the alert, not on the finding: hand them to the triage."""
    cves = {(f.evidence or {}).get("cve") for f in findings if f.module == VULN_ALERT_MODULE}
    cves.discard(None)
    if not cves:
        return
    alerts = {a.cve_id: a for a in await VulnAlert.filter(cve_id__in=list(cves))}
    for f in findings:
        alert = alerts.get((f.evidence or {}).get("cve")) if f.module == VULN_ALERT_MODULE else None
        if alert is not None:
            f.alert_context = {"description": alert.description, "conditions": alert.conditions}


async def _run_triage(findings: list[Finding], state: dict | None = None) -> dict[str, int]:
    """Ask the LLM about the findings nobody has judged yet and store its
    suggestion beside each one. Never touches status, risk or the score."""
    await _attach_alert_context(findings)
    todo = triage.candidates(findings)[: triage.MAX_PER_RUN]
    stats = {"candidates": len(todo), "analyzed": 0, "suggested_dismissal": 0, "confirmed": 0}
    if state is not None:
        state.update(pending=len(todo), done=0)
    for i in range(0, len(todo), triage.BATCH_SIZE):
        chunk = todo[i:i + triage.BATCH_SIZE]
        verdicts = await asyncio.to_thread(triage.classify, [item for _, item, _ in chunk])
        for finding, _item, evidence_hash in chunk:
            verdict = verdicts.get(finding.id)
            if verdict is None:
                continue
            finding.triage = triage.stamp(verdict, evidence_hash)
            await finding.save(update_fields=["triage"])
            if finding.module in triage.PATH_MODULES and (path := triage.path_of(finding.text)):
                await learned_paths.set_verdict(path, verdict["verdict"])
            stats["analyzed"] += 1
            stats["suggested_dismissal" if verdict["verdict"] in triage.SUGGESTS_DISMISSAL else "confirmed"] += 1
        if state is not None:
            state["done"] += len(chunk)
    return stats


async def _triage_after_scan(domain_id: int) -> None:
    """Post-scan hook (setting `triage_enabled`). Best-effort and serialized:
    a failure here must never touch the scan that triggered it."""
    try:
        if not os.getenv("AI_API_KEY", "").strip():
            return
        if not (await _load_settings()).get("triage_enabled"):
            return
        async with _triage_lock:
            findings = await Finding.filter(domain_id=domain_id, status="open",
                                            module__in=list(triage.TRIAGE_MODULES))
            stats = await _run_triage(findings)
        if stats["analyzed"]:
            await audit_log.record("triage.run", None, target=f"domain:{domain_id}",
                                   detail={**stats, "trigger": "scan"})
    except Exception:
        logger.exception("Post-scan AI triage failed")


async def _triage_company_job(company_id: int, findings: list[Finding], state: dict, user) -> None:
    try:
        async with _triage_lock:
            stats = await _run_triage(findings, state)
        await audit_log.record("triage.run", user, target=f"company:{company_id}",
                               detail={**stats, "trigger": "manual"})
    except Exception:
        logger.exception(f"AI triage failed for company {company_id}")
    finally:
        state["running"] = False


@app.post("/api/companies/{company_id}/triage")
async def triage_company(company_id: int, user=Depends(require_role("operator", "admin"))):
    """Run the AI triage over the company's open path findings in the
    background; progress is reported by the remediations endpoint."""
    if await Company.get_or_none(id=company_id) is None:
        raise HTTPException(status_code=404, detail="Company not found")
    if not os.getenv("AI_API_KEY", "").strip():
        raise HTTPException(status_code=409, detail="AI is not configured (AI_API_KEY)")
    state = TRIAGE_STATE.get(company_id)
    if state and state.get("running"):
        return {"started": False, **state}
    _, records = await _company_findings_records(company_id)
    open_paths = [r for r in records if r.status == "open" and r.module in triage.TRIAGE_MODULES]
    await _attach_alert_context(open_paths)
    count = min(len(triage.candidates(open_paths)), triage.MAX_PER_RUN)
    if count == 0:
        return {"started": False, "running": False, "pending": 0, "done": 0}
    state = {"running": True, "pending": count, "done": 0}
    TRIAGE_STATE[company_id] = state
    _spawn(_triage_company_job(company_id, open_paths, state, user))
    return {"started": True, **state}


@app.get("/api/companies/{company_id}/remediations")
async def company_remediations(company_id: int, host: str | None = None):
    """Persistent findings grouped by domain with lifecycle status, plus
    counts by status and by risk (open findings only). With `host`, only the
    findings about that host."""
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    domains, records = await _company_findings_records(company_id)
    host = (host or "").strip().lower() or None
    if host:
        names = {d.id: d.domain.lower() for d in domains}
        records = [r for r in records if (r.host or names.get(r.domain_id, "")).lower() == host]
        domains = [d for d in domains if any(r.domain_id == d.id for r in records)]
    risk_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    by_domain: dict[int, list[dict]] = {d.id: [] for d in domains}
    totals = {
        "open": 0, "accepted": 0, "fixed": 0, "false_positive": 0, "offline": 0, "retired": 0,
        "by_risk": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "auto_fixed_week": 0,
    }
    week_ago = datetime.now(timezone.utc) - timedelta(days=7)
    # A CVE finding also shows the WAF of its host (as the CVE panel does): scan verdict or manual mark
    cve_modules = (VULN_ALERT_MODULE, "frontend_cve")
    cve_hosts = {(r.host or "").lower() for r in records if r.module in cve_modules and r.host}
    wafs = await _waf_states(cve_hosts) if cve_hosts else {}
    alives = await _alive_states(cve_hosts) if cve_hosts else {}
    # Every finding on hold shows why: its host's outage (since when, what the probe got)
    held_hosts = {(r.host or "").lower() for r in records if r.status in HELD_STATUSES and r.host}
    outages = await _offline_marks(held_hosts) if held_hosts else {}
    infos = {r.id: _frontend_cve_info(r.text) for r in records if r.module == "frontend_cve"}
    known = {a.cve_id: a for a in await VulnAlert.filter(
        cve_id__in=sorted({i["cve"] for i in infos.values() if i and i["cve"]}))} if infos else {}
    for rec in records:
        serialized = _serialize_finding(rec)
        if rec.module in cve_modules and rec.host:
            serialized["waf"] = wafs.get(rec.host.lower())
            serialized["alive"] = alives.get(rec.host.lower())
        if rec.status in HELD_STATUSES and rec.host:
            serialized["outage"] = outages.get(rec.host.lower())
        if rec.module == "frontend_cve" and infos.get(rec.id):
            info = dict(infos[rec.id])
            alert = known.get(info["cve"] or "")
            if alert is not None:       # the CVE is also a monitored alert: its scores are known
                info.update(cvss=alert.cvss, epss=alert.epss, kev=bool(alert.kev), kev_added=alert.kev_added)
            serialized["cve_info"] = info
        if rec.domain_id in by_domain:
            by_domain[rec.domain_id].append(serialized)
        if rec.status in ("open", "accepted", "fixed", "false_positive", "offline", "retired"):
            totals[rec.status] += 1
        if rec.status == "open" and rec.risk in totals["by_risk"]:
            totals["by_risk"][rec.risk] += 1
        if rec.status == "fixed" and rec.fixed_at and rec.fixed_at >= week_ago:
            totals["auto_fixed_week"] += 1
    out_domains = []
    for d in domains:
        items = sorted(
            by_domain[d.id],
            key=lambda f: (risk_rank.get(f["risk"], 9), f["status"] != "open", f["text"]),
        )
        counts = {"open": 0, "accepted": 0, "fixed": 0, "false_positive": 0, "offline": 0, "retired": 0}
        for f in items:
            counts[f["status"]] = counts.get(f["status"], 0) + 1
        out_domains.append({"domain": d.domain, "counts": counts, "findings": items})
    return {
        "company_id": company.id,
        "company_name": company.name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "totals": totals,
        "domains": out_domains,
        "triage": TRIAGE_STATE.get(company_id),
    }


@app.get("/api/remediations")
async def all_remediations(host: str | None = None, user=Depends(require_role("viewer", "operator", "admin"))):
    """The remediation list of every company in one: the same findings and counts as each company's
    own, each domain group tagged with its company. Totals are the sums; the AI triage is
    running when any company's is."""
    groups: list[dict] = []
    totals = {"open": 0, "accepted": 0, "fixed": 0, "false_positive": 0, "offline": 0, "retired": 0,
              "by_risk": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}, "auto_fixed_week": 0}
    triage = {"running": False, "pending": 0, "done": 0}
    for company in await Company.all().order_by("name"):
        part = await company_remediations(company.id, host)
        for d in part["domains"]:
            groups.append({**d, "company_id": company.id, "company_name": company.name})
        for k in ("open", "accepted", "fixed", "false_positive", "offline", "retired", "auto_fixed_week"):
            totals[k] += part["totals"][k]
        for k, v in part["totals"]["by_risk"].items():
            totals["by_risk"][k] = totals["by_risk"].get(k, 0) + v
        state = part.get("triage") or {}
        triage["running"] = triage["running"] or bool(state.get("running"))
        triage["pending"] += int(state.get("pending") or 0)
        triage["done"] += int(state.get("done") or 0)
    return {"company_id": None, "company_name": None, "generated_at": datetime.now(timezone.utc).isoformat(),
            "totals": totals, "domains": groups, "triage": triage}


class FindingStatusUpdate(BaseModel):
    status: str
    notes: str | None = None


@app.put("/api/findings/{finding_id}/status")
async def update_finding_status(
    finding_id: int,
    request: FindingStatusUpdate,
    user=Depends(require_role("operator", "admin")),
):
    """Lifecycle transition of a persistent finding. `fixed` stamps fixed_at;
    reopening (`open`) clears it. Notes are optional and only replaced when
    provided."""
    status = (request.status or "").strip().lower()
    if status not in FINDING_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid status '{request.status}' — expected one of {sorted(FINDING_STATUSES)}",
        )
    rec = await Finding.get_or_none(id=finding_id)
    if rec is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    old_status = rec.status
    if old_status == offline_findings.OFFLINE and status != "false_positive":
        # Sauron holds it while the host is down; a person can still say it was never real
        raise HTTPException(status_code=409, detail="The host is offline: this finding can only be marked as a false positive "
                                                    "until the host answers again, or its host retired")
    rec.status = status
    rec.status_before, rec.offline_since = None, None
    if status == "fixed":
        if rec.fixed_at is None:
            rec.fixed_at = datetime.now(timezone.utc)
    elif status == "open":
        rec.fixed_at = None
    if request.notes is not None:
        rec.notes = request.notes
    await rec.save()
    logger.info(f"Finding #{rec.id} status -> {status} by {getattr(user, 'email', user)}")
    if old_status != status and rec.module == VULN_ALERT_MODULE:
        try:
            await _rescore_alert_scores([rec.domain_id])
        except Exception:
            logger.exception(f"Re-scoring after alert finding #{rec.id} status change failed")
    if old_status != status and (old_status in DISMISSED_STATUSES or status in DISMISSED_STATUSES):
        try:
            await _rescore_after_status_change(rec)
        except Exception:
            logger.exception(f"Rescoring after finding #{rec.id} status change failed")
    if old_status != status:
        await audit_log.record("finding.status", user, target=f"finding:{rec.id}",
                               detail={"from": old_status, "to": status,
                                       "module": rec.module, "text": rec.text})
    return _serialize_finding(rec)


@app.post("/api/companies/{company_id}/hosts/{host_value}/retire")
async def retire_host(company_id: int, host_value: str, user=Depends(require_role("operator", "admin"))):
    """The host is gone for good: close the findings that need it to answer (the same ones an
    outage puts on hold) as "retired", which is not "fixed". DNS, mail, breach or leaked-secret
    findings are left as they are: they do not go away with the host. A later scan that sees
    one of them again reopens it."""
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    key = host_value.strip().lower()
    now = datetime.now(timezone.utc)
    closed: list[Finding] = []
    for f in await Finding.filter(domain__company_id=company_id, host__in=sorted({key, host_value.strip()}),
                                  status__in=[*offline_findings.HOLDABLE, offline_findings.OFFLINE],
                                  module__in=sorted(offline_findings.NO_DNS_MODULES)):
        f.status_before = f.status_before if f.status == offline_findings.OFFLINE else f.status
        f.status, f.fixed_at = offline_findings.RETIRED, now
        await f.save(update_fields=["status", "status_before", "fixed_at"])
        closed.append(f)
    if closed:
        try:
            await _rescore_hosts({(f.domain_id, f.host or "") for f in closed})
        except Exception:
            logger.exception(f"Re-scoring after retiring {key} failed")
    await audit_log.record("host.retire", user, target=f"host:{key}",
                           detail={"company_id": company_id, "findings": len(closed)})
    return {"host": key, "retired": len(closed)}


LEAK_HOSTS_PER_QUERY = 10


async def _adopt_leaked_hosts(email: str, result: dict) -> list[dict]:
    """Sites that appear next to this email's credentials in the leaked lines
    join the inventory of the company that owns the email's domain: hosts under
    that domain as subdomains (only if they resolve in DNS), any other host as an
    external `neighbor` with relation "used_by_org". Only hostnames are stored —
    never the line, URL or secret — and nothing is visited. Removable from the
    assets view like any other asset."""
    email_domain = email.rsplit("@", 1)[-1].strip().lower()
    owner = None
    for d in _real(await Domain.all()):
        name = d.domain.lower()
        if (email_domain == name or email_domain.endswith("." + name)) and (owner is None or len(name) > len(owner.domain)):
            owner = d
    if owner is None:
        return []
    apex = owner.domain.lower()
    hosts: list[str] = []
    for rec in result.get("records") or []:
        for line in rec.get("lines") or []:
            h = line.get("host")
            if h and h != apex and h not in hosts:
                hosts.append(h)
    added: list[dict] = []
    sem = asyncio.Semaphore(1)
    for host in hosts[:LEAK_HOSTS_PER_QUERY]:
        if intelx.in_domain(host, apex):
            existing = await Asset.get_or_none(domain_id=owner.id, type="subdomain", value=host, host="")
            if existing is not None:
                continue
            resolved = await subdomain_enum._resolve_async(host, sem)
            if not resolved:
                continue
            await Asset.create(
                domain_id=owner.id, type="subdomain", value=host, host="",
                metadata={"ips": sorted(resolved["ips"]), "http_status": None, "status": "active",
                          "sensitive": False, "sources": ["intelx"]},
                first_seen_scan_id="manual", last_seen_scan_id="manual")
            added.append({"host": host, "kind": "subdomain"})
            continue
        existing = await Asset.get_or_none(domain_id=owner.id, type="neighbor", value=host, host="")
        if existing is not None:
            meta = dict(existing.metadata or {})
            if meta.get("relation") == "used_by_org":
                continue
            existing.metadata = meta | {"relation": "used_by_org", "source": "intelx"}
            await existing.save()
        else:
            await Asset.create(
                domain_id=owner.id, type="neighbor", value=host, host="",
                metadata={"ip": None, "neighbor_of": apex, "relation": "used_by_org", "source": "intelx"},
                first_seen_scan_id="manual", last_seen_scan_id="manual")
        added.append({"host": host, "kind": "external"})
    return added


@app.get("/api/intelx/query")
async def intelx_query(term: str, user=Depends(require_role("operator", "admin")), req: Request = None):
    """On-demand lookup of one leaked email in IntelX: the records behind it,
    including the credential lines. Manual only (a scan never reads leaked
    content) and never persisted — the result goes straight to the caller."""
    settings = await _load_settings()
    if not settings["intelx_enabled"]:
        return {"status": "error", "error": "IntelX is turned off in Settings"}
    logger.info(f"IntelX manual query by {getattr(user, 'email', user)} (term redacted)")
    result = await asyncio.to_thread(intelx.lookup, term)
    if result.get("status") == "ok":
        try:
            result["inventory"] = await _adopt_leaked_hosts(term, result)
        except Exception as e:  # inventory is a bonus: never lose the lookup itself
            logger.warning(f"IntelX host adoption failed: {type(e).__name__}")
            result["inventory"] = []
    records = result.get("records") or []
    lines = [ln for r in records for ln in (r.get("lines") or [])]
    # What was put on screen, in counts — never the credentials themselves.
    await audit_log.record("intelx.query", user,
                           detail={"term_hash": audit_log.redact_term(term), "result": result.get("status"),
                                   "records": len(records), "lines_shown": len(lines),
                                   "secrets_revealed": sum(1 for ln in lines if ln.get("secret") is not None),
                                   "inventory_added": len(result.get("inventory") or []),
                                   "via": "report"},
                           ip=_client_ip(req))
    if result.get("status") == "error" and result.get("error") == "invalid_term":
        raise HTTPException(status_code=400, detail="term must be an email address")
    return result


@app.get("/api/leakcheck/query")
async def leakcheck_query(term: str, user=Depends(require_role("operator", "admin")), req: Request = None):
    """On-demand lookup of one email/username against LeakCheck's paid API —
    the actual leaked records behind a breach finding's aggregate count.
    Manual only (never runs during a scan) and never persisted: the result is
    returned straight to the caller and nothing is written to the database."""
    logger.info(f"LeakCheck manual query by {getattr(user, 'email', user)} (term redacted)")
    result = await asyncio.to_thread(breach_check.query_leakcheck, term)
    # The term itself is never persisted — only a one-way fingerprint, so the
    # trail shows who looked something up and how it went, not what they
    # looked up.
    await audit_log.record("leakcheck.query", user,
                           detail={"term_hash": audit_log.redact_term(term),
                                   "result": result.get("status"),
                                   "records": len(result.get("records") or []),
                                   "found": result.get("found"), "via": "report"},
                           ip=_client_ip(req))
    if result.get("status") == "error" and result.get("error") == "invalid_term":
        raise HTTPException(status_code=400, detail="term must be an email address or a username")
    return result


# ── Downloads the browser builds itself ──────────────────────────────────────
class ClientDownload(BaseModel):
    kind: Literal["nuclei_template", "alerts_csv"]
    cve_id: str | None = Field(default=None, max_length=24)
    rows: int | None = Field(default=None, ge=0, le=1_000_000)
    company_id: int | None = None


@app.post("/api/audit/download")
async def audit_client_download(body: ClientDownload, req: Request,
                                user=Depends(require_role("viewer", "operator", "admin"))):
    """The nuclei template and the alerts CSV are assembled in the browser from
    data it already has, so the server never sees the download. The page tells
    us it happened; what we record about a template (its status, source and
    hash) comes from our own copy of the alert, never from the client."""
    detail: dict[str, Any] = {"kind": body.kind, "via": "dashboard"}
    target = None
    if body.kind == "nuclei_template":
        alert = await VulnAlert.get_or_none(cve_id=(body.cve_id or "").strip().upper())
        # Only a template that exists and is downloadable counts as a download.
        if alert is None or alert.check_status not in ("approved", "manual") or not alert.check_template:
            raise HTTPException(status_code=404, detail="No downloadable template for that CVE")
        target = alert.cve_id
        detail |= {"check_status": alert.check_status, "source": alert.check_source,
                   "hash": alert.check_hash, "approved_by": alert.check_by,
                   "executed_by_sauron": alert.check_status == "approved"}
        action = "vuln_alerts.template.download"
    else:
        action = "vuln_alerts.export"
        detail |= {"rows": body.rows, "company_id": body.company_id}
        target = f"company:{body.company_id}" if body.company_id else "all_companies"
    await audit_log.record(action, user, target=target, detail=detail, ip=_client_ip(req))
    return {"recorded": True}


# ── Audit log ──────────────────────────────────────────────────────────────────
def _serialize_audit_event(rec: AuditEvent) -> dict:
    return {
        "id": rec.id,
        "created_at": rec.created_at.isoformat() if rec.created_at else None,
        # "" means a system action (scheduler, startup) — shown as such in the UI
        "user_email": rec.user_email or None,
        "action": rec.action,
        "target": rec.target,
        "detail": rec.detail,
        "ip": rec.ip,
    }


@app.get("/api/audit")
async def list_audit_events(
    action: str | None = Query(default=None),
    user_email: str | None = Query(default=None),
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
    limit: int = Query(default=50, le=200),
    offset: int = Query(default=0, ge=0),
    user=Depends(require_role("admin")),
):
    """Newest-first audit trail with filters, for admins only: it holds what
    other people asked the bot and looked up. It is written only as a side
    effect of audited actions."""
    q = AuditEvent.all()
    if action:
        q = q.filter(action=action.strip())
    if user_email:
        q = q.filter(user_email__icontains=user_email.strip())
    if since:
        q = q.filter(created_at__gte=since)
    if until:
        q = q.filter(created_at__lte=until)
    total = await q.count()
    rows = await q.order_by("-created_at", "-id").offset(offset).limit(limit)
    # Distinct actions ever recorded, for the filter dropdown
    actions = await AuditEvent.all().order_by("action").distinct().values_list("action", flat=True)
    return {
        "total": total,
        "actions": list(actions),
        "events": [_serialize_audit_event(r) for r in rows],
    }


@app.get("/api/companies/{company_id}/compliance")
async def company_compliance(company_id: int):
    """Framework coverage matrix: for each compliance framework, the open
    findings by severity and the historical fixed/total ratio (progress)."""
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    _, records = await _company_findings_records(company_id)
    matrix: dict[str, dict] = {
        fw: {
            "framework": fw,
            "open": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0},
            "accepted": 0,
            "fixed": 0,
            "total": 0,
        }
        for fw in compliance.FRAMEWORKS
    }
    untagged = {"open": 0, "total": 0}
    for rec in records:
        # Compliance measures defects mapped to controls. Informational findings
        # are neither fixable nor a gap, and would inflate every denominator.
        # Nor are findings on hold with a down host, or closed with a retired one: no scan can tell.
        if rec.category == "info" or rec.status in ("false_positive", *HELD_STATUSES):
            continue
        frameworks = rec.frameworks or []
        if not frameworks:
            untagged["total"] += 1
            if rec.status == "open":
                untagged["open"] += 1
        for fw in frameworks:
            cell = matrix.get(fw)
            if cell is None:
                continue
            cell["total"] += 1
            if rec.status == "open":
                cell["open"]["total"] += 1
                if rec.risk in cell["open"]:
                    cell["open"][rec.risk] += 1
            elif rec.status == "fixed":
                cell["fixed"] += 1
            elif rec.status == "accepted":
                cell["accepted"] += 1
    return {
        "company_id": company.id,
        "company_name": company.name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "frameworks": list(matrix.values()),
        "untagged": untagged,
    }


async def _attack_scope(company_id: int, host: str | None) -> tuple[Company, list[int], str | None]:
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    host = (host or "").strip().lower() or None
    if host and len(host) > 255:
        raise HTTPException(status_code=422, detail="host too long")
    ids = [d.id for d in await Domain.filter(company_id=company_id)]
    return company, ids, host


@app.get("/api/companies/{company_id}/attack")
async def company_attack(company_id: int, host: str | None = None):
    """MITRE ATT&CK view of a company, or of one of its hosts (?host=): the
    techniques its open findings map to and the attack chains they make
    plausible. Hypotheses built from evidence — nothing is probed here."""
    company, ids, host = await _attack_scope(company_id, host)
    result = await attack_chains.analyze_domains(ids, host)
    chain_review.merge(result["chains"], await _load_chain_reviews(company_id))
    return {
        "company_id": company.id,
        "company_name": company.name,
        "host": host,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "ai_review": bool(os.getenv("AI_API_KEY", "").strip()),
        "catalog": attack_map.catalog(),
        **result,
    }


# ── AI viability review of the chains (suggestion only — see modules/chain_review) ──
_chain_review_lock = asyncio.Lock()


def _chain_reviews_key(company_id: int) -> str:
    return f"chain_reviews:{company_id}"[:64]


async def _load_chain_reviews(company_id: int) -> dict:
    row = await AppSetting.get_or_none(key=_chain_reviews_key(company_id))
    return row.value if row is not None and isinstance(row.value, dict) else {}


@app.post("/api/companies/{company_id}/attack/review")
async def review_company_chains(company_id: int, host: str | None = None, force: bool = False,
                                user=Depends(require_role("operator", "admin"))):
    """Ask the LLM whether the highest-scoring chains are viable or smoke. The
    answer is stored beside the chain as a suggestion: score and findings are
    never touched. Reviews already made on the same evidence are not repeated
    unless `force`."""
    _company, ids, host = await _attack_scope(company_id, host)
    if not os.getenv("AI_API_KEY", "").strip():
        raise HTTPException(status_code=409, detail="AI is not configured (AI_API_KEY)")
    async with _chain_review_lock:
        everything = (await attack_chains.analyze_domains(ids, None))["chains"]
        stored = await _load_chain_reviews(company_id)
        scope = [c for c in everything if not host or host in c["hosts"]]
        todo = chain_review.pending(scope, stored, force)
        reviewed = 0
        for i in range(0, len(todo), chain_review.BATCH_SIZE):
            chunk = todo[i:i + chain_review.BATCH_SIZE]
            items = [chain_review.build_item(c, n) for n, c in enumerate(chunk)]
            answers = await asyncio.to_thread(chain_review.review, items)
            for n, c in enumerate(chunk):
                if n in answers:
                    stored[c["id"]] = chain_review.stamp(answers[n], chain_review.chain_hash(c))
                    reviewed += 1
        current = {c["id"] for c in everything}
        stored = {k: v for k, v in stored.items() if k in current}      # chains that no longer exist
        await AppSetting.update_or_create(key=_chain_reviews_key(company_id), defaults={"value": stored})
    await audit_log.record("attack.review", user, target=f"company:{company_id}",
                           detail={"chains": len(todo), "reviewed": reviewed, "host": host or ""})
    remaining = sum(1 for c in scope if (stored.get(c["id"]) or {}).get("hash") != chain_review.chain_hash(c))
    return {"requested": len(todo), "reviewed": reviewed, "remaining": remaining}


@app.get("/api/companies/{company_id}/attack/navigator")
async def company_attack_navigator(company_id: int, host: str | None = None):
    """The same techniques as an ATT&CK Navigator layer (JSON) that a red or
    blue team can open at mitre-attack.github.io/attack-navigator."""
    company, ids, host = await _attack_scope(company_id, host)
    result = await attack_chains.analyze_domains(ids, host)
    title = f"{company.name} — {host}" if host else company.name
    layer = attack_chains.navigator_for(
        result, f"Sauron · {title}",
        f"Techniques evidenced by open findings, generated by Sauron ASM on "
        f"{datetime.now(timezone.utc).date().isoformat()}. Score = highest finding risk (1 low … 4 critical).")
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{company.name}_{host}" if host else company.name).strip("_") or "company"
    return Response(
        content=json.dumps(layer, ensure_ascii=False),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="sauron_attack_{safe}.json"'},
    )


@app.get("/api/companies/{company_id}/rating-history")
async def company_rating_history(company_id: int):
    """Score/grade over time per domain of the company — feeds the trend chart."""
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    points: list[dict] = []
    domains = await Domain.filter(company_id=company_id)
    for d in domains:
        scans = await Scan.filter(domain_id=d.id, status="completed",
                                  kind__in=["full", "discover"]).order_by("completed_at", "started_at")
        for s in scans:
            sc = s.scorecard or {}
            if sc.get("score") is None:
                continue
            points.append({
                "domain": d.domain,
                "scan_id": s.id,
                "completed_at": s.completed_at.isoformat() if s.completed_at else None,
                "score": sc.get("score"),
                "grade": sc.get("grade"),
                "overall_risk": sc.get("overall_risk"),
            })
    points.sort(key=lambda p: p["completed_at"] or "")
    return {"company_id": company_id, "company_name": company.name, "points": points}


# ── Dashboard analytics (charts) ─────────────────────────────────────────────
COVERAGE_DAYS = 30


async def _scan_done_maps(domain_ids: list[int]) -> tuple[dict[str, datetime], dict[int, datetime]]:
    """Latest completed host scan per target name, and latest completed full scan per domain."""
    host_done: dict[str, datetime] = {}
    for target, done_at in await Scan.filter(
        domain_id__in=domain_ids, kind="host", status="completed",
    ).values_list("scan_target", "completed_at"):
        if target and done_at and (target.lower() not in host_done or done_at > host_done[target.lower()]):
            host_done[target.lower()] = done_at
    apex_done: dict[int, datetime] = {}
    for dom_id, done_at in await Scan.filter(
        domain_id__in=domain_ids, kind="full", status="completed",
    ).values_list("domain_id", "completed_at"):
        if done_at and (dom_id not in apex_done or done_at > apex_done[dom_id]):
            apex_done[dom_id] = done_at
    return host_done, apex_done


async def _scan_coverage(domains: list, subdomains: set[str], ip_hostnames: dict[str, int]) -> dict:
    """How much of the inventory has actually been scanned, in two ways: ever, and
    within COVERAGE_DAYS. A domain counts through its latest completed full scan;
    a subdomain or an IP only through a completed host scan aimed at it (the light
    chained evaluation of a full scan does not count: no ports, no nuclei)."""
    since = datetime.now(timezone.utc) - timedelta(days=COVERAGE_DAYS)
    domain_ids = [d.id for d in domains]
    host_done, apex_done = await _scan_done_maps(domain_ids)

    # Hosts: the apex domains plus their subdomains, each counted once by name
    hosts: dict[str, datetime | None] = {d.domain.lower(): apex_done.get(d.id) for d in _real(domains)}
    # A subdomain that is also a domain of the company (www.acme.com added as its own domain)
    # is listed as that domain, scanned by its full scan: count it the same way
    company_ids = {d.company_id for d in domains if d.company_id is not None}
    as_apex: dict[str, datetime] = {}
    if subdomains and company_ids:
        others = [d for d in _real(await Domain.filter(company_id__in=list(company_ids), domain__in=list(subdomains)))]
        _h, other_done = await _scan_done_maps([d.id for d in others]) if others else ({}, {})
        as_apex = {d.domain.lower(): other_done[d.id] for d in others if other_done.get(d.id)}
    for sub in subdomains:
        done = [t for t in (host_done.get(sub), as_apex.get(sub)) if t]
        hosts.setdefault(sub, max(done) if done else None)
    ever = sum(1 for v in hosts.values() if v is not None)
    recent = sum(1 for v in hosts.values() if v is not None and v >= since)
    # Three parts that do not overlap: scanned and online, offline (confirmed down, scanned or
    # not: offline_findings), and what is left. `offline` counts every host that is down;
    # *_offline says how many of the scanned ones are, to take them out of the first part.
    alive = await _coverage_json(COVERAGE_ALIVE_KEY)
    now = datetime.now(timezone.utc)
    down = {h for h, rec in alive.items() if offline_findings.confirmed_down(rec, now)}
    offline = sum(1 for h in hosts if h in down)
    scanned_offline = sum(1 for h, v in hosts.items() if v is not None and h in down)
    recent_offline = sum(1 for h, v in hosts.items() if v is not None and v >= since and h in down)

    ips = list(ip_hostnames)
    ip_ever = sum(1 for ip in ips if ip in host_done)
    loose = [ip for ip in ips if ip_hostnames[ip] == 0]
    return {
        "days": COVERAGE_DAYS,
        "hosts": {"total": len(hosts), "scanned": ever, "recent": recent, "offline": offline,
                  "scanned_offline": scanned_offline, "recent_offline": recent_offline},
        "ips": {"total": len(ips), "scanned": ip_ever,
                "offline": sum(1 for ip in ips if ip.lower() in down),
                "scanned_offline": sum(1 for ip in ips if ip in host_done and ip.lower() in down),
                "loose": len(loose), "loose_scanned": sum(1 for ip in loose if ip in host_done),
                "loose_offline": sum(1 for ip in loose if ip.lower() in down),
                "loose_scanned_offline": sum(1 for ip in loose if ip in host_done and ip.lower() in down)},
    }


TIMELINE_CATEGORIES = ("vulnerability", "misconfiguration", "exposure", "info")
TIMELINE_MAX_POINTS = 120


def _category_timeline(rows, today: _date | None = None) -> list[dict]:
    """Findings alive on each day, by category: a finding counts from the day it was first seen
    until it was fixed or retired (fixed_at) or its host went down (offline_since). A false
    positive was never real and counts on no day; an accepted one still exists. One point per
    day, or per week / month on long ranges, so the chart keeps at most TIMELINE_MAX_POINTS."""
    today = today or datetime.now(timezone.utc).date()
    delta: dict[_date, dict[str, int]] = {}
    start = None
    for category, status, first_seen, fixed_at, offline_since in rows:
        if status == "false_positive" or category not in TIMELINE_CATEGORIES or first_seen is None:
            continue
        begin = first_seen.date()
        start = begin if start is None or begin < start else start
        delta.setdefault(begin, {}).setdefault(category, 0)
        delta[begin][category] += 1
        end = fixed_at if status in ("fixed", offline_findings.RETIRED) else \
            offline_since if status == offline_findings.OFFLINE else None
        if end is not None:
            stop = max(end.date(), begin)
            delta.setdefault(stop, {}).setdefault(category, 0)
            delta[stop][category] -= 1
    if start is None:
        return []
    span = (today - start).days + 1
    step = 1 if span <= TIMELINE_MAX_POINTS else 7 if span <= TIMELINE_MAX_POINTS * 7 else 30
    running = dict.fromkeys(TIMELINE_CATEGORIES, 0)
    out, day = [], start
    pending = sorted(delta.items())
    i = 0
    while day <= today:
        while i < len(pending) and pending[i][0] <= day:
            for cat, n in pending[i][1].items():
                running[cat] += n
            i += 1
        out.append({"date": day.isoformat(), **running})
        day = today if day < today and day + timedelta(days=step) > today else day + timedelta(days=step)
    return out


@app.get("/api/dashboard/analytics")
async def dashboard_analytics(company_id: int | None = Query(default=None), domain: str | None = Query(default=None)):
    """Aggregated chart data: findings by severity/category, per-company
    severity breakdown, cumulative surface timeline (asset first_seen),
    today's asset counts per company by type, rating trend and remediation
    status. Scope: all companies, or one with ?company_id=, or a single
    domain with ?domain= (within that scope)."""
    companies = await (Company.filter(id=company_id) if company_id else Company.all())
    comp_map = {c.id: c.name for c in companies}
    domains = await Domain.filter(company_id__in=list(comp_map)) if comp_map else []
    if domain:
        domains = [d for d in domains if d.domain.lower() == domain.strip().lower()]
    dom_to_company = {d.id: d.company_id for d in domains}
    domain_ids = list(dom_to_company)

    empty = {
        "scope_company": comp_map.get(company_id),
        "findings_by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "findings_by_category": {"vulnerability": 0, "misconfiguration": 0, "exposure": 0, "info": 0},
        "per_company": [], "surface_timeline": [], "rating_trend": [], "remediation": [],
        "assets_per_company": [], "coverage": None, "scans_per_company": [],
    }
    if not domain_ids:
        return empty

    # Open findings by severity and category, and each company's grade: the consolidated
    # current state (the same numbers as the company report and remediation)
    sev_totals = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    cat_totals = {"vulnerability": 0, "misconfiguration": 0, "exposure": 0, "info": 0}
    per_company: dict[int, dict] = {}
    rating_trend: list[dict] = []
    wanted_domain = domain.strip().lower() if domain else None
    for company in companies:
        tree, _last = await _consolidated_tree(company)
        parts = [d for d in tree["domains"] if not wanted_domain or d["domain"].lower() == wanted_domain]
        if not parts:
            continue
        sm = parts[0]["summary"] if wanted_domain else tree["summary"]
        if sm["open_total"] == 0 and sm["grade"] is None:
            continue
        pc = per_company.setdefault(company.id, {
            "company": company.name, "company_id": company.id,
            "critical": 0, "high": 0, "medium": 0, "low": 0,
            "score": sm["score"], "grade": sm["grade"],
        })
        for k in sev_totals:
            sev_totals[k] += sm["open"][k]
            pc[k] += sm["open"][k]
        for k in ("vulnerability", "misconfiguration", "exposure"):
            cat_totals[k] += sm["by_category"][k]
        cat_totals["info"] += sm["open"]["info"]

    for d in domains:
        # Rating trend: one point per scan with a score (history: what each scan graded)
        for completed_at, sc in await Scan.filter(domain_id=d.id, status="completed", kind="full") \
                .order_by("completed_at").values_list("completed_at", "scorecard"):
            sc = sc or {}
            if sc.get("score") is None or not completed_at:
                continue
            rating_trend.append({
                "date": completed_at.date().isoformat(),
                "company": comp_map.get(d.company_id, "?"),
                "score": sc.get("score"),
            })

    # Cumulative surface timeline from asset first_seen dates, and today's
    # asset counts per company by type — same pass over the same rows.
    surface: dict[str, dict[str, Any]] = {}
    assets_per_company: dict[int, dict] = {}
    coverage_assets: list[Asset] = []
    async for a in Asset.filter(domain_id__in=domain_ids):
        if a.type in ("subdomain", "ip"):
            coverage_assets.append(a)
        day = a.first_seen_at.date().isoformat() if a.first_seen_at else None
        if day:
            bucket = surface.setdefault(day, {"date": day})
            bucket[a.type] = bucket.get(a.type, 0) + 1
        cid = dom_to_company.get(a.domain_id)
        if cid is not None:
            pac = assets_per_company.setdefault(cid, {"company": comp_map.get(cid, "?")})
            pac[a.type] = pac.get(a.type, 0) + 1
    surface_timeline: list[dict] = []
    cumulative: dict[str, int] = {}
    for day in sorted(surface):
        row = surface[day]
        for k, v in row.items():
            if k == "date":
                continue
            cumulative[k] = cumulative.get(k, 0) + v
            row[k] = cumulative[k]
        surface_timeline.append(row)

    # Remediation status per company
    remediation_map: dict[int, dict] = {}
    async for f in Finding.filter(domain_id__in=domain_ids):
        cid = dom_to_company.get(f.domain_id)
        if cid is None:
            continue
        rm = remediation_map.setdefault(cid, {
            "company": comp_map.get(cid, "?"), "open": 0, "accepted": 0, "fixed": 0, "false_positive": 0,
            "offline": 0, "retired": 0,
        })
        rm[f.status if f.status in rm else "open"] += 1

    # Coverage over the CURRENT inventory, the one the host list shows: a subdomain that the
    # last scans no longer saw is hidden there (not deleted), so it must not count as "to scan"
    subdomain_values: set[str] = set()
    ip_hostnames: dict[str, int] = {}   # ip -> how many hostnames resolve to it, over every row
    for a in await asset_hosts.current_assets(coverage_assets, list(domains), (await _surface_thresholds(list(domains)))[0]):
        if a.type == "subdomain":
            subdomain_values.add(a.value.lower())
        else:
            ip_hostnames[a.value] = ip_hostnames.get(a.value, 0) + len((a.metadata or {}).get("domains") or [])
    coverage = await _scan_coverage(domains, subdomain_values, ip_hostnames)
    scans_per_company = _scans_per_company(
        await Scan.filter(domain_id__in=domain_ids).values_list("domain_id", "kind", "status", "started_at"),
        dom_to_company, comp_map, datetime.now(timezone.utc))
    category_timeline = _category_timeline(await Finding.filter(domain_id__in=domain_ids).values_list(
        "category", "status", "first_seen_at", "fixed_at", "offline_since"))

    return {
        "scope_company": comp_map.get(company_id),
        "coverage": coverage,
        "category_timeline": category_timeline,
        "findings_by_severity": sev_totals,
        "findings_by_category": cat_totals,
        "per_company": sorted(per_company.values(), key=lambda p: p["company"]),
        "surface_timeline": surface_timeline,
        "rating_trend": rating_trend,
        "remediation": sorted(remediation_map.values(), key=lambda r: r["company"]),
        "assets_per_company": sorted(assets_per_company.values(), key=lambda p: p["company"]),
        "scans_per_company": scans_per_company,
    }


SCAN_COUNT_KINDS = ("full", "host", "module", "discover", "agent")
SCAN_FAILED_STATUSES = ("failed", "error", "interrupted")


def _scans_per_company(rows, dom_to_company: dict[int, int], comp_map: dict[int, str],
                       now: datetime, recent_days: int = 30) -> list[dict]:
    """How many scans each company has had: in all, in the last `recent_days`, by kind
    (full, host, module, discovery, agent), how many failed or were interrupted, and when
    the last one started. `rows` are (domain_id, kind, status, started_at)."""
    since = now - timedelta(days=recent_days)
    out: dict[int, dict] = {}
    for domain_id, kind, status, started_at in rows:
        cid = dom_to_company.get(domain_id)
        if cid is None:
            continue
        e = out.setdefault(cid, {"company": comp_map.get(cid, "?"), "company_id": cid, "total": 0, "recent": 0,
                                 "failed": 0, "running": 0, "last_at": None, **{k: 0 for k in SCAN_COUNT_KINDS}})
        e["total"] += 1
        k = kind if kind in SCAN_COUNT_KINDS else "full"
        e[k] += 1
        if status in SCAN_FAILED_STATUSES:
            e["failed"] += 1
        elif status in ("queued", "running"):
            e["running"] += 1
        if started_at is not None:
            at = started_at if started_at.tzinfo else started_at.replace(tzinfo=timezone.utc)
            if at >= since:
                e["recent"] += 1
            if e["last_at"] is None or at.isoformat() > e["last_at"]:
                e["last_at"] = at.isoformat()
    return sorted(out.values(), key=lambda e: (-e["total"], e["company"]))


@app.get("/api/companies/{company_id}/report.pdf")
async def company_report_pdf(company_id: int, host: str | None = None):
    """Consolidated PDF report for a company: cover with totals, one section per
    domain (latest completed scan) and an aggregated asset-inventory summary."""
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    findings_payload = await _build_company_findings(company, host)
    # Something to report: an evaluated asset (any completed scan) or a current finding
    if not any(d.get("completed_at") or d.get("findings") for d in findings_payload["domains"]):
        raise HTTPException(
            status_code=409,
            detail=(f"Nothing evaluated or found yet on host {host}" if host
                    else "Nothing evaluated yet in this company: no completed scan and no findings"),
        )
    try:
        assets_payload = await _build_company_assets(company)
        assets_summary = assets_payload.get("summary")
        assets_detail = assets_payload.get("assets")
    except Exception as e:
        logger.warning(f"Company PDF: asset inventory unavailable for company {company_id}: {e}")
        assets_summary = None
        assets_detail = None
    try:
        attack = await attack_chains.analyze_domains(
            [d.id for d in await Domain.filter(company_id=company_id)], (host or "").lower() or None)
    except Exception as e:
        logger.warning(f"Company PDF: ATT&CK analysis unavailable for company {company_id}: {e}")
        attack = None
    try:
        cve_report = await _cve_report([company])
        if host:        # a one-host report lists only its own CVEs
            cve_report = _cve_report_for_host(cve_report, host)
    except Exception as e:
        logger.warning(f"Company PDF: CVE section unavailable for company {company_id}: {e}")
        cve_report = None
    try:
        pdf_bytes = pdf_report.generate_company_pdf(
            f"{company.name} — {host}" if host else company.name,
            findings_payload["domains"], assets_summary, assets_detail, attack, cve_report,
            summary=findings_payload.get("summary"),
        )
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{company.name}_{host}" if host else company.name).strip("_") or "company"
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="sauron_{safe_name}.pdf"'},
        )
    except Exception as e:
        logger.error(f"Company PDF generation error for {company_id}: {e}")
        raise HTTPException(status_code=500, detail="PDF generation failed")


# ── CVE report: how far every CVE is, per company ────────────────────────────
CVE_CSV_COLUMNS = ["company_id", "company_name", "cve", "title", "cvss", "epss", "kev", "kev_added",
                   "host", "technology", "version", "state", "status",
                   # new ones go last: sheets that read the columns by position keep working
                   "status_before", "host_status", "offline_since",
                   "waf", "published", "summary", "check_result", "check_detail", "checked_at"]
CVE_STATUSES = ("open", "accepted", "fixed", "false_positive", "offline", "retired")


async def _cve_export_rows(companies: list[Company]) -> list[dict]:
    return _cve_report_rows(await _cve_report(companies), companies)


async def _cve_report(companies: list[Company]) -> dict:
    """The CVE findings of these companies grouped by CVE: counts by status, progress, and the
    hosts behind each one. Progress counts what is fixed out of what ever applied (a false
    positive is not an affected host, so it is left out of the total), and only over the hosts
    that can be checked: one that is offline (down) or retired counts neither way."""
    ids = [c.id for c in companies]
    domains = {d.id: d for d in await Domain.filter(company_id__in=ids)} if ids else {}
    names = {c.id: c.name for c in companies}
    alerts = {a.cve_id: a for a in await VulnAlert.all()}
    by_cve: dict[str, dict] = {}
    records = await Finding.filter(module=VULN_ALERT_MODULE, domain_id__in=list(domains))
    alive = await _coverage_json(COVERAGE_ALIVE_KEY)
    hosts_of = {(f.host or "").lower() for f in records if f.host}
    wafs = await _waf_states(hosts_of) if hosts_of else {}
    # The nuclei verdict of each (alert, host), when the alert's check ran on it
    checks: dict[tuple, dict] = {}
    for r in await VulnCheckResult.filter(host__in=sorted(hosts_of)) if hosts_of else []:
        checks[(r.alert_id, r.host.lower())] = {"status": r.status, "detail": r.detail,
                                                "at": r.checked_at.date().isoformat() if r.checked_at else ""}
    for f in records:
        ev = f.evidence or {}
        cve = ev.get("cve")
        if not cve:
            continue
        alert = alerts.get(cve)
        entry = by_cve.setdefault(cve, {
            "cve_id": cve, "title": (alert.title if alert else cve),
            "cvss": alert.cvss if alert else ev.get("cvss"), "epss": alert.epss if alert else ev.get("epss"),
            "kev": bool(alert.kev) if alert else bool(ev.get("exploited")),
            "kev_added": (alert.kev_added if alert and alert.kev else ev.get("kev_added")),
            "published": alert.published.date().isoformat() if alert and alert.published else None,
            "summary": (alert.summary or alert.description or "") if alert else "",
            "open": 0, "accepted": 0, "fixed": 0, "false_positive": 0, "offline": 0, "retired": 0,
            "affected_open": 0, "hosts": [],
        })
        status = f.status if f.status in CVE_STATUSES else "open"
        entry[status] += 1
        if status == "open" and ev.get("state") == "affected":
            entry["affected_open"] += 1
        cid = domains[f.domain_id].company_id
        rec = alive.get((f.host or "").lower())
        host_status = None
        if isinstance(rec, dict) and rec.get("at") is not None:
            host_status = {"status": "up" if rec.get("alive") else "down", "reason": rec.get("reason")}
        entry["hosts"].append({
            "company_id": cid, "company": names.get(cid, ""), "host": f.host or "",
            "technology": ev.get("technology") or "", "version": ev.get("version") or "",
            "state": ev.get("state") or "", "status": status,
            "status_before": f.status_before if status in HELD_STATUSES else None,
            "offline_since": f.offline_since.isoformat() if f.offline_since and status in HELD_STATUSES else None,
            "host_status": host_status,
            "waf": wafs.get((f.host or "").lower(), {}).get("status") if f.host else None,
            "check": checks.get((alert.id if alert else None, (f.host or "").lower())),
        })
    cves = []
    for e in by_cve.values():
        total = e["open"] + e["accepted"] + e["fixed"]
        e["total"] = total
        e["progress"] = round(100 * e["fixed"] / total) if total else None
        cves.append(e)
    cves.sort(key=lambda e: (not (e["kev"] and e["open"]), -(e["open"] > 0), -(e["cvss"] or 0), e["cve_id"]))
    open_n, accepted, fixed = (sum(e[k] for e in cves) for k in ("open", "accepted", "fixed"))
    total = open_n + accepted + fixed
    return {
        "totals": {
            "cves": len(cves), "findings": total, "open": open_n, "accepted": accepted, "fixed": fixed,
            "false_positive": sum(e["false_positive"] for e in cves),
            "offline": sum(e["offline"] for e in cves), "retired": sum(e["retired"] for e in cves),
            "kev_open": sum(1 for e in cves if e["kev"] and e["open"]),
            "affected_open": sum(e["affected_open"] for e in cves),
            "progress": round(100 * fixed / total) if total else None,
        },
        "cves": cves,
    }


def _cve_report_for_host(report: dict, host: str) -> dict:
    """The same report narrowed to one host (counts recomputed from its rows)."""
    key = host.strip().lower()
    cves = []
    for e in report["cves"]:
        mine = [h for h in e["hosts"] if h["host"].lower() == key]
        if not mine:
            continue
        n = {**e, "hosts": mine, **{k: 0 for k in (*CVE_STATUSES, "affected_open")}}
        for h in mine:
            n[h["status"]] += 1
            if h["status"] == "open" and h["state"] == "affected":
                n["affected_open"] += 1
        total = n["open"] + n["accepted"] + n["fixed"]
        n["total"], n["progress"] = total, (round(100 * n["fixed"] / total) if total else None)
        cves.append(n)
    open_n, accepted, fixed = (sum(e[k] for e in cves) for k in ("open", "accepted", "fixed"))
    total = open_n + accepted + fixed
    return {"totals": {"cves": len(cves), "findings": total, "open": open_n, "accepted": accepted, "fixed": fixed,
                       "false_positive": sum(e["false_positive"] for e in cves),
                       "offline": sum(e["offline"] for e in cves), "retired": sum(e["retired"] for e in cves),
                       "kev_open": sum(1 for e in cves if e["kev"] and e["open"]),
                       "affected_open": sum(e["affected_open"] for e in cves),
                       "progress": round(100 * fixed / total) if total else None}, "cves": cves}


def _cve_report_rows(report: dict, companies: list[Company]) -> list[dict]:
    rows = []
    for e in report["cves"]:
        for h in e["hosts"]:
            rows.append({
                "company_id": h["company_id"], "company_name": h["company"], "cve": e["cve_id"], "title": e["title"],
                "cvss": e["cvss"] if e["cvss"] is not None else "",
                "epss": e["epss"] if e["epss"] is not None else "",
                "kev": "true" if e["kev"] else "false", "kev_added": e["kev_added"] or "",
                "host": h["host"], "technology": h["technology"], "version": h["version"],
                "state": h["state"], "status": h["status"],
                "status_before": h.get("status_before") or "",
                "host_status": _host_status_cell(h.get("host_status")),
                "offline_since": (h.get("offline_since") or "")[:10],
                "waf": h.get("waf") or "",
                "published": e.get("published") or "",
                "summary": " ".join((e.get("summary") or "").split())[:500],
                "check_result": (h.get("check") or {}).get("status", ""),
                "check_detail": " ".join(((h.get("check") or {}).get("detail") or "").split())[:300],
                "checked_at": (h.get("check") or {}).get("at", ""),
            })
    return rows


def _host_status_cell(state: dict | None) -> str:
    """"up", or "down (no_dns)", or "" when the host was never probed."""
    if not state:
        return ""
    if state["status"] == "up":
        return "up"
    return f"down ({state['reason']})" if state.get("reason") else "down"


@app.get("/api/companies/{company_id}/cve-report")
async def company_cve_report(company_id: int, host: str | None = None):
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    report = await _cve_report([company])
    if host:
        report = _cve_report_for_host(report, host)
    return {"company_id": company.id, "company_name": company.name, **report}


# ── Reports: one dataset per asset type, for every company or one ─────────────
APP_CSV_COLUMNS = ["company_id", "company_name", "value", "store", "os", "version", "developer",
                   "url", "suspicious", "official_developer"]
REPORT_KINDS = {
    # kind -> (summary key in the asset payload, asset type in the asset rows)
    "technologies": ("technologies", "technology"), "ports": ("open_ports", "port"),
    "endpoints": ("endpoints", "endpoint"), "admin_panels": ("admin_panels", "admin_panel"),
    "exposed_files": ("exposed_files", "exposed_file"),
}
REPORT_ORDER = ["hosts", "ips", "technologies", "ports", "endpoints", "admin_panels", "exposed_files", "apps", "cves",
                "findings"]


async def _report_companies(company_id: int | None) -> list[Company]:
    if company_id is None:
        return await Company.all().order_by("name")
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    return [company]


@app.get("/api/reports/catalog")
async def reports_catalog(company_id: int | None = Query(default=None),
                          user=Depends(require_role("viewer", "operator", "admin"))):
    """How many rows each report has in this scope (one company, or all of them)."""
    companies = await _report_companies(company_id)
    counts = {k: 0 for k in REPORT_ORDER}
    for company in companies:
        summary = (await _build_company_assets(company))["summary"]
        hosts_summary = (await _build_company_hosts(company))["summary"]
        counts["hosts"] += hosts_summary["hosts"] - hosts_summary["ips"]
        counts["ips"] += hosts_summary["ips"]
        for kind, (key, _t) in REPORT_KINDS.items():
            counts[kind] += summary.get(key, 0)
        counts["apps"] += summary.get("apps", 0)
    counts["cves"] = (await _cve_report(companies))["totals"]["cves"]
    counts["findings"] = await Finding.filter(domain__company_id__in=[c.id for c in companies]).count() \
        if companies else 0
    return {"company_id": company_id, "counts": counts, "order": REPORT_ORDER}


async def _report_dataset(kind: str, companies: list[Company]) -> tuple[list[str], list[dict]]:
    if kind == "hosts":
        # The export has one row per host AND address; a report is one row per host, its addresses joined
        merged: dict[tuple, dict] = {}
        for r in await _hosts_export_rows(companies):
            if r.get("kind") not in NAME_KINDS:
                continue
            key = (r["company_id"], (r.get("host") or "").lower())
            if key not in merged:
                merged[key] = dict(r)
            else:
                ips = {x for x in (merged[key].get("ip") or "").split(";") if x} | ({r["ip"]} if r.get("ip") else set())
                merged[key]["ip"] = ";".join(sorted(ips))
        return HOSTS_CSV_COLUMNS, list(merged.values())
    if kind == "ips":
        rows = []
        for company in companies:
            for h in (await _build_company_hosts(company))["hosts"]:
                if h["kind"] != "ip":
                    continue
                rows.append({
                    "company_id": company.id, "company_name": company.name, "ip": h["value"],
                    "open_ports": ";".join(f"{p['port']}/{p.get('service') or ''}".rstrip("/") for p in h["open_ports"]),
                    "risk": h["risk"], "first_seen": h["first_seen"] or "", "last_seen": h["last_seen"] or "",
                    "last_scan": h.get("scanned_at") or "",
                })
        return ["company_id", "company_name", "ip", "open_ports", "risk", "first_seen", "last_seen", "last_scan"], rows
    if kind == "cves":
        return CVE_CSV_COLUMNS, _cve_report_rows(await _cve_report(companies), companies)
    if kind == "findings":
        return FINDINGS_CSV_COLUMNS, await _findings_export_rows(companies)
    rows: list[dict] = []
    for company in companies:
        payload = await _build_company_assets(company)
        if kind == "apps":
            for a in payload["assets"].get("apps", []):
                rows.append({"company_id": company.id, "company_name": company.name,
                             **{k: a.get(k, "") if a.get(k) is not None else "" for k in APP_CSV_COLUMNS[2:]}})
        else:
            atype = REPORT_KINDS[kind][1]
            rows.extend({"company_id": company.id, "company_name": company.name, **r}
                        for r in _assets_csv_rows(payload) if r["type"] == atype)
    return (APP_CSV_COLUMNS if kind == "apps" else ALL_ASSETS_CSV_COLUMNS), rows


@app.get("/api/reports/{kind}")
async def report_dataset(kind: str, req: Request, company_id: int | None = Query(default=None),
                         format: str = Query(default="json"), limit: int = Query(default=100, ge=1, le=1000),
                         user=Depends(require_role("viewer", "operator", "admin")),
                         filters: list[str] = Query(default=[], alias="filter")):
    """One report: `format=json` is a preview (first `limit` rows and the total), `format=csv`
    the whole dataset as a download."""
    if kind not in REPORT_ORDER:
        raise HTTPException(status_code=404, detail="Unknown report")
    if format not in ("json", "csv"):
        raise HTTPException(status_code=400, detail="format must be 'csv' or 'json'")
    companies = await _report_companies(company_id)
    filters = filters if isinstance(filters, list) else []          # a direct call leaves the Query default
    columns, rows = await _report_dataset(kind, companies)
    rows = _apply_filters(rows, _parse_filters(filters, columns))       # `filter=column:op:value`, as in the other exports
    if format == "json":
        return {"kind": kind, "company_id": company_id, "columns": columns, "total": len(rows), "rows": rows[:limit]}
    await audit_log.record(
        "export.download", user, target=f"company:{company_id}" if company_id else "all_companies",
        detail={"dataset": f"report_{kind}", "format": "csv", "via": "reports",
                "filters": [f[:100] for f in filters[:MAX_FILTERS]] or None}, ip=_client_ip(req))
    buf = io.StringIO()
    writer = _SafeDictWriter(buf, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    scope = re.sub(r"[^A-Za-z0-9._-]+", "_", companies[0].name).strip("_") if company_id else "all"
    return _csv_response(buf.getvalue(), f"{scope}_{kind}.csv")


# ── Company asset inventory ────────────────────────────────────────────────────
async def _surface_thresholds(domains: list[Domain]) -> tuple[dict[int, datetime], dict[int, str]]:
    """Shared current-surface rule: hide an asset only when there is enough
    history to judge (≥2 completed scans) AND its last sighting predates the
    2nd-last completed one. Returns (threshold_by_domain, last_scan_id_by_domain).
    Used by both the dashboard builder and the portfolio assets_count so the
    numbers always agree."""
    surface_since: dict[int, datetime] = {}
    last_scan_by_domain: dict[int, str] = {}
    for d in domains:
        recent = await Scan.filter(domain_id=d.id, status="completed",
                                   kind__in=["full", "discover"]) \
            .order_by("-completed_at", "-started_at").limit(2)
        if len(recent) >= 2:
            surface_since[d.id] = recent[-1].completed_at or recent[-1].started_at
        if recent:
            last_scan_by_domain[d.id] = recent[0].id
    return surface_since, last_scan_by_domain


async def _build_company_assets(company: Company) -> dict:
    domains = await Domain.filter(company_id=company.id).order_by("domain")
    dom_names = {d.id: d.domain for d in domains}
    surface_since, last_scan_by_domain = await _surface_thresholds(domains)

    assets = await Asset.filter(domain_id__in=list(dom_names)).order_by("type", "value") if dom_names else []

    grouped: dict[str, list[dict]] = {
        "subdomains": [], "ips": [], "endpoints": [],
        "technologies": [], "admin_panels": [], "exposed_files": [],
        "ports": [], "apps": [], "neighbors": [],
    }
    port_count = 0
    new_last_cycle = 0

    for asset in await asset_hosts.current_assets(assets, domains, surface_since):
        meta = asset.metadata or {}
        is_new = asset.first_seen_scan_id == last_scan_by_domain.get(asset.domain_id)
        if is_new:
            new_last_cycle += 1
        base = {
            "id": asset.id,
            "value": asset.value,
            "domain": dom_names.get(asset.domain_id, ""),
            "host": asset.host or None,
            "first_seen": asset.first_seen_at.isoformat() if asset.first_seen_at else None,
            "last_seen": asset.last_seen_at.isoformat() if asset.last_seen_at else None,
            "is_new": is_new,
        }
        if asset.type == "subdomain":
            grouped["subdomains"].append(base | {
                "ips": meta.get("ips") or [],
                "http_status": meta.get("http_status"),
            })
        elif asset.type == "ip":
            # IpAsset has no per-asset domain key — it aggregates hostnames
            grouped["ips"].append({
                "value": asset.value,
                "domains": meta.get("domains") or [],
                "open_ports": meta.get("open_ports") or [],
                "first_seen": base["first_seen"],
                "last_seen": base["last_seen"],
                "is_new": is_new,
            })
        elif asset.type == "endpoint":
            grouped["endpoints"].append(base | {"source": meta.get("source") or ""})
        elif asset.type == "technology":
            grouped["technologies"].append(base | {"category": meta.get("category") or "other",
                                                    "version": meta.get("version")})
        elif asset.type == "admin_panel":
            grouped["admin_panels"].append(base | {"http_status": meta.get("http_status")})
        elif asset.type == "exposed_file":
            grouped["exposed_files"].append(base | {"risk": meta.get("risk") or "low"})
        elif asset.type == "port":
            ip, _, port = asset.value.partition(":")
            grouped["ports"].append(base | {
                "ip": ip,
                "port": int(port) if port.isdigit() else None,
                "service": meta.get("service"),
            })
            port_count += 1
        elif asset.type == "app":
            grouped["apps"].append(base | {
                # Strip the "store:" identity prefix — the name alone is the display value
                "value": meta.get("name") or asset.value.split(":", 1)[-1],
                "store": meta.get("store"),
                "os": meta.get("os"),
                "version": meta.get("version"),
                "developer": meta.get("developer"),
                "url": meta.get("url"),
                "updated": meta.get("updated"),
                "llm_verdict": meta.get("llm_verdict"),
                "official_developer": bool(meta.get("official_developer")),
                "suspicious": bool(meta.get("suspicious")),
            })
        elif asset.type == "neighbor":
            grouped["neighbors"].append(base | {
                "ip": meta.get("ip"),
                "neighbor_of": meta.get("neighbor_of"),
                "relation": meta.get("relation") or "cohosted",
            })

    return {
        "company_id": company.id,
        "company_name": company.name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "domains": len(domains),
            "subdomains": len(grouped["subdomains"]),
            "ips": len(grouped["ips"]),
            "endpoints": len(grouped["endpoints"]),
            "technologies": len(grouped["technologies"]),
            "admin_panels": len(grouped["admin_panels"]),
            "exposed_files": len(grouped["exposed_files"]),
            "open_ports": port_count,
            "apps": len(grouped["apps"]),
            "neighbors": len(grouped["neighbors"]),
            "new_last_cycle": new_last_cycle,
        },
        "assets": grouped,
    }


@app.get("/api/companies/{company_id}/assets")
async def company_assets(company_id: int):
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    return await _build_company_assets(company)


# ── Asset review workflow (suspicious discoveries) ────────────────────────────
class AssetReviewRequest(BaseModel):
    action: str  # "approve" | "reject"


class AssetBulkReviewRequest(BaseModel):
    type: str
    action: str  # "approve" | "reject"
    only_suspicious: bool = True


async def _record_app_rejections(assets: list[Asset]) -> None:
    """Remember rejected apps per domain so future scans never re-add them."""
    by_domain: dict[int, list[dict]] = {}
    for a in assets:
        meta = a.metadata or {}
        if a.type != "app" or not meta.get("store"):
            continue
        name = meta.get("name") or a.value.split(":", 1)[-1]
        by_domain.setdefault(a.domain_id, []).append({"store": meta["store"], "name": name})
    for domain_id, entries in by_domain.items():
        dom = await Domain.get_or_none(id=domain_id)
        if dom is None:
            continue
        current = dom.app_rejections or []
        seen = {(r.get("store"), r.get("name")) for r in current if isinstance(r, dict)}
        for e in entries:
            if (e["store"], e["name"]) not in seen:
                current.append(e)
                seen.add((e["store"], e["name"]))
        dom.app_rejections = current
        await dom.save()


class ManualAppRequest(BaseModel):
    store: str
    name: str
    developer: str | None = None
    url: str | None = None

    @field_validator("store")
    @classmethod
    def validate_store(cls, v: str) -> str:
        if v not in ("app_store", "google_play"):
            raise ValueError("store must be 'app_store' or 'google_play'")
        return v

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        v = v.strip()
        if not v or len(v) > 200:
            raise ValueError("name must be 1-200 characters")
        return v

    @field_validator("developer")
    @classmethod
    def validate_developer(cls, v: str | None) -> str | None:
        return (v or "").strip()[:200] or None

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str | None) -> str | None:
        v = (v or "").strip()
        if v and not v.lower().startswith(("http://", "https://")):
            raise ValueError("url must start with http:// or https://")
        return v or None


@app.post("/api/domains/{domain_id}/apps", dependencies=[Depends(require_role("operator", "admin"))])
async def add_manual_app(domain_id: int, request: ManualAppRequest):
    """Add an app to a domain's inventory by hand. Overrides the rejection
    memory (an app deleted earlier can be added back) and is exempt from the
    'current surface' aging, since store searches may never return it."""
    dom = await Domain.get_or_none(id=domain_id)
    if dom is None:
        raise HTTPException(status_code=404, detail="Domain not found")
    store, name = request.store, request.name
    dom.app_rejections = [
        r for r in (dom.app_rejections or [])
        if not (isinstance(r, dict) and r.get("store") == store
                and str(r.get("name") or "").strip().lower() == name.lower())
    ]
    await dom.save()
    value = f"{store}:{name}"[:1024]
    meta = {
        "name": name, "store": store, "os": "ios" if store == "app_store" else "android",
        "version": None, "developer": request.developer, "url": request.url, "updated": None,
        "llm_verdict": "official", "official_developer": False, "suspicious": False, "manual": True,
    }
    asset = await Asset.get_or_none(domain_id=dom.id, type="app", value=value)
    if asset is not None:
        old = asset.metadata or {}
        asset.metadata = {**meta, **{k: old[k] for k in ("version", "updated") if old.get(k)},
                          "developer": request.developer or old.get("developer"),
                          "url": request.url or old.get("url")}
        await asset.save()
    else:
        asset = await Asset.create(
            domain_id=dom.id, type="app", value=value, metadata=meta,
            first_seen_scan_id="manual", last_seen_scan_id="manual",
        )
    return {"id": asset.id, "domain_id": dom.id, "value": value, "metadata": asset.metadata}


@app.delete("/api/assets/{asset_id}", dependencies=[Depends(require_role("operator", "admin"))])
async def delete_asset(asset_id: int):
    asset = await Asset.get_or_none(id=asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    if asset.type == "app":
        await _record_app_rejections([asset])
    await asset.delete()
    return {"message": "Deleted"}


@app.post("/api/assets/{asset_id}/review", dependencies=[Depends(require_role("operator", "admin"))])
async def review_asset(asset_id: int, request: AssetReviewRequest):
    """Approve a suspicious asset (mark official, keep monitoring) or reject it
    (delete the row)."""
    action = (request.action or "").strip().lower()
    if action not in ("approve", "reject"):
        raise HTTPException(status_code=400, detail="Invalid action — expected 'approve' or 'reject'")
    asset = await Asset.get_or_none(id=asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    if action == "reject":
        await _record_app_rejections([asset])
        await asset.delete()
        return {"message": "Deleted"}
    meta = dict(asset.metadata or {})
    meta["suspicious"] = False
    meta["llm_verdict"] = "official"
    asset.metadata = meta
    await asset.save()
    return {"id": asset.id, "metadata": asset.metadata}


@app.post("/api/companies/{company_id}/assets/review-bulk", dependencies=[Depends(require_role("operator", "admin"))])
async def review_assets_bulk(company_id: int, request: AssetBulkReviewRequest):
    """Bulk review of a company's assets of one type (e.g. reject every app the
    LLM flagged as suspicious)."""
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    action = (request.action or "").strip().lower()
    if action not in ("approve", "reject"):
        raise HTTPException(status_code=400, detail="Invalid action — expected 'approve' or 'reject'")
    candidates = await Asset.filter(domain__company_id=company_id, type=request.type)
    if request.only_suspicious:
        candidates = [a for a in candidates if (a.metadata or {}).get("suspicious")]
    if action == "reject":
        ids = [a.id for a in candidates]
        await _record_app_rejections(candidates)
        if ids:
            await Asset.filter(id__in=ids).delete()
        logger.info(f"Bulk review: rejected {len(ids)} '{request.type}' assets of company {company_id}")
        return {"deleted": len(ids)}
    updated = 0
    for asset in candidates:
        meta = dict(asset.metadata or {})
        meta["suspicious"] = False
        meta["llm_verdict"] = "official"
        asset.metadata = meta
        await asset.save()
        updated += 1
    logger.info(f"Bulk review: approved {updated} '{request.type}' assets of company {company_id}")
    return {"updated": updated}


# ── Host-centric inventory view ──────────────────────────────────────────────
# ACTIVO = host (apex domain | subdomain | ip); technologies, ports, endpoints,
# admin panels, exposed files and neighbors are ATTRIBUTES of the host. Built
# from the existing Asset rows — no DB model changes. Apex-level modules
# (tech fingerprint, JS endpoint mining, admin discovery, exposed files) probe
# the apex, so their assets attach to the apex host unless the value/URL points
# at another already-known subdomain.
_SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_SEV_NAMES = {0: "low", 1: "low", 2: "medium", 3: "high", 4: "critical"}


def _sev_rank(value: str | None) -> int:
    return _SEV_ORDER.get((value or "").strip().lower(), 0)


def _url_hostname(raw: str | None) -> str | None:
    """Hostname out of a URL-ish value; tolerates a missing scheme."""
    if not raw:
        return None
    candidate = raw if "://" in raw else f"https://{raw}"
    try:
        host = urlparse(candidate).hostname
    except ValueError:
        return None
    return host.lower() if host else None


async def _collect_company_hosts(company: Company) -> dict:
    """Assemble the host-centric inventory. Returns the serializable payload
    plus an internal index (host key -> owning domain_id + contributing Asset
    rows) reused by the host-detail endpoint."""
    domains = await Domain.filter(company_id=company.id).order_by("domain")
    dom_names = {d.id: d.domain for d in domains}
    surface_since, last_scan_by_domain = await _surface_thresholds(domains)

    assets = await Asset.filter(domain_id__in=list(dom_names)).order_by("type", "value") if dom_names else []
    current = await asset_hosts.current_assets(assets, domains, surface_since)
    holder_ids = {d.id for d in domains if d.origin == HOLDER_ORIGIN}   # an IP of the holder has no domain to name

    apex_of_domain = {d.id: d.domain.lower() for d in domains}
    hosts: dict[str, dict] = {}
    host_domain: dict[str, int] = {}
    host_assets: dict[str, list[Asset]] = {}
    risk_rank: dict[str, int] = {}

    def bump_risk(key: str, severity: str | None) -> None:
        rank = _sev_rank(severity)
        if rank > risk_rank.get(key, 0):
            risk_rank[key] = rank

    def ensure_host(kind: str, value: str, domain_id: int | None) -> tuple[str, dict]:
        key = value.lower()
        host = hosts.get(key)
        if host is None:
            host = hosts[key] = {
                "kind": kind,
                "value": value,
                "domain": dom_names.get(domain_id, "") if domain_id and domain_id not in holder_ids else "",
                "ips": [],
                "http_status": None,
                "first_seen": None,
                "last_seen": None,
                "is_new": False,
                "technologies": [],
                "open_ports": [],
                "endpoints": [],
                "admin_panels": [],
                "exposed_files": [],
                "apps": [],
                "neighbors": [],
                "risk": "low",
                "grade": None,
                "graded_at": None,
                "scanned_at": None,
            }
            if domain_id is not None:
                host_domain[key] = domain_id
        return key, host

    def seen(host: dict, asset: Asset) -> None:
        first = asset.first_seen_at.isoformat() if asset.first_seen_at else None
        last = asset.last_seen_at.isoformat() if asset.last_seen_at else None
        if first and (host["first_seen"] is None or first < host["first_seen"]):
            host["first_seen"] = first
        if last and (host["last_seen"] is None or last > host["last_seen"]):
            host["last_seen"] = last

    known_subs: dict[int, set[str]] = {}
    sub_assets: list[Asset] = []
    ip_assets: list[Asset] = []
    attr_assets: list[Asset] = []
    app_count = 0
    neighbor_assets: list[Asset] = []
    for a in current:
        if a.type == "subdomain":
            sub_assets.append(a)
            known_subs.setdefault(a.domain_id, set()).add(a.value.lower())
        elif a.type == "ip":
            ip_assets.append(a)
        elif a.type in ("technology", "endpoint", "admin_panel", "exposed_file", "port"):
            attr_assets.append(a)
        elif a.type == "app":
            app_count += 1
        elif a.type == "neighbor":
            neighbor_assets.append(a)

    # 1) apex domain hosts first (exist even without assets) — the subdomain
    # enum often reports the apex itself as a subdomain entry; creating apexes
    # first makes those rows merge into the "domain" host instead of
    # duplicating it as a "subdomain".
    for d in _real(domains):
        ensure_host("domain", d.domain, d.id)

    # 2) subdomain hosts
    for a in sub_assets:
        meta = a.metadata or {}
        key, host = ensure_host("subdomain", a.value, a.domain_id)
        host_assets.setdefault(key, []).append(a)
        host["ips"] = sorted(set(host["ips"]) | set(meta.get("ips") or []))
        if meta.get("http_status") is not None:
            host["http_status"] = meta.get("http_status")
        seen(host, a)
        if a.first_seen_scan_id == last_scan_by_domain.get(a.domain_id):
            host["is_new"] = True
        if meta.get("sensitive"):
            bump_risk(key, "medium")

    # 3) ip hosts — the same ip may appear under several company domains: merge
    for a in ip_assets:
        meta = a.metadata or {}
        key, host = ensure_host("ip", a.value, a.domain_id)
        host_assets.setdefault(key, []).append(a)
        seen(host, a)
        if a.first_seen_scan_id == last_scan_by_domain.get(a.domain_id):
            host["is_new"] = True
        existing_ports = {(p.get("port"), p.get("service")) for p in host["open_ports"]}
        for p in meta.get("open_ports") or []:
            if isinstance(p, dict) and p.get("port") and (p.get("port"), p.get("service")) not in existing_ports:
                host["open_ports"].append({"port": p["port"], "service": p.get("service")})

    # ip -> hostnames + ports, to wire resolution and roll ports up to name hosts
    ip_ports: dict[str, list[dict]] = {}
    ip_names: dict[str, set[str]] = {}
    for a in ip_assets:
        meta = a.metadata or {}
        ip_ports[a.value] = [
            {"port": p["port"], "service": p.get("service")}
            for p in meta.get("open_ports") or []
            if isinstance(p, dict) and p.get("port")
        ]
        ip_names.setdefault(a.value, set()).update(meta.get("domains") or [])
    # port-type rows ("ip:port") as a fallback source of port knowledge
    for a in attr_assets:
        if a.type != "port":
            continue
        ip, _, port = a.value.partition(":")
        if ip and port.isdigit():
            entry = {"port": int(port), "service": (a.metadata or {}).get("service")}
            if entry not in ip_ports.setdefault(ip, []):
                ip_ports[ip].append(entry)

    def target_host_key(domain_id: int, url_host: str | None) -> str:
        """Attribute an apex-level asset: known subdomain if the URL hostname
        matches one, otherwise the apex of its domain."""
        apex = apex_of_domain.get(domain_id, "")
        if url_host and url_host in known_subs.get(domain_id, set()):
            return url_host
        return apex

    # 4) attribute assets
    for a in attr_assets:
        meta = a.metadata or {}
        if a.type == "port":
            continue  # already folded into ip_ports
        if a.type == "technology":
            key = a.host or apex_of_domain.get(a.domain_id, "")
            if key in hosts:
                hosts[key]["technologies"].append({"name": a.value, "category": meta.get("category") or "other",
                                                   "version": meta.get("version")})
                host_assets.setdefault(key, []).append(a)
        elif a.type == "endpoint":
            key = a.host or apex_of_domain.get(a.domain_id, "")
            if key in hosts:
                hosts[key]["endpoints"].append({"path": a.value, "source": meta.get("source") or ""})
                host_assets.setdefault(key, []).append(a)
        elif a.type == "admin_panel":
            key = a.host if asset_hosts.on_subdomain(a, apex_of_domain.get(a.domain_id, "")) \
                else target_host_key(a.domain_id, _url_hostname(a.value))
            if key in hosts:
                hosts[key]["admin_panels"].append({
                    "url": a.value,
                    "http_status": meta.get("http_status"),
                    "severity": meta.get("severity"),
                })
                host_assets.setdefault(key, []).append(a)
                bump_risk(key, meta.get("severity"))
        elif a.type == "exposed_file":
            key = a.host if asset_hosts.on_subdomain(a, apex_of_domain.get(a.domain_id, "")) \
                else target_host_key(a.domain_id, _url_hostname(meta.get("url")))
            if key in hosts:
                hosts[key]["exposed_files"].append({
                    "path": a.value,
                    "risk": meta.get("risk") or "low",
                    "url": meta.get("url"),
                    "description": meta.get("description"),
                })
                host_assets.setdefault(key, []).append(a)
                bump_risk(key, meta.get("risk"))

    # 5) neighbors hang from the ip they share
    unattributed_neighbors = 0
    for a in neighbor_assets:
        meta = a.metadata or {}
        ip = meta.get("ip")
        key = (ip or "").lower()
        if ip and key in hosts:
            hosts[key]["neighbors"].append({"domain": a.value, "neighbor_of": meta.get("neighbor_of")})
            host_assets.setdefault(key, []).append(a)
        else:
            unattributed_neighbors += 1

    # 6) wire ips and roll open ports up from resolved ips to name hosts
    apex_keys = set(apex_of_domain.values())
    sub_key_set = {s.lower() for subs in known_subs.values() for s in subs}
    for ip, names in ip_names.items():
        for name in names:
            nkey = name.lower()
            if nkey in hosts and hosts[nkey]["kind"] in ("domain", "subdomain"):
                if ip not in hosts[nkey]["ips"]:
                    hosts[nkey]["ips"].append(ip)
    for key, host in hosts.items():
        if host["kind"] == "ip":
            continue
        merged = {(p.get("port"), p.get("service")): p for p in host["open_ports"]}
        for ip in host["ips"]:
            for p in ip_ports.get(ip, []):
                merged.setdefault((p.get("port"), p.get("service")), p)
        host["open_ports"] = sorted(merged.values(), key=lambda p: p["port"])
        host["ips"].sort()
    # Flag risky services once, from port_scan's own list, so the UI colors ports
    # by what they are instead of painting every open port the same.
    for host in hosts.values():
        host["open_ports"] = [{**p, "risky": p.get("port") in port_scan.FLAGGED_PORTS,
                                  "severity": port_scan.port_severity(p.get("port"))} for p in host["open_ports"]]

    # 7) risk per host + final ordering (riskiest first, then alphabetical)
    for key, host in hosts.items():
        host["risk"] = _SEV_NAMES[risk_rank.get(key, 0)]
    # Letter grade: only a host that was scored on its own has one (a completed host scan
    # aimed at it, or the domain's full scan for the apex), and it is the grade of its
    # CURRENT findings (consolidated: the same number the company report shows for it).
    # Hosts that only went through the chained evaluation stay ungraded (None), which reads
    # as "not evaluated", not as a bad grade. An IP scan runs two modules: no letter.
    if dom_names:
        tree, _last = await _consolidated_tree(company)
        for d in tree["domains"]:
            for h in d["hosts"]:
                host = hosts.get(h["host"])
                if host is not None and host["kind"] != "ip" and h["evaluated_at"] and h["summary"]["grade"]:
                    host["grade"], host["graded_at"] = h["summary"]["grade"], h["evaluated_at"]
    # When each host was last really scanned: same rule as the coverage figure
    # (a completed host scan aimed at it, the full scan for the apex).
    if dom_names:
        host_done, apex_done = await _scan_done_maps(list(dom_names))
        for key, host in hosts.items():
            done = host_done.get(key)
            if host["kind"] == "domain":
                dom_id = host_domain.get(key)
                if dom_id is not None and apex_done.get(dom_id) and (done is None or apex_done[dom_id] > done):
                    done = apex_done[dom_id]
            host["scanned_at"] = done.isoformat() if done else None
    # Up / down and the HTTP status come from the same probe: the enumeration never asks HTTP,
    # so without it the status column was empty for every host
    remembered = await _coverage_json(COVERAGE_ALIVE_KEY)
    for key, host in hosts.items():
        host["alive"] = _alive_from_record(remembered.get(key)) if host["kind"] != "ip" else None
        if host["http_status"] is None and host["alive"] and host["alive"]["status"] == "up":
            host["http_status"] = host["alive"]["http_status"]
    ordered = sorted(hosts.values(), key=lambda h: (-risk_rank.get(h["value"].lower(), 0), h["value"]))

    # No longer detected: subdomains the last scans of their domain did not see again (usually
    # taken out of DNS). Not deleted and not offline: listed apart, out of every count and of
    # "to scan", with their findings still in remediation. Seen again, they are back above.
    current_ids = {a.id for a in current}
    gone: dict[str, dict] = {}
    for a in assets:
        key = a.value.lower()
        if a.type != "subdomain" or a.id in current_ids or key in hosts:
            continue
        g = gone.setdefault(key, {"value": a.value, "domain": dom_names.get(a.domain_id, ""),
                                  "ips": [], "first_seen": None, "last_seen": None, "open_findings": 0})
        seen(g, a)
        g["ips"] = sorted(set(g["ips"]) | set((a.metadata or {}).get("ips") or []))
    if gone:
        for h in await Finding.filter(domain_id__in=list(dom_names), status="open",
                                      host__in=list(gone)).values_list("host", flat=True):
            if (h or "").lower() in gone:
                gone[h.lower()]["open_findings"] += 1
    gone_list = sorted(gone.values(), key=lambda g: (-g["open_findings"], g["last_seen"] or "", g["value"]))

    open_port_count = len({(ip, p["port"]) for ip, ports in ip_ports.items() for p in ports})
    summary = {
        "hosts": len(hosts),
        "ips": len([h for h in hosts.values() if h["kind"] == "ip"]),
        "open_ports": open_port_count,
        "endpoints": sum(len(h["endpoints"]) for h in hosts.values()),
        "technologies": sum(len(h["technologies"]) for h in hosts.values()),
        "admin_panels": sum(len(h["admin_panels"]) for h in hosts.values()),
        "exposed_files": sum(len(h["exposed_files"]) for h in hosts.values()),
        "apps": app_count,
        "neighbors": len(neighbor_assets) - unattributed_neighbors,
        "new_last_cycle": sum(1 for h in hosts.values() if h["is_new"]),
        "gone": len(gone_list),
    }
    return {
        "payload": {
            "company_id": company.id,
            "company_name": company.name,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "hosts": ordered,
            "gone": gone_list,
            "summary": summary,
        },
        "host_domain": host_domain,
        "host_assets": host_assets,
        "domains": domains,
    }


async def _build_company_hosts(company: Company) -> dict:
    return (await _collect_company_hosts(company))["payload"]


@app.get("/api/companies/{company_id}/hosts")
async def company_hosts(company_id: int):
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    return await _build_company_hosts(company)


@app.get("/api/companies/{company_id}/hosts/{host_value}")
async def company_host_detail(company_id: int, host_value: str):
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    collected = await _collect_company_hosts(company)
    key = host_value.lower()
    host = next((h for h in collected["payload"]["hosts"] if h["value"].lower() == key), None)
    if host is None:
        raise HTTPException(status_code=404, detail="Host not found in this company's inventory")

    domain_id = collected["host_domain"].get(key)
    related = collected["host_assets"].get(key, [])
    asset_ids = [a.id for a in related]

    # Change history from AssetHistory, expanded field-by-field (newest first).
    history: list[dict] = []
    if asset_ids:
        rows = await AssetHistory.filter(asset_id__in=asset_ids).order_by("-changed_at", "-id").limit(200)
        type_by_id = {a.id: a for a in related}
        for row in rows:
            asset = type_by_id.get(row.asset_id)
            old_meta, new_meta = row.old_metadata or {}, row.new_metadata or {}
            for field in sorted((set(old_meta) | set(new_meta)) - {"ports_scanned"}):
                if old_meta.get(field) == new_meta.get(field):
                    continue
                history.append({
                    "changed_at": row.changed_at.isoformat() if row.changed_at else None,
                    "scan_id": row.scan_id,
                    "asset_type": asset.type if asset else "",
                    "asset_value": asset.value if asset else "",
                    "field": field,
                    "old": old_meta.get(field),
                    "new": new_meta.get(field),
                })

    # Recent scans of the parent domain (host scans are excluded here — the
    # asset detail lists them separately).
    recent_scans: list[dict] = []
    related_findings: list[dict] = []
    if domain_id is not None:
        scans = await Scan.filter(domain_id=domain_id, status="completed",
                                  kind__in=["full", "discover"]) \
            .order_by("-completed_at", "-started_at").limit(5)
        recent_scans = [{
            "id": s.id,
            "completed_at": s.completed_at.isoformat() if s.completed_at else None,
            "grade": (s.scorecard or {}).get("grade"),
        } for s in scans]

    # The host's current findings (consolidated: the ones it owns count, accepted and offline
    # ones are marked) and, after them, the domain-level ones that name it (related, uncounted)
    own, related = await _host_current_findings(company, key)
    related_findings.extend((own + related)[:50])

    return {
        "company_id": company.id,
        "company_name": company.name,
        "host": host,
        "alive": (await _alive_states([host["value"]]))[host["value"].strip().lower()],
        "waf": await _waf_state(host["value"]),
        "history": history,
        "recent_scans": recent_scans,
        "related_findings": related_findings,
    }


async def _host_report_data(company: Company, host_value: str) -> dict:
    """Everything the per-asset report says about one host."""
    detail = await company_host_detail(company.id, host_value)       # 404s when unknown
    host = detail["host"]
    key = host["value"].lower()
    domains = await Domain.filter(company_id=company.id)
    apexes = {d.domain.lower() for d in domains}

    own, related = await _host_current_findings(company, key)
    findings = own + related
    summary = (consolidated.host_view((await _consolidated_tree(company))[0], key) or {}).get("summary")

    inventory = await _technology_inventory()
    results: dict[int, VulnCheckResult] = {
        r.alert_id: r for r in await VulnCheckResult.filter(host__iexact=key)}
    cves: list[dict] = []
    for alert in await VulnAlert.filter(dismissed=False):
        exposed, _safe = vuln_alerts.exposure(alert, inventory)
        mine = next((h for h in exposed if h["host"].lower() == key and h.get("company_id") == company.id), None)
        if mine is None:
            continue
        res = results.get(alert.id)
        cves.append({
            "cve_id": alert.cve_id, "title": alert.title, "cvss": alert.cvss, "epss": alert.epss,
            "kev": alert.kev, "status": mine["status"], "tech": mine["tech"], "version": mine.get("version"),
            "check": ({"status": res.status, "detail": res.detail,
                       "stale": res.template_hash != alert.check_hash} if res else None),
        })
    cves.sort(key=lambda c: (not c["kev"], -(c["cvss"] or 0), c["cve_id"]))

    return {
        "company_name": company.name,
        "host": host,
        "waf": detail["waf"],
        "alive": detail["alive"],
        "findings": findings,
        "summary": _summary_out(summary) if summary else None,
        "cves": cves,
        "attack": await attack_chains.analyze_domains([d.id for d in domains], key),
        "history": detail["history"][:25],
        "recent_scans": detail["recent_scans"],
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/companies/{company_id}/hosts/{host_value}/alive")
async def company_host_alive(company_id: int, host_value: str):
    """Is the host up, from its latest `alive` probe. Light (one host), so the host lists can ask for it
    when a row is opened instead of computing it for every host."""
    if await Company.get_or_none(id=company_id) is None:
        raise HTTPException(status_code=404, detail="Company not found")
    key = (host_value or "").strip().lower()
    if not key or len(key) > 255:
        raise HTTPException(status_code=404, detail="Host not found")
    return (await _alive_states([key]))[key]


@app.get("/api/companies/{company_id}/hosts/{host_value}/report.pdf")
async def company_host_report_pdf(company_id: int, host_value: str):
    """PDF report of ONE asset: what it exposes, its open findings, CVEs that
    affect it, WAF, ATT&CK chains through it and its recent changes. The company
    report (…/report.pdf) stays the portfolio view; this is the detail view."""
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    data = await _host_report_data(company, host_value)
    try:
        pdf_bytes = pdf_report.generate_host_pdf(data)
    except Exception as e:
        logger.error(f"Host PDF generation error for {company_id}/{host_value}: {e}")
        raise HTTPException(status_code=500, detail="PDF generation failed")
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", data["host"]["value"]).strip("_") or "asset"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="sauron_asset_{safe}.pdf"'},
    )


# ── Vulnerability alerts ─────────────────────────────────────────────────────
VULN_ALERT_MODULE = "vuln_alert"
_alert_sync_lock = asyncio.Lock()
_alert_score_sig: dict[int, tuple] = {}     # what each domain's stored grade last saw of its CVE findings


async def _alert_score_module(domain_id: int | None) -> dict | None:
    """What a domain's open CVE findings add to its score, as one more module. Only the hosts
    confirmed affected count (by version or by a person); "to verify" says nothing yet, the
    same rule the attack chains follow. None when nothing counts."""
    if domain_id is None:
        return None
    lines, risks = [], []
    for rec in await Finding.filter(domain_id=domain_id, module=VULN_ALERT_MODULE, status="open").order_by("id"):
        if (rec.evidence or {}).get("state") != "affected" or rec.risk not in ("critical", "high", "medium"):
            continue
        lines.append({"finding": f"[{rec.risk.upper()}] {rec.text} ({rec.host})", "category": "vulnerability"})
        risks.append(rec.risk)
    return {"risk": _max_risk(*risks), "findings": lines} if lines else None


async def _rescore_alert_scores(domain_ids: list[int] | None = None, *, force: bool = False) -> int:
    """Bring the stored grade of each domain's latest evaluation in line with its CVE findings.
    Cheap when nothing changed (it compares what the grade last saw); returns how many changed."""
    ids = domain_ids if domain_ids is not None else sorted(
        set(await Finding.filter(module=VULN_ALERT_MODULE).values_list("domain_id", flat=True)))
    changed = 0
    for did in ids:
        mod = await _alert_score_module(did)
        sig = tuple(sorted(f["finding"] for f in mod["findings"])) if mod else ()
        if not force and _alert_score_sig.get(did) == sig:
            continue
        _alert_score_sig[did] = sig
        latest = await Scan.filter(domain_id=did, status="completed", kind__in=["full", "discover"]) \
            .order_by("-completed_at", "-started_at").first()
        if latest is not None and await _rescore_scan(latest):
            changed += 1
    if changed:
        logger.info(f"Alert findings re-scored {changed} domain grade(s)")
    return changed


async def _sync_alert_findings() -> dict:
    """Every host an alert touches becomes a remediation finding (module `vuln_alert`),
    so a CVE is tracked, closed as a false positive or accepted like any other finding
    and shows in the company report. One finding per CVE and host. A host that stops
    being exposed (the alert was dismissed, or the inventory moved on) is auto-resolved;
    what a person accepted or closed stays as decided."""
    async with _alert_sync_lock:
        alerts = await VulnAlert.filter(dismissed=False)
        inventory = await _technology_inventory() if alerts else []
        now = datetime.now(timezone.utc)
        wanted: set[tuple[int, str]] = set()
        stats = {"created": 0, "updated": 0, "resolved": 0}
        for alert in alerts:
            text = vuln_alerts.finding_text(alert.cve_id, alert.title)
            hosts, _ = vuln_alerts.exposure(alert, inventory)
            for h in hosts:
                if h.get("company_id") is None or h.get("domain_id") is None:
                    continue
                fp = _finding_fingerprint(h["host"], VULN_ALERT_MODULE, text)
                wanted.add((h["domain_id"], fp))
                rec = await Finding.get_or_none(domain_id=h["domain_id"], fingerprint=fp)
                override = ((rec.evidence or {}).get("state_override") if rec is not None else None)
                state = "affected" if override == "affected" else h["status"]   # a person's word wins
                risk = vuln_alerts.finding_risk(alert, state)
                evidence = {k: v for k, v in {
                    "cve": alert.cve_id, "state": state, "state_override": override, "technology": h["tech"],
                    "version": h.get("version"), "cvss": alert.cvss, "epss": alert.epss,
                    "exploited": bool(alert.kev), "kev_added": alert.kev_added if alert.kev else None,
                }.items() if v is not None}
                if rec is None:
                    await Finding.create(
                        domain_id=h["domain_id"], fingerprint=fp, module=VULN_ALERT_MODULE, text=text,
                        host=h["host"], risk=risk, category="vulnerability",
                        frameworks=compliance.frameworks_for(VULN_ALERT_MODULE, text), evidence=evidence,
                        status="open", first_seen_scan_id=VULN_ALERT_MODULE, last_seen_scan_id=VULN_ALERT_MODULE,
                        first_seen_at=now, last_seen_at=now)
                    stats["created"] += 1
                    continue
                rec.risk, rec.evidence, rec.host, rec.last_seen_at = risk, evidence, h["host"], now
                if rec.status == "fixed":
                    rec.status, rec.fixed_at = "open", None      # exposed again
                await rec.save()
                stats["updated"] += 1
        seen = {(i["host"].lower(), i["tech"]): i.get("version") for i in inventory}
        live = {a.cve_id for a in alerts}
        for rec in await Finding.filter(module=VULN_ALERT_MODULE, status="open"):
            if (rec.domain_id, rec.fingerprint) not in wanted:
                rec.status, rec.fixed_at = "fixed", now
                # Say why, unless a person already wrote something of their own
                if not rec.notes or rec.notes.startswith("Auto:"):
                    ev = rec.evidence or {}
                    key = ((rec.host or "").lower(), ev.get("technology"))
                    if ev.get("cve") not in live:
                        rec.notes = "Auto: la alerta ya no está activa"
                    elif key in seen and seen[key]:
                        rec.notes = f"Auto: la versión {seen[key]} de {key[1]} ya no está afectada por {ev.get('cve')}"
                    elif key in seen:
                        rec.notes = f"Auto: {key[1]} ya no cruza con {ev.get('cve')}"
                    else:
                        rec.notes = f"Auto: {ev.get('technology') or 'la tecnología'} ya no aparece en el host"
                await rec.save()
                stats["resolved"] += 1
        if any(stats.values()):
            logger.info(f"Alert findings synced: {stats}")
    try:
        await _rescore_alert_scores()
    except Exception:
        logger.exception("Re-scoring with the alert findings failed")
    return stats


async def _attach_alert_findings(alerts: list[dict]) -> None:
    """Link every host row of the serialized alerts to its remediation finding, and
    leave out the hosts a person closed as a false positive: they count as not affected."""
    recs = {(r.domain_id, r.fingerprint): r for r in await Finding.filter(module=VULN_ALERT_MODULE)}
    # How far each CVE is, per company: findings by status (a fixed one is no longer in `hosts`)
    company_of = {d.id: (d.company.name if d.company else "")
                  for d in await Domain.all().prefetch_related("company")}
    progress: dict[str, dict[str, dict[str, int]]] = {}
    for r in recs.values():
        cve = (r.evidence or {}).get("cve")
        if not cve:
            continue
        bucket = progress.setdefault(cve, {}).setdefault(
            company_of.get(r.domain_id, ""), {"open": 0, "accepted": 0, "fixed": 0, "false_positive": 0,
                                              "offline": 0, "retired": 0})
        bucket[r.status if r.status in bucket else "open"] += 1
    alive = await _coverage_json(COVERAGE_ALIVE_KEY)
    for a in alerts:
        a["progress"] = progress.get(a["cve_id"], {})
        text = vuln_alerts.finding_text(a["cve_id"], a["title"])
        kept: list[dict] = []
        a["closed_hosts"] = []      # kept apart so the alert can still reopen them
        for h in a["hosts"]:
            rec = recs.get((h.get("domain_id"), _finding_fingerprint(h["host"], VULN_ALERT_MODULE, text)))
            h["finding"] = {"id": rec.id, "status": rec.status, "status_before": rec.status_before,
                            "offline_since": rec.offline_since.isoformat() if rec.offline_since else None} \
                if rec else None
            # Up or down, as the last probe saw it: the CSV and the row say it even before it is confirmed
            probe = alive.get(h["host"].lower())
            h["host_status"] = ({"status": "up" if probe.get("alive") else "down", "reason": probe.get("reason")}
                                if isinstance(probe, dict) and probe.get("at") else None)
            if rec is not None and (rec.evidence or {}).get("state_override") == "affected":
                h["status"], h["state_manual"] = "affected", True
            if rec is not None and rec.status == "false_positive":
                a["not_affected"] += 1
                a["closed_hosts"].append(h)
            else:
                kept.append(h)
        a["hosts"] = kept


async def _technology_inventory() -> list[dict]:
    """Every current (host, technology, version) of every domain."""
    domains = await Domain.all().prefetch_related("company")
    assets = await Asset.filter(type__in=["technology", "subdomain"])
    surface_since, _ = await _surface_thresholds(domains)
    by_id = {d.id: d for d in domains}
    out = []
    for a in await asset_hosts.current_assets(assets, domains, surface_since):
        if a.type != "technology":
            continue
        dom = by_id[a.domain_id]
        out.append({
            "host": a.host or dom.domain,
            "company": dom.company.name if dom.company else "",
            "company_id": dom.company_id,
            "domain_id": dom.id,
            "tech": a.value,
            "version": (a.metadata or {}).get("version"),
        })
    return out


attack_chains.inventory_provider = _technology_inventory   # alerts count in the attack chains


WAF_SCANS_PER_HOST = 3          # latest scans of a host looked at for a verdict
WAF_RESULT_CHUNK = 25           # scan results (big JSON) held in memory at once


def _waf_verdict(waf: dict, started) -> dict | None:
    if waf.get("status") != "ok":
        return None
    # Where the verdict came from: the WAF probe itself, the technology
    # fingerprint, or both. Results saved before the fingerprint was folded in
    # have no `source` on their detections and were all the probe's.
    sources = {d.get("source") or "waf_probe" for d in (waf.get("detected") or [])
               if isinstance(d, dict) and d.get("category") in ("WAF", "CDN/WAF", "CDN", "CDN/Hosting")}
    source = None if not sources else ("both" if len(sources) > 1 else next(iter(sources)))
    return {"status": "yes" if waf.get("waf_found") else "no",
            "names": list(waf.get("waf_names") or [])[:4],
            "cdn": list(waf.get("cdn_names") or [])[:4],
            "source": source,
            "at": started.isoformat() if started else None}


WAF_FRONTS_KEY = "waf_fronts"
WAF_FRONTS_PER_DOMAIN = 1500
_waf_fronts_lock = asyncio.Lock()


async def _waf_shared_front(domain_id: int | None, host: str, results: dict) -> None:
    """Hosts of one company often sit behind the same front door (the same CNAME target or
    IP), yet only some of them show it in their headers. Remember the front of every host where
    a WAF or CDN was seen, and credit it to a sibling that answers from the same front without
    showing anything, as an inference (source `shared_front`, confidence 50). Only what was
    seen directly is remembered, never what was inferred. Never raises."""
    try:
        waf = results.get("waf")
        if domain_id is None or not isinstance(waf, dict) or waf.get("status") != "ok":
            return
        keys = waf_detect.front_keys(results)
        if not keys:
            return
        own = [d for d in (waf.get("detected") or []) if isinstance(d, dict)
               and d.get("category") in ("WAF", "CDN/WAF", "CDN", "CDN/Hosting") and d.get("source") != "shared_front"]
        async with _waf_fronts_lock:
            row = await AppSetting.get_or_none(key=WAF_FRONTS_KEY)
            store = dict(row.value) if row is not None and isinstance(row.value, dict) else {}
            mine = dict(store.get(str(domain_id)) or {})
            now = datetime.now(timezone.utc).isoformat()
            changed = False
            if own:
                brief = [{"name": d["name"], "category": d["category"]} for d in own]
                for k in keys:
                    mine[k] = {"seen": brief, "host": host, "at": now}
                changed = True
            if not waf.get("waf_found"):
                # WAF and CDN are separate verdicts: what a sibling on this front showed and this
                # host did not, it inherits (a WAF is what is missing; a CDN only when none shows)
                for k in keys:
                    hit = mine.get(k)
                    if not hit or hit.get("host") == host:
                        continue
                    seen = hit.get("seen") or ([{"name": hit["name"], "category": hit["category"]}] if hit.get("name") else [])
                    wanted = [d for d in seen if d["category"] in ("WAF", "CDN/WAF")
                              or (not waf.get("cdn_found") and d["category"] in ("CDN", "CDN/Hosting"))]
                    if wanted:
                        waf_detect.fold_in_detections(waf, [{
                            "name": d["name"], "category": d["category"], "confidence": 50,
                            "signals": [f"shared:{k} with {hit['host']}"], "source": "shared_front"} for d in wanted])
                        break
            if changed:
                if len(mine) > WAF_FRONTS_PER_DOMAIN:
                    newest = sorted(mine.items(), key=lambda kv: kv[1].get("at") or "", reverse=True)
                    mine = dict(newest[:WAF_FRONTS_PER_DOMAIN])
                store[str(domain_id)] = mine
                await AppSetting.update_or_create(key=WAF_FRONTS_KEY, defaults={"value": store})
    except Exception:
        logger.warning("Shared WAF front lookup failed", exc_info=True)


WAF_OVERRIDES_KEY = "waf_overrides"
_waf_marks_lock = asyncio.Lock()


async def _waf_marks() -> dict[str, dict]:
    """What a person said about a host's WAF: {host.lower(): {status, names, by, at}}."""
    row = await AppSetting.get_or_none(key=WAF_OVERRIDES_KEY)
    return row.value if row is not None and isinstance(row.value, dict) else {}


async def _latest_module_verdicts(hosts, module: str, verdict_fn, per_host: int, empty: dict) -> dict[str, dict]:
    """{host.lower(): verdict} of one module, from each host's latest scans that ran it (up to `per_host`
    are looked at; the newest with a verdict wins). A host's own scans are those with scan_target = host;
    the apex's are the domain scans without a target. Scan results are large, so the scans are picked
    from light columns first and only the chosen ones are read, in chunks."""
    wanted = {h.strip().lower() for h in hosts if h}
    out = {h: dict(empty) for h in wanted}
    if not wanted:
        return out
    by_host: dict[str, list[tuple[Any, str]]] = {}
    for sid, target, started, apex in await Scan.filter(status="completed").values_list(
            "id", "scan_target", "started_at", "domain__domain"):
        key = (target or apex or "").strip().lower()
        if key in wanted:
            by_host.setdefault(key, []).append((started, sid))
    picked: dict[str, list[tuple[Any, str]]] = {}
    for host, scans in by_host.items():
        picked[host] = sorted(scans, key=lambda x: x[0], reverse=True)[:per_host]
    ids = sorted({sid for scans in picked.values() for _, sid in scans})
    result_of: dict[str, dict] = {}
    for i in range(0, len(ids), WAF_RESULT_CHUNK):
        for sid, result in await Scan.filter(id__in=ids[i:i + WAF_RESULT_CHUNK]).values_list("id", "result"):
            result_of[sid] = ((result or {}).get("modules") or {}).get(module) or {}
    for host, scans in picked.items():
        for started, sid in scans:
            verdict = verdict_fn(result_of.get(sid) or {}, started)
            if verdict:
                out[host] = verdict
                break
    return out


def _alive_verdict(mod: dict, started) -> dict | None:
    if mod.get("status") != "ok":
        return None
    return {"status": "up" if mod.get("alive") else "down", "reason": mod.get("reason"),
            "http_status": mod.get("http_status"), "scheme": mod.get("scheme"),
            "at": mod.get("checked_at") or (started.isoformat() if started else None)}


def _alive_from_record(rec: dict | None) -> dict | None:
    """The same verdict shape out of what the coverage pass (or a finished scan) remembered.
    `offline` is set once the outage is confirmed (offline_findings.outage)."""
    if not isinstance(rec, dict) or rec.get("at") is None:
        return None
    return {"status": "up" if rec.get("alive") else "down", "reason": rec.get("reason"),
            "http_status": rec.get("http_status"), "scheme": None, "at": rec.get("at"),
            "offline": offline_findings.outage(rec)}


async def _alive_states(hosts) -> dict[str, dict]:
    """Up / down per host from its latest scan that ran the `alive` probe, or from the last
    probe the coverage pass made, whichever is newer; "unchecked" when neither exists.
    "down" is only a mark: nothing is resolved or removed because of it."""
    out = await _latest_module_verdicts(hosts, "alive", _alive_verdict, WAF_SCANS_PER_HOST,
                                        {"status": "unchecked", "reason": None, "http_status": None, "at": None})
    blob = await _coverage_json(COVERAGE_ALIVE_KEY)
    for host, state in out.items():
        remembered = _alive_from_record(blob.get(host))
        if remembered and (state["status"] == "unchecked" or (remembered["at"] or "") > (state["at"] or "")):
            out[host] = remembered
        else:
            out[host] = {**state, "offline": offline_findings.outage(blob.get(host)) if state["status"] == "down" else None}
    return out


_offline_lock = asyncio.Lock()


async def _rescore_hosts(pairs: set[tuple[int, str]]) -> None:
    """Re-grade what a change of these hosts' findings touches: each domain's latest
    evaluation (with its CVE findings) and each host's latest host scan."""
    for did in sorted({d for d, _ in pairs}):
        latest = await Scan.filter(domain_id=did, status="completed", kind__in=["full", "discover"]) \
            .order_by("-completed_at", "-started_at").first()
        if latest is not None:
            await _rescore_scan(latest)
    for did, host in sorted(pairs):
        if not host:
            continue
        host_scan = await Scan.filter(domain_id=did, status="completed", kind="host",
                                      scan_target=host).order_by("-completed_at").first()
        if host_scan is not None:
            await _rescore_scan(host_scan)


async def _sync_offline_findings(hosts: set[str] | None = None) -> dict[str, int]:
    """Put on hold the findings of hosts that are confirmed down, and give back their status
    to the ones whose host answers again (offline_findings.plan). With `hosts`, only those."""
    async with _offline_lock:
        records = await _coverage_json(COVERAGE_ALIVE_KEY)
        now = datetime.now(timezone.utc)
        qs = Finding.filter(Q(status__in=list(offline_findings.HOLDABLE),
                              module__in=sorted(offline_findings.NO_DNS_MODULES))
                            | Q(status=offline_findings.OFFLINE))
        if hosts is not None:
            if not hosts:
                return {"held": 0, "restored": 0}
            qs = qs.filter(host__in=sorted(hosts))
        hold, restore = offline_findings.plan(await qs, records, now)
        touched: set[tuple[int, str]] = set()
        for f in hold:
            rec = records.get((f.host or "").strip().lower())
            f.status_before, f.status = f.status, offline_findings.OFFLINE
            f.offline_since = offline_findings._parse(offline_findings.down_since(rec)) or now
            await f.save(update_fields=["status", "status_before", "offline_since"])
            touched.add((f.domain_id, f.host or ""))
        for f in restore:
            f.status = f.status_before if f.status_before in offline_findings.HOLDABLE else "open"
            f.status_before, f.offline_since = None, None
            await f.save(update_fields=["status", "status_before", "offline_since"])
            touched.add((f.domain_id, f.host or ""))
    if touched:
        logger.info(f"Offline findings: {len(hold)} put on hold, {len(restore)} back "
                    f"({len({h for _, h in touched})} host(s))")
        try:
            await _rescore_hosts(touched)
        except Exception:
            logger.exception("Re-scoring after the offline sync failed")
    return {"held": len(hold), "restored": len(restore)}


async def _offline_marks(hosts=None) -> dict[str, dict]:
    """{host: outage} of the hosts confirmed down (offline_findings.outage), for the UI."""
    records = await _coverage_json(COVERAGE_ALIVE_KEY)
    wanted = None if hosts is None else {(h or "").strip().lower() for h in hosts}
    now = datetime.now(timezone.utc)
    out = {}
    for host, rec in records.items():
        if wanted is not None and host not in wanted:
            continue
        mark = offline_findings.outage(rec, now)
        if mark:
            out[host] = mark
    return out


async def _backfill_alive_from_scans() -> int:
    """Remember, for every host that has a scan with the alive probe, its latest verdict (what the
    host lists read). Safe to repeat; run it once after this arrives, then scans and the coverage pass keep it current."""
    names = {a.value.strip().lower() for a in await Asset.filter(type="subdomain")}
    names |= {d.domain.strip().lower() for d in await Domain.all()}
    states = {h: st for h, st in (await _latest_module_verdicts(
        names, "alive", _alive_verdict, WAF_SCANS_PER_HOST, {})).items() if st.get("status")}
    async with _coverage_lock:
        stored = await _coverage_json(COVERAGE_ALIVE_KEY)
        for host, st in states.items():
            current = _alive_from_record(stored.get(host))
            if current and (current["at"] or "") >= (st["at"] or ""):
                continue
            stored[host] = {"alive": st["status"] == "up", "at": st["at"], "reason": st["reason"],
                            "http_status": st["http_status"],
                            **offline_findings.next_record(stored.get(host), st["status"] == "up", st["at"])}
        await _coverage_save(COVERAGE_ALIVE_KEY, stored)
    return len(states)


async def _waf_states(hosts) -> dict[str, dict]:
    """WAF verdict per host ({host.lower(): state}) from each host's latest scan
    that ran the waf module: {"status": "yes"|"no"|"unchecked", "names", "cdn", "at"}.
    "no" only means no WAF was detected by fingerprinting; "unchecked" means no
    scan of that host (or of the domain, for the apex) got a verdict."""
    out = await _latest_module_verdicts(
        hosts, "waf", _waf_verdict, WAF_SCANS_PER_HOST,
        {"status": "unchecked", "names": [], "cdn": [], "source": None, "at": None})
    # A mark by hand wins over what the scans measured; the measure stays visible beside it
    for host, mark in (await _waf_marks()).items():
        if host in out:
            out[host] = {"status": mark["status"], "names": list(mark.get("names") or []), "cdn": [],
                         "source": "manual", "manual": True, "by": mark.get("by"), "at": mark.get("at"),
                         "detected": {"status": out[host]["status"], "names": out[host]["names"]}}
    return out


class WafMarkRequest(BaseModel):
    status: Literal["yes", "no"]
    names: list[str] = []

    @field_validator("names")
    @classmethod
    def clean_names(cls, v: list[str]) -> list[str]:
        return [n.strip()[:64] for n in v if n and n.strip()][:4]


async def _waf_mark_host(host: str) -> str:
    key = (host or "").strip().lower()
    if not key or len(key) > 255 or await _resolve_host_domain(key) is None:
        raise HTTPException(status_code=404, detail="Host not found")
    return key


@app.put("/api/waf/{host}")
async def mark_waf(host: str, request: WafMarkRequest, user=Depends(require_role("operator", "admin"))):
    """Say by hand whether a host is behind a WAF, whatever the scans measured. It
    overrides the measure everywhere the WAF state is shown, until it is cleared."""
    key = await _waf_mark_host(host)
    async with _waf_marks_lock:
        marks = dict(await _waf_marks())
        marks[key] = {"status": request.status, "names": request.names if request.status == "yes" else [],
                      "by": _actor(user), "at": datetime.now(timezone.utc).isoformat()}
        await AppSetting.update_or_create(key=WAF_OVERRIDES_KEY, defaults={"value": marks})
    await audit_log.record("waf.mark", user, target=f"host:{key}", detail={"status": request.status})
    return await _waf_state(key)


@app.delete("/api/waf/{host}")
async def clear_waf_mark(host: str, user=Depends(require_role("operator", "admin"))):
    """Back to what the scans measured."""
    key = (host or "").strip().lower()
    async with _waf_marks_lock:
        marks = dict(await _waf_marks())
        if marks.pop(key, None) is None:
            raise HTTPException(status_code=404, detail="No manual WAF mark for this host")
        await AppSetting.update_or_create(key=WAF_OVERRIDES_KEY, defaults={"value": marks})
    await audit_log.record("waf.clear", user, target=f"host:{key}")
    return await _waf_state(key)


async def _waf_state(host: str) -> dict:
    """WAF verdict for one host (see _waf_states)."""
    return (await _waf_states([host]))[host.strip().lower()]


async def _attach_waf(alerts: list[dict]) -> None:
    """Add `waf` to every host row of the serialized alerts."""
    states = await _waf_states(h["host"] for a in alerts for h in a["hosts"])
    for a in alerts:
        for h in a["hosts"]:
            h["waf"] = states[h["host"].strip().lower()]


async def _auto_verify_after_refresh() -> None:
    """Feed refresh finished: verify the new findings with approved checks and,
    if the setting is on, write and approve checks for alerts that have none."""
    try:
        await _sync_alert_findings()
    except Exception:
        logger.exception("Syncing the alert findings failed")
    settings = await _load_settings()
    if not settings["vuln_verify_enabled"]:
        return
    await vuln_alerts.auto_verify(scan_queue, await _technology_inventory(),
                                  auto=settings["vuln_verify_auto"])


vuln_alerts.after_refresh = _auto_verify_after_refresh


@app.get("/api/vuln-alerts")
async def list_vuln_alerts():
    inventory = await _technology_inventory()
    results: dict[int, dict] = {}
    for r in await VulnCheckResult.all():
        results.setdefault(r.alert_id, {})[r.host] = r
    alerts = [vuln_alerts.serialize(a, inventory, results.get(a.id))
              for a in await VulnAlert.filter(dismissed=False)]
    await _attach_waf(alerts)
    await _attach_alert_findings(alerts)
    alerts.sort(key=lambda a: (not a["kev"], -(a["cvss"] or 0), a["cve_id"]))
    state = await vuln_alerts.state()
    settings = await _load_settings()
    return {
        "running": vuln_alerts.running(),
        "queued": vuln_alerts.queued(),
        "verify_enabled": settings["vuln_verify_enabled"],
        "verifying": any(a["check"]["running"] for a in alerts),
        "last_run_at": state.get("last_run_at"),
        "errors": state.get("errors") or [],
        "interval_hours": settings["vuln_feed_interval_hours"],
        "alerts": alerts,
    }


@app.post("/api/vuln-alerts/refresh")
async def refresh_vuln_alerts(user=Depends(require_role("operator", "admin"))):
    if await vuln_alerts.request_refresh(scan_queue):
        await audit_log.record("vuln_alerts.refresh", user)
    return {"queued": vuln_alerts.queued(), "running": vuln_alerts.running()}


class VulnAlertAddRequest(BaseModel):
    cve_id: str


@app.post("/api/vuln-alerts")
async def add_vuln_alert(request: VulnAlertAddRequest, user=Depends(require_role("operator", "admin"))):
    try:
        alert = await vuln_alerts.add_manual(request.cve_id)
    except vuln_alerts.UnknownCVE as e:
        raise HTTPException(status_code=404, detail=str(e))
    except httpx.HTTPError:
        raise HTTPException(status_code=502, detail="CVE.org could not be reached, try again")
    await audit_log.record("vuln_alerts.add", user, target=alert.cve_id)
    try:
        await _sync_alert_findings()
    except Exception:
        logger.exception("Syncing the alert findings failed")
    out = vuln_alerts.serialize(alert, await _technology_inventory())
    await _attach_waf([out])
    await _attach_alert_findings([out])
    return out


@app.post("/api/vuln-alerts/{cve_id}/dismiss")
async def dismiss_vuln_alert(cve_id: str, user=Depends(require_role("operator", "admin"))):
    if not await VulnAlert.filter(cve_id=cve_id.upper()).update(dismissed=True):
        raise HTTPException(status_code=404, detail="Alert not found")
    await audit_log.record("vuln_alerts.dismiss", user, target=cve_id.upper())
    try:
        await _sync_alert_findings()
    except Exception:
        logger.exception("Syncing the alert findings failed")
    return {"dismissed": True}


class AlertStateRequest(BaseModel):
    state: Literal["affected", "auto"]


@app.put("/api/vuln-alert-findings/{finding_id}/state")
async def set_alert_host_state(finding_id: int, request: AlertStateRequest,
                               user=Depends(require_role("operator", "admin"))):
    """Say by hand that a host is affected by the CVE (confirmed), whatever the version
    cross says, or go back to what it says ("auto"). "Not affected" is the finding's
    false positive status. Kept in the finding, it survives every sync."""
    rec = await Finding.get_or_none(id=finding_id, module=VULN_ALERT_MODULE)
    if rec is None:
        raise HTTPException(status_code=404, detail="Alert finding not found")
    evidence = dict(rec.evidence or {})
    if request.state == "affected":
        evidence["state_override"] = "affected"
        evidence["state"] = "affected"
    else:
        evidence.pop("state_override", None)
    rec.evidence = evidence
    await rec.save()
    await audit_log.record("vuln_alerts.state", user, target=f"finding:{rec.id}",
                           detail={"state": request.state, "host": rec.host, "cve": evidence.get("cve")})
    await _sync_alert_findings()       # the risk follows the state; "auto" is recomputed from the versions
    return {"finding_id": rec.id, "state": request.state}


ALERT_RESCAN_MODULES = ["alive", "tech", "waf"]   # what a CVE shows: is it up, the technology and version, the WAF (the cross is recomputed)
ALERT_RESCAN_MAX = 25


async def _queue_alert_rescan(host: str, domain_id: int, user, extra: tuple[str, ...] = ()) -> str:
    """The scan behind every rescan of what a CVE shows: the version (tech) and the WAF of one host
    (plus the page's libraries when the finding comes from them)."""
    scan_id = _create_scan_entry(host, domain_id, created_by=user_id_of(user), kind="module",
                                 modules=[*ALERT_RESCAN_MODULES, *extra])
    await _insert_queued_scan(scan_id, host, domain_id)
    await scan_queue.enqueue(scan_id, host, domain_id)
    return scan_id


class AlertRescanRequest(BaseModel):
    companies: list[str] = []      # only the hosts of these companies; none = all of them
    hosts: list[str] = []          # only these hosts (one finding of the alert); none = all of them


@app.post("/api/vuln-alerts/{cve_id}/rescan")
async def rescan_vuln_alert(cve_id: str, request: AlertRescanRequest, req: Request,
                            user=Depends(require_role("operator", "admin"))):
    """Refresh only what the alert shows, for the hosts it lists: a module scan of
    `tech` (the version) and `waf` on each, queued like any other scan. The exposure
    (affected / to verify) is recomputed from the new versions when each one ends,
    and so are the alert's findings. Nothing else is run."""
    client_ip = req.client.host if req.client else "unknown"
    if not _rate_limit_ok(client_ip):
        raise HTTPException(status_code=429, detail="Rate limit exceeded: max 10 scans per minute")
    alert = await VulnAlert.get_or_none(cve_id=cve_id.upper(), dismissed=False)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    hosts, _ = vuln_alerts.exposure(alert, await _technology_inventory())
    wanted = {c for c in request.companies if c}
    only = {h.strip().lower() for h in request.hosts if h and h.strip()}
    hosts = [h for h in hosts if h.get("domain_id") is not None and (not wanted or h["company"] in wanted)
             and (not only or h["host"].lower() in only)]
    in_flight = {(s.get("domain") or "").lower() for s in SCANS.values() if s.get("status") in ("queued", "running")}
    flight_ids = {(sc.get("domain") or "").lower(): sid for sid, sc in SCANS.items()
                  if sc.get("status") in ("queued", "running")}
    queued, busy, scan_ids = [], 0, []
    for h in hosts:
        if len(queued) >= ALERT_RESCAN_MAX:
            break
        if h["host"].lower() in in_flight:
            busy += 1
            if flight_ids.get(h["host"].lower()):
                scan_ids.append(flight_ids[h["host"].lower()])
            continue
        in_flight.add(h["host"].lower())
        scan_ids.append(await _queue_alert_rescan(h["host"], h["domain_id"], user))
        queued.append(h["host"])
    if scan_ids:
        await _save_rescan_batch(alert.cve_id, scan_ids, request.companies)
    await audit_log.record("vuln_alerts.rescan", user, target=alert.cve_id,
                           detail={"queued": len(queued), "already_running": busy}, ip=client_ip)
    return {"queued": len(queued), "already_running": busy,
            "not_queued": max(0, len(hosts) - len(queued) - busy)}


ALL_CVES_RESCAN_MAX = 100
CVE_RESCAN_BATCH_KEY = "cve_rescan_batch"     # the last "re-scan all CVEs": its scans, to show how it goes


class AllCvesRescanRequest(BaseModel):
    companies: list[str] = []      # only the hosts of these companies; none = all of them
    dry_run: bool = False          # only say how many hosts it would queue (for the confirmation)


async def _cve_rescan_targets(companies: list[str]) -> list[dict]:
    """Every host with a CVE finding still to settle (open, accepted, or on hold while the host is
    down), once each: one light scan re-reads its version and WAF and every CVE on it is recomputed."""
    wanted = {c for c in companies if c}
    names = {c.id: c.name for c in await Company.all()}
    owner = {d.id: names.get(d.company_id) for d in await Domain.filter(company_id__not_isnull=True)}
    out: dict[str, dict] = {}
    for f in await Finding.filter(module__in=[VULN_ALERT_MODULE, "frontend_cve"],
                                  status__in=["open", "accepted", offline_findings.OFFLINE]) \
            .order_by("domain_id", "id"):
        key = (f.host or "").strip().lower()
        company = owner.get(f.domain_id)
        if not key or company is None or (wanted and company not in wanted):
            continue
        entry = out.setdefault(key, {"host": key, "domain_id": f.domain_id, "frontend": False})
        entry["frontend"] = entry["frontend"] or f.module == "frontend_cve"
    return sorted(out.values(), key=lambda h: h["host"])


@app.post("/api/vuln-alerts/rescan-all")
async def rescan_all_cves(request: AllCvesRescanRequest, req: Request,
                          user=Depends(require_role("operator", "admin"))):
    """The "refresh data" of every CVE at once: a light module scan (alive, tech, waf, plus the
    page's libraries where frontend_cve found something) of each host with a CVE to settle. One
    scan per host, never one per CVE; hosts already in the queue are skipped; at most
    ALL_CVES_RESCAN_MAX per call."""
    targets = await _cve_rescan_targets(request.companies)
    in_flight = _in_flight_hosts()
    if request.dry_run:
        return {"hosts": len(targets), "already_running": sum(1 for h in targets if h["host"] in in_flight),
                "max": ALL_CVES_RESCAN_MAX}
    client_ip = req.client.host if req.client else "unknown"
    if not _rate_limit_ok(client_ip):
        raise HTTPException(status_code=429, detail="Rate limit exceeded: max 10 scans per minute")
    queued, busy, scan_ids = [], 0, []
    # A host already in the queue is part of this batch too: its scan is followed like the new ones
    flight_ids = {(sc.get("domain") or "").lower(): sid for sid, sc in SCANS.items()
                  if sc.get("status") in ("queued", "running")}
    for h in targets:
        if h["host"] in in_flight:
            busy += 1
            if flight_ids.get(h["host"]):
                scan_ids.append(flight_ids[h["host"]])
            continue
        if len(queued) >= ALL_CVES_RESCAN_MAX:
            break
        in_flight.add(h["host"])
        scan_ids.append(await _queue_alert_rescan(h["host"], h["domain_id"], user,
                                                  ("frontend_cve",) if h["frontend"] else ()))
        queued.append(h["host"])
    if scan_ids:
        await _save_rescan_batch(None, scan_ids, request.companies)
    await audit_log.record("vuln_alerts.rescan_all", user, target="cves",
                           detail={"queued": len(queued), "already_running": busy,
                                   "companies": request.companies}, ip=client_ip)
    return {"queued": len(queued), "already_running": busy,
            "not_queued": max(0, len(targets) - len(queued) - busy)}


def _rescan_batch_key(cve_id: str | None) -> str:
    return f"{CVE_RESCAN_BATCH_KEY}:{cve_id.upper()}" if cve_id else CVE_RESCAN_BATCH_KEY


async def _save_rescan_batch(cve_id: str | None, scan_ids: list[str], companies: list[str]) -> None:
    """The last re-scan of every CVE (cve_id None) or of one alert, to show how it goes."""
    await AppSetting.update_or_create(key=_rescan_batch_key(cve_id), defaults={"value": {
        "scan_ids": scan_ids, "companies": companies, "started_at": datetime.now(timezone.utc).isoformat()}})


@app.get("/api/vuln-alerts/rescan-all/status")
async def rescan_all_cves_status(cve: str | None = Query(default=None, max_length=40),
                                 user=Depends(require_role("viewer", "operator", "admin"))):
    """How the last "re-scan all CVEs" goes (or, with ?cve=, the last re-scan of that alert's
    hosts): its scans by state. None when there was none."""
    row = await AppSetting.get_or_none(key=_rescan_batch_key(cve))
    batch = row.value if row is not None and isinstance(row.value, dict) else None
    if not batch or not batch.get("scan_ids"):
        return {"batch": None}
    ids = list(batch["scan_ids"])
    stored = dict(await Scan.filter(id__in=ids).values_list("id", "status"))
    counts = {"queued": 0, "running": 0, "completed": 0, "failed": 0}
    for sid in ids:
        live = SCANS.get(sid)
        status = (live or {}).get("status") or stored.get(sid) or "failed"
        if status in ("queued", "running", "completed"):
            counts[status] += 1
        else:                       # failed, interrupted, error, or a row that is gone
            counts["failed"] += 1
    total = len(ids)
    done = counts["completed"] + counts["failed"]
    return {"batch": {"total": total, **counts, "done": done, "finished": done >= total,
                      "companies": batch.get("companies") or [], "started_at": batch.get("started_at")}}


class HostCveRescanRequest(BaseModel):
    frontend: bool = False      # also re-read the libraries the page loads (findings of `frontend_cve`)


@app.post("/api/hosts/{host}/rescan-cves")
async def rescan_host_for_cves(host: str, req: Request, user=Depends(require_role("operator", "admin")),
                               body: HostCveRescanRequest | None = None):
    """Per asset: re-read the version and the WAF of one host. Every CVE crossing it is recomputed
    when the scan ends (and its findings resolve themselves if the version is no longer affected)."""
    client_ip = req.client.host if req.client else "unknown"
    if not _rate_limit_ok(client_ip):
        raise HTTPException(status_code=429, detail="Rate limit exceeded: max 10 scans per minute")
    key = (host or "").strip().lower()
    dom = await _resolve_host_domain(key) if key and len(key) <= 255 else None
    if dom is None and key and len(key) <= 255:      # a host known only by the technology read on it
        tech = await Asset.filter(type="technology", host=key).prefetch_related("domain").first()
        dom = tech.domain if tech is not None else None
    if dom is None:
        raise HTTPException(status_code=404, detail="Host not found")
    if any((s.get("domain") or "").lower() == key and s.get("status") in ("queued", "running")
           for s in SCANS.values()):
        return {"queued": 0, "already_running": 1}
    frontend = bool(body and body.frontend)
    await _queue_alert_rescan(key, dom.id, user, ("frontend_cve",) if frontend else ())
    await audit_log.record("hosts.rescan_cves", user, target=key, detail={"frontend": frontend}, ip=client_ip)
    return {"queued": 1, "already_running": 0}


# Read-only verification of an alert on its hosts (see modules/vuln_verify)
async def _verify_gate() -> None:
    if not (await _load_settings())["vuln_verify_enabled"]:
        raise HTTPException(status_code=409, detail="Vulnerability verification is turned off in Settings")


def _check_error(e: vuln_alerts.CheckError) -> HTTPException:
    return HTTPException(status_code=409, detail=str(e))


def _actor(user) -> str:
    return (user.get("email") if isinstance(user, dict) else getattr(user, "email", None)) or "unknown"


@app.post("/api/vuln-alerts/{cve_id}/check/prepare")
async def prepare_vuln_check(cve_id: str, user=Depends(require_role("operator", "admin"))):
    await _verify_gate()
    try:
        alert = await vuln_alerts.prepare_check(cve_id)
    except vuln_alerts.CheckError as e:
        raise _check_error(e)
    await audit_log.record("vuln_alerts.check.prepare", user, target=alert.cve_id,
                           detail={"source": alert.check_source, "status": alert.check_status})
    return {"status": alert.check_status}


class VulnCheckApproval(BaseModel):
    hash: str


@app.post("/api/vuln-alerts/{cve_id}/check/approve")
async def approve_vuln_check(cve_id: str, request: VulnCheckApproval,
                             user=Depends(require_role("operator", "admin"))):
    await _verify_gate()
    try:
        alert = await vuln_alerts.approve_check(cve_id, request.hash, _actor(user))
    except vuln_alerts.CheckError as e:
        raise _check_error(e)
    await audit_log.record("vuln_alerts.check.approve", user, target=alert.cve_id, detail={"hash": alert.check_hash})
    return {"status": alert.check_status}


@app.post("/api/vuln-alerts/{cve_id}/check/reject")
async def reject_vuln_check(cve_id: str, user=Depends(require_role("operator", "admin"))):
    await _verify_gate()
    try:
        await vuln_alerts.reject_check(cve_id)
    except vuln_alerts.CheckError as e:
        raise _check_error(e)
    await audit_log.record("vuln_alerts.check.reject", user, target=cve_id.upper())
    return {"status": "rejected"}


@app.post("/api/vuln-alerts/{cve_id}/check/run")
async def run_vuln_check(cve_id: str, user=Depends(require_role("operator", "admin"))):
    await _verify_gate()
    try:
        hosts = await vuln_alerts.request_check_run(scan_queue, cve_id, await _technology_inventory())
    except vuln_alerts.CheckError as e:
        raise _check_error(e)
    await audit_log.record("vuln_alerts.check.run", user, target=cve_id.upper(), detail={"hosts": hosts})
    return {"queued": hosts}


# ── Inventory export (csv|json download) ─────────────────────────────────────
ASSETS_CSV_COLUMNS = [
    "type", "value", "domain", "host", "detail", "ips", "ports",
    "http_status", "risk", "first_seen", "last_seen", "is_new",
]


def _assets_csv_rows(payload: dict) -> list[dict]:
    rows: list[dict] = []
    assets = payload.get("assets", {})

    def _base(atype: str, item: dict) -> dict:
        return {
            "type": atype,
            "value": item.get("value", ""),
            "domain": item.get("domain", ""),
            "host": item.get("host") or "",
            "detail": "",
            "ips": "",
            "ports": "",
            "http_status": item.get("http_status"),
            "risk": "",
            "first_seen": item.get("first_seen") or "",
            "last_seen": item.get("last_seen") or "",
            "is_new": "true" if item.get("is_new") else "false",
        }

    for item in assets.get("subdomains", []):
        row = _base("subdomain", item)
        row["host"] = row["host"] or item.get("value", "")
        row["ips"] = ";".join(item.get("ips") or [])
        rows.append(row)
    for item in assets.get("ips", []):
        row = _base("ip", item)
        row["host"] = row["host"] or item.get("value", "")
        row["domain"] = ";".join(item.get("domains") or [])
        row["ips"] = item.get("value", "")
        row["ports"] = ";".join(str(p.get("port")) for p in item.get("open_ports") or [] if p.get("port"))
        rows.append(row)
    for item in assets.get("endpoints", []):
        row = _base("endpoint", item)
        row["detail"] = item.get("source") or ""
        rows.append(row)
    for item in assets.get("technologies", []):
        row = _base("technology", item)
        row["detail"] = " ".join(x for x in (item.get("category"), f"v{item['version']}" if item.get("version") else "") if x)
        rows.append(row)
    for item in assets.get("admin_panels", []):
        rows.append(_base("admin_panel", item))
    for item in assets.get("exposed_files", []):
        row = _base("exposed_file", item)
        row["risk"] = item.get("risk") or ""
        rows.append(row)
    for item in assets.get("ports", []):
        row = _base("port", item)
        row["host"] = row["host"] or item.get("ip") or ""
        row["detail"] = item.get("service") or ""
        row["ips"] = item.get("ip") or ""
        row["ports"] = str(item.get("port") or "")
        rows.append(row)
    return rows


CSV_BOM = "\ufeff"   # without it Excel/Numbers read UTF-8 as MacRoman and show accents as "√"
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _csv_cell(value):
    """A text cell that a spreadsheet would run as a formula (=, +, -, @ first) gets a leading
    quote: finding texts, titles and paths come from scanned sites, and a CSV gets opened in
    Excel. Numbers are left as they are."""
    if isinstance(value, str) and value.startswith(_FORMULA_START):
        return "'" + value
    return value


class _SafeDictWriter(csv.DictWriter):
    """csv.DictWriter whose text cells cannot turn into spreadsheet formulas (_csv_cell)."""
    def writerow(self, rowdict):
        return super().writerow({k: _csv_cell(v) for k, v in rowdict.items()})

    def writerows(self, rowdicts):
        for r in rowdicts:
            self.writerow(r)


def _csv_response(text: str, filename: str) -> Response:
    """A CSV download that spreadsheets open with the right encoding."""
    return Response(content=CSV_BOM + text, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def _client_ip(req: Request | None) -> str:
    return req.client.host if req is not None and req.client else "unknown"


def audit_export(dataset: str):
    """Route dependency for the dashboard's file exports: leaves a trail of who
    downloaded which dataset, for which company and with which filters. It
    records the request, not the contents (the file is built after it)."""
    async def _dep(req: Request, user=Depends(require_role("viewer", "operator", "admin"))):
        company_id = req.path_params.get("company_id")
        await audit_log.record(
            "export.download", user,
            target=f"company:{company_id}" if company_id else "all_companies",
            detail={"dataset": dataset, "format": req.query_params.get("format", "csv"),
                    "filters": [f[:100] for f in req.query_params.getlist("filter")[:MAX_FILTERS]] or None,
                    "via": "dashboard"},
            ip=_client_ip(req))
    return _dep


# ── Host × IP export ──────────────────────────────────────────────────────────
# One row per (host, IP) pair — a host with two IPs gets two rows and the host
# repeats; an IP no known name resolves to gets a row with an empty host. Ports
# belong to the IP of the row, technology / WAF / findings / CVEs to the host, so
# each value sits on the row it is true for. `first_of_host` / `first_of_ip`
# mark one row per unique host / IP (filter them to count or sum without dupes).
HOSTS_CSV_COLUMNS = [
    "company_id", "company_name", "domain", "subdomain", "host", "ip", "kind", "hosts_on_ip",
    "open_ports", "risky_ports",
    "technologies", "alive", "alive_reason", "alive_checked_at", "waf", "waf_names", "waf_source", "cdn", "waf_checked_at", "last_scan",
    "risk", "grade", "open_findings", "critical", "high", "medium", "low", "info",
    "cves", "kev_cves", "admin_panels", "admin_paths", "exposed_files", "exposed_paths", "endpoints",
    "first_seen", "last_seen", "is_new", "first_of_host", "first_of_ip",
]
CELL_PATHS = 10      # paths listed in one cell; the host + path export has them all
NAME_KINDS = ("domain", "subdomain")


async def _host_cve_counts() -> dict[tuple, dict]:
    """{(company_id, host): {"cves": n, "kev": n}} of the OPEN CVE findings: the same ones
    the CVE panel and the CVE report count (a host closed as a false positive, fixed or
    accepted no longer counts)."""
    counts: dict[tuple, dict] = {}
    rows = await Finding.filter(module=VULN_ALERT_MODULE, status="open").values_list(
        "host", "evidence", "domain__company_id")
    for host, ev, cid in rows:
        if not host:
            continue
        cell = counts.setdefault((cid, host.lower()), {"cves": 0, "kev": 0})
        cell["cves"] += 1
        cell["kev"] += 1 if (ev or {}).get("exploited") else 0
    return counts


async def _open_finding_counts(company: Company) -> dict[str, dict[str, int]]:
    """{host: {risk: n}} of the open findings each host OWNS (consolidated.owner): the same
    figures as the company report. Domain-level findings (mail, leaks…) belong to no host."""
    tree, _last = await _consolidated_tree(company)
    return {h["host"]: dict(h["summary"]["open"]) for d in tree["domains"] for h in d["hosts"]}


async def _ip_facts() -> dict[str, dict]:
    """{ip: {"names": {hostnames that resolve to it}, "ports": [{port, service}]}}.
    Ports are measured on the IP, never on a name, so they are read per IP."""
    facts: dict[str, dict] = {}

    def cell(ip: str) -> dict:
        return facts.setdefault(ip, {"names": set(), "ports": {}})

    for ip, meta in await Asset.filter(type="ip").values_list("value", "metadata"):
        meta = meta or {}
        c = cell(ip)
        c["names"].update(str(n).lower() for n in meta.get("domains") or [])
        for p in meta.get("open_ports") or []:
            if isinstance(p, dict) and p.get("port"):
                c["ports"][p["port"]] = p.get("service")
    # "ip:port" rows are a second record of the same thing; they fill gaps.
    for value, meta in await Asset.filter(type="port").values_list("value", "metadata"):
        ip, _, port = value.partition(":")
        if ip and port.isdigit():
            cell(ip)["ports"].setdefault(int(port), (meta or {}).get("service"))
    return facts


async def _last_scan_dates(hosts) -> dict[str, str]:
    """{host.lower(): YYYY-MM-DD} of the latest completed scan that actually
    ran modules on it (its own host scan, or a full scan for the apex). A host
    missing here was never scanned, so a blank technology or WAF means "not
    looked at", not "nothing found"."""
    wanted = {h.lower() for h in hosts}
    latest: dict[str, Any] = {}
    for target, started, apex in await Scan.filter(status="completed", kind__in=["full", "host"]).values_list(
            "scan_target", "started_at", "domain__domain"):
        key = (target or apex or "").lower()
        if key in wanted and started and (key not in latest or started > latest[key]):
            latest[key] = started
    return {k: v.date().isoformat() for k, v in latest.items()}


def _subdomain_of(host: str, apex: str) -> str:
    """'api.dev.acme.com' under 'acme.com' -> 'api.dev'; the apex itself -> ''."""
    host, apex = (host or "").lower(), (apex or "").lower()
    return host[: -len(apex) - 1] if apex and host.endswith("." + apex) else ""


def _path_of(value: str | None) -> str:
    """The path part of a URL; a bare path is kept as is."""
    value = (value or "").strip()
    return (urlparse(value).path or "/") if "://" in value else value


def _paths_cell(paths: list[str]) -> str:
    paths = [p for p in paths if p]
    shown = ";".join(paths[:CELL_PATHS])
    return shown + (f";(+{len(paths) - CELL_PATHS} more)" if len(paths) > CELL_PATHS else "")


def _host_ip_row(company: Company, h: dict | None, ip: str, ip_facts: dict, findings: dict,
                 cves: dict, waf: dict, last_scan: str, alive: dict | None = None) -> dict:
    """One CSV row. `h` is the host (None for an IP no known name resolves to)."""
    h = h or {}
    key = (h.get("value") or "").lower()
    ports = sorted(ip_facts.get("ports", {}).items())
    risk = findings or {}
    return {
        "company_id": company.id,
        "company_name": company.name,
        "host": h.get("value") or "",
        "ip": ip,
        "kind": h.get("kind") or "ip",
        "domain": h.get("domain") or "",
        "subdomain": _subdomain_of(h.get("value") or "", h.get("domain") or ""),
        # Names known on this IP, the host itself counted: 1 = the ports are its own.
        "hosts_on_ip": len(ip_facts.get("names", set()) | ({key} if key else set())) if ip else 0,
        "open_ports": ";".join(f"{port}/{service or '?'}" for port, service in ports),
        "risky_ports": ";".join(str(port) for port, _ in ports if port in port_scan.FLAGGED_PORTS),
        "technologies": ";".join(
            f"{t['name']} {t['version']}" if t.get("version") else t["name"]
            for t in h.get("technologies") or []),
        "alive": (alive or {}).get("status") or "unchecked",
        "alive_reason": (alive or {}).get("reason") or "",
        "alive_checked_at": ((alive or {}).get("at") or "")[:10],
        "waf": waf["status"],
        "waf_names": ";".join(waf["names"]),
        "waf_source": waf.get("source") or "",
        "cdn": ";".join(waf["cdn"]),
        "waf_checked_at": (waf["at"] or "")[:10],
        "last_scan": last_scan,
        "risk": h.get("risk") or "",
        "grade": h.get("grade") or "",
        "open_findings": sum(risk.values()),
        **{k: risk.get(k, 0) for k in ("critical", "high", "medium", "low", "info")},
        "cves": cves.get("cves", 0),
        "kev_cves": cves.get("kev", 0),
        "admin_panels": len(h.get("admin_panels") or []),
        "admin_paths": _paths_cell([_path_of(a.get("url")) for a in h.get("admin_panels") or []]),
        "exposed_files": len(h.get("exposed_files") or []),
        "exposed_paths": _paths_cell([_path_of(f.get("path") or f.get("url")) for f in h.get("exposed_files") or []]),
        "endpoints": len(h.get("endpoints") or []),
        "first_seen": (h.get("first_seen") or "")[:10],
        "last_seen": (h.get("last_seen") or "")[:10],
        "is_new": "true" if h.get("is_new") else "false",
        "first_of_host": "",
        "first_of_ip": "",
    }


async def _hosts_export_rows(companies: list[Company]) -> list[dict]:
    payloads = [(c, (await _build_company_hosts(c))["hosts"]) for c in companies]
    names = [h["value"] for _, hosts in payloads for h in hosts]
    waf = await _waf_states(names)
    alive = await _alive_states(names)
    scanned = await _last_scan_dates(names)
    facts = await _ip_facts()
    cves = await _host_cve_counts()
    rows: list[dict] = []
    seen_hosts: set[tuple] = set()
    seen_ips: set[str] = set()
    for company, hosts in payloads:
        findings = await _open_finding_counts(company)
        named = [h for h in hosts if h["kind"] in NAME_KINDS]
        covered: set[str] = set()
        pairs: list[tuple[dict | None, str]] = []
        for h in named:
            ips = sorted(h.get("ips") or []) or [""]      # a host with no IP still gets its row
            covered.update(ips)
            pairs.extend((h, ip) for ip in ips)
        # IPs in the inventory that none of the company's names resolve to.
        pairs.extend((None, h["value"]) for h in hosts if h["kind"] == "ip" and h["value"] not in covered)
        for h, ip in pairs:
            key = ((h or {}).get("value") or ip).lower()
            row = _host_ip_row(company, h, ip, facts.get(ip, {}), findings.get(key, {}) if h else {},
                               cves.get((company.id, key), {}) if h else {}, waf[key],
                               scanned.get(key, ""), alive.get(key))
            host_id = (company.id, key)
            row["first_of_host"] = "true" if h and host_id not in seen_hosts else "false"
            row["first_of_ip"] = "true" if ip and ip not in seen_ips else "false"
            if h:
                seen_hosts.add(host_id)
            if ip:
                seen_ips.add(ip)
            rows.append(row)
    return rows


def _hosts_export_response(rows: list[dict], fmt: str, filename: str) -> Response:
    if fmt == "json":
        return Response(content=json.dumps(rows, ensure_ascii=False, default=str),
                        media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{filename}.json"'})
    buf = io.StringIO()
    writer = _SafeDictWriter(buf, fieldnames=HOSTS_CSV_COLUMNS)
    writer.writeheader()
    writer.writerows(rows)
    return _csv_response(buf.getvalue(), f"{filename}.csv")


FILTER_OPS = ("eq", "ne", "contains", "not_empty", "empty", "gte", "in")
MAX_FILTERS = 5


def _parse_filters(raw: list[str] | None, columns: list[str]) -> list[tuple[str, str, str]]:
    """`column:op:value` strings (repeat the parameter to combine them with AND)
    checked against a closed vocabulary: a known column and a known operation."""
    out: list[tuple[str, str, str]] = []
    for item in raw if isinstance(raw, list) else []:     # a direct call leaves the Query default here
        col, _, rest = item.partition(":")
        op, _, value = rest.partition(":")
        if col not in columns:
            raise HTTPException(status_code=400, detail=f"filter column must be one of: {', '.join(columns)}")
        if op not in FILTER_OPS:
            raise HTTPException(status_code=400, detail=f"filter operation must be one of: {', '.join(FILTER_OPS)}")
        if op in ("eq", "ne", "contains", "gte", "in") and not value.strip():
            raise HTTPException(status_code=400, detail=f"filter '{col}:{op}' needs a value")
        out.append((col, op, value))
    if len(out) > MAX_FILTERS:
        raise HTTPException(status_code=400, detail=f"at most {MAX_FILTERS} filters")
    return out


def _apply_filters(rows: list[dict], filters: list[tuple[str, str, str]]) -> list[dict]:
    """Keep the rows that satisfy every filter. Comparisons ignore case and
    surrounding spaces; `gte` compares numbers and drops cells that are not one;
    `in` takes "a|b|c". Multi-value cells ("a;b") match with `contains`."""
    def keep(row: dict) -> bool:
        for col, op, value in filters:
            cell = str(row.get(col) if row.get(col) is not None else "").strip().lower()
            want = value.strip().lower()
            if op == "eq" and cell != want:
                return False
            if op == "ne" and cell == want:
                return False
            if op == "contains" and want not in cell:
                return False
            if op == "in" and cell not in {v.strip() for v in want.split("|")}:
                return False
            if op == "empty" and cell:
                return False
            if op == "not_empty" and not cell:
                return False
            if op == "gte":
                try:
                    if float(cell) < float(want):
                        return False
                except ValueError:
                    return False
        return True
    return [r for r in rows if keep(r)]


def _filtered_name(name: str, filters: list) -> str:
    return f"{name}_filtered" if filters else name


@app.get("/api/companies/host-inventory/export", dependencies=[Depends(audit_export("hosts"))])
async def export_all_companies_hosts(format: str = Query(default="csv"), filters: list[str] = Query(default=[], alias="filter")):
    """Every host of every company, one row each — ports, technologies, WAF,
    open findings and CVEs in the same row (the asset export is one row per
    asset of each type, so no row carries all of them). `filter=column:op:value`
    (repeatable) keeps only the matching rows, e.g. `filter=waf:eq:no`."""
    if format not in ("csv", "json"):
        raise HTTPException(status_code=400, detail="format must be 'csv' or 'json'")
    wanted = _parse_filters(filters, HOSTS_CSV_COLUMNS)
    rows = _apply_filters(await _hosts_export_rows(await Company.all().order_by("name")), wanted)
    return _hosts_export_response(rows, format, _filtered_name("all_hosts", wanted))


@app.get("/api/companies/{company_id}/host-inventory/export", dependencies=[Depends(audit_export("hosts"))])
async def export_company_hosts(company_id: int, format: str = Query(default="csv"),
                               filters: list[str] = Query(default=[], alias="filter")):
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    if format not in ("csv", "json"):
        raise HTTPException(status_code=400, detail="format must be 'csv' or 'json'")
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", company.name).strip("_") or "company"
    wanted = _parse_filters(filters, HOSTS_CSV_COLUMNS)
    rows = _apply_filters(await _hosts_export_rows([company]), wanted)
    return _hosts_export_response(rows, format, _filtered_name(f"{safe}_hosts", wanted))


# ── Host × path export: every path found on a host, one row each ─────────────
PATHS_CSV_COLUMNS = [
    "company_id", "company_name", "domain", "subdomain", "host", "ips", "type", "path", "url",
    "detail", "http_status", "risk",
]


async def _host_paths_rows(companies: list[Company]) -> list[dict]:
    """Endpoints, admin panels and exposed files of every named host. Joins the
    host + IP export on (company_id, host)."""
    rows: list[dict] = []
    for company in companies:
        for h in (await _build_company_hosts(company))["hosts"]:
            if h["kind"] not in NAME_KINDS:
                continue
            base = {"company_id": company.id, "company_name": company.name, "domain": h.get("domain") or "",
                    "subdomain": _subdomain_of(h["value"], h.get("domain") or ""), "host": h["value"],
                    "ips": ";".join(sorted(h.get("ips") or [])), "url": "", "detail": "", "http_status": "", "risk": ""}
            for e in h.get("endpoints") or []:
                rows.append(base | {"type": "endpoint", "path": _path_of(e.get("path")), "detail": e.get("source") or ""})
            for a in h.get("admin_panels") or []:
                url = a.get("url") or ""
                rows.append(base | {"type": "admin_panel", "path": _path_of(url), "url": url,
                                    "http_status": a["http_status"] if a.get("http_status") is not None else "",
                                    "risk": a.get("severity") or ""})
            for f in h.get("exposed_files") or []:
                rows.append(base | {"type": "exposed_file", "path": _path_of(f.get("path") or f.get("url")), "url": f.get("url") or "",
                                    "detail": f.get("description") or "", "risk": f.get("risk") or ""})
    return rows


def _paths_export_response(rows: list[dict], fmt: str, filename: str) -> Response:
    if fmt == "json":
        return Response(content=json.dumps(rows, ensure_ascii=False, default=str),
                        media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{filename}.json"'})
    buf = io.StringIO()
    writer = _SafeDictWriter(buf, fieldnames=PATHS_CSV_COLUMNS)
    writer.writeheader()
    writer.writerows(rows)
    return _csv_response(buf.getvalue(), f"{filename}.csv")


@app.get("/api/companies/host-paths/export", dependencies=[Depends(audit_export("paths"))])
async def export_all_companies_paths(format: str = Query(default="csv"),
                                     filters: list[str] = Query(default=[], alias="filter")):
    """Every path found on every host (endpoints, admin panels, exposed files),
    one row each, with company / domain / subdomain / host to filter by."""
    if format not in ("csv", "json"):
        raise HTTPException(status_code=400, detail="format must be 'csv' or 'json'")
    wanted = _parse_filters(filters, PATHS_CSV_COLUMNS)
    rows = _apply_filters(await _host_paths_rows(await Company.all().order_by("name")), wanted)
    return _paths_export_response(rows, format, _filtered_name("all_host_paths", wanted))


@app.get("/api/companies/{company_id}/host-paths/export", dependencies=[Depends(audit_export("paths"))])
async def export_company_paths(company_id: int, format: str = Query(default="csv"),
                                filters: list[str] = Query(default=[], alias="filter")):
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    if format not in ("csv", "json"):
        raise HTTPException(status_code=400, detail="format must be 'csv' or 'json'")
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", company.name).strip("_") or "company"
    wanted = _parse_filters(filters, PATHS_CSV_COLUMNS)
    rows = _apply_filters(await _host_paths_rows([company]), wanted)
    return _paths_export_response(rows, format, _filtered_name(f"{safe}_paths", wanted))


# ── Findings export: one row per tracked finding ─────────────────────────────
# The remediation list as a spreadsheet: every status (it is the work list and its history),
# the same filters as the remediation view. New columns go last: sheets that read the
# columns by position keep working.
FINDINGS_CSV_COLUMNS = [
    "company_id", "company_name", "domain", "host", "module", "category", "risk", "status",
    "finding", "first_seen_at", "last_seen_at",
    "status_before", "offline_since",      # set while the host is down (status offline) or once retired
    "fixed_at", "notes", "cve", "technology", "version", "cvss", "kev", "kev_added", "epss",
    "alive", "waf", "ai_verdict", "ai_reason",
]
AI_VERDICTS = ("confirmed", "public_by_design", "noise")
_RISK_SORT = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _host_search(query: str, known) -> Callable[[str, list[str]], bool]:
    """The host search of the host list and remediation (frontend hostSearch): "*.acme.com" is
    its subdomains, a query that is exactly a known host is that host alone, anything else
    a substring of the asset or the extra texts."""
    q = (query or "").strip().lower()
    if not q:
        return lambda value, extra=(): True
    if q.startswith("*.") and len(q) > 2:
        suffix = q[1:]
        return lambda value, extra=(): value.lower().endswith(suffix)
    if any(k.lower() == q for k in known):
        return lambda value, extra=(): value.lower() == q
    return lambda value, extra=(): q in value.lower() or any(q in x.lower() for x in extra)


def _as_list(v) -> list[str]:
    """A repeatable query parameter (a direct call leaves the Query default)."""
    return [x for x in v if isinstance(x, str) and x.strip()] if isinstance(v, list) else []


async def _findings_export_rows(companies: list[Company], statuses=None, categories=None,
                                ai=None, asset: str | None = None, host: str | None = None) -> list[dict]:
    """Tracked findings of the companies' domains, riskiest first. The text is redacted like
    the chat's: a finding line can quote a secret and a spreadsheet gets forwarded. The
    optional filters are the remediation view's: statuses, categories, AI verdicts ("none"
    = not judged) and the asset search."""
    owner = {d.id: (c, d.domain) for c in companies for d in await Domain.filter(company_id=c.id)}
    qs = Finding.filter(domain_id__in=list(owner))
    if statuses:
        qs = qs.filter(status__in=statuses)
    if categories:
        qs = qs.filter(category__in=categories)
    records = await qs
    if ai:
        def verdict(f):
            v = (f.triage or {}).get("verdict")
            return v if v in AI_VERDICTS else "none"
        records = [f for f in records if verdict(f) in ai]
    host = (host or "").strip().lower() if isinstance(host, str) else ""
    if host:        # exactly that asset, as the remediation view's ?host=
        records = [f for f in records if (f.host or owner[f.domain_id][1]).lower() == host]
    if asset:
        match = _host_search(asset, {(f.host or owner[f.domain_id][1]) for f in records})
        records = [f for f in records if match(f.host or owner[f.domain_id][1], [owner[f.domain_id][1], f.text or ""])]
    cve_modules = (VULN_ALERT_MODULE, "frontend_cve")
    cve_hosts = {(f.host or "").lower() for f in records if f.module in cve_modules and f.host}
    wafs = await _waf_states(cve_hosts) if cve_hosts else {}
    alives = await _alive_states(cve_hosts) if cve_hosts else {}
    fe = {f.id: _frontend_cve_info(f.text) for f in records if f.module == "frontend_cve"}
    known = {a.cve_id: a for a in await VulnAlert.filter(
        cve_id__in=sorted({i["cve"] for i in fe.values() if i and i.get("cve")}))} if fe else {}
    records.sort(key=lambda f: (_RISK_SORT.get(f.risk, 9), f.status != "open", owner[f.domain_id][1], f.text or ""))
    rows: list[dict] = []
    for f in records:
        company, apex = owner[f.domain_id]
        ev = f.evidence or {}
        cve = {}
        if f.module == VULN_ALERT_MODULE:
            cve = {"cve": ev.get("cve"), "technology": ev.get("technology"), "version": ev.get("version"),
                   "cvss": ev.get("cvss"), "kev": bool(ev.get("exploited")), "kev_added": ev.get("kev_added"),
                   "epss": ev.get("epss")}
        elif fe.get(f.id):
            info, alert = fe[f.id], known.get(fe[f.id].get("cve") or "")
            cve = {"cve": info.get("cve"), "technology": info.get("technology"), "version": info.get("version"),
                   "cvss": alert.cvss if alert else None, "kev": bool(alert.kev) if alert else None,
                   "kev_added": alert.kev_added if alert and alert.kev else None,
                   "epss": alert.epss if alert else None}
        host_key = (f.host or "").lower()
        alive = alives.get(host_key) if cve else None
        waf = wafs.get(host_key) if cve else None
        triage_v = f.triage or {}
        rows.append({
            "company_id": company.id, "company_name": company.name, "domain": apex,
            "host": f.host or apex, "module": f.module, "category": f.category, "risk": f.risk,
            "status": f.status, "finding": chat_guardrails.redact_secrets(" ".join((f.text or "").split()))[0],
            "first_seen_at": f.first_seen_at.date().isoformat() if f.first_seen_at else "",
            "last_seen_at": f.last_seen_at.date().isoformat() if f.last_seen_at else "",
            "status_before": f.status_before or "",
            "offline_since": f.offline_since.date().isoformat() if f.offline_since else "",
            "fixed_at": f.fixed_at.date().isoformat() if f.fixed_at else "",
            "notes": chat_guardrails.redact_secrets(f.notes or "")[0],
            "cve": cve.get("cve") or "", "technology": cve.get("technology") or "",
            "version": cve.get("version") or "",
            "cvss": cve["cvss"] if cve.get("cvss") is not None else "",
            "kev": ("true" if cve["kev"] else "false") if cve.get("kev") is not None else "",
            "kev_added": cve.get("kev_added") or "",
            "epss": cve["epss"] if cve.get("epss") is not None else "",
            "alive": _host_status_cell(alive) if alive and alive.get("status") != "unchecked" else "",
            "waf": (waf or {}).get("status", "") if waf else "",
            "ai_verdict": triage_v.get("verdict") if triage_v.get("verdict") in AI_VERDICTS else "",
            "ai_reason": triage_v.get("reason") or "",
        })
    return rows


def _findings_export_response(rows: list[dict], fmt: str, filename: str) -> Response:
    if fmt == "json":
        return Response(content=json.dumps(rows, ensure_ascii=False, default=str), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{filename}.json"'})
    buf = io.StringIO()
    writer = _SafeDictWriter(buf, fieldnames=FINDINGS_CSV_COLUMNS)
    writer.writeheader()
    writer.writerows(rows)
    return _csv_response(buf.getvalue(), f"{filename}.csv")


@app.get("/api/companies/findings/export", dependencies=[Depends(audit_export("findings"))])
async def export_all_companies_findings(format: str = Query(default="csv"),
                                        filters: list[str] = Query(default=[], alias="filter"),
                                        status: list[str] = Query(default=[]),
                                        category: list[str] = Query(default=[]),
                                        ai: list[str] = Query(default=[]),
                                        company_id: list[int] = Query(default=[]),
                                        asset: str | None = Query(default=None),
                                        host: str | None = Query(default=None)):
    """Every tracked finding of every company (or of the `company_id`s given), one row each.
    status / category / ai / asset narrow it as the remediation view does; `filter=column:op:value`
    (repeatable) keeps the matching rows, e.g. `filter=risk:eq:critical`."""
    if format not in ("csv", "json"):
        raise HTTPException(status_code=400, detail="format must be 'csv' or 'json'")
    wanted = _parse_filters(filters, FINDINGS_CSV_COLUMNS)
    companies = await Company.all().order_by("name")
    ids = [i for i in company_id if isinstance(i, int)] if isinstance(company_id, list) else []
    if ids:
        companies = [c for c in companies if c.id in ids]
    rows = await _findings_export_rows(companies, _as_list(status), _as_list(category), _as_list(ai),
                                       asset if isinstance(asset, str) else None, host)
    narrowed = wanted or _as_list(status) or _as_list(category) or _as_list(ai) or ids or (isinstance(asset, str) and asset) or (isinstance(host, str) and host)
    return _findings_export_response(_apply_filters(rows, wanted), format, _filtered_name("all_findings", narrowed))


@app.get("/api/companies/{company_id}/findings/export", dependencies=[Depends(audit_export("findings"))])
async def export_company_findings(company_id: int, format: str = Query(default="csv"),
                                  filters: list[str] = Query(default=[], alias="filter"),
                                  status: list[str] = Query(default=[]),
                                  category: list[str] = Query(default=[]),
                                  ai: list[str] = Query(default=[]),
                                  asset: str | None = Query(default=None),
                                  host: str | None = Query(default=None)):
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    if format not in ("csv", "json"):
        raise HTTPException(status_code=400, detail="format must be 'csv' or 'json'")
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", company.name).strip("_") or "company"
    wanted = _parse_filters(filters, FINDINGS_CSV_COLUMNS)
    rows = await _findings_export_rows([company], _as_list(status), _as_list(category), _as_list(ai),
                                       asset if isinstance(asset, str) else None, host)
    narrowed = wanted or _as_list(status) or _as_list(category) or _as_list(ai) or (isinstance(asset, str) and asset) or (isinstance(host, str) and host)
    return _findings_export_response(_apply_filters(rows, wanted), format, _filtered_name(f"{safe}_findings", narrowed))


# ── Declarative exports: scans and leaked emails ────────────────────────────────────
# A dataset is a name, a route, its columns and a row builder. The two download
# endpoints (all companies / one company), the filters and the chat's export_csv
# tool come from that description, so adding a dataset is a builder plus a line.
SCANS_CSV_COLUMNS = [
    "company_id", "company_name", "domain", "target", "kind", "status", "grade", "score",
    "started_at", "completed_at",
]
EMAILS_CSV_COLUMNS = [
    "company_id", "company_name", "domain", "email", "in_leak", "leak_records", "leak_sources",
    "first_leak", "last_leak", "scan_completed_at",
]


def _day(value) -> str:
    return value.date().isoformat() if value else ""


async def _scans_export_rows(companies: list[Company]) -> list[dict]:
    owner = {d.id: (c, d.domain) for c in companies for d in await Domain.filter(company_id=c.id)}
    rows: list[dict] = []
    for sid, dom_id, target, kind, status, card, started, completed in await Scan.filter(
            domain_id__in=list(owner)).order_by("-started_at").values_list(
            "id", "domain_id", "scan_target", "kind", "status", "scorecard", "started_at", "completed_at"):
        company, apex = owner[dom_id]
        card = card or {}
        rows.append({
            "company_id": company.id, "company_name": company.name, "domain": apex,
            "target": target or apex, "kind": kind, "status": status,
            "grade": card.get("grade") or "", "score": card.get("score") if card.get("score") is not None else "",
            "started_at": started.isoformat(timespec="seconds") if started else "",
            "completed_at": completed.isoformat(timespec="seconds") if completed else "",
        })
    return rows


async def _emails_export_rows(companies: list[Company]) -> list[dict]:
    """Email addresses found for each domain (breach module of its latest completed
    full scan) with what IntelX knows about them. They come only from scan results
    — never from the platform's own users — and carry the address and counts, never
    a credential or the leaked file's name. One scan's JSON is read at a time."""
    rows: list[dict] = []
    for company in companies:
        for dom in await Domain.filter(company_id=company.id).order_by("domain"):
            latest = await Scan.filter(domain_id=dom.id, status="completed", kind="full").order_by(
                "-completed_at", "-started_at").values_list("id", "completed_at")
            if not latest:
                continue
            sid, completed = latest[0]
            result = (await Scan.filter(id=sid).values_list("result", flat=True))[0] or {}
            breach = (result.get("modules") or {}).get("breach") or {}
            leaks = {str(e.get("email", "")).lower(): e for e in (breach.get("intelx") or {}).get("leaked") or []
                     if isinstance(e, dict)}
            for email in sorted({str(e).lower() for e in breach.get("all_emails") or []} | set(leaks)):
                leak = leaks.get(email)
                rows.append({
                    "company_id": company.id, "company_name": company.name, "domain": dom.domain, "email": email,
                    "in_leak": "yes" if leak else "no", "leak_records": leak.get("records", "") if leak else "",
                    "leak_sources": ";".join(leak.get("sources") or []) if leak else "",
                    "first_leak": (leak.get("first") or "") if leak else "",
                    "last_leak": (leak.get("last") or "") if leak else "",
                    "scan_completed_at": _day(completed),
                })
    return rows


def _rows_export_response(rows: list[dict], fmt: str, filename: str, columns: list[str]) -> Response:
    if fmt == "json":
        return Response(content=json.dumps(rows, ensure_ascii=False, default=str), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{filename}.json"'})
    buf = io.StringIO()
    writer = _SafeDictWriter(buf, fieldnames=columns)
    writer.writeheader()
    writer.writerows(rows)
    return _csv_response(buf.getvalue(), f"{filename}.csv")


def _register_csv_export(name: str, route: str, columns: list[str], build) -> None:
    async def export_all(format: str = Query(default="csv"), filters: list[str] = Query(default=[], alias="filter")):
        if format not in ("csv", "json"):
            raise HTTPException(status_code=400, detail="format must be 'csv' or 'json'")
        wanted = _parse_filters(filters, columns)
        rows = _apply_filters(await build(list(await Company.all().order_by("name"))), wanted)
        return _rows_export_response(rows, format, _filtered_name(f"all_{name}", wanted), columns)

    async def export_one(company_id: int, format: str = Query(default="csv"),
                         filters: list[str] = Query(default=[], alias="filter")):
        company = await Company.get_or_none(id=company_id)
        if company is None:
            raise HTTPException(status_code=404, detail="Company not found")
        if format not in ("csv", "json"):
            raise HTTPException(status_code=400, detail="format must be 'csv' or 'json'")
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", company.name).strip("_") or "company"
        wanted = _parse_filters(filters, columns)
        rows = _apply_filters(await build([company]), wanted)
        return _rows_export_response(rows, format, _filtered_name(f"{safe}_{name}", wanted), columns)

    audited = [Depends(audit_export(name))]
    app.add_api_route(f"/api/companies/{route}/export", export_all, methods=["GET"], name=f"export_all_{name}",
                      dependencies=audited)
    app.add_api_route(f"/api/companies/{{company_id}}/{route}/export", export_one, methods=["GET"],
                      name=f"export_company_{name}", dependencies=audited)


_register_csv_export("scans", "scans", SCANS_CSV_COLUMNS, _scans_export_rows)
_register_csv_export("emails", "emails", EMAILS_CSV_COLUMNS, _emails_export_rows)


SUMMARY_CSV_COLUMNS = [
    "company_id", "company_name", "domains", "subdomains", "ips",
    "endpoints", "technologies", "admin_panels", "exposed_files",
    "open_ports", "apps", "neighbors", "new_last_cycle",
]


@app.get("/api/companies/assets/export/summary")
async def export_all_companies_assets_summary(format: str = Query(default="csv")):
    if format not in ("csv", "json"):
        raise HTTPException(status_code=400, detail="format must be 'csv' or 'json'")
    companies = await Company.all().order_by("name")
    rows = []
    for company in companies:
        payload = await _build_company_assets(company)
        summary = payload["summary"]
        rows.append({
            "company_id": company.id,
            "company_name": company.name,
            **{k: summary[k] for k in SUMMARY_CSV_COLUMNS if k in summary},
        })
    if format == "json":
        return Response(
            content=json.dumps(rows, ensure_ascii=False, default=str),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="assets_summary_by_company.json"'},
        )
    buf = io.StringIO()
    writer = _SafeDictWriter(buf, fieldnames=SUMMARY_CSV_COLUMNS)
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return _csv_response(buf.getvalue(), "assets_summary_by_company.csv")


ALL_ASSETS_CSV_COLUMNS = ["company_id", "company_name", *ASSETS_CSV_COLUMNS]


@app.get("/api/companies/assets/export/all", dependencies=[Depends(audit_export("assets"))])
async def export_all_companies_assets(format: str = Query(default="csv")):
    if format not in ("csv", "json"):
        raise HTTPException(status_code=400, detail="format must be 'csv' or 'json'")
    companies = await Company.all().order_by("name")
    rows = []
    for company in companies:
        payload = await _build_company_assets(company)
        for row in _assets_csv_rows(payload):
            rows.append({"company_id": company.id, "company_name": company.name, **row})
    if format == "json":
        return Response(
            content=json.dumps(rows, ensure_ascii=False, default=str),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="all_assets.json"'},
        )
    buf = io.StringIO()
    writer = _SafeDictWriter(buf, fieldnames=ALL_ASSETS_CSV_COLUMNS)
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return _csv_response(buf.getvalue(), "all_assets.csv")


@app.get("/api/companies/{company_id}/assets/export", dependencies=[Depends(audit_export("assets"))])
async def export_company_assets(company_id: int, format: str = Query(default="csv")):
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    if format not in ("csv", "json"):
        raise HTTPException(status_code=400, detail="format must be 'csv' or 'json'")
    payload = await _build_company_assets(company)
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", company.name).strip("_") or "company"
    if format == "json":
        return Response(
            content=json.dumps(payload, ensure_ascii=False, default=str),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{safe_name}_assets.json"'},
        )
    buf = io.StringIO()
    writer = _SafeDictWriter(buf, fieldnames=ASSETS_CSV_COLUMNS)
    writer.writeheader()
    for row in _assets_csv_rows(payload):
        writer.writerow(row)
    return _csv_response(buf.getvalue(), f"{safe_name}_assets.csv")


# ── Inventory diff between two arbitrary points ──────────────────────────────
ASSET_TYPE_GROUPS = {
    "subdomain": "subdomains",
    "ip": "ips",
    "endpoint": "endpoints",
    "technology": "technologies",
    "admin_panel": "admin_panels",
    "exposed_file": "exposed_files",
    "port": "ports",
    "app": "apps",
    "neighbor": "neighbors",
}


async def _resolve_scan_point(point: str, domain_ids: list[int]) -> Scan | None:
    """Resolve a scan_id or ISO datetime to the company's nearest completed scan."""
    scan = await Scan.filter(id=point, domain_id__in=domain_ids, status="completed",
                             kind__in=["full", "discover"]).first()
    if scan is not None:
        return scan
    try:
        dt = datetime.fromisoformat(point.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    scans = await Scan.filter(domain_id__in=domain_ids, status="completed",
                              kind__in=["full", "discover"])
    candidates = [s for s in scans if s.completed_at is not None]
    if not candidates:
        return None
    return min(candidates, key=lambda s: abs((s.completed_at - dt).total_seconds()))


@app.get("/api/companies/{company_id}/assets/diff")
async def company_assets_diff(
    company_id: int,
    from_point: str = Query(alias="from"),
    to_point: str = Query(alias="to"),
):
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    domain_ids = [d.id for d in await Domain.filter(company_id=company_id)]
    if not domain_ids:
        raise HTTPException(status_code=409, detail="No domains registered for this company")

    from_scan = await _resolve_scan_point(from_point, domain_ids)
    to_scan = await _resolve_scan_point(to_point, domain_ids)
    if from_scan is None or to_scan is None:
        raise HTTPException(status_code=409, detail="Not enough completed scans to resolve the requested range")
    if not from_scan.completed_at or not to_scan.completed_at or to_scan.completed_at <= from_scan.completed_at:
        raise HTTPException(status_code=409, detail="'to' must resolve to a scan later than 'from'")

    from_at, to_at = from_scan.completed_at, to_scan.completed_at
    assets = await Asset.filter(domain_id__in=domain_ids)
    apexes = {d.id: d.domain for d in await Domain.filter(id__in=domain_ids)}
    host_scans = await asset_hosts.host_scan_times(list(apexes), until=to_at)
    added: dict[str, list[str]] = {group: [] for group in ASSET_TYPE_GROUPS.values()}
    removed: dict[str, list[str]] = {group: [] for group in ASSET_TYPE_GROUPS.values()}
    for asset in assets:
        group = ASSET_TYPE_GROUPS.get(asset.type)
        if group is None:
            continue
        apex = apexes.get(asset.domain_id, "")
        if asset.first_seen_at and from_at < asset.first_seen_at <= to_at:
            added[group].append(asset_hosts.label(asset, apex, asset.value))
        elif (asset.last_seen_at and from_at < asset.last_seen_at <= to_at
              and asset.first_seen_at and asset.first_seen_at <= from_at):
            # A subdomain's technology/path is only gone if a later scan of
            # that host did not see it; the apex scan never looks there.
            if asset_hosts.on_subdomain(asset, apex):
                times = host_scans.get((asset.domain_id, asset.host), [])
                if not times or times[0] <= asset.last_seen_at:
                    continue
            removed[group].append(asset_hosts.label(asset, apex, asset.value))
    for group in added:
        added[group].sort()
        removed[group].sort()

    # Modified: metadata changes recorded in AssetHistory within the range.
    # Collapse repeated rows per (asset, field): earliest old -> latest new.
    history = await AssetHistory.filter(
        asset__domain_id__in=domain_ids,
        changed_at__gt=from_at,
        changed_at__lte=to_at,
    ).select_related("asset").order_by("changed_at", "id")
    modified: dict[str, list[dict]] = {group: [] for group in ASSET_TYPE_GROUPS.values()}
    collapsed: dict[tuple[int, str], dict] = {}
    for row in history:
        group = ASSET_TYPE_GROUPS.get(row.asset.type)
        if group is None:
            continue
        old_meta, new_meta = row.old_metadata or {}, row.new_metadata or {}
        for field in sorted((set(old_meta) | set(new_meta)) - {"ports_scanned"}):
            if old_meta.get(field) == new_meta.get(field):
                continue
            key = (row.asset_id, field)
            entry = collapsed.setdefault(key, {
                "value": asset_hosts.label(row.asset, apexes.get(row.asset.domain_id, ""), row.asset.value),
                "field": field,
                "old": old_meta.get(field),
                "new": new_meta.get(field),
                "_group": group,
            })
            entry["new"] = new_meta.get(field)
    for entry in collapsed.values():
        if entry["old"] != entry["new"]:
            group = entry.pop("_group")
            modified[group].append(entry)
    for group in modified:
        modified[group].sort(key=lambda e: (e["value"], e["field"]))

    from_score = (from_scan.scorecard or {}).get("score")
    to_score = (to_scan.scorecard or {}).get("score")
    return {
        "from_scan_at": from_at.isoformat(),
        "to_scan_at": to_at.isoformat(),
        "added": added,
        "removed": removed,
        "modified": modified,
        "score_change": {
            "from_grade": (from_scan.scorecard or {}).get("grade"),
            "to_grade": (to_scan.scorecard or {}).get("grade"),
            "delta": (to_score - from_score) if from_score is not None and to_score is not None else None,
        },
    }


def _parse_period_bound(value: str, end: bool) -> datetime:
    """'YYYY-MM-DD' (a whole day) or an ISO datetime. An end date is inclusive."""
    v = (value or "").strip()
    try:
        if len(v) == 10:
            day = datetime.fromisoformat(v).replace(tzinfo=timezone.utc)
            return day + timedelta(days=1) - timedelta(microseconds=1) if end else day
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid date '{value}' — use YYYY-MM-DD or ISO 8601")
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


@app.get("/api/companies/{company_id}/changes")
async def company_changes(company_id: int, from_: str = Query(alias="from"), to: str = Query()):
    """What changed in a company between two DATES, independent of which scans
    ran: new/removed/modified assets (endpoints, ports, apps, subdomains...) and
    new/resolved findings. Unlike /assets/diff it never snaps the dates to a
    scan, so it works for any window — an empty result just means nothing changed."""
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    from_at, to_at = _parse_period_bound(from_, end=False), _parse_period_bound(to, end=True)
    if to_at <= from_at:
        raise HTTPException(status_code=400, detail="'to' must be later than 'from'")
    domains = await Domain.filter(company_id=company_id)
    if not domains:
        raise HTTPException(status_code=409, detail="No domains registered for this company")
    dom_names = {d.id: d.domain for d in domains}
    domain_ids = list(dom_names)

    all_scans = await Scan.filter(
        domain_id__in=domain_ids, status="completed", kind__in=["full", "discover"],
        completed_at__lte=to_at,
    ).order_by("completed_at")
    latest_by_domain: dict[int, Scan] = {}          # latest completed scan <= to
    baseline_by_domain: dict[int, Scan] = {}        # latest completed scan <= from
    in_period: list[Scan] = []
    for sc in all_scans:
        latest_by_domain[sc.domain_id] = sc
        if sc.completed_at <= from_at:
            baseline_by_domain[sc.domain_id] = sc
        else:
            in_period.append(sc)

    host_scans = await asset_hosts.host_scan_times(domain_ids, until=to_at)
    groups = list(ASSET_TYPE_GROUPS.values())
    added: dict[str, list[str]] = {g: [] for g in groups}
    removed: dict[str, list[str]] = {g: [] for g in groups}
    for asset in await Asset.filter(domain_id__in=domain_ids):
        group = ASSET_TYPE_GROUPS.get(asset.type)
        if group is None:
            continue
        meta = asset.metadata or {}
        shown = (meta.get("name") or asset.value.split(":", 1)[-1]) if asset.type == "app" else asset.value
        shown = asset_hosts.label(asset, dom_names.get(asset.domain_id, ""), shown)
        if asset.first_seen_at and from_at < asset.first_seen_at <= to_at:
            added[group].append(shown)
        elif (asset.first_seen_at and asset.first_seen_at <= from_at and not meta.get("manual")
              and asset.last_seen_at and from_at <= asset.last_seen_at):
            # Gone: last seen inside the period AND a later scan (still within it)
            # ran without seeing it. Without that scan we can't say it left.
            if asset_hosts.on_subdomain(asset, dom_names.get(asset.domain_id, "")):
                times = host_scans.get((asset.domain_id, asset.host), [])
                latest_at = times[0] if times else None
            else:
                latest = latest_by_domain.get(asset.domain_id)
                latest_at = latest.completed_at if latest else None
            if latest_at and latest_at > asset.last_seen_at and asset.last_seen_at <= to_at:
                removed[group].append(shown)
    for g in groups:
        added[g].sort(); removed[g].sort()

    history = await AssetHistory.filter(
        asset__domain_id__in=domain_ids, changed_at__gt=from_at, changed_at__lte=to_at,
    ).select_related("asset").order_by("changed_at", "id")
    modified: dict[str, list[dict]] = {g: [] for g in groups}
    collapsed: dict[tuple[int, str], dict] = {}
    for row in history:
        group = ASSET_TYPE_GROUPS.get(row.asset.type)
        if group is None:
            continue
        old_meta, new_meta = row.old_metadata or {}, row.new_metadata or {}
        for field in sorted((set(old_meta) | set(new_meta)) - {"ports_scanned"}):
            if old_meta.get(field) == new_meta.get(field):
                continue
            entry = collapsed.setdefault((row.asset_id, field), {
                "value": asset_hosts.label(row.asset, dom_names.get(row.asset.domain_id, ""), row.asset.value),
                "field": field,
                "old": old_meta.get(field), "new": new_meta.get(field), "_group": group,
            })
            entry["new"] = new_meta.get(field)
    for entry in collapsed.values():
        if entry["old"] != entry["new"]:
            modified[entry.pop("_group")].append(entry)
    for g in groups:
        modified[g].sort(key=lambda e: (e["value"], e["field"]))

    def _finding_row(f: Finding) -> dict:
        return {"domain": dom_names.get(f.domain_id, ""), "module": f.module, "text": f.text,
                "risk": f.risk, "category": f.category, "status": f.status,
                "first_seen_at": f.first_seen_at.isoformat() if f.first_seen_at else None,
                "fixed_at": f.fixed_at.isoformat() if f.fixed_at else None}

    risk_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    new_f = await Finding.filter(domain_id__in=domain_ids, first_seen_at__gt=from_at, first_seen_at__lte=to_at)
    res_f = await Finding.filter(domain_id__in=domain_ids, status="fixed", fixed_at__gt=from_at, fixed_at__lte=to_at)
    sort_key = lambda f: (risk_rank.get(f.risk, 9), f.domain_id, f.text)
    cap = 300

    def _avg(by_domain: dict[int, Scan]) -> float | None:
        scores = [(sc.scorecard or {}).get("score") for sc in by_domain.values()]
        scores = [x for x in scores if isinstance(x, (int, float))]
        return round(sum(scores) / len(scores)) if scores else None

    score_from, score_to = _avg(baseline_by_domain), _avg(latest_by_domain)
    return {
        "from_at": from_at.isoformat(),
        "to_at": to_at.isoformat(),
        "from_scan_at": from_at.isoformat(),
        "to_scan_at": to_at.isoformat(),
        "scans_in_period": {
            "count": len(in_period),
            "items": [{"domain": dom_names.get(sc.domain_id, ""), "kind": sc.kind,
                       "completed_at": sc.completed_at.isoformat()} for sc in in_period[-50:]],
        },
        "added": added, "removed": removed, "modified": modified,
        "findings": {
            "new": [_finding_row(f) for f in sorted(new_f, key=sort_key)[:cap]],
            "resolved": [_finding_row(f) for f in sorted(res_f, key=sort_key)[:cap]],
            "new_total": len(new_f), "resolved_total": len(res_f),
        },
        "score_change": {
            "from_grade": _grade_of_score(score_from) if score_from is not None else None,
            "to_grade": _grade_of_score(score_to) if score_to is not None else None,
            "delta": (score_to - score_from) if score_from is not None and score_to is not None else None,
        },
    }


# ── Schedules ──────────────────────────────────────────────────────────────────
def _schedule_response(domain_id: int, schedule: Schedule | None) -> dict:
    if schedule is None:
        return {"domain_id": domain_id, "interval_hours": None, "enabled": False,
                "agent_mode": False, "next_run_at": None,
                "discover_enabled": False, "discover_interval_hours": None,
                "next_discover_at": None}
    return {
        "domain_id": domain_id,
        "interval_hours": schedule.interval_hours,
        "enabled": schedule.enabled,
        "agent_mode": schedule.agent_mode,
        "next_run_at": schedule.next_run_at,
        "discover_enabled": schedule.discover_enabled,
        "discover_interval_hours": schedule.discover_interval_hours,
        "next_discover_at": schedule.next_discover_at,
    }


def _apply_schedule_request(schedule: Schedule, request: ScheduleRequest) -> None:
    """Mutate a Schedule row from a ScheduleRequest (None fields are kept)."""
    now = datetime.now(timezone.utc)
    if request.interval_hours is not None:
        schedule.interval_hours = request.interval_hours
    if request.enabled is not None:
        schedule.enabled = request.enabled
        schedule.next_run_at = now + timedelta(hours=schedule.interval_hours) if request.enabled else None
    elif request.interval_hours is not None and schedule.enabled:
        # Interval changed on an active schedule: restart the countdown.
        schedule.next_run_at = now + timedelta(hours=schedule.interval_hours)
    if request.agent_mode is not None:
        schedule.agent_mode = request.agent_mode
    if request.discover_interval_hours is not None:
        schedule.discover_interval_hours = request.discover_interval_hours
    if request.discover_enabled is not None:
        schedule.discover_enabled = request.discover_enabled
        if request.discover_enabled and schedule.discover_interval_hours:
            schedule.next_discover_at = now + timedelta(hours=schedule.discover_interval_hours)
        elif not request.discover_enabled:
            schedule.next_discover_at = None


@app.put("/api/domains/{domain_id}/schedule", dependencies=[Depends(require_role("operator", "admin"))])
async def upsert_schedule(domain_id: int, request: ScheduleRequest):
    dom = await Domain.get_or_none(id=domain_id)
    if dom is None:
        raise HTTPException(status_code=404, detail="Domain not found")
    schedule = await Schedule.get_or_none(domain_id=domain_id)
    if schedule is None:
        schedule = Schedule(domain_id=domain_id, interval_hours=24, enabled=False)
    _apply_schedule_request(schedule, request)
    await schedule.save()
    return _schedule_response(domain_id, schedule)


@app.get("/api/domains/{domain_id}/schedule")
async def get_schedule(domain_id: int):
    dom = await Domain.get_or_none(id=domain_id)
    if dom is None:
        raise HTTPException(status_code=404, detail="Domain not found")
    schedule = await Schedule.get_or_none(domain_id=domain_id)
    return _schedule_response(domain_id, schedule)


# ── App settings ───────────────────────────────────────────────────────────────
class SettingsUpdateRequest(BaseModel):
    enabled_modules: dict[str, bool] | None = None
    breach_sources: dict[str, bool] | None = None
    agent_default_steps: int | None = None
    default_interval_hours: int | None = None
    agent_mode_default: bool | None = None
    auto_discover_domains: bool | None = None
    smart_fuzz_enabled: bool | None = None
    smart_fuzz_max_requests: int | None = None
    discovery_enabled: bool | None = None
    vuln_scan_enabled: bool | None = None
    default_discover_interval_hours: int | None = None
    skip_discovery_default: bool | None = None
    chain_eval_enabled: bool | None = None
    chain_eval_max_targets: int | None = None
    chain_eval_fuzz: bool | None = None
    chain_eval_scope: str | None = None
    fanout_enabled: bool | None = None
    fanout_max_targets: int | None = None
    fanout_scope: str | None = None
    fanout_ips_with_host: bool | None = None
    coverage_auto_enabled: bool | None = None
    coverage_window_start: str | None = None
    coverage_window_end: str | None = None
    coverage_timezone: str | None = None
    coverage_daily_cap: int | None = None
    coverage_batch: int | None = None
    coverage_stale_days: int | None = None
    coverage_include_ips: bool | None = None
    coverage_recheck_down_days: int | None = None
    coverage_company_cap: int | None = None
    ai_domain_suggestions: bool | None = None
    mobile_apps_by_name: bool | None = None
    browser_detect_enabled: bool | None = None
    constellation_enabled: bool | None = None
    user_agent: str | None = None
    audit_retention_days: int | None = None
    triage_enabled: bool | None = None
    learned_auto_approve: bool | None = None
    vuln_feed_interval_hours: int | None = None
    vuln_verify_enabled: bool | None = None
    vuln_verify_auto: bool | None = None
    intelx_enabled: bool | None = None
    intelx_max_emails: int | None = None
    tools_subfinder: bool | None = None
    tools_httpx: bool | None = None
    tools_katana: bool | None = None
    tools_naabu: bool | None = None
    tools_trufflehog: bool | None = None

    @field_validator("intelx_max_emails")
    @classmethod
    def validate_intelx_max(cls, v: int | None) -> int | None:
        if v is not None and not (1 <= v <= 100):
            raise ValueError("intelx_max_emails must be 1..100")
        return v

    @field_validator("vuln_feed_interval_hours")
    @classmethod
    def validate_vuln_feed(cls, v: int | None) -> int | None:
        if v is not None and not (0 <= v <= 168):
            raise ValueError("vuln_feed_interval_hours must be 0..168")
        return v

    @field_validator("agent_default_steps")
    @classmethod
    def validate_steps(cls, v: int | None) -> int | None:
        if v is not None and v < 1:
            raise ValueError("agent_default_steps must be >= 1")
        return v

    @field_validator("chain_eval_max_targets")
    @classmethod
    def validate_chain_max(cls, v: int | None) -> int | None:
        if v is not None and not (1 <= v <= 50):
            raise ValueError("chain_eval_max_targets must be 1..50")
        return v

    @field_validator("chain_eval_scope")
    @classmethod
    def validate_chain_scope(cls, v: str | None) -> str | None:
        if v is not None and v not in ("new", "all"):
            raise ValueError("chain_eval_scope must be 'new' or 'all'")
        return v

    @field_validator("coverage_window_start", "coverage_window_end")
    @classmethod
    def validate_coverage_time(cls, v: str | None) -> str | None:
        if v is not None and not coverage_auto.valid_hhmm(v):
            raise ValueError("the coverage window needs HH:MM times")
        return v.strip() if v else v

    @field_validator("coverage_timezone")
    @classmethod
    def validate_coverage_tz(cls, v: str | None) -> str | None:
        if v is not None and not coverage_auto.valid_timezone(v):
            raise ValueError("coverage_timezone must be an IANA name such as America/Santiago")
        return v

    @field_validator("coverage_daily_cap", "coverage_company_cap")
    @classmethod
    def validate_coverage_caps(cls, v: int | None, info) -> int | None:
        low = 1 if info.field_name == "coverage_daily_cap" else 0
        if v is not None and not (low <= v <= 5000):
            raise ValueError(f"{info.field_name} must be {low}..5000")
        return v

    @field_validator("coverage_batch")
    @classmethod
    def validate_coverage_batch(cls, v: int | None) -> int | None:
        if v is not None and not (1 <= v <= 30):
            raise ValueError("coverage_batch must be 1..30")
        return v

    @field_validator("coverage_stale_days")
    @classmethod
    def validate_coverage_stale(cls, v: int | None) -> int | None:
        if v is not None and not (1 <= v <= 365):
            raise ValueError("coverage_stale_days must be 1..365")
        return v

    @field_validator("coverage_recheck_down_days")
    @classmethod
    def validate_coverage_recheck(cls, v: int | None) -> int | None:
        if v is not None and not (1 <= v <= 90):
            raise ValueError("coverage_recheck_down_days must be 1..90")
        return v

    @field_validator("fanout_max_targets")
    @classmethod
    def validate_fanout_max(cls, v: int | None) -> int | None:
        if v is not None and not (1 <= v <= 30):
            raise ValueError("fanout_max_targets must be 1..30")
        return v

    @field_validator("fanout_scope")
    @classmethod
    def validate_fanout_scope(cls, v: str | None) -> str | None:
        if v is not None and v not in ("new", "changed", "new_or_changed", "all_alive"):
            raise ValueError("fanout_scope must be 'new', 'changed', 'new_or_changed' or 'all_alive'")
        return v

    @field_validator("default_interval_hours")
    @classmethod
    def validate_interval(cls, v: int | None) -> int | None:
        if v is not None and v < 1:
            raise ValueError("default_interval_hours must be >= 1")
        return v

    @field_validator("default_discover_interval_hours")
    @classmethod
    def validate_discover_interval(cls, v: int | None) -> int | None:
        if v is not None and v < 1:
            raise ValueError("default_discover_interval_hours must be >= 1")
        return v

    @field_validator("user_agent")
    @classmethod
    def validate_user_agent(cls, v: str | None) -> str | None:
        if v is None:
            return v
        v = v.strip()
        if v and clean_user_agent(v) is None:
            raise ValueError(f"user_agent must be single-line printable ASCII, up to {MAX_USER_AGENT_LEN} characters")
        return v  # "" resets to the default

    @field_validator("smart_fuzz_max_requests")
    @classmethod
    def validate_fuzz_max(cls, v: int | None) -> int | None:
        if v is not None and not (1 <= v <= SMART_FUZZ_MAX_REQUESTS_CAP):
            raise ValueError(f"smart_fuzz_max_requests must be 1..{SMART_FUZZ_MAX_REQUESTS_CAP}")
        return v


@app.get("/api/settings")
async def get_settings():
    return _settings_payload(await _load_settings())


@app.put("/api/settings")
async def update_settings(request: SettingsUpdateRequest, user=Depends(require_role("admin"))):
    current = await _load_settings()
    enabled_modules = None
    if request.enabled_modules is not None:
        unknown = sorted(set(request.enabled_modules) - set(SCAN_MODULE_NAMES))
        if unknown:
            raise HTTPException(status_code=400, detail=f"Unknown module(s): {', '.join(unknown)}")
        # The UI sends only the module that changed: keep the others as they are
        # (storing the partial map used to switch every other module back on).
        enabled_modules = {**current["enabled_modules"], **request.enabled_modules}
    breach_sources = None
    if request.breach_sources is not None:
        unknown = sorted(set(request.breach_sources) - set(breach_check.SOURCES))
        if unknown:
            raise HTTPException(status_code=400, detail=f"Unknown breach source(s): {', '.join(unknown)}")
        if (enabled_modules or current["enabled_modules"]).get("breach") is False:
            raise HTTPException(status_code=409,
                                detail="Turn on the Breaches & leaks module before changing its sources")
        # A partial change keeps the switches it does not mention.
        breach_sources = {**current["breach_sources"], **request.breach_sources}
    updates = {
        "enabled_modules": enabled_modules,
        "breach_sources": breach_sources,
        "agent_default_steps": request.agent_default_steps,
        "default_interval_hours": request.default_interval_hours,
        "agent_mode_default": request.agent_mode_default,
        "auto_discover_domains": request.auto_discover_domains,
        "smart_fuzz_enabled": request.smart_fuzz_enabled,
        "smart_fuzz_max_requests": request.smart_fuzz_max_requests,
        "discovery_enabled": request.discovery_enabled,
        "vuln_scan_enabled": request.vuln_scan_enabled,
        "default_discover_interval_hours": request.default_discover_interval_hours,
        "skip_discovery_default": request.skip_discovery_default,
        "chain_eval_enabled": request.chain_eval_enabled,
        "chain_eval_max_targets": request.chain_eval_max_targets,
        "chain_eval_fuzz": request.chain_eval_fuzz,
        "chain_eval_scope": request.chain_eval_scope,
        "fanout_enabled": request.fanout_enabled,
        "fanout_max_targets": request.fanout_max_targets,
        "fanout_scope": request.fanout_scope,
        "fanout_ips_with_host": request.fanout_ips_with_host,
        "coverage_auto_enabled": request.coverage_auto_enabled,
        "coverage_window_start": request.coverage_window_start,
        "coverage_window_end": request.coverage_window_end,
        "coverage_timezone": request.coverage_timezone,
        "coverage_daily_cap": request.coverage_daily_cap,
        "coverage_batch": request.coverage_batch,
        "coverage_stale_days": request.coverage_stale_days,
        "coverage_include_ips": request.coverage_include_ips,
        "coverage_recheck_down_days": request.coverage_recheck_down_days,
        "coverage_company_cap": request.coverage_company_cap,
        "ai_domain_suggestions": request.ai_domain_suggestions,
        "mobile_apps_by_name": request.mobile_apps_by_name,
        "browser_detect_enabled": request.browser_detect_enabled,
        "constellation_enabled": request.constellation_enabled,
        "user_agent": request.user_agent,
        "audit_retention_days": request.audit_retention_days,
        "triage_enabled": request.triage_enabled,
        "learned_auto_approve": request.learned_auto_approve,
        "vuln_feed_interval_hours": request.vuln_feed_interval_hours,
        "vuln_verify_enabled": request.vuln_verify_enabled,
        "vuln_verify_auto": request.vuln_verify_auto,
        "intelx_enabled": request.intelx_enabled,
        "intelx_max_emails": request.intelx_max_emails,
        "tools_subfinder": request.tools_subfinder,
        "tools_httpx": request.tools_httpx,
        "tools_katana": request.tools_katana,
        "tools_naabu": request.tools_naabu,
        "tools_trufflehog": request.tools_trufflehog,
    }
    for key, value in updates.items():
        if value is None:
            continue
        await AppSetting.update_or_create(key=key, defaults={"value": value})
    changed_keys = sorted(k for k, v in updates.items() if v is not None)
    if changed_keys:
        # Keys only — values may reveal internal tuning and add no audit value.
        await audit_log.record("settings.update", user, detail={"keys": ", ".join(changed_keys)})
    return _settings_payload(await _load_settings())


# ── Per-domain official app developers ─────────────────────────────────────────
class AppDevelopersRequest(BaseModel):
    app_developers: list[dict]

    @field_validator("app_developers")
    @classmethod
    def validate_developers(cls, v: list[dict]) -> list[dict]:
        out = []
        for item in v:
            if not isinstance(item, dict):
                raise ValueError("each developer must be an object")
            store = item.get("store")
            if store not in ("app_store", "google_play"):
                raise ValueError("store must be 'app_store' or 'google_play'")
            name = str(item.get("name") or "").strip()
            if not name:
                raise ValueError("developer name cannot be empty")
            entry = {"store": store, "name": name}
            if item.get("artist_id"):
                entry["artist_id"] = str(item["artist_id"])
            out.append(entry)
        return out


@app.put("/api/domains/{domain_id}/app-developers")
async def set_app_developers(domain_id: int, request: AppDevelopersRequest, user=Depends(require_role("operator", "admin"))):
    dom = await Domain.get_or_none(id=domain_id)
    if dom is None:
        raise HTTPException(status_code=404, detail="Domain not found")
    dom.app_developers = request.app_developers
    await dom.save()
    return {"domain_id": domain_id, "app_developers": dom.app_developers}


# ── Batch operations (per company) ───────────────────────────────────────────
class BatchScanRequest(BaseModel):
    agent_mode: bool = False


@app.post("/api/companies/{company_id}/scan-all")
async def scan_all_company_domains(company_id: int, request: BatchScanRequest | None = None, user=Depends(require_role("operator", "admin"))):
    """Enqueue a scan for every domain of the company (skips domains already in flight)."""
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    domains = _real(await Domain.filter(company_id=company_id))
    if not domains:
        raise HTTPException(status_code=400, detail="Company has no domains")
    agent_mode = bool(request and request.agent_mode)
    extra_allowed = [d.domain for d in domains]
    scan_ids: list[str] = []
    skipped = 0
    for d in domains:
        in_flight = any(
            s.get("domain_id") == d.id and s["status"] in ("queued", "running")
            for s in SCANS.values()
        )
        if in_flight:
            skipped += 1
            continue
        scan_id = _create_scan_entry(
            d.domain, d.id, agent_mode=agent_mode,
            extra_allowed=extra_allowed, created_by=user_id_of(user),
        )
        await _insert_queued_scan(scan_id, d.domain, d.id)
        await scan_queue.enqueue(scan_id, d.domain, d.id)
        scan_ids.append(scan_id)
    logger.info(f"Batch scan for company {company_id}: {len(scan_ids)} enqueued, {skipped} skipped (in flight)")
    return {
        "company_id": company_id,
        "enqueued": len(scan_ids),
        "skipped_in_flight": skipped,
        "scan_ids": scan_ids,
        "agent_mode": agent_mode,
    }


@app.post("/api/companies/{company_id}/discover-assets")
async def discover_company_assets(company_id: int, user=Depends(require_role("operator", "admin"))):
    """Lightweight discovery pass (whois/dns/subdomain enum/reverse IP) for every
    domain of the company — populates the asset inventory without a deep scan."""
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    domains = _real(await Domain.filter(company_id=company_id))
    if not domains:
        raise HTTPException(status_code=400, detail="Company has no domains")
    scan_ids: list[str] = []
    skipped = 0
    for d in domains:
        in_flight = any(
            s.get("domain_id") == d.id and s["status"] in ("queued", "running")
            for s in SCANS.values()
        )
        if in_flight:
            skipped += 1
            continue
        scan_id = _create_scan_entry(d.domain, d.id, created_by=user_id_of(user), kind="discover")
        await _insert_queued_scan(scan_id, d.domain, d.id)
        await scan_queue.enqueue(scan_id, d.domain, d.id)
        scan_ids.append(scan_id)
    logger.info(f"Asset discovery for company {company_id}: {len(scan_ids)} enqueued, {skipped} skipped (in flight)")
    return {
        "company_id": company_id,
        "kind": "discover",
        "enqueued": len(scan_ids),
        "skipped_in_flight": skipped,
        "scan_ids": scan_ids,
    }


@app.post("/api/companies/{company_id}/schedule-all", dependencies=[Depends(require_role("operator", "admin"))])
async def schedule_all_company_domains(company_id: int, request: ScheduleRequest):
    """Apply the same recurrence to every domain of the company. Fields left
    out of the request are preserved per domain (e.g. discovery-only updates
    don't touch the vuln scan schedule)."""
    company = await Company.get_or_none(id=company_id)
    if company is None:
        raise HTTPException(status_code=404, detail="Company not found")
    domains = _real(await Domain.filter(company_id=company_id))
    if not domains:
        raise HTTPException(status_code=400, detail="Company has no domains")
    updated = 0
    for d in domains:
        schedule = await Schedule.get_or_none(domain_id=d.id)
        if schedule is None:
            schedule = Schedule(domain_id=d.id, interval_hours=24, enabled=False)
        _apply_schedule_request(schedule, request)
        await schedule.save()
        updated += 1
    logger.info(f"Batch schedule for company {company_id}: {updated} domains → {request.model_dump(exclude_none=True)}")
    return {
        "company_id": company_id,
        "domains_updated": updated,
        "schedule": request.model_dump(exclude_none=True),
    }


# ── Diffing ────────────────────────────────────────────────────────────────────
@app.get("/api/domains/{domain_id}/diff")
async def domain_diff(domain_id: int):
    dom = await Domain.get_or_none(id=domain_id)
    if dom is None:
        raise HTTPException(status_code=404, detail="Domain not found")
    scans = await Scan.filter(domain_id=domain_id, status="completed",
                              kind__in=["full", "discover"]) \
        .order_by("-completed_at", "-started_at").limit(2)
    if len(scans) < 2:
        raise HTTPException(status_code=409, detail="Need at least 2 completed scans to compute a diff")
    latest, prev = scans[0], scans[1]
    changes = _compute_changes(prev.result, latest.result, prev.id)
    return {
        "domain_id": domain_id,
        "domain": dom.domain,
        "previous_scan_id": prev.id,
        "latest_scan_id": latest.id,
        "changes": changes,
    }


# ── AI Chat Assistant ──────────────────────────────────────────────────────────
def _user_email(user) -> str:
    """Best-effort identity for logs; dev mode hands a dict, real auth a User."""
    if isinstance(user, dict):
        return str(user.get("email") or "unknown")
    return getattr(user, "email", "unknown")


class ChatMessage(BaseModel):
    role: str
    content: str

    @field_validator("content")
    @classmethod
    def validate_content(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("content must not be empty")
        return v[:4000]


class ChatRequest(BaseModel):
    message: str
    history: list[ChatMessage] = []

    @field_validator("message")
    @classmethod
    def validate_message(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("message must not be empty")
        return v[:4000]


def _audit_question(message: str) -> str:
    """What the user asked, with anything secret-looking masked, in one line."""
    text, _ = chat_guardrails.redact_secrets(message)
    return " ".join(text.split())[:300]


@app.post("/api/chat")
async def chat(request: ChatRequest, req: Request, user=Depends(require_role("viewer", "operator", "admin"))):
    if not os.getenv("AI_API_KEY"):
        raise HTTPException(status_code=503, detail="AI not configured — set AI_API_KEY")
    client_ip = req.client.host if req.client else "unknown"
    if not _chat_rate_limit_ok(client_ip):
        raise HTTPException(status_code=429, detail="Rate limit exceeded: max 10 chat messages per minute")
    # Input rail — reject prompt-injection attempts without calling the LLM.
    blocked = chat_guardrails.check_input(request.message)
    if blocked is not None:
        logger.warning("Chat request blocked by input rail (user=%s ip=%s)", _user_email(user), client_ip)
        await audit_log.record("chat.message", user, detail={
            "question": _audit_question(request.message), "blocked": True}, ip=client_ip)
        return {"reply": blocked, "tools_used": [], "blocked": True}
    try:
        result = await chat_assistant.answer(
            request.message,
            history=[m.model_dump() for m in request.history],
            is_admin=(user.get("role") if isinstance(user, dict) else getattr(user, "role", None)) == "admin",
        )
    except chat_assistant.AINotConfigured:
        raise HTTPException(status_code=503, detail="AI not configured — set AI_API_KEY")
    except chat_assistant.AIBackendError as e:
        logger.warning("AI backend error in chat: %s", e)
        raise HTTPException(status_code=502, detail="AI backend error")
    # Output rail — redact any secret-looking strings from the LLM reply.
    reply, redacted = chat_guardrails.redact_secrets(result["reply"])
    response: dict[str, Any] = {"reply": reply, "tools_used": result["tools_used"],
                                "downloads": result.get("downloads", [])}
    # The question and which tools it touched — never the reply (it can quote
    # the data it read). Reading data through the bot is as sensitive as
    # reading it in the dashboard, so it leaves the same kind of trail.
    await audit_log.record("chat.message", user, detail={
        "question": _audit_question(request.message),
        "tools": [f"{t.get('tool')} {json.dumps(t.get('args') or {}, ensure_ascii=False)[:150]}"
                  for t in result["tools_used"][:chat_assistant.MAX_ITERATIONS]] or None,
        "downloads_offered": len(response["downloads"]) or None,
        "secrets_redacted": redacted or None,
        "history_turns": len(request.history)}, ip=client_ip)
    if redacted:
        logger.info("Chat reply redacted %d secret(s) (user=%s)", redacted, _user_email(user))
        response["redacted_secrets"] = redacted
    return response


# ── Chat exports: the bot offers a download, the server builds the file ──────────
@app.get("/api/chat/export")
async def chat_export(tool: str = Query(max_length=40), args: str = Query(default="{}", max_length=2000),
                      user=Depends(require_role("viewer", "operator", "admin")), req: Request = None):
    """The full result of one of the assistant's list tools as a CSV, from the
    arguments the chat offered. It runs the same read-only query the assistant
    could run, without its page size, and builds the file here: it never passed
    through the model, and it is generated when the button is pressed."""
    try:
        parsed = json.loads(args)
        columns, rows = await chat_assistant.export_tool_rows(tool, parsed)
    except (ValueError, TypeError) as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_log.record("export.download", user, target=f"chat:{tool}", detail={
        "dataset": chat_assistant.EXPORT_TOOLS.get(tool, tool), "rows": len(rows), "format": "csv",
        "args": args[:300], "via": "sauronbot"}, ip=_client_ip(req))
    return _rows_export_response(rows, "csv", f"sauron_{tool}", columns or ["empty"])



# dataset -> (route, columns, row builder): what the chat's export_csv can offer
EXPORT_SETS = {
    "hosts": ("host-inventory", HOSTS_CSV_COLUMNS, _hosts_export_rows),
    "paths": ("host-paths", PATHS_CSV_COLUMNS, _host_paths_rows),
    "findings": ("findings", FINDINGS_CSV_COLUMNS, _findings_export_rows),
    "scans": ("scans", SCANS_CSV_COLUMNS, _scans_export_rows),
    "emails": ("emails", EMAILS_CSV_COLUMNS, _emails_export_rows),
    "cves": ("reports/cves", CVE_CSV_COLUMNS, _cve_export_rows),
}


# Columns the chat shows as a preview (the file always has them all)
PREVIEW_COLUMNS = {
    "hosts": ["host", "ip", "waf", "open_ports", "technologies", "open_findings", "risk"],
    "paths": ["host", "type", "path", "http_status", "risk"],
    "findings": ["host", "module", "risk", "status", "finding"],
    "scans": ["domain", "target", "kind", "status", "grade", "started_at"],
    "emails": ["email", "in_leak", "leak_records"],
    "cves": ["company_name", "cve", "cvss", "kev", "host", "technology", "version", "status"],
}
PREVIEW_ROWS = 10


async def _chat_export(dataset: str, company: Company | None, raw_filters: list[str], offset: int = 0) -> dict:
    """What the chat's export_csv tool reports and the download it offers. The
    URL is built here from an id and validated filters — never from model text —
    and points at the same authenticated export endpoints the dashboard uses;
    the file itself never passes through the model."""
    spec = EXPORT_SETS.get(dataset)
    try:
        wanted = _parse_filters(raw_filters, spec[1] if spec else [])
    except HTTPException as e:
        return {"error": e.detail}
    companies = [company] if company else list(await Company.all().order_by("name"))
    scope = company.name if company else "all companies"
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", company.name).strip("_") if company else "all"
    result: dict[str, Any] = {"dataset": dataset, "scope": scope,
                              "filters": [f"{c} {o} {v}".strip() for c, o, v in wanted]}
    if spec:
        route, _columns, build = spec
        everything = await build(companies)
        selected = _apply_filters(everything, wanted)
        if dataset == "cves":
            base = f"/api/reports/cves{f'?company_id={company.id}' if company else ''}"
        else:
            base = f"/api/companies/{company.id}/{route}/export" if company else f"/api/companies/{route}/export"
        name = _filtered_name(f"{safe}_{dataset}", wanted) + ".csv"
        result |= {"rows": len(selected), "rows_before_filters": len(everything)}
        if dataset == "hosts":
            result["hosts_by_waf"] = {k: sum(1 for r in everything if r.get("waf") == k)
                                      for k in ("yes", "no", "unchecked")}
            result["hosts_by_waf_scope"] = "all hosts of the scope, before the filters"
            result["waf_note"] = "waf 'no' = no WAF detected by fingerprinting; 'unchecked' = no scan gave a verdict"
        # A page of the rows for the chat, so the user sees them before (or instead of) the file
        offset = max(0, int(offset)) if isinstance(offset, (int, str)) and str(offset).lstrip("-").isdigit() else 0
        cols = PREVIEW_COLUMNS.get(dataset, [])
        page = selected[offset:offset + PREVIEW_ROWS]
        if cols and page:
            result["preview"] = [{c: str(r.get(c, ""))[:120] for c in cols} for r in page]
            more = offset + len(page) < len(selected)
            result["offset"] = offset
            result["returned"] = len(page)
            result["truncated"] = more
            result["next_offset"] = offset + len(page) if more else None
    else:
        selected = [True]
        base = f"/api/companies/{company.id}/assets/export" if company else "/api/companies/assets/export/all"
        name = f"{safe}_assets.csv"
    if not selected:
        out = result | {"ready": False, "note": "Nothing matches these filters, so there is no file. "
                                                "Check valid_values and call again with a value that exists; "
                                                "the counts above are NOT the filtered result."}
        if wanted and spec:
            out["valid_values"] = {c: sorted({str(r.get(c, "")) for r in everything} - {""})[:10]
                                   for c, _op, _v in wanted}
        return out
    query = "&".join(["format=csv"] + [f"filter={quote(f'{c}:{o}:{v}', safe='')}" for c, o, v in wanted])
    if "?" in base:        # the report URL already carries its company
        base, _, own = base.partition("?")
        query = f"{own}&{query}"
    label = f"{dataset} · {scope}" + (f" · {', '.join(result['filters'])}" if wanted else "")
    result |= {"ready": True, "note": "A download button is shown to the user. Do not write the file's "
                                       "contents in the chat; say what it contains and how many rows."}
    result["download"] = {"label": label, "url": f"{base}?{query}", "filename": name, "rows": result.get("rows")}
    return result


chat_assistant.export_provider = _chat_export


# ── Entry point ────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
