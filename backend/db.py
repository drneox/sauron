# Copyright 2026 Carlos Ganoza
# SPDX-License-Identifier: Apache-2.0
"""
Database layer — Tortoise-ORM models over PostgreSQL.
Connection string via DATABASE_URL env (defaults to local docker-compose Postgres).
"""
import os
import json

from dotenv import load_dotenv
from tortoise import Tortoise, fields
from tortoise.models import Model

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL", "postgres://postgres:postgres@localhost:5432/asm")

TORTOISE_ORM = {
    "connections": {"default": DATABASE_URL},
    "apps": {
        "models": {
            "models": ["db", "aerich.models"],
            "default_connection": "default",
        },
    },
    "use_tz": True,
    "timezone": "UTC",
}


class Company(Model):
    id = fields.IntField(pk=True)
    name = fields.CharField(max_length=255, unique=True)
    created_at = fields.DatetimeField(auto_now_add=True)

    domains: fields.ReverseRelation["Domain"]

    class Meta:
        table = "companies"


class Domain(Model):
    id = fields.IntField(pk=True)
    # Nullable: scans launched without a company_name are parked under a
    # company-less domain row so they still get persistence and diffing.
    company = fields.ForeignKeyField("models.Company", related_name="domains", null=True)
    domain = fields.CharField(max_length=255)
    # Confirmed official app-store developers for the brand, e.g.
    # [{"store": "app_store", "name": "Apple Inc.", "artist_id": "284417353"}]
    app_developers = fields.JSONField(null=True)
    # Apps rejected in the review workflow — never re-added by future scans:
    # [{"store": "google_play", "name": "Instagram"}]
    app_rejections = fields.JSONField(null=True)
    # How this domain entered the inventory: "manual" (user added it) or "ai"
    # (AI-suggested: high-confidence domain discovery / neighbor attribution).
    origin = fields.CharField(max_length=16, default="manual")
    created_at = fields.DatetimeField(auto_now_add=True)

    scans: fields.ReverseRelation["Scan"]
    schedule: fields.ReverseRelation["Schedule"]

    class Meta:
        table = "domains"
        unique_together = (("company", "domain"),)


class Scan(Model):
    id = fields.CharField(pk=True, max_length=36)  # uuid4
    domain = fields.ForeignKeyField("models.Domain", related_name="scans")
    # full|discover|host — "host" scans evaluate a single host of the parent
    # domain and never count as the domain's "latest scan" for dashboards.
    kind = fields.CharField(max_length=16, default="full")
    # Actual scan target (host string for host scans, apex otherwise); the FK
    # above always points at the parent apex domain.
    scan_target = fields.CharField(max_length=255, null=True)
    status = fields.CharField(max_length=20)  # queued|running|completed|failed|interrupted
    progress = fields.IntField(default=0)
    current_module = fields.CharField(max_length=64, null=True)
    started_at = fields.DatetimeField()
    completed_at = fields.DatetimeField(null=True)
    scorecard = fields.JSONField(null=True)
    result = fields.JSONField(null=True)
    # Audit: id of the user who launched the scan (null = scheduler/dev mode)
    created_by = fields.IntField(null=True)

    class Meta:
        table = "scans"


class Subdomain(Model):
    id = fields.IntField(pk=True)
    domain = fields.ForeignKeyField("models.Domain", related_name="subdomains")
    subdomain = fields.CharField(max_length=255)
    first_seen_scan_id = fields.CharField(max_length=36)
    last_seen_scan_id = fields.CharField(max_length=36)

    class Meta:
        table = "subdomains"
        unique_together = (("domain", "subdomain"),)


class Endpoint(Model):
    id = fields.IntField(pk=True)
    domain = fields.ForeignKeyField("models.Domain", related_name="endpoints")
    path = fields.CharField(max_length=1024)
    source = fields.CharField(max_length=1024, default="")
    first_seen_scan_id = fields.CharField(max_length=36)
    last_seen_scan_id = fields.CharField(max_length=36)

    class Meta:
        table = "endpoints"
        unique_together = (("domain", "path"),)


class Asset(Model):
    id = fields.IntField(pk=True)
    domain = fields.ForeignKeyField("models.Domain", related_name="assets")
    # subdomain|ip|endpoint|technology|admin_panel|exposed_file|port|app|neighbor
    type = fields.CharField(max_length=32)
    value = fields.CharField(max_length=1024)
    # Host a technology/endpoint/exposed_file/admin_panel was observed on (the
    # apex or a subdomain); "" for types whose value already names the host.
    host = fields.CharField(max_length=255, default="")
    metadata = fields.JSONField(null=True)
    first_seen_scan_id = fields.CharField(max_length=36)
    last_seen_scan_id = fields.CharField(max_length=36)
    first_seen_at = fields.DatetimeField(auto_now_add=True)
    last_seen_at = fields.DatetimeField(auto_now=True)

    class Meta:
        table = "assets"
        unique_together = (("domain", "type", "value", "host"),)


class Finding(Model):
    """Persistent remediation-tracked finding. Scans are ephemeral; a Finding
    row survives across scans, keyed by a stable fingerprint
    (domain + module + normalized finding text), and carries a lifecycle
    status (open|accepted|fixed|false_positive, plus offline and retired for hosts that
    are down or were retired) plus compliance-framework tags."""
    id = fields.IntField(pk=True)
    domain = fields.ForeignKeyField("models.Domain", related_name="findings")
    fingerprint = fields.TextField()  # sha1(domain|module|normalized text)
    module = fields.CharField(max_length=64)
    text = fields.TextField()
    # The specific host that produced this finding (a fanned-out host scan's
    # target, e.g. a subdomain, or a subdomain_eval line's own bracketed host) —
    # NOT always the same as `domain` above, which is the company's apex domain
    # row the finding is filed under. Null when no single host applies (a
    # domain-wide module, or an older finding recorded before this field existed).
    host = fields.CharField(max_length=255, null=True)
    # Extra structured context for this one line, when the module's raw result
    # has it (e.g. breach's leak source/fields, a fuzzed path's HTTP status and
    # response snippet) — the persisted `text` above is a one-line summary and
    # was otherwise the only thing Remediation could ever show for a finding.
    evidence = fields.JSONField(null=True)
    # AI triage suggestion: {"verdict": confirmed|public_by_design|noise,
    # "reason": str, "model": str, "at": iso, "hash": str}. A suggestion only —
    # it never changes status or the score; a human accepts or ignores it.
    triage = fields.JSONField(null=True)
    risk = fields.CharField(max_length=16)  # critical|high|medium|low|info
    category = fields.CharField(max_length=32, default="info")  # vulnerability|misconfiguration|exposure|info
    frameworks = fields.JSONField(default=list)  # e.g. ["NIST-CSF", "ISO-27001"]
    status = fields.CharField(max_length=16, default="open")  # open|accepted|fixed|false_positive|offline|retired
    # "offline" is set by Sauron, never by a person: the host is down, so the finding is
    # on hold (see offline_findings). status_before keeps what it was, to go back to.
    offline_since = fields.DatetimeField(null=True)
    status_before = fields.CharField(max_length=16, null=True)
    first_seen_scan_id = fields.CharField(max_length=36)
    last_seen_scan_id = fields.CharField(max_length=36)
    first_seen_at = fields.DatetimeField()
    last_seen_at = fields.DatetimeField()
    fixed_at = fields.DatetimeField(null=True)
    notes = fields.TextField(default="")

    class Meta:
        table = "findings"
        unique_together = (("domain", "fingerprint"),)


class VulnAlert(Model):
    """A critical or exploited CVE whose product matches the inventory (see
    vuln_alerts). Affected hosts are computed on read, never stored."""
    id = fields.IntField(pk=True)
    cve_id = fields.CharField(max_length=24, unique=True)
    title = fields.CharField(max_length=255, default="")
    description = fields.TextField(default="")
    summary = fields.TextField(default="")      # AI, Spanish
    conditions = fields.TextField(default="")
    mitigation = fields.TextField(default="")
    ai_model = fields.CharField(max_length=64, null=True)
    cvss = fields.FloatField(null=True)
    epss = fields.FloatField(null=True)
    kev = fields.BooleanField(default=False)
    kev_added = fields.CharField(max_length=10, null=True)
    published = fields.DatetimeField(null=True)
    # [{tech, comparable, product, default, versions}]
    affected = fields.JSONField(default=list)
    manual = fields.BooleanField(default=False)
    dismissed = fields.BooleanField(default=False)
    # Read-only verification (modules/vuln_verify): a nuclei template that a
    # person approves before it touches any host.
    check_status = fields.CharField(max_length=16, default="none")  # none|pending|approved|rejected|unavailable|manual
    check_source = fields.CharField(max_length=16, null=True)        # official|ai
    check_template = fields.TextField(default="")
    check_hash = fields.CharField(max_length=64, null=True)          # sha256 of check_template
    check_note = fields.TextField(default="")                        # validation or availability details
    check_by = fields.CharField(max_length=255, null=True)           # who approved
    check_at = fields.DatetimeField(null=True)
    created_at = fields.DatetimeField(auto_now_add=True)
    updated_at = fields.DatetimeField(auto_now=True)

    class Meta:
        table = "vuln_alerts"


class VulnCheckResult(Model):
    """Outcome of an approved check on one host. "not_confirmed" is not "safe"."""
    id = fields.IntField(pk=True)
    alert = fields.ForeignKeyField("models.VulnAlert", related_name="results", on_delete=fields.CASCADE)
    host = fields.CharField(max_length=255)
    status = fields.CharField(max_length=16)  # confirmed|not_confirmed|inconclusive
    detail = fields.TextField(default="")
    template_hash = fields.CharField(max_length=64, null=True)
    checked_at = fields.DatetimeField()

    class Meta:
        table = "vuln_check_results"
        unique_together = (("alert", "host"),)


class AssetHistory(Model):
    id = fields.IntField(pk=True)
    asset = fields.ForeignKeyField("models.Asset", related_name="history")
    scan_id = fields.CharField(max_length=36)
    changed_at = fields.DatetimeField(auto_now_add=True)
    old_metadata = fields.JSONField(null=True)
    new_metadata = fields.JSONField(null=True)

    class Meta:
        table = "asset_history"


class AuditEvent(Model):
    """Who-did-what trail for sensitive in-app actions (logins, user
    management, scan launches, finding status changes, manual LeakCheck
    queries, settings edits). Written fire-and-forget via
    modules/audit_log.record — auditing must never break the action itself.
    Purged daily by the scheduler past `audit_retention_days`."""
    id = fields.IntField(pk=True)
    created_at = fields.DatetimeField(auto_now_add=True)
    # Nullable FK (set null on user delete) + an email snapshot so the trail
    # still reads sensibly after the user row is gone; null user = the system
    # itself (scheduler, startup).
    user = fields.ForeignKeyField("models.User", related_name="audit_events",
                                  null=True, on_delete=fields.SET_NULL)
    user_email = fields.CharField(max_length=255, default="")
    action = fields.CharField(max_length=64)  # e.g. "auth.login", "finding.status"
    target = fields.CharField(max_length=255, null=True)  # e.g. "domain:example.com"
    detail = fields.JSONField(null=True)
    ip = fields.CharField(max_length=45, null=True)

    class Meta:
        table = "audit_events"


class LearnedPath(Model):
    """A path the LLM proposed to smart_fuzz and a real request confirmed, that
    no static wordlist has. Kept in the database, never in the repository's
    wordlists: it is learned from client sites. A candidate becomes part of
    every scan only once approved (or automatically, if the setting is on)."""
    id = fields.IntField(pk=True)
    path = fields.CharField(max_length=200, unique=True)
    status = fields.CharField(max_length=16, default="seen")  # seen|approved|rejected
    hosts = fields.JSONField(default=list)       # distinct hosts it answered on (capped)
    hits = fields.IntField(default=0)
    last_status = fields.IntField(null=True)
    ai_verdict = fields.CharField(max_length=24, null=True)   # latest triage verdict
    first_seen_at = fields.DatetimeField(auto_now_add=True)
    last_seen_at = fields.DatetimeField(null=True)
    decided_by = fields.CharField(max_length=255, null=True)  # user email, or "auto"
    decided_at = fields.DatetimeField(null=True)

    class Meta:
        table = "learned_paths"


class User(Model):
    id = fields.IntField(pk=True)
    email = fields.CharField(max_length=255, unique=True)
    password_hash = fields.CharField(max_length=255)  # salt_hex$pbkdf2_hex (see auth.py)
    role = fields.CharField(max_length=16, default="viewer")  # viewer|operator|admin
    active = fields.BooleanField(default=True)
    created_at = fields.DatetimeField(auto_now_add=True)
    last_login_at = fields.DatetimeField(null=True)

    tokens: fields.ReverseRelation["AuthToken"]

    class Meta:
        table = "users"


class AuthToken(Model):
    id = fields.IntField(pk=True)
    token = fields.CharField(max_length=128, unique=True)
    user = fields.ForeignKeyField("models.User", related_name="tokens", on_delete=fields.CASCADE)
    created_at = fields.DatetimeField(auto_now_add=True)
    expires_at = fields.DatetimeField()

    class Meta:
        table = "auth_tokens"


class Schedule(Model):
    id = fields.IntField(pk=True)
    domain = fields.OneToOneField("models.Domain", related_name="schedule")
    interval_hours = fields.IntField()
    enabled = fields.BooleanField(default=True)
    agent_mode = fields.BooleanField(default=False)
    last_run_at = fields.DatetimeField(null=True)
    next_run_at = fields.DatetimeField(null=True)
    # Dual-track scheduling: asset discovery runs on its own recurrence,
    # independent of the full vulnerability scan above.
    discover_enabled = fields.BooleanField(default=False)
    discover_interval_hours = fields.IntField(null=True)
    next_discover_at = fields.DatetimeField(null=True)

    class Meta:
        table = "schedules"


class _StrJSONField(fields.JSONField):
    """JSONField that also accepts plain (non-JSON) Python strings.

    Stock JSONField treats a str as pre-serialized JSON and rejects values like
    "new"; settings values may legitimately be plain strings (chain_eval_scope).
    """

    def to_python_value(self, value):
        if isinstance(value, (str, bytes)):
            try:
                json.loads(value)
            except (ValueError, TypeError):
                return value if isinstance(value, str) else value.decode()
        return super().to_python_value(value)

    def to_db_value(self, value, instance):
        if isinstance(value, str):
            try:
                json.loads(value)
            except (ValueError, TypeError):
                value = json.dumps(value)
        return super().to_db_value(value, instance)


class AppSetting(Model):
    # Singleton-style key/value store for admin-editable app settings.
    key = fields.CharField(pk=True, max_length=64)
    value = _StrJSONField()
    updated_at = fields.DatetimeField(auto_now=True)

    class Meta:
        table = "app_settings"

async def init_db() -> None:
    # _enable_global_fallback: Tortoise 1.x scopes connections per-task by default;
    # our queue workers and scheduler run in their own asyncio tasks.
    await Tortoise.init(config=TORTOISE_ORM, _enable_global_fallback=True)


async def close_db() -> None:
    await Tortoise.close_connections()
