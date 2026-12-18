"""
MITRE ATT&CK mapping — tags findings with the techniques they enable or
evidence, in the same spirit (static, rule-based) as modules/compliance.py.

What a mapping means. Sauron only sees an organisation from the outside, so a
finding is mapped to the technique it ENABLES or EVIDENCES for an attacker
("the RDP port is open" → T1133 External Remote Services), never to something
we saw an attacker do. Findings with no defensible technique stay unmapped
instead of being forced onto the nearest one (DNSSEC, blocklists, co-hosting).

Pipeline: finding (module, text, risk) → *kinds* (what kind of exposure it is,
see RULES) → ATT&CK techniques (KIND_TECHNIQUES). attack_chains.py combines the
kinds into attack paths; the kinds are the vocabulary both layers share.

The catalogue below was checked on 2026-12-17 against the official ATT&CK
Enterprise STIX data (v20.1): every ID exists, none is revoked or deprecated,
and the names/tactics match. v20 renamed "Defense Evasion" to "Stealth" and
revoked T1672 (Email Spoofing) and T1656 (Impersonation) in favour of
T1684.002 and T1684.001, which is why those are used here.
"""
import re
from typing import Iterable

ATTACK_VERSION = "20.1"
ATTACK_CHECKED = "2026-12-17"
ATTACK_SITE = "https://attack.mitre.org"

# Enterprise tactics in matrix order (shortname, ID). Only the ones where an
# external view can observe something are rendered by the UI, but the layer
# export and the catalogue use the official names.
TACTICS: tuple[tuple[str, str], ...] = (
    ("reconnaissance", "TA0043"),
    ("resource-development", "TA0042"),
    ("initial-access", "TA0001"),
    ("execution", "TA0002"),
    ("persistence", "TA0003"),
    ("privilege-escalation", "TA0004"),
    ("stealth", "TA0005"),
    ("credential-access", "TA0006"),
    ("discovery", "TA0007"),
    ("lateral-movement", "TA0008"),
    ("collection", "TA0009"),
    ("command-and-control", "TA0011"),
    ("exfiltration", "TA0010"),
    ("impact", "TA0040"),
)
TACTIC_IDS = dict(TACTICS)
TACTIC_NAMES = {
    "reconnaissance": "Reconnaissance", "resource-development": "Resource Development",
    "initial-access": "Initial Access", "execution": "Execution", "persistence": "Persistence",
    "privilege-escalation": "Privilege Escalation", "stealth": "Stealth",
    "credential-access": "Credential Access", "discovery": "Discovery",
    "lateral-movement": "Lateral Movement", "collection": "Collection",
    "command-and-control": "Command and Control", "exfiltration": "Exfiltration", "impact": "Impact",
}

# id → official name, every tactic the technique belongs to, and the one the
# matrix shows it under (the tactic that matters for an outside-in view).
TECHNIQUES: dict[str, dict] = {
    "T1589.001": {"name": "Gather Victim Identity Information: Credentials",
                  "tactics": ["reconnaissance"], "primary": "reconnaissance"},
    "T1589.002": {"name": "Gather Victim Identity Information: Email Addresses",
                  "tactics": ["reconnaissance"], "primary": "reconnaissance"},
    "T1590.002": {"name": "Gather Victim Network Information: DNS",
                  "tactics": ["reconnaissance"], "primary": "reconnaissance"},
    "T1592.002": {"name": "Gather Victim Host Information: Software",
                  "tactics": ["reconnaissance"], "primary": "reconnaissance"},
    "T1593.003": {"name": "Search Open Websites/Domains: Code Repositories",
                  "tactics": ["reconnaissance"], "primary": "reconnaissance"},
    "T1594": {"name": "Search Victim-Owned Websites",
              "tactics": ["reconnaissance"], "primary": "reconnaissance"},
    "T1583.001": {"name": "Acquire Infrastructure: Domains",
                  "tactics": ["resource-development"], "primary": "resource-development"},
    "T1584.001": {"name": "Compromise Infrastructure: Domains",
                  "tactics": ["resource-development"], "primary": "resource-development"},
    "T1190": {"name": "Exploit Public-Facing Application",
              "tactics": ["initial-access"], "primary": "initial-access"},
    "T1133": {"name": "External Remote Services",
              "tactics": ["persistence", "initial-access"], "primary": "initial-access"},
    "T1566": {"name": "Phishing",
              "tactics": ["initial-access"], "primary": "initial-access"},
    "T1078": {"name": "Valid Accounts",
              "tactics": ["stealth", "persistence", "privilege-escalation", "initial-access"],
              "primary": "initial-access"},
    "T1684.001": {"name": "Social Engineering: Impersonation",
                  "tactics": ["stealth"], "primary": "stealth"},
    "T1684.002": {"name": "Social Engineering: Email Spoofing",
                  "tactics": ["stealth"], "primary": "stealth"},
    "T1110": {"name": "Brute Force",
              "tactics": ["credential-access"], "primary": "credential-access"},
    "T1552.001": {"name": "Unsecured Credentials: Credentials In Files",
                  "tactics": ["credential-access"], "primary": "credential-access"},
    "T1552.004": {"name": "Unsecured Credentials: Private Keys",
                  "tactics": ["credential-access"], "primary": "credential-access"},
    "T1539": {"name": "Steal Web Session Cookie",
              "tactics": ["credential-access"], "primary": "credential-access"},
    "T1557": {"name": "Adversary-in-the-Middle",
              "tactics": ["credential-access", "collection"], "primary": "credential-access"},
    "T1185": {"name": "Browser Session Hijacking",
              "tactics": ["collection"], "primary": "collection"},
    "T1530": {"name": "Data from Cloud Storage",
              "tactics": ["collection"], "primary": "collection"},
}

# What each kind of exposure enables, most specific first.
KIND_TECHNIQUES: dict[str, list[str]] = {
    "exploitable_vuln": ["T1190"],
    "tech_disclosure": ["T1592.002"],
    "leaked_credentials": ["T1589.001", "T1078"],
    "exposed_emails": ["T1589.002"],
    "exposed_secret": ["T1552.001"],
    "exposed_key": ["T1552.004"],
    "admin_exposed": ["T1190", "T1110"],
    "remote_service": ["T1133", "T1110"],
    "db_exposed": ["T1190"],
    "email_spoofing": ["T1566", "T1684.002"],
    "domain_hijack": ["T1583.001"],
    "takeover": ["T1584.001"],
    "cloud_storage": ["T1530"],
    "session_cookie": ["T1539"],
    "browser_session_read": ["T1185"],
    "weak_transport": ["T1557"],
    "public_content": ["T1594"],
    "sensitive_subdomain": ["T1590.002"],
    "code_repo": ["T1593.003"],
    "api_docs": ["T1594", "T1190"],
    "brand_impersonation": ["T1684.001"],
}

RISK_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# Text that says "this was checked and is NOT a problem" — never mapped.
_SKIP = re.compile(
    r"not exposed|not reported as exposed|scanner blocked|no cookies detected|"
    r"inconclusive|no apim-type|no robots\.txt|no .{0,30}candidate",
    re.I,
)
_PREFIX = re.compile(r"^(?:\[[^\]]{1,64}\]\s*)+")

_REMOTE = r"\b(RDP|SSH|VNC|Telnet|SMB|MSRPC|WinRM|NetBIOS|Remote Desktop|RPC)\b"
_DB = r"\b(MySQL|PostgreSQL|Postgres|MSSQL|SQL Server|MongoDB|Redis|Elasticsearch|Oracle|Memcached|CouchDB|Cassandra)\b"
_ADMIN_TOOLS = r"phpmyadmin|adminer|jenkins|grafana|kibana|solr|jmx|tomcat manager|/manager|/admin\b|/actuator|/console"
_SECRET_FILES = (r"\.env|\.git\b|\.git/|config|credential|secret|htpasswd|\.npmrc|\.aws|wp-config|web\.config|"
                 r"settings|\.sql|dump|backup|\.bak|password|shadow")
_HTTP_OK = r"(?=.*\(HTTP 200\b)"
_HTTP_LOGIN = r"(?=.*\(HTTP (?:200|401)\b)"
_KEY_FILES = r"id_rsa|\.pem\b|\.key\b|private key|keystore|\.p12|\.pfx|\.ppk"

# (modules or None for any, pattern, kind, minimum risk, only_alone)
# `only_alone` rules fire only when no other rule matched the same finding, so
# a generic "path discovered" never piles onto a more specific kind.
_Rule = tuple
RULES: list[_Rule] = [
    ({"kev"}, r".", "exploitable_vuln", "low", False),
    ({"nuclei"}, r".", "exploitable_vuln", "medium", False),
    ({"frontend_cve"}, r".", "exploitable_vuln", "high", False),
    ({"frontend_cve"}, r".", "tech_disclosure", "info", True),
    # CORS is not an exploit of the server: it lets a page the victim opens read
    # their logged-in responses. Only the with-credentials lines count (the
    # "(no Allow-Credentials …)" ones read nothing private).
    ({"cors"}, r"^(?!.*no allow-credentials).*(?:reflects arbitrary origin|null origin|credentials exposed to any origin)",
     "browser_session_read", "high", False),
    ({"ports"}, _REMOTE, "remote_service", "info", False),
    ({"ports"}, _DB, "db_exposed", "info", False),
    ({"admin"}, r"panel\(s\) confirmed|management endpoint\(s\) exposed|redirecting to auth/admin",
     "admin_exposed", "medium", False),
    ({"exposed", "wayback"}, _KEY_FILES, "exposed_key", "medium", False),
    ({"exposed", "wayback"}, _SECRET_FILES, "exposed_secret", "medium", False),
    ({"exposed"}, _ADMIN_TOOLS, "admin_exposed", "medium", False),
    # The fuzzer also reports paths that answered 403/301/404: those are a wall
    # or a redirect, not something reachable. Only a 200 (or, for a login, 401)
    # counts as evidence.
    ({"smart_fuzz"}, _HTTP_OK + f"(?:{_KEY_FILES})", "exposed_key", "medium", False),
    ({"smart_fuzz"}, _HTTP_OK + f"(?:{_SECRET_FILES})", "exposed_secret", "medium", False),
    ({"smart_fuzz"}, _HTTP_LOGIN + f"(?:{_ADMIN_TOOLS})", "admin_exposed", "medium", False),
    ({"smart_fuzz", "wayback"}, r".", "public_content", "info", True),
    ({"js_secrets"}, r"secret\(s\) found", "exposed_secret", "medium", False),
    ({"js_secrets"}, r"exposes \d+ API endpoints", "public_content", "info", False),
    ({"secret_verification"}, r".", "exposed_secret", "medium", False),
    ({"breach"}, r"email:password|leakcheck:|intelx:|^breach '|stealer|combo", "leaked_credentials", "medium", False),
    ({"breach"}, r"email address\(es\) discovered", "exposed_emails", "info", False),
    (None, r"no spf|no dmarc|dmarc policy is 'none'|softfail|dmarc only applies|\+all|spoofing possible",
     "email_spoofing", "medium", False),
    ({"whois"}, r"renew immediately|re-registered", "domain_hijack", "high", False),
    (None, r"subdomain takeover|dangling|takeover possible", "takeover", "medium", False),
    ({"cloud_storage"}, r"publicly|listable|readable|writable", "cloud_storage", "medium", False),
    ({"cookies"}, r"without httponly|without secure|session/auth cookies", "session_cookie", "medium", False),
    (None, r"strict-transport-security|hsts header missing|does not redirect http to https|neither tls",
     "weak_transport", "medium", False),
    (None, r"header '(server|x-powered-by): [^']*\d+\.\d+[^']*' reveals", "tech_disclosure", "low", False),
    ({"subdomains", "agent"}, r"sensitive subdomain exposed", "sensitive_subdomain", "info", False),
    ({"api_exposure"}, r"github repository|repository related", "code_repo", "info", False),
    ({"api_exposure"}, r"(spec|docs|swagger|openapi|collection).{0,40}(accessible|exposed)|postman collection exposed",
     "api_docs", "medium", False),
    ({"mobile_apps"}, r"brand impersonation", "brand_impersonation", "medium", False),
]
_COMPILED = [(mods, re.compile(pat, re.I), kind, RISK_RANK[min_risk], alone)
             for mods, pat, kind, min_risk, alone in RULES]


def clean_text(text: str) -> str:
    """The finding text without the leading `[host]` / `[CRITICAL]` / `[tool]`
    tags other modules prepend, so rules see the sentence itself."""
    return _PREFIX.sub("", text or "").strip()


def kinds_for(module: str, text: str, risk: str = "low") -> list[str]:
    """Kinds of exposure a finding represents (empty = not mappable)."""
    body = clean_text(text)
    if not body or _SKIP.search(body):
        return []
    rank = RISK_RANK.get(risk, 1)
    kinds: list[str] = []
    for mods, rx, kind, min_rank, alone in _COMPILED:
        if mods is not None and module not in mods:
            continue
        if rank < min_rank or kind in kinds or not rx.search(body):
            continue
        if alone and kinds:
            continue
        kinds.append(kind)
    return kinds


def techniques_for_kinds(kinds: Iterable[str]) -> list[str]:
    out: list[str] = []
    for k in kinds:
        for t in KIND_TECHNIQUES.get(k, []):
            if t not in out:
                out.append(t)
    return out


def techniques_for(module: str, text: str, risk: str = "low") -> list[str]:
    return techniques_for_kinds(kinds_for(module, text, risk))


def technique_info(tid: str) -> dict:
    info = TECHNIQUES[tid]
    return {"id": tid, "name": info["name"], "tactics": info["tactics"],
            "primary": info["primary"], "url": technique_url(tid)}


def technique_url(tid: str) -> str:
    return f"{ATTACK_SITE}/techniques/{tid.replace('.', '/')}/"


def catalog() -> dict:
    """What the UI needs to draw the matrix (tactic order + technique names)."""
    return {
        "version": ATTACK_VERSION,
        "checked": ATTACK_CHECKED,
        "tactics": [{"id": TACTIC_IDS[s], "shortname": s} for s, _ in TACTICS],
        "techniques": [technique_info(t) for t in TECHNIQUES],
    }


def navigator_layer(techniques: list[dict], name: str, description: str = "") -> dict:
    """An ATT&CK Navigator layer (format 4.5) highlighting the given
    techniques. `techniques`: [{id, score (0-4), comment}]. Open it at
    https://mitre-attack.github.io/attack-navigator/ with "Open Existing Layer"."""
    return {
        "name": name[:120],
        "versions": {"attack": ATTACK_VERSION.split(".")[0], "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": description[:500],
        "sorting": 3,
        "layout": {"layout": "side", "aggregateFunction": "max", "showID": True,
                   "showName": True, "showAggregateScores": False, "countUnscored": False},
        "hideDisabled": False,
        "techniques": [
            {"techniqueID": t["id"], "score": t["score"], "comment": (t.get("comment") or "")[:500],
             "enabled": True, "showSubtechniques": "." in t["id"]}
            for t in techniques if t["id"] in TECHNIQUES
        ],
        "gradient": {"colors": ["#ffe766", "#ffb347", "#ff6666"], "minValue": 0, "maxValue": 4},
        "legendItems": [
            {"label": "Riesgo bajo", "color": "#ffe766"},
            {"label": "Riesgo alto", "color": "#ffb347"},
            {"label": "Riesgo crítico", "color": "#ff6666"},
        ],
        "metadata": [{"name": "Generado por", "value": "Sauron ASM"}],
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }
