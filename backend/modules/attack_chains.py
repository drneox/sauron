"""
Attack chains — combines what Sauron already knows about an organisation into
plausible attack paths, labelled with MITRE ATT&CK (see attack_map.py).

This is reasoning over the inventory, nothing is probed or executed here. A
chain is a HYPOTHESIS built from evidence: "the credential-stuffing path is
open because (1) credentials of the domain are leaked and (2) this host
exposes a login". It does not prove the attack works; the UI says so. Each
step lists the findings that back it, and `break_at` names the cheapest step
to fix so the whole chain stops holding.

  analyze(findings, confirmed, host=None)   pure; returns matrix + chains
  load(domain_ids)                           reads open findings and nuclei
                                             confirmations from the database
"""
from typing import Any

from modules import attack_map as am

MAX_EVIDENCE = 30         # findings sent per step (the UI shows 6, then expands)
MAX_SURFACES = 5          # login surfaces turned into a chain per domain
MAX_CHAINS = 60
SAMPLES = 30              # findings sent per technique cell (the UI shows 5, then expands)
TEXT_LIMIT = 220

# How damaging the path is if it holds, before the evidence adjusts it.
BASE_SCORE = {
    "credential_stuffing": 65,
    "secret_exposure": 60,
    "public_app_exploit": 55,
    "cloud_data_exposure": 55,
    "remote_service_exposed": 50,
    "phishing_spoofing": 40,
    "domain_hijack": 35,
    "session_hijack": 25,
}
CHAIN_TITLES = {
    "credential_stuffing": "Leaked credentials + reachable login",
    "public_app_exploit": "Exploitable public application",
    "secret_exposure": "Reusable exposed secrets",
    "cloud_data_exposure": "Data in public storage",
    "remote_service_exposed": "Exposed remote-access service",
    "phishing_spoofing": "Spoofable company email",
    "domain_hijack": "Capturable domain or subdomain",
    "session_hijack": "Session theft",
}
UNVERIFIED_PENALTY = 15   # a leak only a third party's count vouches for
RISK_ADJUST = {"critical": 15, "high": 8, "medium": 0, "low": -10, "info": -15}


def _clip(text: str, limit: int = TEXT_LIMIT) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _host(value: str | None, apex: str) -> str:
    return (value or apex or "").strip().lower() or apex


def level_for(score: int) -> str:
    return "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 40 else "low"


# ── Signals ──────────────────────────────────────────────────────────────────
DETAIL_LINES = 6          # evidence lines quoted per finding
DETAIL_CHARS = 200


def _detail(evidence: Any) -> list[str]:
    """The finding's own evidence as short lines ("which secret, in which file"),
    so a step shows more than the one-line summary. Secrets arrive redacted."""
    if not isinstance(evidence, dict):
        return []
    lines: list[str] = []
    for key, value in evidence.items():
        if key == "secrets" and isinstance(value, list):
            lines.extend(str(v) for v in value)
        elif isinstance(value, list):
            if value:
                lines.append(f"{key}: " + ", ".join(str(v) for v in value[:5]) + (" …" if len(value) > 5 else ""))
        elif value not in (None, ""):
            lines.append(f"{key}: {value}")
    return [ln[:DETAIL_CHARS] for ln in lines[:DETAIL_LINES]]


def build_signals(findings: list[dict], confirmed: list[dict],
                  alerts: list[dict] | None = None) -> tuple[list[dict], set[str], dict]:
    """One signal per (finding, kind). Also returns the hosts without a WAF and
    the finding counts. `findings`: {id, module, text, risk, category, host,
    apex}. `confirmed`: nuclei checks that confirmed a CVE on a host."""
    signals: list[dict] = []
    no_waf: set[str] = set()
    mapped = 0
    for f in findings:
        apex = (f.get("apex") or "").lower()
        host = _host(f.get("host"), apex)
        module = f.get("module") or ""
        text = f.get("text") or ""
        risk = f.get("risk") or "low"
        if module == "waf" and "no waf or cdn detected" in text.lower():
            no_waf.add(host)
        kinds = am.kinds_for(module, text, risk)
        if kinds:
            mapped += 1
        for kind in kinds:
            signals.append({
                "id": f"f{f['id']}:{kind}", "finding_id": f["id"], "kind": kind,
                "host": host, "apex": apex, "risk": risk, "module": module,
                "text": _clip(am.clean_text(text)), "source": "finding",
                "detail": _detail(f.get("evidence")),
                "techniques": am.KIND_TECHNIQUES[kind],
            })
    for c in confirmed:
        apex = (c.get("apex") or "").lower()
        host = _host(c.get("host"), apex)
        signals.append({
            "id": f"v{c['alert_id']}:{host}", "finding_id": None, "kind": "exploitable_vuln",
            "host": host, "apex": apex, "risk": "critical", "module": "nuclei",
            "text": _clip(f"{c['cve_id']} confirmed on this host by a nuclei check"
                          + (f" — {c['title']}" if c.get("title") else "")),
            "source": "check", "cve": c["cve_id"], "kev": bool(c.get("kev")),
            "epss": c.get("epss"), "confirmed": True,
            "techniques": am.KIND_TECHNIQUES["exploitable_vuln"],
        })
    # Monitored alerts (KEV / NVD feeds) whose affected version range covers a host
    # in the inventory. A nuclei confirmation of the same alert on the same host
    # already counted above, with full weight, so it is not repeated here.
    confirmed_keys = {(c["alert_id"], _host(c.get("host"), (c.get("apex") or "").lower())) for c in confirmed}
    for a in alerts or []:
        apex = (a.get("apex") or "").lower()
        host = _host(a.get("host"), apex)
        if (a["alert_id"], host) in confirmed_keys:
            continue
        what = f"{a['tech']} {a['version']}".strip() if a.get("version") else a["tech"]
        signals.append({
            "id": f"a{a['alert_id']}:{host}", "finding_id": None, "kind": "exploitable_vuln",
            "host": host, "apex": apex, "risk": "critical" if a.get("kev") else "high",
            "module": "vuln_alert",
            "text": _clip(f"{a['cve_id']}: {what} is inside the affected version range — not verified yet"
                          + (f" — {a['title']}" if a.get("title") else "")),
            "source": "alert", "unverified": True, "cve": a["cve_id"], "kev": bool(a.get("kev")),
            "epss": a.get("epss"),
            "techniques": am.KIND_TECHNIQUES["exploitable_vuln"],
        })
    return signals, no_waf, {"findings": len(findings), "mapped": mapped}


def _rank(signal: dict) -> int:
    return am.RISK_RANK.get(signal["risk"], 0)


def _evidence(signals: list[dict]) -> list[dict]:
    ordered = sorted(signals, key=lambda s: (-_rank(s), s["host"], s["id"]))
    return [{"signal_id": s["id"], "finding_id": s["finding_id"], "host": s["host"],
             "risk": s["risk"], "module": s["module"], "text": s["text"],
             **({"detail": s["detail"]} if s.get("detail") else {}),
             **({"cve": s["cve"]} if s.get("cve") else {})} for s in ordered[:MAX_EVIDENCE]]


def _step(techniques: list[str], signals: list[dict], required: bool = True,
          derived: bool = False) -> dict:
    return {
        "tactic": am.TECHNIQUES[techniques[0]]["primary"],
        "techniques": techniques,
        "required": required,
        "derived": derived,
        "evidence": [] if derived else _evidence(signals),
        "evidence_total": 0 if derived else len({s["id"] for s in signals}),
    }


def _unverified_leak(signals: list[dict]) -> bool:
    """True when every leaked-credential signal is LeakCheck's public domain
    count: it gives how many records, never which accounts, so nothing here can
    be checked. IntelX emails, a named breach or combo samples are specific."""
    return bool(signals) and all(
        s.get("source") == "finding" and s["text"].lower().startswith("leakcheck:") for s in signals)


def _actionable(signals: list[dict]) -> list[dict]:
    """Signals that justify an access step: informational ones do not."""
    return [s for s in signals if _rank(s) >= 1]


# ── Chains ───────────────────────────────────────────────────────────────────
def _finish(kind: str, host: str, apex: str, hosts: list[str], steps: list[dict],
            all_signals: list[dict], no_waf: set[str], waf_matters: bool = False,
            unverified: str | None = None) -> dict:
    top = max((_rank(s) for s in all_signals), default=0)
    score = BASE_SCORE[kind] + RISK_ADJUST[
        next((r for r in ("critical", "high", "medium", "low") if am.RISK_RANK[r] == top), "info")]
    factors: list[str] = []
    if any(s["module"] == "kev" or s.get("kev") for s in all_signals):
        score += 10
        factors.append("kev")
    if any(s.get("confirmed") for s in all_signals):
        score += 10
        factors.append("confirmed")
    if any((s.get("epss") or 0) >= 0.5 for s in all_signals):
        score += 5
        factors.append("epss")
    if waf_matters and host in no_waf:
        score += 5
        factors.append("no_waf")
    if unverified:                      # "unverified_leak" | "unverified_vuln"
        score -= UNVERIFIED_PENALTY
        factors.append(unverified)
    score = max(0, min(100, score))
    required = [(i, s) for i, s in enumerate(steps) if s["required"] and not s["derived"]]
    break_at = None
    if required:
        i, s = min(required, key=lambda p: (p[1]["evidence_total"], p[0]))
        break_at = {"step": i, "tactic": s["tactic"], "techniques": s["techniques"],
                    "findings": s["evidence_total"]}
    return {
        "id": f"{kind}:{host}", "kind": kind, "host": host, "hosts": hosts, "apex": apex,
        "score": score, "level": level_for(score), "factors": factors,
        "steps": steps, "break_at": break_at,
    }


def _chains_for_apex(apex: str, signals: list[dict], no_waf: set[str]) -> list[dict]:
    by_kind: dict[str, list[dict]] = {}
    by_host: dict[str, dict[str, list[dict]]] = {}
    for s in signals:
        by_kind.setdefault(s["kind"], []).append(s)
        by_host.setdefault(s["host"], {}).setdefault(s["kind"], []).append(s)

    chains: list[dict] = []
    leaked = _actionable(by_kind.get("leaked_credentials", []))
    emails = by_kind.get("exposed_emails", [])

    # Credentials leaked for the domain + a login the internet can reach.
    surface_hosts: dict[str, list[dict]] = {}
    for kind in ("admin_exposed", "remote_service"):
        for s in _actionable(by_kind.get(kind, [])):
            surface_hosts.setdefault(s["host"], []).append(s)
    in_stuffing: set[str] = set()
    if leaked and surface_hosts:
        ranked = sorted(surface_hosts, key=lambda h: (-max(_rank(s) for s in surface_hosts[h]), h))
        for host in ranked[:MAX_SURFACES]:
            sigs = surface_hosts[host]
            has_remote = any(s["kind"] == "remote_service" for s in sigs)
            recon = ["T1589.001"] + (["T1589.002"] if emails else [])
            steps = [
                _step(recon, leaked + emails),
                _step(["T1133" if has_remote else "T1190", "T1078"], sigs),
            ]
            chains.append(_finish("credential_stuffing", host, apex, [host], steps,
                                  leaked + sigs, no_waf, waf_matters=True,
                                  unverified="unverified_leak" if _unverified_leak(leaked) else None))
            in_stuffing.add(host)

    for host, kinds in by_host.items():
        vulns = _actionable(kinds.get("exploitable_vuln", []) + kinds.get("db_exposed", []))
        if vulns:
            steps = []
            if kinds.get("tech_disclosure"):
                steps.append(_step(["T1592.002"], kinds["tech_disclosure"], required=False))
            steps.append(_step(["T1190"], vulns))
            chains.append(_finish("public_app_exploit", host, apex, [host], steps,
                                  vulns + kinds.get("tech_disclosure", []), no_waf, waf_matters=True,
                                  unverified="unverified_vuln" if all(s.get("unverified") for s in vulns) else None))

        remote = _actionable(kinds.get("remote_service", []))
        if remote and host not in in_stuffing:
            steps = [_step(["T1133"], remote), _step(["T1110"], [], derived=True)]
            chains.append(_finish("remote_service_exposed", host, apex, [host], steps, remote,
                                  no_waf))

        secrets = _actionable(kinds.get("exposed_secret", []) + kinds.get("exposed_key", []))
        if secrets:
            techs = ["T1552.004"] if (kinds.get("exposed_key") and not kinds.get("exposed_secret")) \
                else ["T1552.001"] + (["T1552.004"] if kinds.get("exposed_key") else [])
            steps = [_step(techs, secrets), _step(["T1078"], [], derived=True)]
            chains.append(_finish("secret_exposure", host, apex, [host], steps, secrets, no_waf))

        buckets = _actionable(kinds.get("cloud_storage", []))
        if buckets:
            chains.append(_finish("cloud_data_exposure", host, apex, [host],
                                  [_step(["T1530"], buckets)], buckets, no_waf))

        transport, cookies = kinds.get("weak_transport", []), kinds.get("session_cookie", [])
        if _actionable(transport) and _actionable(cookies):
            steps = [_step(["T1557"], transport), _step(["T1539"], cookies)]
            chains.append(_finish("session_hijack", host, apex, [host], steps,
                                  transport + cookies, no_waf))

    spoof = _actionable(by_kind.get("email_spoofing", []))
    if spoof:
        steps = []
        if emails or leaked:
            steps.append(_step(["T1589.002"], emails or leaked, required=False))
        steps.append(_step(["T1684.002"], spoof))
        steps.append(_step(["T1566"], [], derived=True))
        chains.append(_finish("phishing_spoofing", apex, apex, [apex], steps, spoof, no_waf))

    hijack = _actionable(by_kind.get("domain_hijack", []) + by_kind.get("takeover", []))
    if hijack:
        techs = (["T1583.001"] if by_kind.get("domain_hijack") else []) + \
                (["T1584.001"] if by_kind.get("takeover") else [])
        steps = [_step(techs, hijack), _step(["T1566"], [], derived=True)]
        chains.append(_finish("domain_hijack", apex, apex, [apex], steps, hijack, no_waf))
    return chains


# ── Matrix ───────────────────────────────────────────────────────────────────
def _matrix(signals: list[dict]) -> list[dict]:
    cells: dict[str, dict] = {}
    for s in signals:
        for tid in s["techniques"]:
            cell = cells.setdefault(tid, {"ids": set(), "hosts": set(), "rank": 0, "items": []})
            cell["ids"].add(s["id"])
            cell["hosts"].add(s["host"])
            cell["rank"] = max(cell["rank"], _rank(s))
            cell["items"].append(s)
    out = []
    for tid, cell in cells.items():
        info = am.technique_info(tid)
        items = sorted(cell["items"], key=lambda s: (-_rank(s), s["host"], s["id"]))[:SAMPLES]
        out.append({
            **info, "count": len(cell["ids"]), "hosts": len(cell["hosts"]),
            "max_risk": next((r for r in ("critical", "high", "medium", "low", "info")
                              if am.RISK_RANK[r] == cell["rank"]), "info"),
            "samples": [{"host": s["host"], "risk": s["risk"], "text": s["text"],
                         "finding_id": s["finding_id"]} for s in items],
        })
    order = {s: i for i, (s, _) in enumerate(am.TACTICS)}
    out.sort(key=lambda t: (order.get(t["primary"], 99), -am.RISK_RANK[t["max_risk"]], t["id"]))
    return out


# ── Entry points ─────────────────────────────────────────────────────────────
def analyze(findings: list[dict], confirmed: list[dict] | None = None,
            host: str | None = None, alerts: list[dict] | None = None) -> dict[str, Any]:
    signals, no_waf, counts = build_signals(findings, confirmed or [], alerts)
    chains: list[dict] = []
    for apex in sorted({s["apex"] for s in signals}):
        chains.extend(_chains_for_apex(apex, [s for s in signals if s["apex"] == apex], no_waf))
    chains.sort(key=lambda c: (-c["score"], c["id"]))

    if host:
        key = host.strip().lower()
        chains = [c for c in chains if key in c["hosts"]]
        signals = [s for s in signals if s["host"] == key]
        # Coverage is about this host's findings, not the whole company's.
        scoped = [f for f in findings if _host(f.get("host"), (f.get("apex") or "").lower()) == key]
        counts = {"findings": len(scoped),
                  "mapped": sum(1 for f in scoped if am.kinds_for(f.get("module") or "", f.get("text") or "",
                                                                   f.get("risk") or "low"))}
    total_chains = len(chains)
    return {
        "attack_version": am.ATTACK_VERSION,
        "findings": counts["findings"],
        "mapped": counts["mapped"],
        "unmapped": counts["findings"] - counts["mapped"],
        "matrix": _matrix(signals),
        "chains": chains[:MAX_CHAINS],
        "chains_total": total_chains,
        "levels": {lv: sum(1 for c in chains if c["level"] == lv)
                   for lv in ("critical", "high", "medium", "low")},
        "kinds": {k: sum(1 for c in chains if c["kind"] == k) for k in BASE_SCORE
                  if any(c["kind"] == k for c in chains)},
    }


def navigator_for(result: dict, name: str, description: str = "") -> dict:
    return am.navigator_layer(
        [{"id": t["id"], "score": max(1, am.RISK_RANK.get(t["max_risk"], 1)),
          "comment": f"{t['count']} hallazgo(s) en {t['hosts']} host(s)"}
         for t in result["matrix"]],
        name, description)


async def load(domain_ids: list[int]) -> tuple[list[dict], list[dict]]:
    """Open findings of the domains and the nuclei confirmations on their hosts."""
    from db import Domain, Finding, VulnCheckResult

    if not domain_ids:
        return [], []
    apexes = {d["id"]: d["domain"].lower()
              for d in await Domain.filter(id__in=domain_ids).values("id", "domain")}
    rows = await Finding.filter(domain_id__in=list(apexes), status="open").values(
        "id", "module", "text", "risk", "category", "host", "domain_id", "evidence")
    findings = [{**r, "apex": apexes[r["domain_id"]]} for r in rows]

    confirmed: list[dict] = []
    checks = await VulnCheckResult.filter(status="confirmed", alert__dismissed=False).values(
        "host", "template_hash", "alert_id", "alert__cve_id", "alert__title", "alert__kev",
        "alert__epss", "alert__check_hash")
    for c in checks:
        if c["template_hash"] != c["alert__check_hash"]:
            continue                       # the check changed after this result
        host = (c["host"] or "").lower()
        apex = next((a for a in apexes.values() if host == a or host.endswith("." + a)), None)
        if apex is None:
            continue
        confirmed.append({"alert_id": c["alert_id"], "cve_id": c["alert__cve_id"],
                          "title": c["alert__title"], "kev": c["alert__kev"],
                          "epss": c["alert__epss"], "host": host, "apex": apex})
    return findings, confirmed


# Set by the app: returns the technology inventory [{host, company_id, tech, version}].
# Lives in main.py (it needs the asset-currency rules), so it is injected here.
inventory_provider = None


async def load_alerts(domain_ids: list[int], inventory: list[dict]) -> list[dict]:
    """Monitored vulnerability alerts whose affected version range covers a host of
    these domains. "Check the version" hosts (version unknown) are left out: nothing
    says they are vulnerable."""
    from db import Domain, VulnAlert
    import vuln_alerts

    if not domain_ids or not inventory:
        return []
    apexes = {d["id"]: d["domain"].lower()
              for d in await Domain.filter(id__in=domain_ids).values("id", "domain")}
    out: list[dict] = []
    for alert in await VulnAlert.filter(dismissed=False):
        exposed, _ = vuln_alerts.exposure(alert, inventory)
        for h in exposed:
            if h["status"] != "affected":
                continue
            host = (h["host"] or "").lower()
            apex = next((a for a in apexes.values() if host == a or host.endswith("." + a)), None)
            if apex is None:
                continue
            out.append({"alert_id": alert.id, "cve_id": alert.cve_id, "title": alert.title,
                        "kev": alert.kev, "epss": alert.epss, "host": host, "apex": apex,
                        "tech": h["tech"], "version": h.get("version")})
    return out


async def analyze_domains(domain_ids: list[int], host: str | None = None) -> dict[str, Any]:
    findings, confirmed = await load(domain_ids)
    inventory = await inventory_provider() if inventory_provider else []
    alerts = await load_alerts(domain_ids, inventory)
    return analyze(findings, confirmed, host, alerts)
