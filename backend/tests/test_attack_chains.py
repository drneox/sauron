import unittest
from datetime import datetime, timezone

from tortoise import Tortoise

import json

from fastapi import HTTPException

import main
from db import Company, Domain, Finding, VulnAlert, VulnCheckResult
from modules import pdf_report
from modules import attack_chains as ac
from modules import chat_assistant

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
_next = iter(range(1, 10_000))


def f(module, text, risk="high", host="acme.com", apex="acme.com", category="vulnerability"):
    return {"id": next(_next), "module": module, "text": text, "risk": risk,
            "category": category, "host": host, "apex": apex}


LEAK = ("breach", "LeakCheck: 40 records found across Stealer Logs", "high")
RDP = ("ports", "Port 3389 (RDP) is externally reachable — potentially dangerous", "high")


def chain(result, kind, host=None):
    return next((c for c in result["chains"] if c["kind"] == kind and (host is None or c["host"] == host)), None)


class ChainRuleTests(unittest.TestCase):
    def test_leak_plus_exposed_login_is_a_credential_stuffing_path(self):
        r = ac.analyze([f(*LEAK), f(*RDP, host="vpn.acme.com")])
        c = chain(r, "credential_stuffing", "vpn.acme.com")
        self.assertIsNotNone(c)
        self.assertEqual([s["tactic"] for s in c["steps"]], ["reconnaissance", "initial-access"])
        self.assertEqual(c["steps"][1]["techniques"], ["T1133", "T1078"])
        # A host already in that path does not also get the weaker standalone chain.
        self.assertIsNone(chain(r, "remote_service_exposed", "vpn.acme.com"))

    def test_without_the_leak_the_same_host_is_a_plain_exposed_service(self):
        r = ac.analyze([f(*RDP, host="vpn.acme.com")])
        self.assertIsNone(chain(r, "credential_stuffing"))
        c = chain(r, "remote_service_exposed", "vpn.acme.com")
        self.assertEqual([s["techniques"] for s in c["steps"]], [["T1133"], ["T1110"]])
        self.assertTrue(c["steps"][1]["derived"])
        self.assertEqual(c["steps"][1]["evidence"], [])

    def test_leak_alone_is_not_a_path(self):
        self.assertEqual(ac.analyze([f(*LEAK)])["chains"], [])

    def test_leaks_of_another_domain_do_not_count(self):
        r = ac.analyze([f(*LEAK, host="other.org", apex="other.org"),
                        f(*RDP, host="vpn.acme.com")])
        self.assertIsNone(chain(r, "credential_stuffing"))
        self.assertIsNotNone(chain(r, "remote_service_exposed"))

    def test_kev_finding_on_a_host_without_waf_scores_higher(self):
        kev = ("kev", "[KEV] Apache 2.4.52 is within the affected range of CVE-2024-38475", "high")
        plain = ac.analyze([f(*kev, host="a.acme.com")])
        nowaf = ac.analyze([f(*kev, host="a.acme.com"),
                            f("waf", "No WAF or CDN detected — origin server may be directly exposed",
                              "medium", host="a.acme.com", category="exposure")])
        c1, c2 = chain(plain, "public_app_exploit"), chain(nowaf, "public_app_exploit")
        self.assertEqual(c1["factors"], ["kev"])
        self.assertEqual(c2["factors"], ["kev", "no_waf"])
        self.assertEqual(c2["score"], c1["score"] + 5)

    def test_banner_adds_an_optional_recon_step(self):
        r = ac.analyze([f("kev", "[KEV] Apache 2.4.52 CVE-2024-38475", "high", host="a.acme.com"),
                        f("headers", "Header 'Server: Apache/2.4.52 (Ubuntu)' reveals server technology",
                          "medium", host="a.acme.com")])
        steps = chain(r, "public_app_exploit")["steps"]
        self.assertEqual([(s["tactic"], s["required"]) for s in steps],
                         [("reconnaissance", False), ("initial-access", True)])

    def test_spoofable_email_becomes_phishing_and_uses_known_emails(self):
        r = ac.analyze([f("email", "No SPF record found — email spoofing possible", "critical"),
                        f("breach", "2 email address(es) discovered across all sources", "info")])
        c = chain(r, "phishing_spoofing", "acme.com")
        self.assertEqual([s["techniques"] for s in c["steps"]], [["T1589.002"], ["T1684.002"], ["T1566"]])
        self.assertFalse(c["steps"][0]["required"])

    def test_secret_in_js_becomes_valid_accounts_path(self):
        r = ac.analyze([f("js_secrets", "2 critical secret(s) found in JS files (API keys, credentials)",
                          "critical", host="app.acme.com")])
        c = chain(r, "secret_exposure", "app.acme.com")
        self.assertEqual([s["techniques"] for s in c["steps"]], [["T1552.001"], ["T1078"]])

    def test_a_step_quotes_the_findings_own_evidence(self):
        row = f("js_secrets", "1 high-severity secret(s) found in JS files", "high", host="app.acme.com")
        row["evidence"] = {"secrets": ["Slack Token · xoxb-1***abc · https://app.acme.com/a.js:12"], "n": 3,
                           "files": [f"/{i}.js" for i in range(8)]}
        c = chain(ac.analyze([row]), "secret_exposure", "app.acme.com")
        detail = c["steps"][0]["evidence"][0]["detail"]
        self.assertEqual(detail[0], "Slack Token · xoxb-1***abc · https://app.acme.com/a.js:12")
        self.assertIn("n: 3", detail)
        self.assertTrue(any(d.startswith("files: /0.js") and d.endswith("…") for d in detail))
        bare = chain(ac.analyze([f("js_secrets", "1 high-severity secret(s) found in JS files", "high", host="app.acme.com")]),
                     "secret_exposure", "app.acme.com")
        self.assertNotIn("detail", bare["steps"][0]["evidence"][0])      # no evidence, no key

    def test_a_leak_only_leakchecks_count_vouches_for_is_marked_unverified_and_scores_lower(self):
        login = f("ports", "Port 3389 (RDP) is externally reachable — potentially dangerous", "high")
        weak = chain(ac.analyze([f("breach", "LeakCheck: 17 records found across Stealer Logs", "high"), login]),
                     "credential_stuffing", "acme.com")
        self.assertIn("unverified_leak", weak["factors"])
        for specific in ("IntelX: 3 leaked email(s) found in leaks or pastes",
                         "Breach 'Acme2019' (2019-05-01): Emails, Passwords",
                         "42 email:password combos found in combo lists for this domain"):
            strong = chain(ac.analyze([f("breach", specific, "high"), login]), "credential_stuffing", "acme.com")
            self.assertNotIn("unverified_leak", strong["factors"], specific)
            self.assertEqual(strong["score"] - weak["score"], ac.UNVERIFIED_PENALTY, specific)
        both = chain(ac.analyze([f("breach", "LeakCheck: 17 records found across Stealer Logs", "high"),
                                 f("breach", "IntelX: 3 leaked email(s) found in leaks or pastes", "high"), login]),
                     "credential_stuffing", "acme.com")
        self.assertNotIn("unverified_leak", both["factors"])          # one specific source is enough

    def test_public_bucket_is_a_single_step_path(self):
        r = ac.analyze([f("cloud_storage", "AWS bucket 'x' is publicly listable: https://x.s3.amazonaws.com/", "critical")])
        c = chain(r, "cloud_data_exposure")
        self.assertEqual(c["steps"][0]["techniques"], ["T1530"])

    def test_session_theft_needs_both_weak_transport_and_cookie_flags(self):
        only_cookie = ac.analyze([f("cookies", "Cookies without HttpOnly (accessible via JS/XSS): sid", "medium", host="a.acme.com")])
        self.assertIsNone(chain(only_cookie, "session_hijack"))
        both = ac.analyze([f("cookies", "Cookies without HttpOnly (accessible via JS/XSS): sid", "medium", host="a.acme.com"),
                           f("tls", "HSTS header missing — no forced HTTPS enforcement", "medium", host="a.acme.com")])
        self.assertIsNotNone(chain(both, "session_hijack", "a.acme.com"))

    def test_break_at_points_at_the_step_with_fewest_findings(self):
        r = ac.analyze([f(*LEAK), f("breach", "10 email:password combos found in combo lists for this domain"),
                        f(*RDP, host="vpn.acme.com")])
        c = chain(r, "credential_stuffing")
        self.assertEqual(c["steps"][0]["evidence_total"], 2)
        self.assertEqual(c["break_at"], {"step": 1, "tactic": "initial-access",
                                         "techniques": ["T1133", "T1078"], "findings": 1})

    def test_info_findings_never_open_an_access_step(self):
        r = ac.analyze([f(*LEAK), f("ports", "Port 3389 (RDP) is externally reachable", "info", host="v.acme.com")])
        self.assertEqual(r["chains"], [])

    def test_evidence_is_capped_and_clipped(self):
        rows = [f("js_secrets", f"{i} high-severity secret(s) found in JS files {'x' * 400}", "high", host="a.acme.com")
                for i in range(1, ac.MAX_EVIDENCE + 12)]
        step = chain(ac.analyze(rows), "secret_exposure")["steps"][0]
        self.assertEqual(len(step["evidence"]), ac.MAX_EVIDENCE)
        self.assertEqual(step["evidence_total"], ac.MAX_EVIDENCE + 11)
        self.assertLessEqual(len(step["evidence"][0]["text"]), ac.TEXT_LIMIT)

    def test_chains_are_sorted_by_score_and_capped(self):
        rows = [f("cloud_storage", f"AWS bucket 'b{i}' is publicly listable: https://b{i}.s3.amazonaws.com/",
                  "critical", host=f"h{i}.acme.com") for i in range(80)]
        r = ac.analyze(rows)
        self.assertEqual(len(r["chains"]), ac.MAX_CHAINS)
        self.assertEqual(r["chains_total"], 80)
        scores = [c["score"] for c in r["chains"]]
        self.assertEqual(scores, sorted(scores, reverse=True))


class ConfirmedCheckTests(unittest.TestCase):
    def test_a_confirmed_nuclei_check_is_the_strongest_evidence(self):
        confirmed = [{"alert_id": 7, "cve_id": "CVE-2026-0001", "title": "Demo", "kev": True,
                      "epss": 0.8, "host": "app.acme.com", "apex": "acme.com"}]
        c = chain(ac.analyze([], confirmed), "public_app_exploit", "app.acme.com")
        self.assertEqual(c["factors"], ["kev", "confirmed", "epss"])    # a confirmed KEV CVE says so
        self.assertEqual(c["steps"][0]["evidence"][0]["cve"], "CVE-2026-0001")
        self.assertEqual(c["level"], "critical")


class MonitoredAlertTests(unittest.TestCase):
    def alert(self, **kw):
        return {"alert_id": 9, "cve_id": "CVE-2026-1111", "title": "Demo flaw", "kev": False, "epss": None,
                "host": "app.acme.com", "apex": "acme.com", "tech": "Apache", "version": "2.4.52"} | kw

    def test_an_affected_host_gets_an_unverified_public_app_chain(self):
        c = chain(ac.analyze([], [], alerts=[self.alert()]), "public_app_exploit", "app.acme.com")
        self.assertEqual(c["steps"][0]["techniques"], ["T1190"])
        self.assertIn("unverified_vuln", c["factors"])
        ev = c["steps"][0]["evidence"][0]
        self.assertEqual((ev["cve"], ev["module"], ev["risk"]), ("CVE-2026-1111", "vuln_alert", "high"))
        self.assertIn("Apache 2.4.52", ev["text"])
        self.assertIn("not verified", ev["text"])

    def test_a_kev_alert_is_critical_and_scores_the_kev_factor(self):
        kev = chain(ac.analyze([], [], alerts=[self.alert(kev=True)]), "public_app_exploit", "app.acme.com")
        plain = chain(ac.analyze([], [], alerts=[self.alert()]), "public_app_exploit", "app.acme.com")
        self.assertIn("kev", kev["factors"])
        self.assertEqual(kev["steps"][0]["evidence"][0]["risk"], "critical")
        self.assertGreater(kev["score"], plain["score"])

    def test_unverified_scores_lower_than_the_same_alert_confirmed(self):
        confirmed = [{"alert_id": 9, "cve_id": "CVE-2026-1111", "title": "Demo flaw", "kev": False, "epss": None,
                      "host": "app.acme.com", "apex": "acme.com"}]
        sure = chain(ac.analyze([], confirmed, alerts=[self.alert()]), "public_app_exploit", "app.acme.com")
        unsure = chain(ac.analyze([], [], alerts=[self.alert()]), "public_app_exploit", "app.acme.com")
        self.assertNotIn("unverified_vuln", sure["factors"])
        self.assertEqual(sure["steps"][0]["evidence_total"], 1)        # the confirmation replaces the alert, no double count
        self.assertGreater(sure["score"], unsure["score"])

    def test_one_real_finding_is_enough_to_drop_the_unverified_mark(self):
        rows = [f("frontend_cve", "jquery 1.2: CVE-2020-0001 — XSS", "high", host="app.acme.com")]
        c = chain(ac.analyze(rows, [], alerts=[self.alert()]), "public_app_exploit", "app.acme.com")
        self.assertNotIn("unverified_vuln", c["factors"])
        self.assertEqual(c["steps"][0]["evidence_total"], 2)


class CorsMappingTests(unittest.TestCase):
    def test_only_credentialed_cors_is_a_browser_session_path(self):
        from modules import attack_map as am
        loud = "CORS: Server reflects arbitrary Origin in Access-Control-Allow-Origin — cross-origin requests allowed from any domain"
        quiet = "[MEDIUM] " + loud + " (no Allow-Credentials: only responses that need no login can be read)"
        self.assertEqual(am.kinds_for("cors", loud, "critical"), ["browser_session_read"])
        self.assertEqual(am.techniques_for("cors", loud, "critical"), ["T1185"])
        self.assertEqual(am.kinds_for("cors", quiet, "medium"), [])
        self.assertNotIn("T1190", am.techniques_for("cors", loud, "critical"))


class MatrixAndHostFilterTests(unittest.TestCase):
    def setUp(self):
        self.rows = [
            f(*LEAK), f(*RDP, host="vpn.acme.com"),
            f("ports", "Port 22 (SSH) is externally reachable — potentially dangerous", "high", host="ssh.acme.com"),
            f("dnssec", "DNSSEC not configured — zone is unsigned", "low"),
        ]

    def test_matrix_counts_findings_hosts_and_worst_risk(self):
        r = ac.analyze(self.rows)
        t1133 = next(t for t in r["matrix"] if t["id"] == "T1133")
        self.assertEqual((t1133["count"], t1133["hosts"], t1133["max_risk"]), (2, 2, "high"))
        self.assertEqual(t1133["primary"], "initial-access")
        self.assertEqual(r["findings"], 4)
        self.assertEqual((r["mapped"], r["unmapped"]), (3, 1))

    def test_matrix_is_ordered_by_tactic(self):
        order = [t["primary"] for t in ac.analyze(self.rows)["matrix"]]
        self.assertEqual(order, sorted(order, key=[s for s, _ in ac.am.TACTICS].index))

    def test_host_filter_keeps_only_that_hosts_signals_and_chains(self):
        r = ac.analyze(self.rows, host="VPN.acme.com")
        self.assertEqual({t["id"] for t in r["matrix"]}, {"T1133", "T1110"})
        self.assertTrue(r["chains"])
        self.assertTrue(all("vpn.acme.com" in c["hosts"] for c in r["chains"]))
        self.assertEqual(ac.analyze(self.rows, host="nothing.acme.com")["chains"], [])

    def test_host_coverage_counts_only_that_hosts_findings(self):
        r = ac.analyze(self.rows, host="vpn.acme.com")
        self.assertEqual((r["findings"], r["mapped"], r["unmapped"]), (1, 1, 0))

    def test_navigator_layer_scores_follow_the_worst_risk(self):
        layer = ac.navigator_for(ac.analyze(self.rows), "Sauron · Acme")
        by_id = {t["techniqueID"]: t for t in layer["techniques"]}
        self.assertEqual(by_id["T1133"]["score"], 3)
        self.assertIn("2 hallazgo(s) en 2 host(s)", by_id["T1133"]["comment"])


class LoaderTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        company = await Company.create(name="Acme")
        self.dom = await Domain.create(domain="acme.com", company=company)
        self.other = await Domain.create(domain="other.org")

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    async def finding(self, dom, module, text, risk="high", host=None, status="open"):
        return await Finding.create(
            domain=dom, fingerprint=f"{dom.id}|{module}|{text}|{host}", module=module, text=text, host=host,
            risk=risk, status=status, first_seen_scan_id="s", last_seen_scan_id="s",
            first_seen_at=T0, last_seen_at=T0)

    async def test_only_open_findings_of_the_given_domains_are_loaded(self):
        await self.finding(self.dom, *RDP[:2], host="vpn.acme.com")
        await self.finding(self.dom, "ports", "Port 22 (SSH) is externally reachable", status="fixed")
        await self.finding(self.other, *RDP[:2], host="x.other.org")
        r = await ac.analyze_domains([self.dom.id])
        self.assertEqual(r["findings"], 1)
        self.assertEqual([c["host"] for c in r["chains"]], ["vpn.acme.com"])

    async def test_no_domains_is_an_empty_analysis(self):
        r = await ac.analyze_domains([])
        self.assertEqual((r["findings"], r["chains"], r["matrix"]), (0, [], []))

    async def test_confirmed_checks_count_only_when_current_and_on_the_domain(self):
        alert = await VulnAlert.create(cve_id="CVE-2026-0001", title="Demo", kev=True, check_hash="h2")
        now = T0
        await VulnCheckResult.create(alert=alert, host="app.acme.com", status="confirmed", template_hash="h2", checked_at=now)
        await VulnCheckResult.create(alert=alert, host="old.acme.com", status="confirmed", template_hash="h1", checked_at=now)   # stale
        await VulnCheckResult.create(alert=alert, host="app.other.org", status="confirmed", template_hash="h2", checked_at=now)  # other domain
        await VulnCheckResult.create(alert=alert, host="web.acme.com", status="not_confirmed", template_hash="h2", checked_at=now)
        r = await ac.analyze_domains([self.dom.id])
        self.assertEqual([c["host"] for c in r["chains"]], ["app.acme.com"])
        alert.dismissed = True
        await alert.save()
        self.assertEqual((await ac.analyze_domains([self.dom.id]))["chains"], [])

    async def test_chat_tool_reports_chains_as_hypotheses(self):
        await self.finding(self.dom, "breach", "LeakCheck: 40 records found across Stealer Logs", host="acme.com")
        await self.finding(self.dom, *RDP[:2], host="vpn.acme.com")
        out = await chat_assistant._tool_attack_paths(company_name="Acme")
        self.assertEqual(out["chains"][0]["kind"], "credential_stuffing")
        self.assertIn("hypotheses", out["note"])
        self.assertEqual(out["chains"][0]["steps"][1]["techniques"], ["T1133", "T1078"])
        host_only = await chat_assistant._tool_attack_paths(company_name="Acme", host="vpn.acme.com")
        self.assertEqual(host_only["scope"], "vpn.acme.com")
        self.assertIn("error", await chat_assistant._tool_attack_paths(company_name="Nope"))

    async def test_endpoints_return_the_analysis_and_a_navigator_layer(self):
        await self.finding(self.dom, "breach", "LeakCheck: 40 records found across Stealer Logs", host="acme.com")
        await self.finding(self.dom, *RDP[:2], host="vpn.acme.com")
        company = await Company.get(name="Acme")
        out = await main.company_attack(company.id)
        self.assertEqual(out["company_name"], "Acme")
        self.assertEqual(out["chains"][0]["kind"], "credential_stuffing")
        self.assertEqual(out["catalog"]["version"], ac.am.ATTACK_VERSION)
        self.assertIn("T1078", {t["id"] for t in out["catalog"]["techniques"]})
        host = await main.company_attack(company.id, host=" VPN.acme.com ")
        self.assertEqual(host["host"], "vpn.acme.com")
        self.assertEqual({t["id"] for t in host["matrix"]}, {"T1133", "T1110"})

        resp = await main.company_attack_navigator(company.id)
        layer = json.loads(resp.body)
        self.assertEqual(layer["domain"], "enterprise-attack")
        self.assertIn("T1133", {t["techniqueID"] for t in layer["techniques"]})
        self.assertIn("sauron_attack_Acme.json", resp.headers["content-disposition"])

        with self.assertRaises(HTTPException) as ctx:
            await main.company_attack(9999)
        self.assertEqual(ctx.exception.status_code, 404)

    async def test_company_pdf_includes_the_attack_section(self):
        await self.finding(self.dom, "breach", "LeakCheck: 40 records found across Stealer Logs", host="acme.com")
        await self.finding(self.dom, *RDP[:2], host="vpn.acme.com")
        attack = await ac.analyze_domains([self.dom.id])
        domains = [{"domain": "acme.com", "scan_id": "x", "findings": [], "grade": "A"}]
        with_attack = pdf_report.generate_company_pdf("Acme", domains, None, None, attack)
        without = pdf_report.generate_company_pdf("Acme", domains, None, None, None)
        self.assertTrue(with_attack.startswith(b"%PDF"))
        self.assertGreater(len(with_attack), len(without))


if __name__ == "__main__":
    unittest.main()
