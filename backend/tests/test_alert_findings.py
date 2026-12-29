import unittest
from unittest import mock

from fastapi import HTTPException

from tortoise import Tortoise

import main
import vuln_alerts
from db import Asset, Company, Domain, Finding, Scan, VulnAlert

CVE = "CVE-2026-142748"
USER = {"email": "op@example.com", "role": "operator", "id": 1}
REQ = mock.Mock(client=mock.Mock(host="127.0.0.1"))
from datetime import datetime, timezone
NOW = datetime.now(timezone.utc)


def entry(comparable=True):
    return {"tech": "IIS", "comparable": comparable, "product": "IIS", "default": "unknown",
            "versions": [{"version": "10.0", "lessThan": "10.0.5"}]}


class RiskTests(unittest.TestCase):
    def alert(self, cvss, kev=False):
        return VulnAlert(cve_id=CVE, title="t", cvss=cvss, kev=kev)

    def test_risk_follows_the_cve_and_drops_a_level_when_only_to_verify(self):
        self.assertEqual(vuln_alerts.finding_risk(self.alert(9.8), "affected"), "critical")
        self.assertEqual(vuln_alerts.finding_risk(self.alert(9.8), "verify"), "high")
        self.assertEqual(vuln_alerts.finding_risk(self.alert(5.0, kev=True), "affected"), "critical")
        self.assertEqual(vuln_alerts.finding_risk(self.alert(7.5), "affected"), "high")
        self.assertEqual(vuln_alerts.finding_risk(self.alert(None), "verify"), "low")

    def test_the_text_never_carries_the_status(self):
        self.assertEqual(vuln_alerts.finding_text(CVE, "RCE"), f"{CVE} — RCE")
        self.assertEqual(vuln_alerts.finding_text(CVE, ""), CVE)


class AlertFindingTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        main.SCANS.clear()
        main._rate_hits.clear()
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.company = await Company.create(name="Acme")
        self.dom = await Domain.create(company=self.company, domain="acme.com")
        self.alert = await VulnAlert.create(cve_id=CVE, title="RCE", cvss=9.8, kev=True, affected=[entry()])
        self.tech = await self.add_tech("www.acme.com", "10.0.1")

    async def asyncTearDown(self):
        main.SCANS.clear()
        await Tortoise.close_connections()

    async def add_tech(self, host, version, name="IIS"):
        return await Asset.create(domain=self.dom, type="technology", value=name, host=host,
                                  metadata={"version": version, "manual": True},
                                  first_seen_scan_id="s", last_seen_scan_id="s")

    async def findings(self, **kw):
        return await Finding.filter(module="vuln_alert", **kw)

    async def test_an_exposed_host_becomes_one_open_critical_finding(self):
        stats = await main._sync_alert_findings()
        (rec,) = await self.findings()
        self.assertEqual(stats["created"], 1)
        self.assertEqual((rec.host, rec.risk, rec.category, rec.status, rec.domain_id),
                         ("www.acme.com", "critical", "vulnerability", "open", self.dom.id))
        self.assertEqual(rec.text, f"{CVE} — RCE")
        self.assertEqual((rec.evidence["state"], rec.evidence["version"]), ("affected", "10.0.1"))

    async def test_remediation_rows_carry_the_hosts_waf(self):
        await main._sync_alert_findings()
        out = await main.company_remediations(self.company.id)
        (row,) = [f for d in out["domains"] for f in d["findings"]]
        self.assertEqual(row["waf"]["status"], "unchecked")
        await main.AppSetting.update_or_create(key=main.WAF_OVERRIDES_KEY, defaults={"value": {
            "www.acme.com": {"status": "yes", "names": ["Cloudflare"], "by": "x", "at": "2026-01-01"}}})
        out = await main.company_remediations(self.company.id)
        (row,) = [f for d in out["domains"] for f in d["findings"]]
        self.assertEqual((row["waf"]["status"], row["waf"]["names"], row["waf"]["manual"]), ("yes", ["Cloudflare"], True))

    async def test_a_second_sync_changes_nothing_but_the_sighting(self):
        await main._sync_alert_findings()
        stats = await main._sync_alert_findings()
        self.assertEqual((stats["created"], stats["updated"], await Finding.all().count()), (0, 1, 1))

    async def test_a_host_that_stops_being_exposed_is_resolved(self):
        await main._sync_alert_findings()
        self.tech.metadata = {"version": "10.0.9", "manual": True}
        await self.tech.save()
        stats = await main._sync_alert_findings()
        self.assertEqual(stats["resolved"], 1)
        self.assertEqual((await self.findings())[0].status, "fixed")

    async def test_a_rescan_that_reads_a_safe_version_resolves_it_and_says_why(self):
        await main._sync_alert_findings()
        self.tech.metadata = {"version": "10.0.9", "manual": True}      # what the rescan now reads
        await self.tech.save()
        await main._sync_alert_findings()
        (rec,) = await self.findings()
        self.assertEqual(rec.status, "fixed")
        self.assertEqual(rec.notes, f"Auto: la versión 10.0.9 de IIS ya no está afectada por {CVE}")

    async def test_the_reason_when_the_technology_is_gone_or_the_alert_off(self):
        await main._sync_alert_findings()
        await self.tech.delete()
        await main._sync_alert_findings()
        self.assertIn("ya no aparece en el host", (await self.findings())[0].notes)
        rec = (await self.findings())[0]
        rec.status, rec.notes = "open", ""
        await rec.save()
        await VulnAlert.filter(cve_id=CVE).update(dismissed=True)
        await main._sync_alert_findings()
        self.assertIn("la alerta ya no está activa", (await self.findings())[0].notes)

    async def test_a_note_written_by_a_person_is_kept(self):
        await main._sync_alert_findings()
        rec = (await self.findings())[0]
        rec.notes = "parcheado por infra"
        await rec.save()
        self.tech.metadata = {"version": "10.0.9", "manual": True}
        await self.tech.save()
        await main._sync_alert_findings()
        self.assertEqual((await self.findings())[0].notes, "parcheado por infra")

    async def test_it_comes_back_when_the_host_is_exposed_again(self):
        await main._sync_alert_findings()
        self.tech.metadata = {"version": "10.0.9", "manual": True}
        await self.tech.save()
        await main._sync_alert_findings()
        self.tech.metadata = {"version": "10.0.1", "manual": True}
        await self.tech.save()
        await main._sync_alert_findings()
        self.assertEqual([r.status for r in await self.findings()], ["open"])

    async def test_a_false_positive_is_not_reopened_by_the_next_sync(self):
        await main._sync_alert_findings()
        rec = (await self.findings())[0]
        rec.status = "false_positive"
        await rec.save()
        await main._sync_alert_findings()
        self.assertEqual((await self.findings())[0].status, "false_positive")

    async def test_dismissing_the_alert_resolves_its_findings(self):
        await main._sync_alert_findings()
        await VulnAlert.filter(cve_id=CVE).update(dismissed=True)
        await main._sync_alert_findings()
        self.assertEqual((await self.findings())[0].status, "fixed")

    async def test_a_host_to_verify_gets_a_lower_risk_and_the_same_identity(self):
        await VulnAlert.filter(cve_id=CVE).update(affected=[entry(comparable=False)])
        await main._sync_alert_findings()
        (rec,) = await self.findings()
        self.assertEqual((rec.risk, rec.evidence["state"]), ("high", "verify"))
        await VulnAlert.filter(cve_id=CVE).update(affected=[entry()])
        await main._sync_alert_findings()
        (again,) = await self.findings()
        self.assertEqual((again.id, again.risk, again.evidence["state"]), (rec.id, "critical", "affected"))

    async def test_a_host_of_no_company_makes_no_finding(self):
        loose = await Domain.create(company=None, domain="orphan.com")
        await Asset.create(domain=loose, type="technology", value="IIS", host="orphan.com",
                           metadata={"version": "10.0.1", "manual": True}, first_seen_scan_id="s", last_seen_scan_id="s")
        await main._sync_alert_findings()
        self.assertEqual({r.host for r in await self.findings()}, {"www.acme.com"})

    async def test_the_alert_lists_the_finding_and_hides_a_false_positive_host(self):
        await main._sync_alert_findings()
        inventory = await main._technology_inventory()
        out = vuln_alerts.serialize(self.alert, inventory)
        await main._attach_alert_findings([out])
        (rec,) = await self.findings()
        self.assertEqual(out["hosts"][0]["finding"], {"id": rec.id, "status": "open", "status_before": None, "offline_since": None})
        rec.status = "false_positive"
        await rec.save()
        out = vuln_alerts.serialize(self.alert, inventory)
        await main._attach_alert_findings([out])
        self.assertEqual((out["hosts"], out["not_affected"]), ([], 1))
        self.assertEqual([h["host"] for h in out["closed_hosts"]], ["www.acme.com"])   # still there to reopen

    async def test_open_alert_findings_join_the_company_report_and_closed_ones_leave_it(self):
        await main._sync_alert_findings()
        report = await main._build_company_findings(self.company)
        (dom,) = report["domains"]
        self.assertEqual([f["finding"] for f in dom["findings"]], [f"{CVE} — RCE"])
        self.assertEqual(report["totals"]["critical"], 1)
        only_host = await main._build_company_findings(self.company, "other.acme.com")
        self.assertEqual(only_host["domains"], [])
        rec = (await self.findings())[0]
        rec.status = "accepted"
        await rec.save()
        self.assertEqual((await main._build_company_findings(self.company))["totals"]["critical"], 0)

    async def test_the_finding_shows_in_remediation(self):
        await main._sync_alert_findings()
        out = await main.company_remediations(self.company.id)
        (item,) = out["domains"][0]["findings"]
        self.assertEqual((item["module"], item["status"], out["totals"]["by_risk"]["critical"]),
                         ("vuln_alert", "open", 1))


class AlertStateAndRescanTests(AlertFindingTests):
    """Same fixture: an exposed www.acme.com. (Its own inherited tests run again, harmlessly.)"""

    async def test_a_host_to_verify_can_be_confirmed_by_hand_and_the_word_survives_syncs(self):
        await VulnAlert.filter(cve_id=CVE).update(affected=[entry(comparable=False)])
        await main._sync_alert_findings()
        (rec,) = await self.findings()
        self.assertEqual((rec.risk, rec.evidence["state"]), ("high", "verify"))
        out = await main.set_alert_host_state(rec.id, main.AlertStateRequest(state="affected"), USER)
        self.assertEqual(out["state"], "affected")
        await main._sync_alert_findings()
        (rec,) = await self.findings()
        self.assertEqual((rec.risk, rec.evidence["state"], rec.evidence["state_override"]), ("critical", "affected", "affected"))
        alert_out = vuln_alerts.serialize(await VulnAlert.get(cve_id=CVE), await main._technology_inventory())
        await main._attach_alert_findings([alert_out])
        self.assertEqual((alert_out["hosts"][0]["status"], alert_out["hosts"][0]["state_manual"]), ("affected", True))

    async def test_auto_goes_back_to_what_the_versions_say(self):
        await VulnAlert.filter(cve_id=CVE).update(affected=[entry(comparable=False)])
        await main._sync_alert_findings()
        (rec,) = await self.findings()
        await main.set_alert_host_state(rec.id, main.AlertStateRequest(state="affected"), USER)
        await main.set_alert_host_state(rec.id, main.AlertStateRequest(state="auto"), USER)
        (rec,) = await self.findings()
        self.assertEqual((rec.risk, rec.evidence["state"], "state_override" in rec.evidence), ("high", "verify", False))

    async def test_only_alert_findings_take_a_state(self):
        other = await Finding.create(domain=self.dom, fingerprint="x", module="headers", text="t", risk="low",
                                     first_seen_scan_id="s", last_seen_scan_id="s",
                                     first_seen_at=NOW, last_seen_at=NOW)
        with self.assertRaises(HTTPException) as cm:
            await main.set_alert_host_state(other.id, main.AlertStateRequest(state="affected"), USER)
        self.assertEqual(cm.exception.status_code, 404)

    async def rescan(self, companies=(), in_flight=(), hosts=()):
        queued = []

        async def enqueue(scan_id, target, domain_id):
            queued.append((target, main.SCANS[scan_id]["kind"], main.SCANS[scan_id]["modules_allowlist"]))
        for host in in_flight:
            main.SCANS[f"x-{host}"] = {"status": "running", "domain": host}
        with mock.patch.object(main.scan_queue, "enqueue", enqueue):
            out = await main.rescan_vuln_alert(CVE, main.AlertRescanRequest(companies=list(companies), hosts=list(hosts)), REQ, USER)
        return out, queued

    async def test_rescan_queues_tech_and_waf_for_each_listed_host_only(self):
        await self.add_tech("api.acme.com", "10.0.2")
        await self.add_tech("old.acme.com", "10.0.9")            # not vulnerable: not listed
        out, queued = await self.rescan()
        self.assertEqual(out["queued"], 2)
        self.assertEqual({q[0] for q in queued}, {"www.acme.com", "api.acme.com"})
        self.assertEqual({(q[1], tuple(q[2])) for q in queued}, {("module", ("alive", "tech", "waf"))})
        self.assertEqual(await Scan.filter(status="queued").count(), 2)

    async def test_rescan_can_be_limited_to_one_host(self):
        await self.add_tech("api.acme.com", "10.0.2")
        out, queued = await self.rescan(hosts=["API.acme.com"])
        self.assertEqual((out["queued"], [q[0] for q in queued]), (1, ["api.acme.com"]))
        out, _ = await self.rescan(hosts=["unknown.acme.com"])
        self.assertEqual(out["queued"], 0)

    async def test_an_asset_can_be_rescanned_by_itself(self):
        queued = []

        async def enqueue(scan_id, target, domain_id):
            queued.append((target, main.SCANS[scan_id]["kind"], tuple(main.SCANS[scan_id]["modules_allowlist"])))
        with mock.patch.object(main.scan_queue, "enqueue", enqueue):
            out = await main.rescan_host_for_cves("WWW.acme.com", REQ, USER)
            again = await main.rescan_host_for_cves("www.acme.com", REQ, USER)      # now in flight
            with self.assertRaises(HTTPException) as cm:
                await main.rescan_host_for_cves("nowhere.example.org", REQ, USER)
        self.assertEqual(out, {"queued": 1, "already_running": 0})
        self.assertEqual(again, {"queued": 0, "already_running": 1})
        self.assertEqual(queued, [("www.acme.com", "module", ("alive", "tech", "waf"))])
        self.assertEqual(cm.exception.status_code, 404)

    async def test_an_asset_rescan_can_also_reread_the_page_libraries(self):
        queued = []

        async def enqueue(scan_id, target, domain_id):
            queued.append(tuple(main.SCANS[scan_id]["modules_allowlist"]))
        with mock.patch.object(main.scan_queue, "enqueue", enqueue):
            await main.rescan_host_for_cves("www.acme.com", REQ, USER, main.HostCveRescanRequest(frontend=True))
        self.assertEqual(queued, [("alive", "tech", "waf", "frontend_cve")])

    async def test_library_findings_carry_their_parsed_facts_scores_and_waf(self):
        text = "[HIGH] nextjs 12.2.2: CVE-2025-1111 — Next.js bypass (fix: 14.2.15)"
        await Finding.create(company_id=self.company.id, domain_id=self.dom.id, fingerprint="fp", module="frontend_cve",
                             text=text, host="www.acme.com", risk="high", category="vulnerability", status="open",
                             first_seen_scan_id="s", last_seen_scan_id="s", first_seen_at=NOW, last_seen_at=NOW)
        await VulnAlert.create(cve_id="CVE-2025-1111", title="x", cvss=8.1, epss=0.5, kev=True, kev_added="2026-01-02",
                               affected=[])
        out = await main.company_remediations(self.company.id)
        (row,) = [f for d in out["domains"] for f in d["findings"] if f["module"] == "frontend_cve"]
        self.assertEqual((row["cve_info"]["technology"], row["cve_info"]["version"], row["cve_info"]["cve"],
                          row["cve_info"]["fix"]), ("nextjs", "12.2.2", "CVE-2025-1111", "14.2.15"))
        self.assertEqual((row["cve_info"]["cvss"], row["cve_info"]["kev"]), (8.1, True))
        self.assertEqual(row["waf"]["status"], "unchecked")

    async def test_a_down_host_is_only_marked_nothing_is_resolved(self):
        await main._sync_alert_findings()
        result = {"modules": {"alive": {"status": "ok", "alive": False, "dns": True, "reason": "no_response",
                                        "checked_at": "2026-12-22T10:00:00+00:00"}}}
        await Scan.create(id="alive1", domain_id=self.dom.id, kind="module", scan_target="www.acme.com",
                          status="completed", started_at=NOW, completed_at=NOW, result=result)
        out = await main.company_remediations(self.company.id)
        (row,) = [f for d in out["domains"] for f in d["findings"]]
        self.assertEqual((row["alive"]["status"], row["alive"]["reason"]), ("down", "no_response"))
        await main._sync_alert_findings()
        (rec,) = await self.findings()
        self.assertEqual((rec.status, rec.risk), ("open", "critical"))      # still open, still critical

    async def test_a_host_never_probed_reads_unchecked(self):
        await main._sync_alert_findings()
        out = await main.company_remediations(self.company.id)
        (row,) = [f for d in out["domains"] for f in d["findings"]]
        self.assertEqual(row["alive"]["status"], "unchecked")

    def test_a_library_line_without_a_cve_id_still_parses(self):
        info = main._frontend_cve_info("[MEDIUM] jquery 1.8.3: Prototype pollution in extend")
        self.assertEqual((info["technology"], info["version"], info["cve"], info["fix"]), ("jquery", "1.8.3", None, None))
        self.assertIsNone(main._frontend_cve_info("something else"))

    async def test_rescan_can_be_limited_to_some_companies(self):
        out, _ = await self.rescan(companies=["Nobody"])
        self.assertEqual(out["queued"], 0)
        out, _ = await self.rescan(companies=["Acme"])
        self.assertEqual(out["queued"], 1)

    async def test_a_host_already_in_a_scan_is_not_queued_again(self):
        out, queued = await self.rescan(in_flight=["www.acme.com"])
        self.assertEqual((out["queued"], out["already_running"], queued), (0, 1, []))

    async def test_rescan_is_capped(self):
        for i in range(30):
            await self.add_tech(f"h{i}.acme.com", "10.0.1")
        with mock.patch.object(main, "ALERT_RESCAN_MAX", 5):
            out, queued = await self.rescan()
        self.assertEqual((out["queued"], len(queued), out["not_queued"]), (5, 5, 26))

    async def test_rescan_of_an_unknown_or_dismissed_alert_is_404(self):
        await VulnAlert.filter(cve_id=CVE).update(dismissed=True)
        with self.assertRaises(HTTPException) as cm:
            await main.rescan_vuln_alert(CVE, main.AlertRescanRequest(), REQ, USER)
        self.assertEqual(cm.exception.status_code, 404)


if __name__ == "__main__":
    unittest.main()
