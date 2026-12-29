import unittest
from datetime import datetime, timezone
from unittest import mock

from tortoise import Tortoise

import main
import vuln_alerts
from db import Asset, Company, Domain, Finding, VulnAlert
from modules import pdf_report

CVE = "CVE-2026-142748"
USER = {"email": "v@example.com", "role": "viewer", "id": 1}
REQ = mock.Mock(client=mock.Mock(host="127.0.0.1"))


def entry():
    return {"tech": "IIS", "comparable": True, "product": "IIS", "default": "unknown",
            "versions": [{"version": "10.0", "lessThan": "10.0.5"}]}


class CveProgressTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        main.SCANS.clear()
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.company = await Company.create(name="Acme")
        self.other = await Company.create(name="Beta")
        self.dom = await Domain.create(company=self.company, domain="acme.com")
        self.dom2 = await Domain.create(company=self.other, domain="beta.com")
        self.alert = await VulnAlert.create(cve_id=CVE, title="RCE", cvss=9.8, kev=True, affected=[entry()])
        for dom, host in ((self.dom, "a.acme.com"), (self.dom, "b.acme.com"), (self.dom2, "x.beta.com")):
            await Asset.create(domain=dom, type="technology", value="IIS", host=host,
                               metadata={"version": "10.0.1", "manual": True},
                               first_seen_scan_id="s", last_seen_scan_id="s")
        await main._sync_alert_findings()

    async def asyncTearDown(self):
        main.SCANS.clear()
        await Tortoise.close_connections()

    async def set_status(self, host, status):
        f = await Finding.get(module="vuln_alert", host=host)
        f.status = status
        await f.save()

    async def test_the_alert_carries_its_progress_per_company(self):
        await self.set_status("a.acme.com", "fixed")
        out = vuln_alerts.serialize(self.alert, await main._technology_inventory())
        await main._attach_alert_findings([out])
        self.assertEqual(out["progress"]["Acme"], {"open": 1, "accepted": 0, "fixed": 1, "false_positive": 0,
                                                       "offline": 0, "retired": 0})
        self.assertEqual(out["progress"]["Beta"]["open"], 1)

    async def test_the_company_report_counts_fixed_out_of_what_applies(self):
        await self.set_status("a.acme.com", "fixed")
        await self.set_status("b.acme.com", "false_positive")
        rep = await main._cve_report([self.company])
        (cve,) = rep["cves"]
        self.assertEqual((cve["fixed"], cve["open"], cve["false_positive"], cve["progress"]), (1, 0, 1, 100))
        self.assertEqual((rep["totals"]["cves"], rep["totals"]["progress"], rep["totals"]["kev_open"]), (1, 100, 0))
        # the other company is not in this one's report
        self.assertEqual({h["company"] for h in cve["hosts"]}, {"Acme"})

    async def test_kev_still_open_comes_first_and_is_counted(self):
        rep = await main._cve_report([self.company, self.other])
        self.assertEqual((rep["totals"]["kev_open"], rep["totals"]["findings"]), (1, 3))
        self.assertEqual(rep["cves"][0]["cve_id"], CVE)

    async def test_the_pdf_section_builds(self):
        rep = await main._cve_report([self.company])
        styles = pdf_report._build_styles()
        self.assertGreater(len(pdf_report._build_company_cves(rep, styles)), 3)

    async def test_the_catalog_counts_each_report(self):
        out = await main.reports_catalog(None, USER)
        self.assertEqual(out["counts"]["cves"], 1)
        one = await main.reports_catalog(self.other.id, USER)
        self.assertEqual(one["counts"]["technologies"], 1)

    async def test_a_report_previews_as_json_and_downloads_as_csv(self):
        out = await main.report_dataset("cves", REQ, self.company.id, "json", 100, USER)
        self.assertEqual((out["total"], out["rows"][0]["host"] in ("a.acme.com", "b.acme.com")), (2, True))
        resp = await main.report_dataset("cves", REQ, None, "csv", 100, USER)
        text = resp.body.decode("utf-8-sig").splitlines()
        self.assertEqual(text[0].split(",")[:3], ["company_id", "company_name", "cve"])
        self.assertEqual(len(text), 4)
        tech = await main.report_dataset("technologies", REQ, self.company.id, "json", 100, USER)
        self.assertEqual(tech["total"], 2)

    async def test_a_report_takes_the_same_filters_as_the_other_exports(self):
        out = await main.report_dataset("cves", REQ, None, "json", 100, USER, ["host:eq:a.acme.com"])
        self.assertEqual((out["total"], out["rows"][0]["host"]), (1, "a.acme.com"))

    async def test_the_chat_can_export_the_cves(self):
        out = await main._chat_export("cves", self.company, ["status:eq:open"])
        self.assertEqual((out["ready"], out["rows"]), (True, 2))
        url = out["download"]["url"]
        self.assertTrue(url.startswith(f"/api/reports/cves?company_id={self.company.id}&format=csv&filter="), url)
        self.assertEqual((await main._chat_export("cves", None, ["status:eq:fixed"]))["ready"], False)

    async def test_the_hosts_report_is_one_row_per_host_and_the_ips_one_per_address(self):
        ips = await main.report_dataset("ips", REQ, None, "json", 100, USER)
        self.assertEqual(ips["columns"][2], "ip")
        hosts = await main.report_dataset("hosts", REQ, self.company.id, "json", 100, USER)
        names = [r["host"] for r in hosts["rows"]]
        self.assertEqual(len(names), len(set(names)))

    async def test_an_unknown_report_is_refused(self):
        from fastapi import HTTPException
        with self.assertRaises(HTTPException):
            await main.report_dataset("nope", REQ, None, "json", 100, USER)


if __name__ == "__main__":
    unittest.main()


class AllRemediationsTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        main.SCANS.clear()
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        for name, host in (("Acme", "a.acme.com"), ("Beta", "b.beta.com")):
            c = await Company.create(name=name)
            d = await Domain.create(company=c, domain=host.split(".", 1)[1])
            await Finding.create(domain=d, fingerprint=host, module="headers", text=f"issue on {host}", host=host,
                                 risk="high", category="misconfiguration", status="open",
                                 first_seen_scan_id="s", last_seen_scan_id="s",
                                 first_seen_at=datetime.now(timezone.utc), last_seen_at=datetime.now(timezone.utc))

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    async def test_the_all_companies_list_tags_each_group_and_sums_the_totals(self):
        out = await main.all_remediations(None, USER)
        self.assertEqual({d["company_name"] for d in out["domains"]}, {"Acme", "Beta"})
        self.assertEqual((out["totals"]["open"], out["totals"]["by_risk"]["high"]), (2, 2))
        self.assertIsNone(out["company_id"])
