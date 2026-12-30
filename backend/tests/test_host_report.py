import unittest
from datetime import datetime, timezone
from unittest import mock

from fastapi import HTTPException
from tortoise import Tortoise

import main
from db import Asset, Company, Domain, Finding, Scan, VulnAlert, VulnCheckResult
from modules import pdf_report

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
HOST = "app.acme.com"


class HostReportTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.company = await Company.create(name="Acme")
        self.dom = await Domain.create(domain="acme.com", company=self.company)
        await Scan.create(id="s1", domain=self.dom, kind="full", status="completed", started_at=T0,
                          completed_at=T0, scorecard={"grade": "B"}, result={"modules": {}})
        await Scan.create(id="s2", domain=self.dom, kind="host", scan_target=HOST, status="completed",
                          started_at=T0, completed_at=T0, scorecard={"grade": "C", "score": 70},
                          result={"modules": {}})
        await Asset.create(domain=self.dom, type="subdomain", value=HOST, host=HOST,
                           metadata={"ips": ["203.0.113.7"], "http_status": 200},
                           first_seen_scan_id="s1", last_seen_scan_id="s1")
        await Asset.create(domain=self.dom, type="technology", value="Apache", host=HOST,
                           metadata={"version": "2.4.52", "category": "web-server"},
                           first_seen_scan_id="s1", last_seen_scan_id="s1")

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    async def finding(self, text, host, risk="high", module="headers", status="open"):
        return await Finding.create(
            domain=self.dom, fingerprint=f"{host}|{module}|{text}", module=module, text=text, host=host,
            risk=risk, category="vulnerability", status=status, first_seen_scan_id="s1",
            last_seen_scan_id="s1", first_seen_at=T0, last_seen_at=T0)

    async def report(self, host=HOST):
        inventory = [{"host": HOST, "company": "Acme", "company_id": self.company.id,
                      "tech": "Apache", "version": "2.4.52"},
                     {"host": "other.acme.com", "company": "Acme", "company_id": self.company.id,
                      "tech": "Apache", "version": "2.4.52"}]
        with mock.patch.object(main, "_technology_inventory", mock.AsyncMock(return_value=inventory)):
            return await main._host_report_data(self.company, host)

    async def test_report_holds_only_this_hosts_open_findings(self):
        await self.finding("Missing critical header: Content-Security-Policy", HOST)
        await self.finding("Cookies without HttpOnly: sid", HOST, module="cookies", risk="medium")
        await self.finding("Missing critical header: X-Frame-Options", "other.acme.com")
        await self.finding("Old issue", HOST, status="fixed")
        data = await self.report()
        self.assertEqual(data["company_name"], "Acme")
        self.assertEqual(data["host"]["value"], HOST)
        self.assertEqual(data["host"]["ips"], ["203.0.113.7"])
        self.assertEqual([f["risk"] for f in data["findings"]], ["high", "medium"])   # riskiest first
        self.assertEqual({f["module"] for f in data["findings"]}, {"headers", "cookies"})

    async def test_cves_come_with_the_nuclei_verdict_for_this_host_only(self):
        alert = await VulnAlert.create(
            cve_id="CVE-2026-0001", title="Apache thing", kev=True, cvss=9.8, check_hash="h1",
            affected=[{"tech": "Apache", "comparable": True, "product": "Apache", "default": "unaffected",
                       "versions": [{"version": "0", "lessThan": "2.4.60"}]}])
        await VulnCheckResult.create(alert=alert, host=HOST, status="confirmed", template_hash="h1", checked_at=T0)
        await VulnCheckResult.create(alert=alert, host="other.acme.com", status="not_confirmed",
                                     template_hash="h1", checked_at=T0)
        dismissed = await VulnAlert.create(
            cve_id="CVE-2026-0002", title="gone", dismissed=True,
            affected=[{"tech": "Apache", "comparable": True, "product": "Apache", "default": "affected",
                       "versions": [{"version": "0", "lessThan": "9"}]}])
        self.assertTrue(dismissed.dismissed)
        data = await self.report()
        self.assertEqual([c["cve_id"] for c in data["cves"]], ["CVE-2026-0001"])
        cve = data["cves"][0]
        self.assertEqual((cve["status"], cve["kev"], cve["cvss"]), ("affected", True, 9.8))
        self.assertEqual(cve["check"], {"status": "confirmed", "detail": "", "stale": False})

    async def test_attack_chains_are_limited_to_the_host(self):
        await self.finding("Port 3389 (RDP) is externally reachable — potentially dangerous", HOST, module="ports")
        await self.finding("Port 22 (SSH) is externally reachable — potentially dangerous", "ssh.acme.com", module="ports")
        data = await self.report()
        self.assertEqual([c["host"] for c in data["attack"]["chains"]], [HOST])

    async def test_graded_host_renders_whatever_date_type_the_inventory_holds(self):
        # The grade is the one of its current findings (an open high caps it at C), not the
        # letter a past scan stored
        await self.finding("Missing Content-Security-Policy", HOST)
        data = await self.report()
        self.assertEqual(data["host"]["grade"], "C")
        self.assertEqual(data["summary"]["open"]["high"], 1)
        self.assertTrue(data["host"]["graded_at"])
        self.assertTrue(pdf_report.generate_host_pdf(data).startswith(b"%PDF"))
        self.assertEqual(pdf_report._fmt_day(T0), "2026-01-01")
        self.assertEqual(pdf_report._fmt_day("2026-02-03T10:00:00"), "2026-02-03")
        self.assertEqual(pdf_report._fmt_day(None), "—")

    async def test_report_says_whether_the_host_is_up_and_the_pdf_renders_it(self):
        data = await self.report()
        self.assertEqual(data["alive"]["status"], "unchecked")
        await Scan.create(id="s3", domain=self.dom, kind="module", scan_target=HOST, status="completed",
                          started_at=datetime(2026, 2, 1, tzinfo=timezone.utc), completed_at=T0,
                          result={"modules": {"alive": {"status": "ok", "alive": False, "dns": False,
                                                        "reason": "no_dns", "checked_at": "2026-02-01T10:00:00+00:00"}}})
        data = await self.report()
        self.assertEqual((data["alive"]["status"], data["alive"]["reason"]), ("down", "no_dns"))
        self.assertTrue(pdf_report.generate_host_pdf(data).startswith(b"%PDF"))
        data["alive"] = {"status": "up", "http_status": 200, "at": "2026-02-01T10:00:00+00:00"}
        self.assertTrue(pdf_report.generate_host_pdf(data).startswith(b"%PDF"))

    async def test_the_light_endpoint_reads_one_hosts_status(self):
        self.assertEqual((await main.company_host_alive(self.company.id, HOST.upper()))["status"], "unchecked")
        await Scan.create(id="s9", domain=self.dom, kind="module", scan_target=HOST, status="completed",
                          started_at=datetime(2026, 2, 1, tzinfo=timezone.utc), completed_at=T0,
                          result={"modules": {"alive": {"status": "ok", "alive": True, "http_status": 204,
                                                        "reason": "ok", "checked_at": "2026-02-01T10:00:00+00:00"}}})
        out = await main.company_host_alive(self.company.id, HOST)
        self.assertEqual((out["status"], out["http_status"]), ("up", 204))
        with self.assertRaises(HTTPException) as cm:
            await main.company_host_alive(99999, HOST)
        self.assertEqual(cm.exception.status_code, 404)

    async def test_hosts_csv_carries_the_host_status(self):
        await Scan.create(id="s3", domain=self.dom, kind="module", scan_target=HOST, status="completed",
                          started_at=datetime(2026, 2, 1, tzinfo=timezone.utc), completed_at=T0,
                          result={"modules": {"alive": {"status": "ok", "alive": True, "http_status": 200,
                                                        "reason": "ok", "checked_at": "2026-02-01T10:00:00+00:00"}}})
        rows = [r for r in await main._hosts_export_rows([self.company]) if r["host"] == HOST]
        self.assertTrue(rows)
        self.assertEqual({(r["alive"], r["alive_checked_at"]) for r in rows}, {("up", "2026-02-01")})
        self.assertIn("alive", main.HOSTS_CSV_COLUMNS)

    async def test_unknown_host_is_a_404(self):
        with self.assertRaises(HTTPException) as ctx:
            await self.report("ghost.acme.com")
        self.assertEqual(ctx.exception.status_code, 404)

    async def test_pdf_is_generated_with_and_without_findings(self):
        empty = await self.report()
        pdf = pdf_report.generate_host_pdf(empty)
        self.assertTrue(pdf.startswith(b"%PDF"))

        await self.finding("Port 3389 (RDP) is externally reachable — potentially dangerous", HOST, module="ports")
        await self.finding("breach & <leak> \"quoted\"", HOST, module="breach")
        alert = await VulnAlert.create(
            cve_id="CVE-2026-0001", title="Apache <thing> & co", kev=True,
            affected=[{"tech": "Apache", "comparable": True, "product": "Apache", "default": "unaffected",
                       "versions": [{"version": "0", "lessThan": "2.4.60"}]}])
        self.assertTrue(alert.id)
        full = await self.report()
        bigger = pdf_report.generate_host_pdf(full)
        self.assertGreater(len(bigger), len(pdf))

    async def test_endpoint_returns_a_named_pdf(self):
        with mock.patch.object(main, "_technology_inventory", mock.AsyncMock(return_value=[])):
            resp = await main.company_host_report_pdf(self.company.id, HOST)
        self.assertEqual(resp.media_type, "application/pdf")
        self.assertIn("sauron_asset_app.acme.com.pdf", resp.headers["content-disposition"])
        with self.assertRaises(HTTPException) as ctx:
            await main.company_host_report_pdf(9999, HOST)
        self.assertEqual(ctx.exception.status_code, 404)


if __name__ == "__main__":
    unittest.main()
