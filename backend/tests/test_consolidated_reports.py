"""Every report that describes the current state gives the same numbers, at every level:
host -> domain -> company, and company report = PDF = analytics = remediation = host CSV."""
import csv
import io
import unittest
from datetime import datetime, timezone
from unittest import mock

from tortoise import Tortoise

import consolidated
import main
from db import Asset, Company, Domain, Finding, Scan

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
APP, API, BLOG = "app.acme.com", "api.acme.com", "blog.acme.pe"


class OwnerAndSummaryTests(unittest.TestCase):
    def test_domain_level_modules_on_the_apex_belong_to_the_domain(self):
        self.assertIsNone(consolidated.owner("email", "acme.com", "acme.com"))
        self.assertIsNone(consolidated.owner("breach", None, "acme.com"))
        self.assertIsNone(consolidated.owner("subdomain_eval", None, "acme.com"))
        self.assertEqual(consolidated.owner("headers", "acme.com", "acme.com"), "acme.com")
        self.assertEqual(consolidated.owner("headers", None, "acme.com"), "acme.com")
        self.assertEqual(consolidated.owner("subdomain_eval", APP, "acme.com"), APP)
        self.assertEqual(consolidated.owner("dns", "API.acme.com", "acme.com"), API)

    def test_not_evaluated_is_not_a_clean_a(self):
        self.assertIsNone(consolidated.summarize([], evaluated=False)["grade"])
        self.assertEqual(consolidated.summarize([], evaluated=True)["grade"], "A")

    def test_only_open_findings_count_and_unconfirmed_cves_do_not_grade(self):
        rows = [
            {"module": "headers", "risk": "high", "category": "misconfiguration", "status": "open"},
            {"module": "headers", "risk": "critical", "category": "vulnerability", "status": "accepted"},
            {"module": "tls", "risk": "critical", "category": "vulnerability", "status": "offline"},
            {"module": "vuln_alert", "risk": "high", "category": "vulnerability", "status": "open",
             "evidence": {"state": "verify"}},
        ]
        sm = consolidated.summarize(rows)
        self.assertEqual((sm["open"]["high"], sm["open"]["critical"], sm["accepted"], sm["offline"]), (2, 0, 1, 1))
        self.assertEqual(sm["grade"], "C")       # the open high header caps it; the CVE to verify does not grade

    def test_a_host_filed_under_another_domain_is_one_asset_of_its_own_domain(self):
        # a host scan of shop.acme.pe launched from acme.com: still ONE asset, under acme.pe
        domains = [{"id": 1, "domain": "acme.com"}, {"id": 2, "domain": "acme.pe"}]
        rows = [
            {"id": 1, "domain_id": 1, "module": "headers", "host": "shop.acme.pe", "risk": "high",
             "category": "misconfiguration", "status": "open", "text": "x"},
            {"id": 2, "domain_id": 2, "module": "tls", "host": "shop.acme.pe", "risk": "medium",
             "category": "vulnerability", "status": "open", "text": "y"},
        ]
        tree = consolidated.build(domains, rows, host_scans={1: {"shop.acme.pe": "2026-01-02"}},
                                  domain_scans={})
        com, pe = tree["domains"]
        self.assertEqual(com["hosts"], [])
        self.assertEqual(com["summary"]["open_total"], 0)
        self.assertEqual([h["host"] for h in pe["hosts"]], ["shop.acme.pe"])
        self.assertEqual(pe["hosts"][0]["summary"]["open_total"], 2)
        self.assertEqual(pe["hosts"][0]["evaluated_at"], "2026-01-02")
        self.assertEqual(consolidated.host_view(tree, "shop.acme.pe")["summary"]["open_total"], 2)
        self.assertEqual(tree["summary"]["open_total"], 2)


class ConsolidatedReportTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.company = await Company.create(name="Acme")
        self.com = await Domain.create(domain="acme.com", company=self.company)
        self.pe = await Domain.create(domain="acme.pe", company=self.company)
        await Scan.create(id="full", domain=self.com, kind="full", status="completed", started_at=T0,
                          completed_at=T0, scorecard={"grade": "B", "score": 80}, result={"modules": {}})
        await Scan.create(id="h-app", domain=self.com, kind="host", scan_target=APP, status="completed",
                          started_at=T0, completed_at=T0, scorecard={"grade": "A"}, result={"modules": {}})
        # A host scan only, no full scan, on the second domain
        await Scan.create(id="h-blog", domain=self.pe, kind="host", scan_target=BLOG, status="completed",
                          started_at=T0, completed_at=T0, scorecard={"grade": "A"}, result={"modules": {}})
        for dom, host in ((self.com, APP), (self.com, API), (self.pe, BLOG)):
            await Asset.create(domain=dom, type="subdomain", value=host, host=host, metadata={},
                               first_seen_scan_id="full", last_seen_scan_id="full")
        n = 0

        async def f(dom, host, module, risk, status="open", text=None, category="misconfiguration"):
            nonlocal n
            n += 1
            await Finding.create(domain=dom, fingerprint=f"f{n}", module=module, text=text or f"line {n}",
                                 host=host, risk=risk, category=category, status=status,
                                 first_seen_scan_id="x", last_seen_scan_id="x", first_seen_at=T0, last_seen_at=T0,
                                 offline_since=T0 if status == "offline" else None)
        await f(self.com, "acme.com", "email", "medium")                          # the domain's
        await f(self.com, "acme.com", "subdomain_eval", "low", text=f"Sensitive subdomain: {API}")  # names API
        await f(self.com, "acme.com", "headers", "high")                          # the apex as a host
        await f(self.com, APP, "headers", "critical", category="vulnerability")
        await f(self.com, APP, "cookies", "medium")
        await f(self.com, APP, "tls", "high", status="accepted")
        await f(self.com, APP, "ports", "high", status="offline")
        await f(self.com, APP, "headers", "critical", status="false_positive")    # not current
        await f(self.com, API, "cors", "low")
        await f(self.com, API, "headers", "high", status="fixed")                 # not current
        await f(self.pe, BLOG, "headers", "medium")
        self.open_by_risk = {"critical": 1, "high": 1, "medium": 3, "low": 2, "info": 0}

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    async def test_levels_add_up_without_counting_twice(self):
        rep = await main._build_company_findings(self.company)
        self.assertEqual(rep["totals"], self.open_by_risk)
        self.assertEqual((rep["accepted_total"], rep["offline_total"]), (1, 1))
        self.assertEqual(sum(d["summary"]["open_total"] for d in rep["domains"]), rep["summary"]["open_total"])
        for d in rep["domains"]:
            own_domain = sum(1 for f in d["findings"] if f["status"] == "open") - \
                sum(h["open_total"] for h in d["hosts"])
            self.assertEqual(own_domain, 2 if d["domain"] == "acme.com" else 0)   # email + subdomain_eval
            self.assertEqual(d["domain_findings"], 2 if d["domain"] == "acme.com" else 0)
        com = next(d for d in rep["domains"] if d["domain"] == "acme.com")
        hosts = {h["host"]: h for h in com["hosts"]}
        self.assertEqual(set(hosts), {"acme.com", APP, API})
        self.assertEqual((hosts[APP]["open"]["critical"], hosts[APP]["accepted"], hosts[APP]["offline"]), (1, 1, 1))
        self.assertEqual(hosts["acme.com"]["open"]["high"], 1)                    # its host finding, not the email

    async def test_a_domain_with_only_host_scans_is_reported(self):
        rep = await main._build_company_findings(self.company)
        pe = next(d for d in rep["domains"] if d["domain"] == "acme.pe")
        self.assertIsNone(pe["scan_id"])
        self.assertTrue(pe["completed_at"])
        self.assertEqual(pe["grade"], "B")                                        # one open medium
        pdf = await main.company_report_pdf(self.company.id)
        self.assertTrue(pdf.body.startswith(b"%PDF"))

    async def test_one_host_shows_its_own_findings_and_the_related_ones_apart(self):
        rep = await main._build_company_findings(self.company, API)
        (d,) = rep["domains"]
        own = [f for f in d["findings"] if not f.get("related")]
        related = [f for f in d["findings"] if f.get("related")]
        self.assertEqual([f["module"] for f in own], ["cors"])
        self.assertEqual([f["module"] for f in related], ["subdomain_eval"])
        self.assertEqual(rep["summary"]["open_total"], 1)                         # the related one does not count

    async def test_remediation_analytics_and_host_csv_agree_with_the_report(self):
        rep = await main._build_company_findings(self.company)
        rem = await main.company_remediations(self.company.id)
        self.assertEqual(rem["totals"]["by_risk"], rep["totals"])
        an = await main.dashboard_analytics(company_id=self.company.id, domain=None)
        (pc,) = an["per_company"]
        self.assertEqual({k: pc[k] for k in ("critical", "high", "medium", "low")},
                         {k: rep["totals"][k] for k in ("critical", "high", "medium", "low")})
        self.assertEqual((pc["grade"], pc["score"]), (rep["summary"]["grade"], rep["summary"]["score"]))
        with mock.patch.object(main, "_technology_inventory", mock.AsyncMock(return_value=[])):
            body = (await main.export_company_hosts(self.company.id, "csv")).body.decode("utf-8-sig")
        rows = list(csv.DictReader(io.StringIO(body)))
        host_total = sum(int(r["open_findings"]) for r in rows if r["first_of_host"] == "true")
        domain_level = sum(d["domain_findings"] for d in rep["domains"])
        self.assertEqual(host_total + domain_level, rep["summary"]["open_total"])

    async def test_host_grade_in_the_inventory_is_the_report_grade(self):
        rep = await main._build_company_findings(self.company)
        com = next(d for d in rep["domains"] if d["domain"] == "acme.com")
        app = next(h for h in com["hosts"] if h["host"] == APP)
        hosts = (await main._build_company_hosts(self.company))["hosts"]
        self.assertEqual(next(h for h in hosts if h["value"] == APP)["grade"], app["grade"])
        self.assertIsNone(next(h for h in hosts if h["value"] == API)["grade"])   # never scanned on its own


if __name__ == "__main__":
    unittest.main()


class CsvExportTests(ConsolidatedReportTests):
    """Same fixture. (Its inherited tests run again, harmlessly.)"""

    async def csv_rows(self, **kw):
        params = {"format": "csv", "filters": [], "status": [], "category": [], "ai": [], "asset": None, "host": None, **kw}
        body = (await main.export_company_findings(self.company.id, **params)).body.decode("utf-8-sig")
        return list(csv.DictReader(io.StringIO(body)))

    async def test_remediation_csv_has_every_status_and_the_view_filters(self):
        rows = await self.csv_rows()
        self.assertEqual(len(rows), 11)
        self.assertEqual({r["status"] for r in rows}, {"open", "accepted", "offline", "false_positive", "fixed"})
        self.assertEqual(rows[0]["risk"], "critical")                            # riskiest first
        only_open = await self.csv_rows(status=["open"])
        self.assertEqual(len(only_open), sum(self.open_by_risk.values()))
        exact = await self.csv_rows(asset=APP)                                   # that host, not its siblings
        self.assertEqual({r["host"] for r in exact}, {APP})
        subs = await self.csv_rows(asset="*.acme.com")
        self.assertEqual({r["host"] for r in subs}, {APP, API})
        host = await self.csv_rows(host=APP.upper())                             # remediation's ?host=
        self.assertEqual({r["host"] for r in host}, {APP})

    async def test_cells_cannot_become_formulas(self):
        await Finding.create(domain=self.com, fingerprint="evil", module="exposed", text="=HYPERLINK(\"x\")",
                             host=APP, risk="low", status="open", first_seen_scan_id="x", last_seen_scan_id="x",
                             first_seen_at=T0, last_seen_at=T0)
        rows = await self.csv_rows(asset="hyperlink")
        self.assertEqual(rows[0]["finding"], "'=HYPERLINK(\"x\")")

    async def test_findings_is_a_report_kind(self):
        out = await main.report_dataset("findings", None, company_id=self.company.id, format="json", limit=5,
                                        user={"id": 1}, filters=[])
        self.assertEqual((out["total"], out["columns"]), (11, main.FINDINGS_CSV_COLUMNS))
