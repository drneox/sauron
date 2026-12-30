import csv
import io
import json
import unittest
from datetime import datetime, timezone
from unittest import mock

from fastapi import HTTPException
from tortoise import Tortoise

import main
from db import Asset, Company, Domain, Finding, Scan, VulnAlert

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
APP, API, GHOST = "app.acme.com", "api.acme.com", "ghost.acme.com"
WAF_YES = {"status": "ok", "waf_found": True, "waf_names": ["Cloudflare"], "cdn_names": ["Cloudflare"]}
WAF_NO = {"status": "ok", "waf_found": False, "waf_names": [], "cdn_names": []}


def parse(resp):
    return list(csv.DictReader(io.StringIO(resp.body.decode("utf-8-sig"))))


class Base(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.company = await Company.create(name="Acme")
        self.dom = await Domain.create(domain="acme.com", company=self.company)
        await self.scan("full", None, WAF_NO, day=1)

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    async def scan(self, sid, target, waf, day=1, kind=None, status="completed"):
        await Scan.create(id=f"{sid}-{target}-{day}", domain=self.dom, kind=kind or ("host" if target else "full"),
                          scan_target=target, status=status, started_at=T0.replace(day=day), completed_at=T0,
                          result={"modules": {"waf": waf}})


class WafBatchTests(Base):
    async def test_batch_matches_the_single_lookup_for_every_host(self):
        await self.scan("a", APP, WAF_YES)
        await self.scan("b", API, WAF_NO)
        hosts = [APP, API.upper(), GHOST, "acme.com"]
        batch = await main._waf_states(hosts)
        for host in hosts:
            self.assertEqual(batch[host.lower()], await main._waf_state(host), host)
        self.assertEqual((batch[APP]["status"], batch[APP]["names"]), ("yes", ["Cloudflare"]))
        self.assertEqual(batch[API]["status"], "no")
        self.assertEqual(batch[GHOST]["status"], "unchecked")
        self.assertEqual(batch["acme.com"]["status"], "no")          # the apex comes from the full scan

    async def test_newest_verdict_wins_and_failed_scans_are_ignored(self):
        await self.scan("old", APP, WAF_NO, day=2)
        await self.scan("new", APP, WAF_YES, day=9)
        await self.scan("failed", APP, WAF_NO, day=20, status="failed")
        self.assertEqual((await main._waf_states([APP]))[APP]["status"], "yes")

    async def test_results_are_read_in_chunks_without_changing_the_answer(self):
        for i, host in enumerate((APP, API, GHOST), start=1):
            await self.scan("c", host, WAF_YES if i % 2 else WAF_NO, day=i)
        with mock.patch.object(main, "WAF_RESULT_CHUNK", 1):
            states = await main._waf_states([APP, API, GHOST])
        self.assertEqual([states[h]["status"] for h in (APP, API, GHOST)], ["yes", "no", "yes"])

    async def test_nothing_asked_nothing_queried(self):
        self.assertEqual(await main._waf_states([]), {})


IP1, IP2, IP_API, IP_ORPHAN = "203.0.113.7", "203.0.113.9", "203.0.113.8", "198.51.100.5"


class HostExportTests(Base):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        mk = lambda **kw: Asset.create(domain=self.dom, first_seen_scan_id="full--1", last_seen_scan_id="full--1", **kw)
        # APP lives on two IPs; one of them is shared with two other names.
        await mk(type="subdomain", value=APP, host=APP, metadata={"ips": [IP1, IP2]})
        await mk(type="subdomain", value=API, host=API, metadata={"ips": [IP_API]})
        await mk(type="ip", value=IP1, metadata={
            "domains": [APP, "www.acme.com", "shop.acme.com"],
            "open_ports": [{"port": 443, "service": "https"}, {"port": 3389, "service": "rdp"}]})
        await mk(type="ip", value=IP2, metadata={"domains": [APP], "open_ports": [{"port": 80, "service": "http"}]})
        await mk(type="ip", value=IP_ORPHAN, metadata={"domains": [], "open_ports": [{"port": 22, "service": "ssh"}]})
        await mk(type="technology", value="Apache", host=APP, metadata={"version": "2.4.52", "category": "web-server"})
        await mk(type="technology", value="nginx", host=APP, metadata={"category": "web-server"})
        await mk(type="admin_panel", value=f"https://{APP}/admin", host=APP, metadata={"http_status": 200, "severity": "high"})
        await self.scan("w", APP, WAF_YES)
        for i, (host, risk) in enumerate([(APP, "critical"), (APP, "high"), (APP, "high"), (API, "low")]):
            await Finding.create(domain=self.dom, fingerprint=f"f{i}", module="headers", text=f"t{i}", host=host,
                                 risk=risk, status="open", first_seen_scan_id="x", last_seen_scan_id="x",
                                 first_seen_at=T0, last_seen_at=T0)
        await Finding.create(domain=self.dom, fingerprint="gone", module="headers", text="fixed", host=APP,
                             risk="critical", status="fixed", first_seen_scan_id="x", last_seen_scan_id="x",
                             first_seen_at=T0, last_seen_at=T0)
        # The CVE columns count the open CVE findings (what the CVE panel and report count)
        await Finding.create(domain=self.dom, fingerprint="cve1", module="vuln_alert", text="CVE-2026-0001 — Apache",
                             host=APP, risk="critical", status="open", evidence={"cve": "CVE-2026-0001", "exploited": True},
                             first_seen_scan_id="vuln_alert", last_seen_scan_id="vuln_alert",
                             first_seen_at=T0, last_seen_at=T0)
        await VulnAlert.create(cve_id="CVE-2026-0001", title="Apache", kev=True, affected=[
            {"tech": "Apache", "comparable": True, "product": "Apache", "default": "unaffected",
             "versions": [{"version": "0", "lessThan": "2.4.60"}]}])
        inventory = [{"host": APP, "company": "Acme", "company_id": self.company.id, "tech": "Apache", "version": "2.4.52"}]
        patcher = mock.patch.object(main, "_technology_inventory", mock.AsyncMock(return_value=inventory))
        patcher.start()
        self.addCleanup(patcher.stop)

    async def rows(self):
        return parse(await main.export_all_companies_hosts("csv"))

    def pair(self, rows, host, ip):
        found = [r for r in rows if r["host"] == host and r["ip"] == ip]
        self.assertEqual(len(found), 1, (host, ip))
        return found[0]

    async def test_a_host_with_two_ips_gets_two_rows_and_the_host_repeats(self):
        rows = await self.rows()
        app = [r for r in rows if r["host"] == APP]
        self.assertEqual(sorted(r["ip"] for r in app), [IP1, IP2])
        for r in app:                                  # what is true of the host repeats on each row
            self.assertEqual(r["technologies"], "Apache 2.4.52;nginx")
            self.assertEqual((r["waf"], r["waf_names"], r["cdn"]), ("yes", "Cloudflare", "Cloudflare"))
            self.assertEqual((r["open_findings"], r["critical"], r["high"]), ("4", "2", "2"))
            self.assertEqual((r["cves"], r["kev_cves"], r["admin_panels"]), ("1", "1", "1"))
            self.assertEqual((r["company_name"], r["kind"], r["last_scan"]), ("Acme", "subdomain", "2026-01-01"))

    async def test_ports_belong_to_the_ip_of_the_row(self):
        rows = await self.rows()
        first, second = self.pair(rows, APP, IP1), self.pair(rows, APP, IP2)
        self.assertEqual((first["open_ports"], first["risky_ports"]), ("443/https;3389/rdp", "3389"))
        self.assertEqual((second["open_ports"], second["risky_ports"]), ("80/http", ""))
        self.assertEqual((first["hosts_on_ip"], second["hosts_on_ip"]), ("3", "1"))   # 1 = the ports are its own

    async def test_a_host_alone_on_an_ip_the_scan_never_measured(self):
        api = self.pair(await self.rows(), API, IP_API)
        self.assertEqual((api["open_ports"], api["hosts_on_ip"], api["waf"], api["last_scan"]), ("", "1", "unchecked", ""))
        self.assertEqual((api["open_findings"], api["low"], api["technologies"]), ("1", "1", ""))

    async def test_an_ip_no_name_resolves_to_still_has_its_row(self):
        orphan = self.pair(await self.rows(), "", IP_ORPHAN)
        self.assertEqual((orphan["kind"], orphan["open_ports"], orphan["hosts_on_ip"]), ("ip", "22/ssh", "0"))
        self.assertEqual((orphan["technologies"], orphan["open_findings"], orphan["cves"]), ("", "0", "0"))

    async def test_a_host_with_no_ip_keeps_a_row_with_an_empty_ip(self):
        apex = self.pair(await self.rows(), "acme.com", "")
        self.assertEqual((apex["open_ports"], apex["hosts_on_ip"], apex["kind"]), ("", "0", "domain"))

    async def test_first_of_flags_give_one_row_per_unique_host_and_ip(self):
        rows = await self.rows()
        hosts = [r["host"] for r in rows if r["first_of_host"] == "true"]
        self.assertEqual(sorted(hosts), sorted(set(hosts)))                         # no host twice
        self.assertEqual(set(hosts), {APP, API, "acme.com"})                        # the orphan IP has no host
        ips = [r["ip"] for r in rows if r["first_of_ip"] == "true"]
        self.assertEqual(sorted(ips), sorted({IP1, IP2, IP_API, IP_ORPHAN}))
        # Summing over the unique-host rows counts each finding once.
        self.assertEqual(sum(int(r["open_findings"]) for r in rows if r["first_of_host"] == "true"), 5)
        self.assertEqual(sum(int(r["open_findings"]) for r in rows), 9)             # APP's 4 repeat on its second row

    async def test_every_row_has_every_column(self):
        resp = await main.export_all_companies_hosts("csv")
        self.assertEqual(next(csv.reader(io.StringIO(resp.body.decode("utf-8-sig")))), main.HOSTS_CSV_COLUMNS)
        self.assertIn("all_hosts.csv", resp.headers["content-disposition"])
        self.assertTrue(resp.body.startswith(b"\xef\xbb\xbf"))             # BOM: accents survive in Excel/Numbers
        self.assertEqual(resp.media_type, "text/csv; charset=utf-8")
        for row in parse(resp):
            self.assertEqual(set(row), set(main.HOSTS_CSV_COLUMNS))
            self.assertTrue(row["host"] or row["ip"])

    async def test_json_and_company_endpoints(self):
        as_json = json.loads((await main.export_all_companies_hosts("json")).body)
        self.assertIn(APP, {r["host"] for r in as_json})
        resp = await main.export_company_hosts(self.company.id, "csv")
        self.assertIn("Acme_hosts.csv", resp.headers["content-disposition"])
        self.assertIn(APP, {r["host"] for r in parse(resp)})
        with self.assertRaises(HTTPException) as ctx:
            await main.export_company_hosts(9999, "csv")
        self.assertEqual(ctx.exception.status_code, 404)
        with self.assertRaises(HTTPException) as ctx:
            await main.export_all_companies_hosts("xml")
        self.assertEqual(ctx.exception.status_code, 400)

    async def test_the_asset_export_now_names_the_host_on_every_row(self):
        rows = parse(await main.export_all_companies_assets("csv"))
        for kind in ("subdomain", "ip"):
            mine = [r for r in rows if r["type"] == kind]
            self.assertTrue(mine, kind)
            self.assertTrue(all(r["host"] for r in mine), kind)
        self.assertEqual({r["host"] for r in rows if r["type"] == "subdomain"}, {APP, API})


    async def test_domain_subdomain_and_path_cells_in_the_host_ip_export(self):
        rows = await self.rows()
        app, apex = self.pair(rows, APP, IP1), self.pair(rows, "acme.com", "")
        self.assertEqual((app["domain"], app["subdomain"]), ("acme.com", "app"))
        self.assertEqual((apex["domain"], apex["subdomain"]), ("acme.com", ""))
        self.assertEqual((app["admin_panels"], app["admin_paths"]), ("1", "/admin"))
        self.assertEqual(app["exposed_paths"], "")

    async def test_long_path_lists_are_capped_with_the_count_kept(self):
        cell = main._paths_cell([f"/p{i}" for i in range(main.CELL_PATHS + 5)])
        self.assertTrue(cell.endswith(";(+5 more)"))
        self.assertEqual(cell.count(";"), main.CELL_PATHS)
        self.assertEqual(main._paths_cell(["/a", ""]), "/a")
        self.assertEqual(main._subdomain_of("a.b.acme.com", "acme.com"), "a.b")
        self.assertEqual(main._subdomain_of("acme.com", "acme.com"), "")
        self.assertEqual(main._subdomain_of("other.org", "acme.com"), "")

    async def add_paths(self):
        mk = lambda **kw: Asset.create(domain=self.dom, first_seen_scan_id="full--1", last_seen_scan_id="full--1", **kw)
        await mk(type="endpoint", value=f"https://{APP}/login", host=APP, metadata={"path": "/login", "source": "crawler"})
        await mk(type="exposed_file", value=f"https://{API}/.env", host=API,
                 metadata={"path": "/.env", "url": f"https://{API}/.env", "risk": "high", "description": "dotenv"})

    async def paths(self):
        await self.add_paths()
        return parse(await main.export_all_companies_paths("csv"))

    async def test_one_row_per_path_with_company_domain_subdomain_host_and_ips(self):
        rows = await self.paths()
        by_type = {(r["type"], r["host"]): r for r in rows}
        admin = by_type[("admin_panel", APP)]
        self.assertEqual((admin["company_name"], admin["domain"], admin["subdomain"]), ("Acme", "acme.com", "app"))
        self.assertEqual((admin["path"], admin["http_status"], admin["risk"]), ("/admin", "200", "high"))
        self.assertEqual(admin["ips"], f"{IP1};{IP2}")
        env = by_type[("exposed_file", API)]
        self.assertEqual((env["path"], env["url"], env["risk"], env["detail"]), ("/.env", f"https://{API}/.env", "high", "dotenv"))
        self.assertEqual(by_type[("endpoint", APP)]["path"], "/login")
        self.assertEqual(len(rows), 3)
        for r in rows:
            self.assertEqual(set(r), set(main.PATHS_CSV_COLUMNS))

    async def test_company_and_json_variants_and_bad_input(self):
        await self.add_paths()
        resp = await main.export_company_paths(self.company.id, "csv")
        self.assertIn("Acme_paths.csv", resp.headers["content-disposition"])
        self.assertEqual(len(parse(resp)), 3)
        self.assertEqual(len(json.loads((await main.export_all_companies_paths("json")).body)), 3)
        with self.assertRaises(HTTPException) as ctx:
            await main.export_company_paths(9999, "csv")
        self.assertEqual(ctx.exception.status_code, 404)
        with self.assertRaises(HTTPException) as ctx:
            await main.export_all_companies_paths("xml")
        self.assertEqual(ctx.exception.status_code, 400)


if __name__ == "__main__":
    unittest.main()
