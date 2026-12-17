import unittest
from datetime import datetime, timedelta, timezone

from tortoise import Tortoise

import asset_hosts
import main
from db import Asset, Company, Domain, Finding, Scan
from modules import chat_assistant

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
APEX, SUB = "example.com", "api.example.com"


class AssetHostTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        company = await Company.create(name="Acme")
        self.dom = await Domain.create(domain=APEX, company=company)

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    async def scan(self, sid, target, day, modules, kind="host"):
        at = T0 + timedelta(days=day)
        await Scan.create(id=sid, domain=self.dom, kind=kind, scan_target=target, status="completed",
                          started_at=at, completed_at=at,
                          result={"kind": kind, "domain": target, "modules": modules})

    async def upsert(self, target, modules, sid="s", kind="host"):
        await main._upsert_assets(self.dom, {"kind": kind, "domain": target, "modules": modules}, sid)

    async def test_same_technology_on_two_hosts_keeps_two_rows(self):
        await self.upsert(APEX, {"tech": {"technologies": ["PHP"], "versions": {"PHP": "8.2"}}}, kind="full")
        await self.upsert(SUB, {"tech": {"technologies": ["PHP"], "versions": {"PHP": "5.6"}}})
        rows = {a.host: a.metadata["version"] for a in await Asset.filter(type="technology")}
        self.assertEqual(rows, {APEX: "8.2", SUB: "5.6"})

    async def test_chained_evaluation_files_under_the_evaluated_host(self):
        await self.upsert(APEX, {"subdomain_eval": {"evaluated": [{
            "subdomain": SUB, "tech": {"technologies": ["Nginx"]},
            "exposed": {"exposed": [{"path": "/.env", "severity": "high"}]}}]}}, kind="full")
        self.assertEqual({(a.type, a.host) for a in await Asset.filter(type__in=["technology", "exposed_file"])},
                         {("technology", SUB), ("exposed_file", SUB)})

    async def test_backfill_splits_a_row_that_merged_hosts(self):
        await self.scan("a", APEX, 1, {"tech": {"technologies": ["PHP"]}}, kind="full")
        await self.scan("b", SUB, 2, {"tech": {"technologies": ["PHP", "Django"]}})
        for name in ("PHP", "Django", "Unknown"):
            await Asset.create(domain=self.dom, type="technology", value=name,
                               first_seen_scan_id="a", last_seen_scan_id="b")
        stats = await asset_hosts.backfill(main._extract_asset_candidates)
        self.assertEqual(stats, {"assigned": 3, "split": 1})
        self.assertEqual({(a.value, a.host) for a in await Asset.all()},
                         {("PHP", APEX), ("PHP", SUB), ("Django", SUB), ("Unknown", APEX)})
        self.assertEqual(await asset_hosts.backfill(main._extract_asset_candidates), {"assigned": 0, "split": 0})

    async def test_apex_scans_do_not_retire_a_subdomains_technology(self):
        await self.upsert(SUB, {"tech": {"technologies": ["Django"]}})
        assets = await Asset.filter(type="technology")
        later = {self.dom.id: assets[0].last_seen_at + timedelta(days=1)}
        self.assertEqual(await asset_hosts.current_assets(assets, [self.dom], later), assets)
        # Two later scans of that host without seeing it do retire it
        for i in (1, 2):
            at = assets[0].last_seen_at + timedelta(days=i)
            await Scan.create(id=f"h{i}", domain=self.dom, kind="host", scan_target=SUB,
                              status="completed", started_at=at, completed_at=at)
        self.assertEqual(await asset_hosts.current_assets(assets, [self.dom], later), [])

    async def test_chat_finds_one_subdomain(self):
        await self.upsert(SUB, {"tech": {"technologies": ["Django"]}})
        for i, (host, text) in enumerate([(SUB, "Exposed .env"), (APEX, "Missing HSTS")]):
            await Finding.create(domain=self.dom, fingerprint=str(i), module="m", text=text, host=host,
                                 risk="high", first_seen_scan_id="s", last_seen_scan_id="s",
                                 first_seen_at=T0, last_seen_at=T0)

        one = await chat_assistant._tool_findings(domain="https://API.example.com/x")
        self.assertEqual([f["finding"] for f in one["findings"]], ["Exposed .env"])
        whole = await chat_assistant._tool_findings(domain=APEX)
        self.assertEqual(whole["by_host"], {SUB: 1, APEX: 1})
        only_apex = await chat_assistant._tool_findings(host=APEX)
        self.assertEqual([f["finding"] for f in only_apex["findings"]], ["Missing HSTS"])

        detail = await chat_assistant._tool_asset_detail(SUB)
        self.assertEqual([t["value"] for t in detail["technologies"]], ["Django"])
        self.assertEqual(detail["totals"]["open_findings"], 1)
        self.assertIn("error", await chat_assistant._tool_asset_detail("nope.example.org"))


if __name__ == "__main__":
    unittest.main()
