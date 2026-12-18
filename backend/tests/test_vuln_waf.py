import unittest
from datetime import datetime, timezone

from tortoise import Tortoise

import main
from db import Company, Domain, Scan

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


class WafStateTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        company = await Company.create(name="Acme")
        self.dom = await Domain.create(domain="acme.com", company=company)

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    async def scan(self, sid, target, waf, kind="host", day=0, status="completed"):
        modules = {"waf": waf} if waf is not None else {}
        await Scan.create(id=sid, domain=self.dom, kind=kind, scan_target=target, status=status,
                          started_at=T0.replace(day=1 + day), result={"modules": modules})

    async def test_host_scan_verdicts(self):
        await self.scan("a", "app.acme.com", {"status": "ok", "waf_found": True, "waf_names": ["Cloudflare"], "cdn_names": []})
        await self.scan("b", "api.acme.com", {"status": "ok", "waf_found": False, "waf_names": [], "cdn_names": ["CloudFront"]})
        yes = await main._waf_state("APP.acme.com")
        self.assertEqual((yes["status"], yes["names"]), ("yes", ["Cloudflare"]))
        no = await main._waf_state("api.acme.com")
        self.assertEqual((no["status"], no["cdn"]), ("no", ["CloudFront"]))

    async def test_unchecked_when_no_scan_has_a_verdict(self):
        self.assertEqual((await main._waf_state("ghost.acme.com"))["status"], "unchecked")
        await self.scan("c", "x.acme.com", {"status": "error"})
        await self.scan("d", "y.acme.com", None)
        await self.scan("e", "z.acme.com", {"status": "ok", "waf_found": True}, status="failed")
        for host in ("x.acme.com", "y.acme.com", "z.acme.com"):
            self.assertEqual((await main._waf_state(host))["status"], "unchecked", host)

    async def test_apex_comes_from_the_full_scan_and_newest_verdict_wins(self):
        await self.scan("f", None, {"status": "ok", "waf_found": False, "waf_names": [], "cdn_names": []}, kind="full", day=1)
        await self.scan("g", None, {"status": "ok", "waf_found": True, "waf_names": ["Akamai"], "cdn_names": []}, kind="full", day=5)
        out = await main._waf_state("acme.com")
        self.assertEqual((out["status"], out["names"]), ("yes", ["Akamai"]))

    async def test_attach_adds_it_to_every_host_row(self):
        await self.scan("h", "app.acme.com", {"status": "ok", "waf_found": True, "waf_names": ["Cloudflare"], "cdn_names": []})
        alerts = [{"hosts": [{"host": "app.acme.com"}, {"host": "old.acme.com"}]}, {"hosts": [{"host": "app.acme.com"}]}]
        await main._attach_waf(alerts)
        self.assertEqual([h["waf"]["status"] for a in alerts for h in a["hosts"]], ["yes", "unchecked", "yes"])
