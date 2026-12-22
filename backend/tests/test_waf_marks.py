import unittest
from datetime import datetime, timezone

from fastapi import HTTPException
from tortoise import Tortoise

import main
from db import Asset, Company, Domain, Scan

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
USER = {"email": "op@example.com", "role": "operator"}


class WafMarkTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.dom = await Domain.create(domain="acme.com", company=await Company.create(name="Acme"))
        await Asset.create(domain=self.dom, type="subdomain", value="app.acme.com", metadata={},
                           first_seen_scan_id="s", last_seen_scan_id="s")
        await Scan.create(id="a", domain=self.dom, kind="host", scan_target="app.acme.com", status="completed",
                          started_at=T0, result={"modules": {"waf": {"status": "ok", "waf_found": False}}})

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    async def test_a_mark_wins_and_keeps_the_measure_beside_it(self):
        out = await main.mark_waf("APP.acme.com", main.WafMarkRequest(status="yes", names=[" Cloudflare ", ""]), USER)
        self.assertEqual((out["status"], out["names"], out["manual"], out["source"]),
                         ("yes", ["Cloudflare"], True, "manual"))
        self.assertEqual(out["detected"], {"status": "no", "names": []})
        self.assertEqual(out["by"], "op@example.com")

    async def test_it_shows_wherever_the_state_is_read(self):
        await main.mark_waf("app.acme.com", main.WafMarkRequest(status="yes"), USER)
        states = await main._waf_states(["app.acme.com", "other.acme.com"])
        self.assertTrue(states["app.acme.com"]["manual"])
        self.assertEqual(states["other.acme.com"]["status"], "unchecked")
        alerts = [{"hosts": [{"host": "app.acme.com"}]}]
        await main._attach_waf(alerts)
        self.assertEqual(alerts[0]["hosts"][0]["waf"]["status"], "yes")

    async def test_a_no_mark_drops_the_names(self):
        out = await main.mark_waf("app.acme.com", main.WafMarkRequest(status="no", names=["X"]), USER)
        self.assertEqual((out["status"], out["names"]), ("no", []))

    async def test_clearing_returns_to_the_measure(self):
        await main.mark_waf("app.acme.com", main.WafMarkRequest(status="yes"), USER)
        out = await main.clear_waf_mark("app.acme.com", USER)
        self.assertEqual((out["status"], out.get("manual")), ("no", None))
        with self.assertRaises(HTTPException) as cm:
            await main.clear_waf_mark("app.acme.com", USER)
        self.assertEqual(cm.exception.status_code, 404)

    async def test_an_unknown_host_cannot_be_marked(self):
        with self.assertRaises(HTTPException) as cm:
            await main.mark_waf("evil.org", main.WafMarkRequest(status="yes"), USER)
        self.assertEqual(cm.exception.status_code, 404)

    async def test_the_status_must_be_yes_or_no(self):
        from pydantic import ValidationError
        with self.assertRaises(ValidationError):
            main.WafMarkRequest(status="maybe")


if __name__ == "__main__":
    unittest.main()
