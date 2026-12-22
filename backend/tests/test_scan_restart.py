import unittest
from datetime import datetime, timezone
from unittest import mock

from fastapi import HTTPException
from tortoise import Tortoise

import main
from db import Company, Domain, Scan

USER = {"email": "op@example.com", "role": "operator", "id": 1}
T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


class RestartTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        main.SCANS.clear()
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        company = await Company.create(name="Acme")
        self.dom = await Domain.create(domain="acme.com", company=company)

    async def asyncTearDown(self):
        main.SCANS.clear()
        await Tortoise.close_connections()

    async def scan(self, sid, kind, target, modules):
        await Scan.create(id=sid, domain=self.dom, kind=kind, scan_target=target, status="completed",
                          started_at=T0, completed_at=T0, result={"modules": {m: {} for m in modules}})

    async def restart(self, sid):
        with mock.patch.object(main.scan_queue, "enqueue", mock.AsyncMock()) as enq:
            out = await main.restart_scan(sid, USER)
        entry = main.SCANS[out.scan_id]
        return out, entry, enq

    async def test_a_module_scan_repeats_the_same_modules_on_the_same_host(self):
        await self.scan("m1", "module", "www.acme.com", ["alive", "tech", "waf"])
        out, entry, enq = await self.restart("m1")
        self.assertEqual((out.domain, entry["kind"], entry["modules_allowlist"]),
                         ("www.acme.com", "module", ["alive", "tech", "waf"]))
        enq.assert_awaited_once()

    async def test_a_host_scan_stays_a_host_scan(self):
        await self.scan("h1", "host", "app.acme.com", ["headers"])
        out, entry, _ = await self.restart("h1")
        self.assertEqual((out.domain, entry["kind"], entry["modules_allowlist"]), ("app.acme.com", "host", None))

    async def test_a_domain_scan_is_still_a_domain_scan(self):
        await self.scan("f1", "full", None, ["dns", "tech"])
        out, entry, _ = await self.restart("f1")
        self.assertEqual((out.domain, entry["kind"], entry["modules_allowlist"]), ("acme.com", "full", None))

    async def test_a_module_scan_with_nothing_to_repeat_is_refused(self):
        await self.scan("m2", "module", "www.acme.com", [])
        with self.assertRaises(HTTPException) as cm:
            await self.restart("m2")
        self.assertEqual(cm.exception.status_code, 409)

    async def test_unknown_scan_is_404(self):
        with self.assertRaises(HTTPException) as cm:
            await self.restart("nope")
        self.assertEqual(cm.exception.status_code, 404)


if __name__ == "__main__":
    unittest.main()
