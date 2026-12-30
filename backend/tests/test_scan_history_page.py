import unittest
from datetime import datetime, timedelta, timezone

from fastapi import Response
from tortoise import Tortoise

import main
from db import Company, Domain, Scan

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


class ScanHistoryPageTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        company = await Company.create(name="Acme")
        self.dom = await Domain.create(domain="example.com", company=company)
        # 30 finished scans, day 0 (oldest) .. day 29 (newest); 3 of them host scans
        for i in range(30):
            await Scan.create(id=f"done-{i:02d}", domain=self.dom, kind="full", status="completed",
                              scan_target="api.example.com" if i % 10 == 0 else None,
                              started_at=T0 + timedelta(days=i))
        self._live = dict(main.SCANS)
        main.SCANS.clear()

    async def asyncTearDown(self):
        main.SCANS.clear()
        main.SCANS.update(self._live)
        await Tortoise.close_connections()

    def live(self, sid, status="queued", day=100):
        main.SCANS[sid] = {"scan_id": sid, "domain": "example.com", "status": status, "progress": 0,
                           "kind": "full", "started_at": (T0 + timedelta(days=day)).isoformat()}

    async def page(self, **kw):
        res = Response()
        rows = await main.list_scans(res, domain=kw.get("domain"), limit=kw.get("limit"), offset=kw.get("offset", 0))
        return rows, res.headers.get("x-total-count")

    async def test_pages_are_disjoint_ordered_and_counted(self):
        first, total = await self.page(limit=12)
        second, _ = await self.page(limit=12, offset=12)
        third, _ = await self.page(limit=12, offset=24)
        self.assertEqual(total, "30")
        ids = [r["scan_id"] for r in first + second + third]
        self.assertEqual(len(ids), 30)
        self.assertEqual(len(set(ids)), 30)
        self.assertEqual(ids, sorted(ids, reverse=True))  # newest first
        self.assertEqual(len(third), 6)

    async def test_in_flight_scans_come_first_and_are_not_duplicated(self):
        self.live("q1")
        self.live("r1", "running", day=101)
        # a queued scan is also persisted as a row: it must be listed once
        await Scan.create(id="q1", domain=self.dom, kind="full", status="queued",
                          started_at=T0 + timedelta(days=100))
        rows, total = await self.page(limit=5)
        self.assertEqual(total, "32")
        self.assertEqual([r["scan_id"] for r in rows[:2]], ["r1", "q1"])
        self.assertEqual([r["status"] for r in rows[:2]], ["running", "queued"])
        rest, _ = await self.page(limit=5, offset=5)
        self.assertNotIn("q1", [r["scan_id"] for r in rest])

    async def test_page_boundary_between_live_and_stored(self):
        self.live("q1")
        self.live("q2", day=101)
        rows, _ = await self.page(limit=3, offset=1)  # last live + two stored
        self.assertEqual([r["scan_id"] for r in rows], ["q1", "done-29", "done-28"])

    async def test_domain_filter_uses_scan_target(self):
        rows, total = await self.page(limit=50, domain="API.example.com")
        self.assertEqual(total, "3")
        self.assertTrue(all(r["target"] == "api.example.com" for r in rows))
        rows, total = await self.page(limit=50, domain="example.com")  # legacy rows fall back to the apex
        self.assertEqual(total, "27")

    async def test_without_limit_the_whole_list_still_comes_back(self):
        self.live("q1")
        rows, total = await self.page()
        self.assertIsNone(total)
        self.assertEqual(len(rows), 31)

    async def test_a_scan_that_just_ended_is_not_listed_at_zero(self):
        # Done in memory (its report is already served) while the row still says running at 0%
        await Scan.create(id="end1", domain=self.dom, kind="full", status="running", progress=0,
                          started_at=T0 + timedelta(days=50))
        main.SCANS["end1"] = {"scan_id": "end1", "domain": "example.com", "status": "completed", "progress": 100,
                              "kind": "full", "started_at": (T0 + timedelta(days=50)).isoformat(),
                              "completed_at": (T0 + timedelta(days=50, hours=1)).isoformat(),
                              "result": {"scorecard": {"grade": "B"}}}
        rows, _ = await self.page(limit=5)
        row = next(r for r in rows if r["scan_id"] == "end1")
        self.assertEqual((row["status"], row["progress"], row["grade"]), ("completed", 100, "B"))
        rows, _ = await self.page()
        row = next(r for r in rows if r["scan_id"] == "end1")
        self.assertEqual((row["status"], row["progress"]), ("completed", 100))

    async def test_active_lists_only_scans_in_flight(self):
        self.live("q1")
        self.live("r1", "running", day=101)
        main.SCANS["c1"] = {"scan_id": "c1", "domain": "example.com", "status": "completed", "progress": 100,
                            "kind": "full", "started_at": T0.isoformat(), "domain_id": self.dom.id}
        rows = await main.list_scans(Response(), domain=None, limit=None, offset=0, active=True)
        self.assertEqual([r["scan_id"] for r in rows], ["r1", "q1"])

    async def test_beyond_the_last_page_is_empty(self):
        rows, total = await self.page(limit=10, offset=100)
        self.assertEqual((rows, total), ([], "30"))


if __name__ == "__main__":
    unittest.main()
