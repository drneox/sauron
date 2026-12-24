import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from tortoise import Tortoise

import coverage_auto as ca
import main
from db import AppSetting, Asset, Company, Domain, Scan

NOW = datetime(2026, 12, 24, 3, 0, tzinfo=timezone.utc)       # 00:00 in Santiago (UTC-3)


def host(value, company=1, kind="subdomain"):
    return {"value": value, "kind": kind, "company_id": company}


def up(at=NOW):
    return {"alive": True, "at": at.isoformat()}


class WindowTests(unittest.TestCase):
    def test_a_window_that_crosses_midnight(self):
        for hour, expected in ((21, False), (22, True), (23, True), (3, True), (5, True), (6, False), (12, False)):
            now = datetime(2026, 12, 24, hour, 30, tzinfo=timezone.utc)
            self.assertEqual(ca.in_window(now, "22:00", "06:00", "UTC"), expected, hour)

    def test_the_timezone_moves_the_window(self):
        # 03:00 UTC is midnight in Santiago (inside); 15:00 UTC is noon there (outside)
        self.assertTrue(ca.in_window(NOW, "22:00", "06:00", "America/Santiago"))
        self.assertFalse(ca.in_window(NOW.replace(hour=15), "22:00", "06:00", "America/Santiago"))

    def test_a_same_day_window_and_the_whole_day(self):
        self.assertTrue(ca.in_window(NOW.replace(hour=13), "12:00", "14:00", "UTC"))
        self.assertFalse(ca.in_window(NOW.replace(hour=15), "12:00", "14:00", "UTC"))
        self.assertTrue(ca.in_window(NOW, "00:00", "00:00", "UTC"))

    def test_the_early_hours_belong_to_the_day_the_window_opened(self):
        late = datetime(2026, 12, 23, 23, 0, tzinfo=timezone.utc)
        early = datetime(2026, 12, 24, 2, 0, tzinfo=timezone.utc)
        self.assertEqual(ca.window_day(late, "22:00", "06:00", "UTC"), ca.window_day(early, "22:00", "06:00", "UTC"))

    def test_validation(self):
        self.assertTrue(ca.valid_hhmm("22:00") and not ca.valid_hhmm("25:00") and not ca.valid_hhmm("noon"))
        self.assertTrue(ca.valid_timezone("America/Santiago") and not ca.valid_timezone("Mars/Base"))


class PlanTests(unittest.TestCase):
    def plan(self, hosts, **kw):
        kw.setdefault("alive", {}); kw.setdefault("done", {}); kw.setdefault("scan_budget", 10)
        return ca.plan(hosts, now=NOW, **kw)

    def test_a_host_never_probed_is_probed_not_scanned(self):
        out = self.plan([host("a.acme.com")])
        self.assertEqual((out["probe"], out["scan"], out["pending"]["unprobed"]), (["a.acme.com"], [], 1))

    def test_an_alive_host_never_scanned_is_scanned(self):
        out = self.plan([host("a.acme.com")], alive={"a.acme.com": up()})
        self.assertEqual((out["scan"], out["pending"]["never"]), (["a.acme.com"], 1))

    def test_a_down_host_is_left_alone_until_the_recheck(self):
        down = {"alive": False, "at": (NOW - timedelta(days=2)).isoformat()}
        out = self.plan([host("a.acme.com")], alive={"a.acme.com": down})
        self.assertEqual((out["scan"], out["probe"], out["pending"]["down"]), ([], [], 1))
        old = {"alive": False, "at": (NOW - timedelta(days=8)).isoformat()}
        out = self.plan([host("a.acme.com")], alive={"a.acme.com": old})
        self.assertEqual((out["scan"], out["probe"]), ([], ["a.acme.com"]))

    def test_never_scanned_goes_before_stale_and_fresh_is_skipped(self):
        hosts = [host("fresh.acme.com"), host("stale.acme.com"), host("never.acme.com")]
        alive = {h["value"]: up() for h in hosts}
        done = {"fresh.acme.com": NOW - timedelta(days=2), "stale.acme.com": NOW - timedelta(days=45)}
        out = self.plan(hosts, alive=alive, done=done)
        self.assertEqual(out["scan"], ["never.acme.com", "stale.acme.com"])
        self.assertEqual((out["pending"]["fresh"], out["pending"]["stale"]), (1, 1))

    def test_companies_take_turns(self):
        hosts = [host(f"a{i}.big.com", company=1) for i in range(4)] + [host("x.small.com", company=2)]
        alive = {h["value"]: up() for h in hosts}
        out = self.plan(hosts, alive=alive, scan_budget=2)
        self.assertEqual(sorted(out["scan"]), ["a0.big.com", "x.small.com"])

    def test_the_budget_and_the_company_cap_limit_the_scans(self):
        hosts = [host(f"a{i}.big.com", company=1) for i in range(5)]
        alive = {h["value"]: up() for h in hosts}
        self.assertEqual(len(self.plan(hosts, alive=alive, scan_budget=3)["scan"]), 3)
        self.assertEqual(len(self.plan(hosts, alive=alive, company_cap=2)["scan"]), 2)
        self.assertEqual(len(self.plan(hosts, alive=alive, company_cap=2, by_company={1: 1})["scan"]), 1)
        self.assertEqual(self.plan(hosts, alive=alive, scan_budget=0)["scan"], [])

    def test_hosts_already_in_flight_are_not_queued_twice(self):
        out = self.plan([host("a.acme.com")], alive={"a.acme.com": up()}, in_flight={"a.acme.com"})
        self.assertEqual(out["scan"], [])

    def test_ips_only_when_asked_and_without_a_probe(self):
        ip = host("203.0.113.9", kind="ip")
        self.assertEqual(self.plan([ip])["scan"], [])
        self.assertEqual(self.plan([ip], include_ips=True)["scan"], ["203.0.113.9"])

    def test_eta(self):
        self.assertEqual(ca.eta_hours(36, 3, 600), 2.0)
        self.assertEqual(ca.eta_hours(0, 3, 600), 0.0)


class TickTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        main.SCANS.clear()
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        company = await Company.create(name="Acme")
        self.dom = await Domain.create(domain="acme.com", company=company)
        for name in ("a.acme.com", "b.acme.com", "c.acme.com", "d.acme.com"):
            await Asset.create(domain=self.dom, type="subdomain", value=name, metadata={}, first_seen_scan_id="s0", last_seen_scan_id="s0")
        self.settings = main._merge_settings({"coverage_auto_enabled": True, "coverage_window_start": "00:00",
                                              "coverage_window_end": "00:00", "coverage_timezone": "UTC"})

    async def asyncTearDown(self):
        main.SCANS.clear()
        await Tortoise.close_connections()

    async def tick(self, settings=None, now=NOW):
        with mock.patch.object(main.scan_queue, "enqueue", mock.AsyncMock()) as enq, \
                mock.patch.dict("os.environ", {"SCAN_WORKERS": "3"}), \
                mock.patch.object(main.alive_probe, "run", side_effect=lambda h: {
                    "alive": True, "reason": "ok", "http_status": 200, "checked_at": NOW.isoformat()}):
            out = await main._coverage_auto_tick(settings or self.settings, now)
        return out, enq

    async def test_defaults_are_off_and_safe(self):
        d = main._merge_settings({})
        self.assertFalse(d["coverage_auto_enabled"])
        self.assertEqual((d["coverage_window_start"], d["coverage_window_end"], d["coverage_daily_cap"],
                          d["coverage_batch"], d["coverage_stale_days"], d["coverage_include_ips"]),
                         ("22:00", "06:00", 150, 3, 30, False))

    async def test_nothing_happens_when_disabled_or_outside_the_window(self):
        out, enq = await self.tick({**self.settings, "coverage_auto_enabled": False})
        self.assertIsNone(out)
        out, enq = await self.tick({**self.settings, "coverage_window_start": "10:00", "coverage_window_end": "11:00"})
        self.assertIsNone(out)
        enq.assert_not_awaited()

    async def test_first_pass_probes_then_the_next_one_scans(self):
        out, enq = await self.tick()
        self.assertEqual((out["probed"], out["queued"]), (4, []))
        out, enq = await self.tick()
        self.assertEqual(len(out["queued"]), 3)              # one per worker, the fourth waits
        self.assertEqual(enq.await_count, 3)
        self.assertEqual(await Scan.filter(kind="host", status="queued").count(), 3)

    async def test_it_does_not_pile_work_behind_a_busy_queue(self):
        await self.tick()
        main.SCANS["x"] = {"status": "queued", "domain": "zzz.acme.com"}
        out, enq = await self.tick()
        self.assertEqual(out["queued"], [])

    async def test_the_daily_cap_stops_it_and_a_new_night_resets_it(self):
        settings = {**self.settings, "coverage_daily_cap": 2}
        await self.tick(settings)
        out, _ = await self.tick(settings)
        self.assertEqual(len(out["queued"]), 2)
        main.SCANS.clear()
        out, _ = await self.tick(settings)
        self.assertEqual(out["queued"], [])                    # capped for today
        out, _ = await self.tick(settings, NOW + timedelta(days=1))
        self.assertEqual(len(out["queued"]), 2)                # next night

    async def test_a_host_scan_that_finishes_records_the_host_status(self):
        await main._record_alive_from_scan({"kind": "host", "domain": "A.acme.com",
                                            "modules": {"alive": {"status": "ok", "alive": False, "reason": "no_dns",
                                                                  "checked_at": NOW.isoformat()}}})
        stored = (await AppSetting.get(key=main.COVERAGE_ALIVE_KEY)).value
        self.assertFalse(stored["a.acme.com"]["alive"])

    async def test_the_host_list_says_when_each_host_was_scanned(self):
        done = NOW - timedelta(days=3)
        await Scan.create(id="h1", domain=self.dom, kind="host", scan_target="a.acme.com", status="completed",
                          started_at=done, completed_at=done, result={})
        company = await Company.get(name="Acme")
        hosts = {h["value"]: h for h in (await main._build_company_hosts(company))["hosts"]}
        self.assertIsNotNone(hosts["a.acme.com"]["scanned_at"])
        self.assertIsNone(hosts["b.acme.com"]["scanned_at"])

    async def test_the_host_list_shows_the_probe_status_and_the_http_code_together(self):
        await main._record_alive_verdicts({
            "a.acme.com": {"alive": True, "reason": "ok", "http_status": 403, "checked_at": NOW.isoformat()},
            "b.acme.com": {"alive": False, "reason": "non_public", "http_status": None, "checked_at": NOW.isoformat()}})
        company = await Company.get(name="Acme")
        hosts = {h["value"]: h for h in (await main._build_company_hosts(company))["hosts"]}
        self.assertEqual((hosts["a.acme.com"]["http_status"], hosts["a.acme.com"]["alive"]["status"]), (403, "up"))
        self.assertEqual((hosts["b.acme.com"]["http_status"], hosts["b.acme.com"]["alive"]["reason"]), (None, "non_public"))
        self.assertIsNone(hosts["c.acme.com"]["alive"])                  # never probed: nothing claimed
        states = await main._alive_states(["a.acme.com", "c.acme.com"])
        self.assertEqual((states["a.acme.com"]["status"], states["c.acme.com"]["status"]), ("up", "unchecked"))

    async def test_a_newer_scan_wins_over_the_remembered_probe_and_the_backfill_reads_scans(self):
        old = NOW - timedelta(days=5)
        await main._record_alive_verdicts({"a.acme.com": {"alive": False, "reason": "no_dns", "checked_at": old.isoformat()}})
        await Scan.create(id="h2", domain=self.dom, kind="host", scan_target="a.acme.com", status="completed",
                          started_at=NOW, completed_at=NOW,
                          result={"modules": {"alive": {"status": "ok", "alive": True, "reason": "ok", "http_status": 200,
                                                        "checked_at": NOW.isoformat()}}})
        self.assertEqual((await main._alive_states(["a.acme.com"]))["a.acme.com"]["status"], "up")
        self.assertEqual(await main._backfill_alive_from_scans(), 1)
        stored = (await AppSetting.get(key=main.COVERAGE_ALIVE_KEY)).value
        self.assertEqual((stored["a.acme.com"]["alive"], stored["a.acme.com"]["http_status"]), (True, 200))

    async def test_status_reports_what_is_left(self):
        await self.tick()
        await AppSetting.create(key="coverage_auto_enabled", value=True)
        status = await main.coverage_auto_status()
        self.assertEqual((status["enabled"], status["pending"]["never"], status["to_scan"]), (True, 4, 4))
        self.assertGreater(status["eta_hours"], 0)


if __name__ == "__main__":
    unittest.main()
