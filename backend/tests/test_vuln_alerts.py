import unittest
from unittest.mock import AsyncMock, patch

from tortoise import Tortoise

import vuln_alerts
from db import Asset, Domain, VulnAlert
from modules import vuln_feeds

PHP_RANGES = [{"version": "0", "lessThan": "8.2.37"}, {"version": "8.3.0", "lessThan": "8.3.38"}]


def entry(tech="PHP", versions=PHP_RANGES, comparable=True, default="unaffected"):
    return {"tech": tech, "comparable": comparable, "product": tech, "default": default, "versions": versions}


def record(cve="CVE-2026-1", product="PHP", vendor="PHP Group", score=9.3, versions=PHP_RANGES, state="PUBLISHED"):
    return {
        "cveMetadata": {"datePublished": "2026-12-17T10:00:00Z", "state": state},
        "containers": {"cna": {
            "title": "Something bad", "descriptions": [{"lang": "en", "value": "Bad."}],
            "metrics": [{"cvssV4_0": {"baseScore": score}}],
            "affected": [{"vendor": vendor, "product": product,
                          "versions": [v | {"status": "affected", "versionType": "semver"} for v in versions]}],
        }},
    }


class ClassifyTests(unittest.TestCase):
    def test_range_bounds(self):
        for version, expected in (("8.2.10", "affected"), ("8.2.37", "not_affected"),
                                  ("8.3.1", "affected"), ("8.4.0", "not_affected")):
            self.assertEqual(vuln_feeds.classify(version, [entry()]), expected, version)

    def test_what_cannot_be_settled_is_never_not_affected(self):
        cases = [
            (None, [entry()]),                                        # no version seen
            ("8.2", [entry()]),                                       # patch level unknown
            ("10.0", [entry("IIS", comparable=False)]),               # not comparable
            ("8.2.10", [entry(versions=[])]),                         # advisory has no ranges
            ("2.4.1", [entry(versions=[{"version": "2.4.0 through 2.4.6"}])]),
            ("9.0.0", [entry(default="affected")]),
        ]
        for version, entries in cases:
            self.assertEqual(vuln_feeds.classify(version, entries), "verify", (version, entries))

    def test_product_names(self):
        techs = {"PHP", "IIS", "ASP.NET", "Apache", "shop-plugin (WP plugin)"}
        match = lambda *a, **k: [t for t, _ in vuln_feeds.match_product(*a, techs, **k)]
        self.assertEqual(match("Microsoft", "Microsoft .NET Framework 4.8"), ["ASP.NET", "IIS"])
        self.assertEqual(match("Apache Software Foundation", "Apache HTTP Server"), ["Apache"])
        self.assertEqual(match("Apache Software Foundation", "Apache Kafka"), [])
        self.assertEqual(match("Some Author", "PHP Form Builder"), [])
        self.assertEqual(match("acme", "Shop Plugin"), ["shop-plugin (WP plugin)"])


class RefreshTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        dom = await Domain.create(domain="example.com")
        await Asset.create(domain=dom, type="technology", value="PHP", host="example.com",
                           first_seen_scan_id="s", last_seen_scan_id="s")

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    async def refresh(self, records, recent=None, kev=None, kev_down=False):
        fetch_kev = AsyncMock(return_value=kev or {})
        if kev_down:
            fetch_kev.side_effect = ValueError("down")
        with patch.object(vuln_feeds, "fetch_kev", fetch_kev), \
                patch.object(vuln_feeds, "fetch_recent_critical", AsyncMock(return_value=recent or {})), \
                patch.object(vuln_feeds, "fetch_record", AsyncMock(side_effect=lambda _, c: records.get(c))), \
                patch.object(vuln_feeds, "fetch_epss", AsyncMock(return_value={})), \
                patch.dict("os.environ", {"AI_API_KEY": ""}):
            return await vuln_alerts.refresh()

    async def test_only_products_in_the_inventory_become_alerts(self):
        records = {"CVE-2026-1": record(), "CVE-2026-2": record(product="Kafka", vendor="Apache")}
        state = await self.refresh(records, recent={"CVE-2026-1": 9.3, "CVE-2026-2": 9.8})
        self.assertEqual((state["new"], state["errors"]), (1, []))
        self.assertEqual([a.cve_id for a in await VulnAlert.all()], ["CVE-2026-1"])

    async def test_exposure_follows_the_inventory(self):
        await self.refresh({"CVE-2026-1": record()}, recent={"CVE-2026-1": 9.3})
        alert = await VulnAlert.get()
        inv = lambda v: [{"host": "a", "company": "c", "company_id": 1, "tech": "PHP", "version": v}]
        self.assertEqual(vuln_alerts.exposure(alert, inv("8.2.1"))[0][0]["status"], "affected")
        self.assertEqual(vuln_alerts.exposure(alert, inv("8.2.37")), ([], 1))

    async def test_a_failed_source_is_reported_and_keeps_what_was_known(self):
        kev = {"CVE-2026-1": {"cveID": "CVE-2026-1", "dateAdded": "2999-01-01",
                              "vendorProject": "PHP", "product": "PHP"}}
        await self.refresh({"CVE-2026-1": record()}, kev=kev)
        state = await self.refresh({"CVE-2026-1": record()}, kev_down=True)
        self.assertEqual(state["errors"], ["CISA KEV: ValueError"])
        self.assertTrue((await VulnAlert.get()).kev)

    async def test_rejected_cve_is_removed(self):
        await self.refresh({"CVE-2026-1": record()}, recent={"CVE-2026-1": 9.3})
        await self.refresh({"CVE-2026-1": record(state="REJECTED")})
        self.assertEqual(await VulnAlert.all().count(), 0)

    async def test_refresh_waits_its_turn_in_the_scan_queue(self):
        queue = AsyncMock()
        self.assertTrue(await vuln_alerts.request_refresh(queue))
        self.assertFalse(await vuln_alerts.request_refresh(queue))  # one pending is enough
        self.assertFalse(await vuln_alerts.due(6))
        queue.enqueue_job.assert_awaited_once()
        await self.refresh({})  # the worker's turn
        self.assertFalse(vuln_alerts.queued())

    async def test_interval_zero_means_only_by_hand(self):
        self.assertFalse(await vuln_alerts.due(0))
        self.assertTrue(await vuln_alerts.due(6))
        await self.refresh({})
        self.assertFalse(await vuln_alerts.due(6))


if __name__ == "__main__":
    unittest.main()
