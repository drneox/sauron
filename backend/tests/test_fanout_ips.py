import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from tortoise import Tortoise

import main
from db import Asset, Company, Domain, Scan

NOW = datetime.now(timezone.utc)
LOOSE, HOSTED, PRIVATE = "8.8.4.4", "1.1.1.1", "10.0.0.1"


class Base(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.company = await Company.create(name="Acme")
        self.dom = await Domain.create(company=self.company, domain="acme.com")
        self.queued = []
        main.SCANS.clear()

    async def asyncTearDown(self):
        main.SCANS.clear()
        await Tortoise.close_connections()

    async def ip(self, value, hosts=(), dom=None, scan="old"):
        return await Asset.create(domain=dom or self.dom, type="ip", value=value, metadata={"domains": list(hosts)},
                                  first_seen_scan_id=scan, last_seen_scan_id=scan)

    async def done_scan(self, target, days_ago=1, status="completed"):
        when = NOW - timedelta(days=days_ago)
        await Scan.create(id=f"s-{target}-{days_ago}-{status}", domain=self.dom, kind="host", scan_target=target,
                          status=status, started_at=when, completed_at=when)

    async def fanout(self, kind="full", **settings):
        cfg = {"fanout_enabled": True, "fanout_scope": "new_or_changed", "fanout_max_targets": 5,
               "fanout_ips_with_host": False, **settings}

        async def enqueue(scan_id, target, domain_id):
            self.queued.append(target)
        with mock.patch.object(main, "_load_settings", mock.AsyncMock(return_value=cfg)), \
                mock.patch.object(main.scan_queue, "enqueue", enqueue):
            await main._fanout_ip_scans("scan-now", self.dom, {"kind": kind, "status": "completed"})
        return self.queued


class IpFanoutTests(Base):
    async def test_only_loose_public_ips_by_default(self):
        await self.ip(LOOSE)
        await self.ip(HOSTED, hosts=["www.acme.com"])
        await self.ip(PRIVATE)
        self.assertEqual(await self.fanout(), [LOOSE])

    async def test_with_the_option_on_ips_with_a_host_follow_after_the_loose_ones(self):
        await self.ip(HOSTED, hosts=["www.acme.com"])
        await self.ip(LOOSE)
        self.assertEqual(await self.fanout(fanout_ips_with_host=True), [LOOSE, HOSTED])

    async def test_an_ip_a_hostname_points_to_under_another_domain_is_not_loose(self):
        other = await Domain.create(company=self.company, domain="other.org")
        await self.ip(LOOSE)
        await self.ip(LOOSE, hosts=["www.other.org"], dom=other)
        self.assertEqual(await self.fanout(), [])

    async def test_nothing_when_fanout_is_off_or_the_scan_was_not_a_full_one(self):
        await self.ip(LOOSE)
        self.assertEqual(await self.fanout(fanout_enabled=False), [])
        self.assertEqual(await self.fanout(kind="host"), [])

    async def test_an_ip_already_scanned_is_not_queued_again_unless_the_scope_is_all(self):
        await self.ip(LOOSE)
        await self.done_scan(LOOSE)
        self.assertEqual(await self.fanout(), [])
        self.assertEqual(await self.fanout(fanout_scope="all_alive"), [LOOSE])

    async def test_an_ip_first_seen_by_this_scan_counts_as_new(self):
        await self.ip(LOOSE, scan="scan-now")
        await self.done_scan(LOOSE)
        self.assertEqual(await self.fanout(fanout_scope="new"), [LOOSE])

    async def test_the_cap_is_respected_and_never_scanned_ips_go_first(self):
        for ip in ("8.8.8.8", "8.8.4.4", "9.9.9.9"):
            await self.ip(ip)
        await self.done_scan("8.8.8.8", days_ago=30, status="failed")   # a failed scan is not a scan
        await self.done_scan("8.8.4.4", days_ago=10)
        out = await self.fanout(fanout_scope="all_alive", fanout_max_targets=2)
        self.assertEqual(sorted(out), ["8.8.8.8", "9.9.9.9"])

    async def test_an_ip_already_queued_is_not_queued_twice(self):
        await self.ip(LOOSE)
        main.SCANS["x"] = {"status": "queued", "domain": LOOSE}
        self.assertEqual(await self.fanout(), [])

    async def test_the_queued_scan_is_a_host_scan_of_that_ip(self):
        await self.ip(LOOSE)
        await self.fanout()
        row = await Scan.get(scan_target=LOOSE)
        self.assertEqual((row.kind, row.status, row.domain_id), ("host", "queued", self.dom.id))

    async def test_setting_defaults_to_off_and_only_true_turns_it_on(self):
        self.assertFalse(main._merge_settings({})["fanout_ips_with_host"])
        self.assertFalse(main._merge_settings({"fanout_ips_with_host": "yes"})["fanout_ips_with_host"])
        self.assertTrue(main._merge_settings({"fanout_ips_with_host": True})["fanout_ips_with_host"])


class HolderTests(Base):
    """Loose IPs a company keeps with no domain hang from its hidden holder."""

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.holder = await Domain.create(company=self.company, domain="without.domain", origin="holder")

    async def test_a_full_scan_of_a_real_domain_queues_the_holder_s_ips_under_the_holder(self):
        await self.ip(LOOSE, dom=self.holder)
        self.assertEqual(await self.fanout(), [LOOSE])
        row = await Scan.get(scan_target=LOOSE)
        self.assertEqual((row.kind, row.domain_id), ("host", self.holder.id))

    async def test_cap_is_shared_between_the_domain_s_ips_and_the_holder_s(self):
        await self.ip("8.8.8.8")
        await self.ip("9.9.9.9", dom=self.holder)
        await self.ip(LOOSE, dom=self.holder)
        self.assertEqual(len(await self.fanout(fanout_max_targets=2)), 2)

    async def test_a_hosted_ip_of_the_holder_follows_the_option(self):
        await self.ip(HOSTED, hosts=["www.acme.com"], dom=self.holder)
        self.assertEqual(await self.fanout(), [])
        self.assertEqual(await self.fanout(fanout_ips_with_host=True), [HOSTED])

    async def test_other_companies_holders_are_left_alone(self):
        other = await Company.create(name="Other")
        theirs = await Domain.create(company=other, domain="without.domain", origin="holder")
        await self.ip(LOOSE, dom=theirs)
        self.assertEqual(await self.fanout(), [])

    async def test_a_company_without_a_holder_still_works(self):
        await self.holder.delete()
        await self.ip(LOOSE)
        self.assertEqual(await self.fanout(), [LOOSE])


if __name__ == "__main__":
    unittest.main()
