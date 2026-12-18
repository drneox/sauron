import unittest
from datetime import datetime, timedelta, timezone

from tortoise import Tortoise

import main
from db import Company, Domain, Scan

NOW = datetime.now(timezone.utc)


class CoverageTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.company = await Company.create(name="Acme")
        self.dom = await Domain.create(company=self.company, domain="acme.com")
        self.n = 0

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    async def scan(self, kind, days_ago, target=None, status="completed", dom=None):
        self.n += 1
        when = NOW - timedelta(days=days_ago)
        await Scan.create(id=f"s{self.n}", domain=dom or self.dom, kind=kind, scan_target=target,
                          status=status, started_at=when, completed_at=when)

    async def cov(self, subs=(), ips=None, domains=None):
        return await main._scan_coverage(domains or [self.dom], set(subs), ips or {})

    async def test_nothing_scanned(self):
        c = await self.cov(subs={"a.acme.com", "b.acme.com"})
        self.assertEqual(c["hosts"], {"total": 3, "scanned": 0, "recent": 0})

    async def test_the_apex_counts_through_its_full_scan_and_subdomains_only_through_a_host_scan(self):
        await self.scan("full", 2)
        await self.scan("host", 3, "a.acme.com")
        c = await self.cov(subs={"a.acme.com", "b.acme.com"})
        self.assertEqual(c["hosts"], {"total": 3, "scanned": 2, "recent": 2})

    async def test_old_scans_count_as_scanned_but_not_as_recent(self):
        await self.scan("host", 90, "a.acme.com")
        await self.scan("host", 5, "b.acme.com")
        c = await self.cov(subs={"a.acme.com", "b.acme.com"})
        self.assertEqual((c["hosts"]["scanned"], c["hosts"]["recent"]), (2, 1))

    async def test_only_completed_scans_count_and_the_newest_one_decides_recency(self):
        await self.scan("host", 1, "a.acme.com", status="failed")
        await self.scan("host", 90, "b.acme.com")
        await self.scan("host", 4, "b.acme.com")
        c = await self.cov(subs={"a.acme.com", "b.acme.com"})
        self.assertEqual((c["hosts"]["scanned"], c["hosts"]["recent"]), (1, 1))

    async def test_a_subdomain_named_like_the_apex_is_counted_once(self):
        c = await self.cov(subs={"acme.com", "A.ACME.COM"})
        self.assertEqual(c["hosts"]["total"], 2)

    async def test_a_scan_of_another_domain_does_not_count_here(self):
        other = await Domain.create(company=self.company, domain="other.org")
        await self.scan("host", 1, "a.acme.com", dom=other)
        self.assertEqual((await self.cov(subs={"a.acme.com"}))["hosts"]["scanned"], 0)

    async def test_ips_split_into_scanned_and_loose(self):
        await self.scan("host", 1, "8.8.4.4")
        await self.scan("host", 1, "1.1.1.1")
        c = await self.cov(ips={"8.8.4.4": 0, "1.1.1.1": 3, "9.9.9.9": 0, "4.4.4.4": 2})
        self.assertEqual(c["ips"], {"total": 4, "scanned": 2, "loose": 2, "loose_scanned": 1})

    async def test_window_is_reported(self):
        self.assertEqual((await self.cov())["days"], main.COVERAGE_DAYS)


if __name__ == "__main__":
    unittest.main()
