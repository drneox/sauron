import unittest
from datetime import datetime, timezone

from tortoise import Tortoise

import main
from db import Asset, Company, Domain, Scan

IP = "93.184.216.34"


class HolderDomainTests(unittest.IsolatedAsyncioTestCase):
    """The hidden domain that keeps a company's IPs must show up as an IP's home and
    nowhere else: not in the domain list, not as a host, not as something to scan."""

    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.company = await Company.create(name="Acme")
        self.real = await Domain.create(company=self.company, domain="acme.com")
        self.holder = await Domain.create(company=self.company, domain="without.domain", origin="holder")
        await Asset.create(domain=self.holder, type="ip", value=IP, metadata={"domains": [], "manual": True},
                           first_seen_scan_id="manual", last_seen_scan_id="manual")

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    async def test_real_drops_only_the_holder(self):
        self.assertEqual([d.domain for d in main._real([self.real, self.holder])], ["acme.com"])

    async def test_the_company_list_does_not_show_it(self):
        out = await main.list_companies()
        acme = next(c for c in out if c["id"] == self.company.id)
        self.assertEqual([d["domain"] for d in acme["domains"]], ["acme.com"])

    async def test_the_hosts_inventory_has_the_ip_but_no_without_domain_host(self):
        out = (await main._collect_company_hosts(self.company))["payload"]
        values = {h["value"] for h in out["hosts"]}
        self.assertIn(IP, values)
        self.assertEqual(next(h for h in out["hosts"] if h["value"] == IP)["domain"], "")
        self.assertNotIn("without.domain", values)
        self.assertIn("acme.com", values)

    async def test_coverage_counts_the_ip_but_not_the_holder_as_a_host(self):
        domains = await Domain.filter(company_id=self.company.id)
        cov = await main._scan_coverage(domains, set(), {IP: 0})
        self.assertEqual(cov["hosts"]["total"], 1)
        self.assertEqual((cov["ips"]["total"], cov["ips"]["loose"]), (1, 1))

    async def test_a_host_scan_of_the_ip_counts_for_coverage(self):
        now = datetime.now(timezone.utc)
        await Scan.create(id="s1", domain=self.holder, kind="host", scan_target=IP, status="completed",
                          started_at=now, completed_at=now)
        cov = await main._scan_coverage(await Domain.filter(company_id=self.company.id), set(), {IP: 0})
        self.assertEqual((cov["ips"]["scanned"], cov["ips"]["loose_scanned"]), (1, 1))

    async def test_the_holder_is_created_once_and_only_when_asked(self):
        other = await Company.create(name="Other")
        self.assertIsNone(await main._holder_domain(other.id))
        made = await main._holder_domain(other.id, create=True)
        again = await main._holder_domain(other.id, create=True)
        self.assertEqual((made.id, made.domain, made.origin), (again.id, "without.domain", "holder"))


if __name__ == "__main__":
    unittest.main()
