import unittest
from unittest.mock import patch

from tortoise import Tortoise

import main
from db import Asset, Company, Domain


def result(*hosts):
    return {"status": "ok", "records": [{"lines": [{"line": "x", "host": h, "secret": "pw"} for h in hosts]}]}


class AdoptLeakedHostsTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        company = await Company.create(name="Acme")
        self.dom = await Domain.create(domain="acme.com", company=company)
        self.dns = {"panel.acme.com": ["1.2.3.4"]}

        async def resolve(host, sem):
            ips = self.dns.get(host)
            return {"subdomain": host, "ips": ips, "status": "active"} if ips else None

        p = patch.object(main.subdomain_enum, "_resolve_async", resolve)
        p.start()
        self.addCleanup(p.stop)

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    async def test_external_host_becomes_used_by_org_neighbor(self):
        out = await main._adopt_leaked_hosts("ana@acme.com", result("vpn.partner.io"))
        self.assertEqual(out, [{"host": "vpn.partner.io", "kind": "external"}])
        a = await Asset.get(type="neighbor", value="vpn.partner.io")
        self.assertEqual(a.domain_id, self.dom.id)
        self.assertEqual(a.metadata, {"ip": None, "neighbor_of": "acme.com", "relation": "used_by_org", "source": "intelx"})
        self.assertEqual(await main._adopt_leaked_hosts("ana@acme.com", result("vpn.partner.io")), [])  # idempotent

    async def test_own_subdomain_is_added_only_when_it_resolves(self):
        out = await main._adopt_leaked_hosts("ana@acme.com", result("panel.acme.com", "ghost.acme.com", "acme.com"))
        self.assertEqual(out, [{"host": "panel.acme.com", "kind": "subdomain"}])
        sub = await Asset.get(type="subdomain", value="panel.acme.com")
        self.assertEqual(sub.metadata["sources"], ["intelx"])
        self.assertEqual(sub.metadata["ips"], ["1.2.3.4"])
        self.assertEqual(await Asset.filter(value="ghost.acme.com").count(), 0)

    async def test_existing_lookalike_is_upgraded_and_scans_do_not_downgrade_it(self):
        await Asset.create(domain_id=self.dom.id, type="neighbor", value="acme-login.net", host="",
                           metadata={"ip": None, "neighbor_of": "acme.com", "relation": "similar_name", "source": "intelx"},
                           first_seen_scan_id="s1", last_seen_scan_id="s1")
        out = await main._adopt_leaked_hosts("ana@acme.com", result("acme-login.net"))
        self.assertEqual(out, [{"host": "acme-login.net", "kind": "external"}])
        # a later scan rediscovers it as a lookalike: the confirmed relation stays
        result_scan = {"domain": "acme.com", "modules": {"subdomains": {"related_hosts": [
            {"host": "acme-login.net", "relation": "similar_name", "source": "intelx"}]}}}
        await main._upsert_assets(self.dom, result_scan, "s2")
        a = await Asset.get(value="acme-login.net")
        self.assertEqual(a.metadata["relation"], "used_by_org")
        self.assertEqual(a.last_seen_scan_id, "s2")

    async def test_unknown_email_domain_adds_nothing_and_cap_applies(self):
        self.assertEqual(await main._adopt_leaked_hosts("x@other.com", result("a.partner.io")), [])
        many = result(*[f"h{i}.partner.io" for i in range(30)])
        out = await main._adopt_leaked_hosts("ana@acme.com", many)
        self.assertEqual(len(out), main.LEAK_HOSTS_PER_QUERY)

    async def test_lookalike_domain_email_does_not_attach_to_the_company(self):
        self.assertEqual(await main._adopt_leaked_hosts("x@evilacme.com", result("a.partner.io")), [])
        self.assertEqual(await Asset.all().count(), 0)


if __name__ == "__main__":
    unittest.main()
