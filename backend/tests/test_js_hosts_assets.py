import unittest

from tortoise import Tortoise

import main
from db import Asset, Company, Domain


def result(hosts):
    return {"domain": "acme.com", "kind": "full", "modules": {"js_secrets": {"endpoints": [], "hosts": hosts}}}


class JsHostsTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.dom = await Domain.create(domain="acme.com", company=await Company.create(name="Acme"))

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    def wanted(self, hosts):
        return main._extract_asset_candidates(self.dom, result(hosts))

    def test_hosts_under_the_domain_become_subdomains_even_when_they_look_non_production(self):
        w = self.wanted([{"host": "qr.acme.com", "kind": "subdomain"}, {"host": "dev.acme.com", "kind": "internal-env"},
                         {"host": "acme.com", "kind": "subdomain"}])
        self.assertEqual({k[1] for k in w if k[0] == "subdomain"}, {"qr.acme.com", "dev.acme.com"})
        self.assertEqual(w[("subdomain", "qr.acme.com", "")]["sources"], ["js"])

    def test_cloud_and_non_production_hosts_elsewhere_are_used_by_org_neighbors_and_third_parties_stay_out(self):
        w = self.wanted([{"host": "x.cloudfront.net", "kind": "cloud"}, {"host": "api-dev.partner.com", "kind": "internal-env"},
                         {"host": "fonts.googleapis.com", "kind": "third-party"}, {"host": "10.0.0.4", "kind": "third-party"}])
        neighbors = {k[1]: v for k, v in w.items() if k[0] == "neighbor"}
        self.assertEqual(set(neighbors), {"x.cloudfront.net", "api-dev.partner.com"})
        self.assertEqual((neighbors["x.cloudfront.net"]["relation"], neighbors["x.cloudfront.net"]["kind"]),
                         ("used_by_org", "cloud"))

    async def test_a_js_mention_never_overwrites_what_the_enumeration_knew(self):
        await Asset.create(domain=self.dom, type="subdomain", value="qr.acme.com", host="",
                           metadata={"ips": ["1.2.3.4"], "status": "active", "sources": ["subfinder"]},
                           first_seen_scan_id="s1", last_seen_scan_id="s1")
        await main._upsert_assets(self.dom, result([{"host": "qr.acme.com", "kind": "subdomain"}]), "s2")
        rec = await Asset.get(value="qr.acme.com")
        self.assertEqual((rec.metadata["ips"], rec.metadata["sources"], rec.last_seen_scan_id),
                         (["1.2.3.4"], ["subfinder"], "s2"))


if __name__ == "__main__":
    unittest.main()
