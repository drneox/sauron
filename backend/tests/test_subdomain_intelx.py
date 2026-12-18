import unittest
from unittest.mock import patch

from modules import subdomain_enum

EMPTY = {"crtsh_subs", "certspotter_subs", "wayback_subs", "grepapp_hosts", "securitytrails_subs", "otx_subs"}


async def nothing(*a, **k):
    return set()


class IntelxSubdomainSourceTests(unittest.IsolatedAsyncioTestCase):
    async def run_enum(self, leaked, dns, wildcard_ips=None, related=None):
        self.resolved = []

        async def resolve(host, sem):
            self.resolved.append(host)
            if host.startswith("sauron-nx-"):
                return {"subdomain": host, "ips": wildcard_ips, "status": "active"} if wildcard_ips else None
            ips = dns.get(host)
            return {"subdomain": host, "ips": ips, "status": "active"} if ips else None

        async def intelx_hosts(domain):
            return {"subdomains": set(leaked), "related": related or {}}

        with patch.multiple(subdomain_enum, **{n: nothing for n in EMPTY}), \
                patch.object(subdomain_enum, "_hackertarget", nothing), \
                patch.object(subdomain_enum, "_subfinder", nothing), \
                patch.object(subdomain_enum, "_intelx_hosts", intelx_hosts), \
                patch.object(subdomain_enum, "_resolve_async", resolve), \
                patch.object(subdomain_enum, "COMMON_SUBS", []):
            return await subdomain_enum._run_async("acme.com")

    async def test_resolving_leaked_host_becomes_a_subdomain_tagged_intelx(self):
        out = await self.run_enum({"panel.acme.com", "gone.acme.com"}, {"panel.acme.com": ["1.2.3.4"]})
        self.assertEqual([(s["subdomain"], s["sources"]) for s in out["subdomains"]],
                         [("panel.acme.com", ["intelx"])])  # gone.acme.com has no DNS: dropped
        self.assertEqual(out["intelx_count"], 2)

    async def test_hosts_outside_the_domain_are_never_resolved_or_added(self):
        out = await self.run_enum({"acme.com.evil.com", "evilacme.com"},
                                  {"acme.com.evil.com": ["6.6.6.6"], "evilacme.com": ["6.6.6.6"]})
        self.assertEqual(out["subdomains"], [])

    async def test_related_hosts_are_reported_but_never_resolved(self):
        out = await self.run_enum(set(), {}, related={"evilacme.com": "similar_name"})
        self.assertEqual(out["related_hosts"], [{"host": "evilacme.com", "relation": "similar_name", "source": "intelx"}])
        self.assertEqual(out["subdomains"], [])
        self.assertEqual(out["intelx_count"], 0)
        self.assertNotIn("evilacme.com", self.resolved)  # no traffic toward third-party hosts

    async def test_wildcard_dns_drops_names_only_a_leak_mentions(self):
        out = await self.run_enum({"panel.acme.com", "vpn.acme.com"},
                                  {"panel.acme.com": ["9.9.9.9"], "vpn.acme.com": ["1.1.1.1"]},
                                  wildcard_ips=["9.9.9.9"])
        self.assertEqual([s["subdomain"] for s in out["subdomains"]], ["vpn.acme.com"])


if __name__ == "__main__":
    unittest.main()
