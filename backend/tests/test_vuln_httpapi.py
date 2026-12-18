import unittest

from modules import vuln_feeds as vf

TECHS = {"Microsoft HTTPAPI", "Nginx"}


class HttpApiMatchTests(unittest.TestCase):
    def test_iis_and_dotnet_advisories_do_not_reach_a_server_that_only_says_httpapi(self):
        # Nothing on the host points at IIS: HTTP.sys alone is not a reason to suspect it
        self.assertEqual(vf.match_product("Microsoft", "Microsoft .NET Framework 3.5", TECHS), [])
        self.assertEqual(vf.match_product("Microsoft", "Internet Information Services", TECHS), [])

    def test_an_http_sys_advisory_names_it_directly(self):
        for product in ("HTTP.sys", "Windows HTTP Protocol Stack", "Microsoft HTTPAPI"):
            self.assertEqual(vf.match_product("Microsoft", product, TECHS), [("Microsoft HTTPAPI", False)], product)

    def test_other_servers_and_other_vendors_are_untouched(self):
        self.assertEqual(vf.match_product("Microsoft", "Microsoft .NET Framework 3.5", {"Nginx"}), [])
        self.assertEqual(vf.match_product("Someone", "Internet Information Services", TECHS), [])

    def test_iis_and_asp_net_still_match_as_before(self):
        both = {"IIS", "ASP.NET"}
        self.assertEqual({t for t, _ in vf.match_product("Microsoft", "Microsoft .NET Framework 4.8", both)}, both)

    def test_such_a_host_is_always_to_verify_never_cleared(self):
        entry = {"tech": "Microsoft HTTPAPI", "comparable": False, "product": "Microsoft .NET Framework 3.5",
                 "default": "unknown", "versions": [{"version": "3.5.0", "lessThan": "2.0.50727.9192"}]}
        for version in ("2.0", None, "10.0"):
            self.assertEqual(vf.classify(version, [entry]), "verify", version)


if __name__ == "__main__":
    unittest.main()
