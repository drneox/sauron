import unittest

import main
from pydantic import ValidationError


class NormalizeTargetTests(unittest.TestCase):
    def test_public_ipv4_passes(self):
        self.assertEqual(main._normalize_host_target("8.8.4.4"), "8.8.4.4")
        self.assertEqual(main._normalize_host_target(" https://8.8.8.8/x "), "8.8.8.8")

    def test_non_public_or_v6_is_refused(self):
        for bad in ("10.0.0.5", "127.0.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0", "::1", "2001:4860:4860::8888"):
            with self.assertRaises(ValueError, msg=bad):
                main._normalize_host_target(bad)

    def test_hostnames_still_validated(self):
        self.assertEqual(main._normalize_host_target("Api.Example.com"), "api.example.com")
        with self.assertRaises(ValueError):
            main._normalize_host_target("not a host")

    def test_request_model_accepts_ip_and_rejects_private(self):
        self.assertEqual(main.HostScanRequest(host="8.8.4.4").host, "8.8.4.4")
        with self.assertRaises(ValidationError):
            main.HostScanRequest(host="10.1.2.3")


class IpModuleSubsetTests(unittest.TestCase):
    def test_subset_only_has_address_level_modules(self):
        self.assertEqual(main.IP_SCAN_MODULES, {"ports", "blacklist"})
        self.assertTrue(main.IP_SCAN_MODULES <= main.HOST_SCAN_MODULES)

    def test_web_modules_for_an_ip_never_include_the_ones_that_need_a_hostname(self):
        self.assertTrue(main.IP_WEB_MODULES <= main.HOST_SCAN_MODULES)
        self.assertFalse(main.IP_WEB_MODULES & {"ssl", "tls", "dns", "reverse_ip", "smart_fuzz", "secret_verification"})
        self.assertEqual(main.IP_ALL_MODULES, main.IP_SCAN_MODULES | main.IP_WEB_MODULES)

    def test_ip_scan_does_not_create_a_subdomain_asset(self):
        dom = type("D", (), {"domain": "example.com", "app_rejections": None})()
        result = {"kind": "host", "domain": "8.8.4.4", "modules": {
            "ports": {"ip": "8.8.4.4", "open_ports": [{"port": 443, "service": "HTTPS"}]}}}
        wanted = main._extract_asset_candidates(dom, result)
        self.assertNotIn(("subdomain", "8.8.4.4", ""), wanted)
        self.assertIn(("port", "8.8.4.4:443", ""), wanted)
        self.assertTrue(wanted[("ip", "8.8.4.4", "")]["ports_scanned"])


IP = "8.8.4.4"


def ports(*entries):
    return {"status": "ok", "open_ports": [e if isinstance(e, dict) else {"port": e} for e in entries]}


class WebTargetsTests(unittest.TestCase):
    def test_default_web_ports_are_the_bare_ip_once(self):
        self.assertEqual(main._web_targets(IP, ports(22, 80, 443)), [IP])
        self.assertEqual(main._web_targets(IP, ports(443)), [IP])

    def test_known_web_ports_are_ip_colon_port(self):
        self.assertEqual(main._web_targets(IP, ports(22, 8443, 8080)), [f"{IP}:8080", f"{IP}:8443"])

    def test_default_and_other_ports_together(self):
        self.assertEqual(main._web_targets(IP, ports(443, 8080)), [IP, f"{IP}:8080"])

    def test_an_unlisted_port_that_answers_like_http_counts(self):
        self.assertEqual(main._web_targets(IP, ports({"port": 7777, "banner": "HTTP/1.1 200 OK"})), [f"{IP}:7777"])
        self.assertEqual(main._web_targets(IP, ports({"port": 7777, "banner": "SSH-2.0"})), [])

    def test_no_web_port_means_nothing_to_scan(self):
        self.assertEqual(main._web_targets(IP, ports(22, 3306)), [])
        self.assertEqual(main._web_targets(IP, ports()), [])

    def test_extra_ports_are_capped(self):
        many = ports(3000, 4848, 5601, 7474, 8080, 8443, 8888)
        self.assertEqual(len(main._web_targets(IP, many)), main.MAX_EXTRA_WEB_PORTS)

    def test_not_knowing_is_the_bare_ip(self):
        for unknown in (None, {}, {"status": "error", "open_ports": []}, {"status": "skipped"}):
            self.assertEqual(main._web_targets(IP, unknown), [IP], unknown)


class MergeWebRunsTests(unittest.TestCase):
    def run_with(self, results, targets):
        it = iter(results)
        return main._run_on_web_targets(lambda t: next(it), targets)

    def test_one_target_is_returned_as_is(self):
        out = self.run_with([{"status": "ok", "findings": ["a"], "risk": "low", "x": 1}], [IP])
        self.assertEqual((out["findings"], out["x"]), (["a"], 1))

    def test_findings_of_a_non_default_port_are_tagged_and_the_default_ones_are_not(self):
        out = self.run_with([{"status": "ok", "findings": ["no hsts"], "risk": "low"},
                             {"status": "ok", "findings": ["no hsts", "open admin"], "risk": "high"}],
                            [IP, f"{IP}:8080"])
        self.assertEqual(out["findings"], ["no hsts", "no hsts [port 8080]", "open admin [port 8080]"])
        self.assertEqual(out["risk"], "high")

    def test_a_scan_with_only_a_non_default_port_tags_everything(self):
        out = self.run_with([{"status": "ok", "findings": ["x"], "risk": "low"}], [f"{IP}:8443"])
        self.assertEqual(out["findings"], ["x [port 8443]"])

    def test_lists_are_joined_without_duplicates_and_scalars_kept_from_the_first(self):
        out = self.run_with([{"status": "ok", "findings": [], "technologies": ["nginx"], "name": "a"},
                             {"status": "ok", "findings": [], "technologies": ["nginx", "php"], "name": "b"}],
                            [IP, f"{IP}:8080"])
        self.assertEqual((out["technologies"], out["name"]), (["nginx", "php"], "a"))

    def test_one_port_crashing_keeps_the_others(self):
        calls = iter([RuntimeError("boom"), {"status": "ok", "findings": ["x"], "risk": "low"}])

        def func(target):
            r = next(calls)
            if isinstance(r, Exception):
                raise r
            return r
        out = main._run_on_web_targets(func, [IP, f"{IP}:8080"])
        self.assertEqual(out["findings"], ["x [port 8080]"])
        self.assertEqual(out["web_targets"], [f"{IP}:8080"])

    def test_every_port_crashing_raises(self):
        def func(target):
            raise RuntimeError("boom")
        with self.assertRaises(RuntimeError):
            main._run_on_web_targets(func, [IP])

    def test_an_error_on_one_port_does_not_mark_the_module_failed_if_another_worked(self):
        out = self.run_with([{"status": "error", "error": "x", "findings": []},
                             {"status": "ok", "findings": ["y"], "risk": "low"}], [IP, f"{IP}:8080"])
        self.assertEqual(out["status"], "ok")


class IpScanOrderTests(unittest.IsolatedAsyncioTestCase):
    """_run_scan on an IP with every module faked: who runs, in what order."""

    NAMES = {
        "whois_lookup": "whois", "dns_enum": "dns", "dnssec_check": "dnssec", "subdomain_enum": "subdomains",
        "ssl_check": "ssl", "tls_audit": "tls", "headers_check": "headers", "cors_check": "cors",
        "cookie_security": "cookies", "email_security": "email", "tech_fingerprint": "tech",
        "waf_detect": "waf", "robots_sitemap": "robots", "admin_discovery": "admin",
        "frontend_cve": "frontend_cve", "js_secrets": "js_secrets", "blacklist_check": "blacklist",
        "exposed_files": "exposed", "breach_check": "breach", "cloud_metadata": "cloud_storage",
        "api_exposure": "api_exposure", "wayback_secrets": "wayback", "port_scan": "ports",
        "reverse_ip": "reverse_ip", "nuclei_integration": "nuclei", "kev_check": "kev",
        "secret_verification": "secret_verification", "smart_fuzz": "smart_fuzz",
    }

    async def scan(self, open_ports, kind="host", modules=None):
        from unittest import mock
        calls = []
        self.targets = {}
        patches = []
        for attr, label in self.NAMES.items():
            def fake(target, *a, _label=label, **k):
                calls.append(_label)
                self.targets.setdefault(_label, []).append(target)
                if _label == "ports":
                    return {"status": "ok", "ip": "8.8.4.4", "open_ports": open_ports, "findings": [], "risk": "low"}
                return {"status": "ok", "findings": [], "risk": "low"}
            patches.append(mock.patch.object(getattr(main, attr), "run", fake))
        for p in patches:
            p.start()
        try:
            main.SCANS["t1"] = {"kind": kind, "started_at": "now", "status": "queued", "modules_allowlist": modules or []}
            result = await main._run_scan("t1", "8.8.4.4", settings={})
        finally:
            for p in patches:
                p.stop()
            state = main.SCANS.pop("t1", {})
        return calls, result, state

    async def test_web_checks_run_after_ports_when_a_web_port_is_open(self):
        calls, _, _ = await self.scan([{"port": 443, "service": "HTTPS"}])
        self.assertEqual(set(calls), main.IP_ALL_MODULES)
        web_first = min(i for i, c in enumerate(calls) if c in main.IP_WEB_MODULES)
        self.assertLess(calls.index("ports"), web_first)

    async def test_without_a_web_port_only_the_address_checks_run_and_the_rest_are_skipped(self):
        calls, result, state = await self.scan([{"port": 22, "service": "SSH"}])
        self.assertEqual(set(calls), main.IP_SCAN_MODULES)
        for name in main.IP_WEB_MODULES:
            self.assertEqual(result["modules"][name]["reason"], "no_web_port", name)
        done = {d["name"]: d["status"] for d in state["modules_done"]}
        self.assertEqual({n for n, st in done.items() if st == "skipped"}, main.IP_WEB_MODULES)

    async def test_web_on_another_port_is_scanned_as_ip_colon_port(self):
        calls, result, _ = await self.scan([{"port": 22}, {"port": 8080, "service": "HTTP-Alt"}])
        self.assertEqual(self.targets["headers"], ["8.8.4.4:8080"])
        self.assertEqual(self.targets["nuclei"], ["8.8.4.4:8080"])
        self.assertEqual(self.targets["ports"], ["8.8.4.4"])   # the address-level ones still get the bare IP
        self.assertEqual(self.targets["blacklist"], ["8.8.4.4"])

    async def test_default_and_other_web_ports_each_get_a_pass(self):
        await self.scan([{"port": 443}, {"port": 8443}])
        self.assertEqual(self.targets["tech"], ["8.8.4.4", "8.8.4.4:8443"])

    async def test_a_module_scan_of_one_web_module_on_an_ip_runs_it(self):
        calls, _, _ = await self.scan([], kind="module", modules=["headers"])
        self.assertEqual(calls, ["headers"])


if __name__ == "__main__":
    unittest.main()
