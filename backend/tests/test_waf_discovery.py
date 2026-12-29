import ipaddress
import unittest
from unittest import mock

import httpx

from tortoise import Tortoise

import main
from db import Company, Domain
from modules import waf_detect


def unprotected(findings=None):
    return {"status": "ok", "answered": True, "detected": [], "waf_found": False, "cdn_found": False,
            "waf_names": [], "cdn_names": [], "server_names": [], "risk": "medium",
            "findings": findings if findings is not None else [waf_detect.NO_WAF_FINDING + " — passive checks only"]}


class CnameTests(unittest.TestCase):
    def test_a_cname_to_a_cdn_gives_the_front_door_away(self):
        out = {d["name"]: d for d in waf_detect.front_door_detections(
            ["x.z02.azurefd.net.", "host.cdn.cloudflare.net", "y.incapdns.net"], [])}
        self.assertEqual(set(out), {"Azure Front Door", "Cloudflare", "Imperva / Incapsula"})
        self.assertTrue(all(d["source"] == "dns" for d in out.values()))

    def test_only_whole_labels_match(self):
        self.assertEqual(waf_detect.front_door_detections(["notcloudfront.net", "cloudfront.net.evil.example"], []), [])

    def test_a_plain_target_says_nothing(self):
        self.assertEqual(waf_detect.front_door_detections(["acme.mail.protection.outlook.com"], []), [])


class EdgePlatformTests(unittest.TestCase):
    def test_vercel_seen_by_the_probe_is_a_cdn_with_a_low_no_waf_finding(self):
        resp = httpx.Response(200, text="ok", headers={"x-vercel-id": "gru1::abc", "server": "Vercel"})
        with mock.patch.object(waf_detect, "fetch", return_value=resp):
            out = waf_detect.run("site.example.com")
        self.assertFalse(out["waf_found"])
        self.assertTrue(out["cdn_found"])
        self.assertEqual(out["cdn_names"], ["Vercel"])
        self.assertEqual(len(out["findings"]), 1)
        self.assertTrue(out["findings"][0].startswith("No WAF fingerprint detected behind Vercel"))
        self.assertEqual(out["risk"], "low")

    def test_a_cname_to_vercel_or_netlify_is_a_front_door(self):
        names = {d["name"] for d in waf_detect.front_door_detections(["cname.vercel-dns.com.", "x.netlify.app"], [])}
        self.assertEqual(names, {"Vercel", "Netlify"})

    def test_the_fingerprint_names_them_too(self):
        self.assertEqual(waf_detect.tech_vendor("Vercel")[0], "Vercel")
        self.assertEqual(waf_detect.tech_vendor("Netlify")[1], "CDN/Hosting")


class SeparateVerdictsTests(unittest.TestCase):
    def verdict(self, **kw):
        base = {"answered": True, "waf_found": False, "cdn_found": False, "cdn_names": [], "findings": []}
        base.update(kw)
        waf_detect.refresh_no_waf_finding(base)
        return base

    def test_nothing_in_front_is_medium(self):
        v = self.verdict()
        self.assertEqual(v["risk"], "medium")
        self.assertTrue(v["findings"][0].startswith(waf_detect.NO_WAF_FINDING))

    def test_a_cdn_without_a_waf_is_low_and_says_where(self):
        v = self.verdict(cdn_found=True, cdn_names=["AWS CloudFront", "Fastly"])
        self.assertEqual(v["risk"], "low")
        self.assertIn("behind AWS CloudFront, Fastly", v["findings"][0])

    def test_a_waf_means_no_finding_whatever_the_cdn(self):
        for cdn in (False, True):
            v = self.verdict(waf_found=True, cdn_found=cdn)
            self.assertEqual((v["risk"], v["findings"]), ("low", []))

    def test_a_host_that_never_answered_has_no_verdict(self):
        v = self.verdict(answered=False)
        self.assertEqual((v["risk"], v["findings"]), ("low", []))

    def test_both_wordings_map_to_the_hardening_gap_and_to_pci(self):
        import scoring
        from modules import compliance
        for text in (waf_detect.NO_WAF_FINDING + " — x", "No WAF fingerprint detected behind Vercel — x"):
            self.assertEqual(scoring.finding_category("waf", text), "misconfiguration")
            self.assertIn("PCI-DSS", compliance.frameworks_for("waf", text))

    def test_other_findings_survive_a_refresh(self):
        v = self.verdict(findings=["WAF detected: Cloudflare (confidence 80%)", "No WAF old text"], waf_found=True)
        self.assertEqual(v["findings"], ["WAF detected: Cloudflare (confidence 80%)"])


class IpRangeTests(unittest.TestCase):
    def test_an_ip_inside_a_published_range_names_the_vendor(self):
        nets = [("Cloudflare", "CDN/WAF", ipaddress.ip_network("104.16.0.0/13")),
                ("Cloudflare", "CDN/WAF", ipaddress.ip_network("2606:4700::/32"))]
        with mock.patch.dict(waf_detect._edge_ranges, {"nets": nets}):
            self.assertEqual([d["name"] for d in waf_detect.front_door_detections([], ["104.18.2.9"])], ["Cloudflare"])
            self.assertEqual([d["name"] for d in waf_detect.front_door_detections([], ["2606:4700::1"])], ["Cloudflare"])
            self.assertEqual(waf_detect.front_door_detections([], ["8.8.8.8", "not-an-ip"]), [])

    def test_range_formats_of_the_three_vendors(self):
        self.assertEqual(waf_detect._parse_ranges("1.2.3.0/24\n\n5.6.0.0/16\n", "lines"), ["1.2.3.0/24", "5.6.0.0/16"])
        cf = '{"CLOUDFRONT_GLOBAL_IP_LIST": ["1.0.0.0/24"], "CLOUDFRONT_REGIONAL_EDGE_IP_LIST": ["2.0.0.0/24"]}'
        self.assertEqual(waf_detect._parse_ranges(cf, "cloudfront"), ["1.0.0.0/24", "2.0.0.0/24"])
        self.assertEqual(waf_detect._parse_ranges('{"addresses": ["3.0.0.0/24"], "ipv6_addresses": ["2a04::/32"]}', "fastly"),
                         ["3.0.0.0/24", "2a04::/32"])
        self.assertEqual(waf_detect._parse_ranges("not json", "fastly"), [])


class ReconcileDnsTests(unittest.TestCase):
    def test_a_front_named_by_the_dns_clears_the_no_waf_finding_and_says_where_it_came_from(self):
        results = {"waf": unprotected(), "dns": {"records": {"A": ["1.2.3.4"], "CNAME": ["x.z02.azurefd.net."]}}}
        waf_detect.reconcile_with_tech(results)
        waf = results["waf"]
        self.assertTrue(waf["waf_found"])
        self.assertEqual(waf["waf_names"], ["Azure Front Door"])
        self.assertEqual(waf["risk"], "low")
        self.assertEqual(waf["findings"], ["WAF detected: Azure Front Door (DNS front door)"])
        self.assertEqual(waf["detected"][0]["source"], "dns")

    def test_a_cdn_alone_leaves_a_low_finding_and_claims_no_waf(self):
        results = {"waf": unprotected(), "dns": {"records": {"CNAME": ["d111.cloudfront.net"]}}}
        waf_detect.reconcile_with_tech(results)
        self.assertFalse(results["waf"]["waf_found"])
        self.assertTrue(results["waf"]["cdn_found"])
        self.assertEqual(len(results["waf"]["findings"]), 1)
        self.assertEqual(results["waf"]["risk"], "low")

    def test_the_alive_probe_ips_count_too(self):
        nets = [("Fastly", "CDN", ipaddress.ip_network("151.101.0.0/16"))]
        results = {"waf": unprotected(), "alive": {"ips": ["151.101.1.1"]}}
        with mock.patch.dict(waf_detect._edge_ranges, {"nets": nets}):
            waf_detect.reconcile_with_tech(results)
        self.assertEqual(results["waf"]["cdn_names"], ["Fastly"])

    def test_without_any_dns_the_verdict_stays(self):
        results = {"waf": unprotected()}
        waf_detect.reconcile_with_tech(results)
        self.assertFalse(results["waf"]["waf_found"])
        self.assertEqual(len(results["waf"]["findings"]), 1)


class NewSignatureTests(unittest.TestCase):
    def check(self, headers, body=""):
        return {d["name"] for d in waf_detect._check_waf(headers, body, 200)}

    def test_azure_google_and_akamai_headers(self):
        self.assertIn("Azure Front Door", self.check({"X-Azure-Ref": "0abc"}))
        # Google's front end only says the site is on GCP: Cloud Armor needs the block (see WafPrecisionTests)
        self.assertEqual(self.check({"Via": "1.1 google"}), {"Google Cloud"})
        self.assertIn("Akamai", self.check({"Akamai-GRN": "0.1.2"}))

    def test_cookies_of_citrix_barracuda_fortiweb_and_datadome(self):
        for cookie, vendor in (("citrix_ns_id=1", "Citrix NetScaler"), ("barra_counter_session=1", "Barracuda WAF"),
                               ("FORTIWAFSID=1", "Fortinet FortiWeb"), ("datadome=1", "DataDome")):
            self.assertIn(vendor, self.check({"Set-Cookie": cookie}), vendor)


class SharedFrontTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.dom = await Domain.create(domain="acme.com", company=await Company.create(name="Acme"))
        self.other = await Domain.create(domain="other.com", company=await Company.create(name="Other"))

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    def protected(self):
        return {"waf": {"status": "ok", "detected": [{"name": "Imperva / Incapsula", "category": "WAF", "confidence": 80,
                                                       "signals": ["cookie:incap_ses_"], "source": "waf_probe"}],
                        "waf_found": True, "cdn_found": False, "waf_names": ["Imperva / Incapsula"], "cdn_names": [],
                        "findings": ["WAF detected: Imperva / Incapsula (confidence 80%)"], "risk": "low"},
                "dns": {"records": {"A": ["9.9.9.9"], "CNAME": ["acme.x.incapdns.net."]}}}

    def bare(self, ip="9.9.9.9"):
        return {"waf": unprotected(), "dns": {"records": {"A": [ip]}}}

    async def test_a_sibling_on_the_same_front_inherits_the_protection_as_an_inference(self):
        await main._waf_shared_front(self.dom.id, "www.acme.com", self.protected())
        results = self.bare()
        await main._waf_shared_front(self.dom.id, "api.acme.com", results)
        waf = results["waf"]
        self.assertTrue(waf["waf_found"])
        self.assertEqual(waf["detected"][0]["source"], "shared_front")
        self.assertEqual(waf["detected"][0]["confidence"], 50)
        self.assertIn("www.acme.com", waf["detected"][0]["signals"][0])
        self.assertFalse([f for f in waf["findings"] if f.startswith(waf_detect.NO_WAF_FINDING)])

    async def test_a_host_behind_a_cdn_still_inherits_the_waf_of_its_sibling(self):
        await main._waf_shared_front(self.dom.id, "www.acme.com", self.protected())
        results = self.bare()
        results["waf"]["cdn_found"], results["waf"]["cdn_names"] = True, ["AWS CloudFront"]
        waf_detect.refresh_no_waf_finding(results["waf"])
        self.assertEqual(results["waf"]["risk"], "low")
        await main._waf_shared_front(self.dom.id, "api.acme.com", results)
        self.assertTrue(results["waf"]["waf_found"])
        self.assertEqual(results["waf"]["findings"], ["WAF detected: Imperva / Incapsula (shared front door)"])

    async def test_a_front_remembered_in_the_old_format_still_works(self):
        from db import AppSetting
        await AppSetting.create(key=main.WAF_FRONTS_KEY, value={str(self.dom.id): {
            "ip:9.9.9.9": {"name": "Cloudflare", "category": "CDN/WAF", "host": "www.acme.com", "at": "2026-01-01T00:00:00+00:00"}}})
        results = self.bare()
        await main._waf_shared_front(self.dom.id, "api.acme.com", results)
        self.assertEqual(results["waf"]["waf_names"], ["Cloudflare"])

    async def test_a_different_front_inherits_nothing(self):
        await main._waf_shared_front(self.dom.id, "www.acme.com", self.protected())
        results = self.bare(ip="1.1.1.1")
        await main._waf_shared_front(self.dom.id, "api.acme.com", results)
        self.assertFalse(results["waf"]["waf_found"])

    async def test_another_company_never_inherits(self):
        await main._waf_shared_front(self.dom.id, "www.acme.com", self.protected())
        results = self.bare()
        await main._waf_shared_front(self.other.id, "www.other.com", results)
        self.assertFalse(results["waf"]["waf_found"])

    async def test_an_inferred_protection_is_never_passed_on(self):
        await main._waf_shared_front(self.dom.id, "www.acme.com", self.protected())
        first = self.bare()
        await main._waf_shared_front(self.dom.id, "api.acme.com", first)
        second = self.bare(ip="9.9.9.9")
        second["dns"]["records"]["A"] = ["7.7.7.7"]
        await main._waf_shared_front(self.dom.id, "x.acme.com", second)       # remembers nothing of "api"
        third = self.bare(ip="7.7.7.7")
        await main._waf_shared_front(self.dom.id, "y.acme.com", third)
        self.assertFalse(third["waf"]["waf_found"])

    async def test_no_dns_no_inference_and_no_crash(self):
        results = {"waf": unprotected()}
        await main._waf_shared_front(self.dom.id, "api.acme.com", results)
        self.assertFalse(results["waf"]["waf_found"])


if __name__ == "__main__":
    unittest.main()


class BehaviorTests(unittest.TestCase):
    ATTACKS = ("sqli", "xss", "traversal", "scanner_ua")

    def verdict(self, base=200, control=200, **attacks):
        statuses = {k: attacks.get(k, 200) for k in self.ATTACKS}
        return waf_detect.behavior_verdict(base, control, statuses)

    def test_two_kinds_of_attack_refused_while_the_control_passes_is_a_waf(self):
        v = self.verdict(sqli=403, xss=403)
        self.assertEqual((v["name"], v["category"], v["source"]), ("Unidentified WAF", "WAF", "behavior"))
        self.assertEqual(v["signals"], ["behavior:sqli+xss"])

    def test_one_refusal_alone_is_not_enough(self):
        self.assertIsNone(self.verdict(sqli=403))

    def test_a_host_that_blocks_the_control_too_says_nothing(self):
        self.assertIsNone(self.verdict(control=403, sqli=403, xss=403, traversal=403))
        self.assertIsNone(self.verdict(control=429, sqli=429, xss=429))

    def test_a_host_that_blocks_a_plain_request_says_nothing(self):
        self.assertIsNone(self.verdict(base=403, sqli=403, xss=403))

    def test_a_host_that_did_not_answer_says_nothing(self):
        self.assertIsNone(waf_detect.behavior_verdict(None, 200, {"sqli": 403, "xss": 403}))
        self.assertIsNone(waf_detect.behavior_verdict(200, None, {"sqli": 403, "xss": 403}))
        self.assertIsNone(self.verdict(sqli=None, xss=None))

    def test_ordinary_error_statuses_are_not_a_block(self):
        self.assertIsNone(self.verdict(sqli=404, xss=400, traversal=500))


class BehaviorProbeTests(unittest.TestCase):
    def fake(self, blocked_markers, body="blocked", headers=None):
        def fetch(url, **kw):
            ua = (kw.get("headers") or {}).get("User-Agent", "")
            hit = any(m in url for m in blocked_markers) or ("sqlmap" in ua and "scanner_ua" in blocked_markers)
            return httpx.Response(403 if hit else 200, text=body if hit else "ok", headers=headers or {})
        return fetch

    def test_an_unmarked_waf_is_found_by_how_it_answers(self):
        with mock.patch.object(waf_detect, "fetch", self.fake(["id=1", "%3Cscript"])):
            out = waf_detect._behavior_probe(None, "https://x.example", 200)
        self.assertEqual([d["name"] for d in out], ["Unidentified WAF"])

    def test_a_block_page_that_names_the_vendor_wins_over_the_generic_verdict(self):
        fake = self.fake(["id=1", "%3Cscript"], headers={"x-sucuri-id": "123"})
        with mock.patch.object(waf_detect, "fetch", fake):
            out = waf_detect._behavior_probe(None, "https://x.example", 200)
        self.assertEqual([d["name"] for d in out], ["Sucuri"])

    def test_a_site_that_answers_everything_alike_finds_nothing(self):
        with mock.patch.object(waf_detect, "fetch", self.fake([])):
            self.assertEqual(waf_detect._behavior_probe(None, "https://x.example", 200), [])

    def test_a_failing_host_never_raises(self):
        with mock.patch.object(waf_detect, "fetch", side_effect=httpx.ConnectError("down")):
            self.assertEqual(waf_detect._behavior_probe(None, "https://x.example", 200), [])

    def test_run_skips_the_probes_when_a_vendor_already_showed(self):
        calls = []

        def fetch(url, **kw):
            calls.append(url)
            return httpx.Response(200, text="ok", headers={"cf-ray": "abc", "server": "cloudflare"})
        with mock.patch.object(waf_detect, "fetch", fetch):
            out = waf_detect.run("app.example.com")
        self.assertTrue(out["waf_found"])
        self.assertFalse([u for u in calls if "q=hello" in u or "%3Cscript" in u])
