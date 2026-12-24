import unittest
from unittest.mock import patch

import httpx

from modules import waf_detect


def names(headers, body="", status=200):
    return [d["name"] for d in waf_detect._check_waf(headers, body, status)]


class CookieSignatureTests(unittest.TestCase):
    def test_imperva_is_found_from_its_cookies_alone(self):
        # The case that contradicted the technology fingerprint: the site only
        # shows Imperva through its cookies — no X-Iinfo, no block page.
        headers = {"Set-Cookie": "visid_incap_2891=abc; path=/, incap_ses_1234_2891=xyz; path=/", "Server": "nginx"}
        found = waf_detect._check_waf(headers, "<html>ok</html>", 200)
        imperva = next(d for d in found if d["name"] == "Imperva / Incapsula")
        self.assertEqual(imperva["category"], "WAF")
        self.assertIn("cookie:visid_incap_", imperva["signals"])

    def test_a_single_imperva_cookie_is_enough(self):
        for cookie in ("incap_ses_9_1=x", "nlbi_55=x", "reese84=x", "___utmvc=x"):
            self.assertIn("Imperva / Incapsula", names({"set-cookie": cookie}), cookie)

    def test_the_modern_x_cdn_header_value_counts(self):
        self.assertIn("Imperva / Incapsula", names({"X-CDN": "Imperva"}))

    def test_cloudflare_cookies_are_read_from_set_cookie_not_the_body(self):
        self.assertIn("Cloudflare", names({"Set-Cookie": "__cf_bm=1; HttpOnly"}))
        self.assertIn("Akamai", names({"Set-Cookie": "ak_bmsc=1"}))

    def test_ordinary_cookies_do_not_trigger_anything(self):
        self.assertEqual(names({"Set-Cookie": "PHPSESSID=1; path=/, theme=dark", "Server": "Apache"}),
                         ["Apache"])                                   # only the web-server note, no WAF

    def test_a_cookie_name_inside_the_body_alone_is_still_just_a_body_signal(self):
        found = waf_detect._check_waf({}, "visid_incap_ appears in docs", 200)
        self.assertEqual(found, [])


class RunTests(unittest.TestCase):
    def run_against(self, headers):
        resp = httpx.Response(200, headers=headers, text="<html>ok</html>")
        with patch.object(waf_detect, "fetch", return_value=resp):
            return waf_detect.run("app.example.com")

    def test_a_host_behind_imperva_is_no_longer_reported_as_unprotected(self):
        out = self.run_against([("set-cookie", "visid_incap_1=a; path=/"),
                                ("set-cookie", "incap_ses_2_1=b; path=/")])
        self.assertTrue(out["waf_found"])
        self.assertIn("Imperva / Incapsula", out["waf_names"])
        self.assertEqual(out["risk"], "low")
        self.assertFalse([f for f in out["findings"] if "No WAF" in f])

    def test_a_host_with_nothing_still_gets_the_no_waf_finding_at_medium_risk(self):
        out = self.run_against([("server", "nginx")])
        self.assertFalse(out["waf_found"])
        self.assertTrue([f for f in out["findings"] if "No WAF" in f])
        self.assertEqual(out["risk"], "medium")

    def test_a_host_that_never_answers_gets_no_verdict(self):
        with patch.object(waf_detect, "fetch", side_effect=httpx.ConnectError("down")):
            out = waf_detect.run("ns1.example.com")
        self.assertFalse(out["answered"])
        self.assertEqual(out["findings"], [])


def unprotected():
    return {"status": "ok", "detected": [], "waf_found": False, "cdn_found": False, "waf_names": [],
            "cdn_names": [], "server_names": [], "risk": "medium",
            "findings": [waf_detect.NO_WAF_FINDING + " — passive checks only; a transparent WAF would not show"]}


class TechReconciliationTests(unittest.TestCase):
    def test_a_waf_named_by_the_fingerprint_counts_as_a_waf(self):
        results = {"waf": unprotected(), "tech": {"technologies": ["Imperva", "nginx"]}}
        waf_detect.reconcile_with_tech(results)
        waf = results["waf"]
        self.assertTrue(waf["waf_found"])
        self.assertEqual(waf["waf_names"], ["Imperva / Incapsula"])
        self.assertEqual(waf["risk"], "low")
        self.assertEqual(waf["findings"], ["WAF detected: Imperva / Incapsula (technology fingerprint)"])
        self.assertEqual(waf["detected"][0]["signals"], ["technology:Imperva"])      # where it came from

    def test_a_cdn_alone_does_not_stand_in_for_a_waf_but_lowers_the_finding(self):
        results = {"waf": unprotected(), "tech": {"technologies": ["Amazon CloudFront"]}}
        waf_detect.reconcile_with_tech(results)
        waf = results["waf"]
        self.assertEqual((waf["waf_found"], waf["cdn_found"], waf["cdn_names"]), (False, True, ["AWS CloudFront"]))
        self.assertEqual(len(waf["findings"]), 1)
        self.assertTrue(waf["findings"][0].startswith("No WAF fingerprint detected behind AWS CloudFront"))
        self.assertEqual(waf["risk"], "low")

    def test_a_vendor_the_probe_already_found_is_not_counted_twice(self):
        waf = unprotected() | {"detected": [{"name": "Cloudflare", "category": "CDN/WAF", "confidence": 80, "signals": []}],
                               "waf_found": True, "waf_names": ["Cloudflare"], "risk": "low", "findings": ["WAF detected: Cloudflare (confidence 80%)"]}
        results = {"waf": waf, "tech": {"technologies": ["Cloudflare"]}}
        waf_detect.reconcile_with_tech(results)
        self.assertEqual(len(results["waf"]["detected"]), 1)
        self.assertEqual(results["waf"]["findings"], ["WAF detected: Cloudflare (confidence 80%)"])

    def test_nothing_changes_without_a_known_vendor_or_without_the_other_module(self):
        for results in ({"waf": unprotected(), "tech": {"technologies": ["nginx", "PHP"]}},
                        {"waf": unprotected()},
                        {"waf": unprotected(), "tech": {"status": "error"}},
                        {"waf": {"status": "error"}, "tech": {"technologies": ["Imperva"]}},
                        {"tech": {"technologies": ["Imperva"]}}):
            before = repr(results)
            waf_detect.reconcile_with_tech(results)
            self.assertEqual(repr(results), before)

    def test_malformed_results_never_raise(self):
        waf_detect.reconcile_with_tech({"waf": unprotected(), "tech": {"technologies": [None, 3, {"a": 1}]}})
        waf_detect.reconcile_with_tech({"waf": {"status": "ok", "detected": None}, "tech": {"technologies": ["Imperva"]}})
        waf_detect.reconcile_with_tech({})


class TechVendorNameTests(unittest.TestCase):
    def test_names_match_whatever_the_case_symbols_or_extra_words(self):
        cases = {
            "Imperva": "Imperva / Incapsula", "IMPERVA Incapsula WAF": "Imperva / Incapsula",
            "Incapsula": "Imperva / Incapsula", "Cloudflare Bot Management": "Cloudflare",
            "Akamai Bot Manager": "Akamai", "F5 BIG-IP": "F5 BIG-IP ASM", "Amazon CloudFront": "AWS CloudFront",
            "AWS WAF": "AWS WAF", "Fortinet FortiWeb": "Fortinet FortiWeb", "Citrix NetScaler": "Citrix NetScaler",
            "DataDome": "DataDome", "Bunny.net": "BunnyCDN", "KeyCDN": "KeyCDN", "Azure Front Door": "Azure Front Door",
            "Google Cloud CDN": "Google Cloud CDN", "PerimeterX": "PerimeterX / HUMAN", "StackPath": "StackPath",
        }
        for tech, vendor in cases.items():
            self.assertEqual((waf_detect.tech_vendor(tech) or ("nothing",))[0], vendor, tech)

    def test_ordinary_technologies_are_not_vendors(self):
        for tech in ("nginx", "PHP", "WordPress", "React", "Apache HTTP Server", "jQuery", "Humanity", "Varnish", "", None):
            self.assertIsNone(waf_detect.tech_vendor(tech), tech)

    def test_categories_decide_waf_or_cdn(self):
        self.assertEqual(waf_detect.tech_vendor("Imperva")[1], "WAF")
        self.assertEqual(waf_detect.tech_vendor("Fastly")[1], "CDN")
        self.assertEqual(waf_detect.tech_vendor("Cloudflare")[1], "CDN/WAF")

    def test_a_fuzzy_name_clears_the_unprotected_finding(self):
        results = {"waf": unprotected(), "tech": {"technologies": ["Imperva Incapsula WAF"]}}
        waf_detect.reconcile_with_tech(results)
        self.assertEqual(results["waf"]["waf_names"], ["Imperva / Incapsula"])
        self.assertTrue(results["waf"]["waf_found"])

    def test_the_vendor_names_agree_with_the_probes_so_one_vendor_is_one_detection(self):
        probe_names = {sig["name"] for sig in waf_detect.WAF_SIGNATURES}
        for _pat, name, _cat in waf_detect.TECH_VENDORS:
            if name in ("Imperva / Incapsula", "Cloudflare", "Akamai", "Sucuri", "F5 BIG-IP ASM", "AWS WAF",
                        "AWS CloudFront", "Fastly", "ModSecurity"):
                self.assertIn(name, probe_names)


class VerdictSourceTests(unittest.TestCase):
    def verdict(self, detected):
        import main
        return main._waf_verdict({"status": "ok", "waf_found": True, "waf_names": ["X"], "detected": detected}, None)

    def d(self, source=None, category="WAF"):
        entry = {"name": "X", "category": category, "confidence": 60, "signals": []}
        return entry | ({"source": source} if source else {})

    def test_the_source_is_named(self):
        self.assertEqual(self.verdict([self.d("technology_fingerprint")])["source"], "technology_fingerprint")
        self.assertEqual(self.verdict([self.d("waf_probe")])["source"], "waf_probe")
        self.assertEqual(self.verdict([self.d("waf_probe"), self.d("technology_fingerprint")])["source"], "both")

    def test_results_saved_before_the_fingerprint_was_folded_in_were_the_probes(self):
        self.assertEqual(self.verdict([self.d()])["source"], "waf_probe")

    def test_web_server_notes_do_not_count_as_a_source(self):
        self.assertIsNone(self.verdict([self.d(category="Web Server")])["source"])

    def test_the_probe_tags_what_it_finds_and_the_hosts_export_has_the_column(self):
        import main
        found = waf_detect._check_waf({"Set-Cookie": "visid_incap_1=a"}, "", 200)
        self.assertEqual(found[0]["source"], "waf_probe")
        self.assertIn("waf_source", main.HOSTS_CSV_COLUMNS)


if __name__ == "__main__":
    unittest.main()
