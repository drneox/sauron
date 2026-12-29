import unittest
from types import SimpleNamespace
from unittest import mock

from modules import waf_detect


def found(headers, body="", status=200, blocking=False):
    return {d["name"]: d["category"] for d in waf_detect._check_waf(headers, body, status, blocking)}


class HostingIsNotProtectionTests(unittest.TestCase):
    def test_google_front_end_is_hosting_until_it_blocks(self):
        self.assertEqual(found({"Via": "1.1 google"}), {"Google Cloud": "Hosting"})
        self.assertEqual(found({"Via": "1.1 google"}, "<h1>403</h1>", 403, blocking=True),
                         {"Google Cloud Armor": "WAF"})

    def test_aws_request_id_is_api_gateway_not_aws_waf(self):
        self.assertEqual(found({"x-amzn-RequestId": "abc"}), {"AWS API Gateway / Lambda": "Hosting"})
        self.assertIn("AWS WAF", found({"Set-Cookie": "aws-waf-token=1"}))

    def test_application_gateway_is_named_as_such_and_is_a_waf_only_when_blocking(self):
        self.assertEqual(found({"Server": "Microsoft-Azure-Application-Gateway/v2"}),
                         {"Azure Application Gateway": "Hosting"})
        blocked = found({"Server": "Microsoft-Azure-Application-Gateway/v2"},
                        "<h1>403 Forbidden</h1><center>Microsoft-Azure-Application-Gateway/v2</center>", 403,
                        blocking=True)
        self.assertEqual(blocked, {"Azure Application Gateway WAF": "WAF"})

    def test_microsoft_edge_header_is_a_cdn(self):
        self.assertEqual(found({"X-MSEdge-Ref": "Ref A: 1"}), {"Azure CDN": "CDN"})
        self.assertEqual(found({"X-Azure-Ref": "0abc"}), {"Azure Front Door": "CDN/WAF"})

    def test_fortigate_persistence_cookie_is_not_fortiweb(self):
        self.assertEqual(found({"Set-Cookie": "cookiesession1=678A3E"}), {})


class BlockPageTextTests(unittest.TestCase):
    def test_an_ordinary_page_that_mentions_a_vendor_names_nothing(self):
        page = "<html>Our CDN partner is Akamai. Reference # 12. Request blocked? Contact us.</html>"
        self.assertEqual(found({}, page, 200), {})

    def test_the_same_text_on_a_block_page_does(self):
        self.assertIn("AWS WAF", found({}, "<h1>403 ERROR</h1>Request blocked.", 403))
        self.assertIn("Akamai", found({}, "Access Denied. Reference #18.2e", 403))

    def test_imperva_injects_its_script_in_every_page(self):
        self.assertIn("Imperva / Incapsula", found({}, "<script src='/_Incapsula_Resource?x'></script>", 200))


class RadwareTests(unittest.TestCase):
    def test_cloud_waap_server_header(self):
        self.assertEqual(found({"Server": "rdwr"}), {"Radware": "WAF"})

    def test_bot_manager_cookies(self):
        self.assertIn("Radware", found({"Set-Cookie": "__uzma=f80; Domain=bank.test, __uzmb=17985"}))

    def test_appwall_header_and_captcha_page(self):
        self.assertIn("Radware", found({"X-SL-CompState": "0x1"}))
        captcha = "<title>Radware Bot Manager Captcha</title><script src='https://validate.perfdrive.com/x'></script>"
        self.assertIn("Radware", found({}, captcha, 200))

    def test_radware_cloud_cname(self):
        self.assertEqual([(d["name"], d["signals"]) for d in waf_detect.front_door_detections(
            ["fb1b895c95f8430f973a16fbd4577660.v1.radwarecloud.net."], [])],
            [("Radware", ["cname:radwarecloud.net"])])


class BehaviourTests(unittest.TestCase):
    def resp(self, status, headers=None, text=""):
        return SimpleNamespace(status_code=status, headers=headers or {}, text=text)

    def test_cloud_armor_when_the_google_front_end_refuses_attacks(self):
        gfe = {"Via": "1.1 google"}
        answers = {"/?q=hello": self.resp(200, gfe)}

        def fake_fetch(url, **kw):
            path = url.replace("https://gcp.test", "")
            if kw.get("headers", {}).get("User-Agent") == waf_detect.SCANNER_UA:
                return self.resp(200, gfe)
            return answers.get(path) or self.resp(403, gfe, "<html><title>403</title></html>")

        with mock.patch.object(waf_detect, "fetch", fake_fetch):
            out = waf_detect._behavior_probe(None, "https://gcp.test", 200)
        self.assertEqual([(d["name"], d["category"]) for d in out], [("Google Cloud Armor", "WAF")])
        self.assertIn("behavior:blocks attacks", out[0]["signals"])

    def test_a_google_hosted_site_that_blocks_nothing_has_no_waf(self):
        gfe = {"Via": "1.1 google"}
        with mock.patch.object(waf_detect, "fetch", lambda url, **kw: self.resp(200, gfe)):
            self.assertEqual(waf_detect._behavior_probe(None, "https://gcp.test", 200), [])


if __name__ == "__main__":
    unittest.main()
