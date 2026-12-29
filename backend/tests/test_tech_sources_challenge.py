import unittest
from types import SimpleNamespace
from unittest import mock

from tortoise import Tortoise

import main
from db import Asset, AssetHistory, Company, Domain
from modules import tech_fingerprint
from modules.common import is_challenge_page

RADWARE_CAPTCHA = ("<html><head><title>Radware Bot Manager Captcha</title></head><body>"
                   "<script src='https://validate.perfdrive.com/captcha.js'></script>"
                   "<form action='/index.php'>We apologize for the inconvenience...</form></body></html>")
CLOUDFLARE_CHALLENGE = "<!DOCTYPE html><html><head><title>Just a moment...</title></head><body></body></html>"


def cookie(name):
    return SimpleNamespace(name=name, secure=True, has_nonstandard_attr=lambda a: True,
                           get_nonstandard_attr=lambda a: "Lax")


def response(text, headers=None, cookies=()):
    return SimpleNamespace(text=text, headers=headers or {}, status_code=200,
                           cookies=SimpleNamespace(jar=[cookie(c) for c in cookies]))


class ChallengePageTests(unittest.TestCase):
    def test_challenge_pages_are_recognised(self):
        self.assertEqual(is_challenge_page(RADWARE_CAPTCHA), "radware bot manager captcha")
        self.assertEqual(is_challenge_page(CLOUDFLARE_CHALLENGE.encode()), "<title>just a moment")
        self.assertEqual(is_challenge_page("<p>Cloudflare Ray ID: 8a1b2c3d</p>"), "cloudflare ray id")

    def test_a_real_page_that_names_the_vendor_is_not_one(self):
        big = ("<html><meta http-equiv='Content-Security-Policy' content='script-src validate.perfdrive.com'>"
               + "<p>Banco</p>" * 8000 + "</html>")
        self.assertIsNone(is_challenge_page(big))
        self.assertIsNone(is_challenge_page("<html><title>Banco</title>ASP.NET</html>"))
        self.assertIsNone(is_challenge_page(None))


class FingerprintTests(unittest.TestCase):
    def detect(self, resp, httpx=None):
        with mock.patch.object(tech_fingerprint, "fetch", return_value=resp), \
                mock.patch.object(tech_fingerprint, "_httpx_enrich", return_value=(httpx or {}, "ok")) as hx, \
                mock.patch.object(tech_fingerprint.browser_detect, "detect", return_value=({}, "skipped")), \
                mock.patch.object(tech_fingerprint, "_wp_version_probe", return_value=None), \
                mock.patch.object(tech_fingerprint.version_probe, "run", return_value=({}, "skipped")):
            return tech_fingerprint._detect("bank.test"), hx

    def test_a_challenge_page_is_not_fingerprinted(self):
        result, hx = self.detect(response(RADWARE_CAPTCHA, {"Server": "nginx"}, ["PHPSESSID"]))
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["blocked_by"], "radware bot manager captcha")
        self.assertEqual(result["technologies"], [])
        self.assertEqual(result["cookies"], [])
        hx.assert_not_called()
        self.assertIn("challenge", result["findings"][0])

    def test_every_technology_says_who_saw_it(self):
        result, _ = self.detect(
            response("<html><script src='/js/jquery.min.js'></script></html>",
                     {"Server": "Microsoft-IIS/10.0", "X-AspNet-Version": "4.0.30319"}, ["ASP.NET_SessionId"]),
            httpx={"PHP": None, "IIS": "10.0"})
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["sources"]["IIS"], ["header:server", "httpx"])
        self.assertEqual(result["sources"]["ASP.NET"], ["header:x-aspnet-version", "cookie"])
        self.assertEqual(result["sources"]["jQuery"], ["html"])
        self.assertEqual(result["sources"]["PHP"], ["httpx"])     # only Wappalyzer said PHP
        self.assertEqual(set(result["sources"]), set(result["technologies"]))


class InventoryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.dom = await Domain.create(domain="bank.test", company=await Company.create(name="Bank"))

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    def result(self, sources):
        return {"domain": "bank.test", "kind": "full", "modules": {"tech": {
            "technologies": ["PHP"], "versions": {}, "sources": sources}}}

    async def test_the_asset_keeps_who_detected_it(self):
        wanted = main._extract_asset_candidates(self.dom, self.result({"PHP": ["httpx"]}))
        self.assertEqual(wanted[("technology", "PHP", "bank.test")]["detected_by"], ["httpx"])

    async def test_who_detected_it_is_not_a_change_in_the_history(self):
        await Asset.create(domain=self.dom, type="technology", value="PHP", host="bank.test",
                           metadata={"category": "language"},
                           first_seen_scan_id="s0", last_seen_scan_id="s0")
        await main._upsert_assets(self.dom, self.result({"PHP": ["cookie"]}), "s1")
        asset = await Asset.get(value="PHP")
        self.assertEqual(asset.metadata["detected_by"], ["cookie"])
        self.assertEqual(await AssetHistory.all().count(), 0)


if __name__ == "__main__":
    unittest.main()
