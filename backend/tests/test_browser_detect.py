import unittest
from unittest import mock

import httpx

from modules import browser_detect, tech_fingerprint, tools_runner


def enabled(on=True):
    tools_runner.set_tool_flags({"browser_detect_enabled": on})


class ParseTests(unittest.TestCase):
    def test_names_and_versions(self):
        out = browser_detect.parse([
            {"name": "Next.js", "version": " 14.2.3 "}, {"name": "React", "version": None},
            {"name": "Vue.js", "version": ""}, {"name": " "}, {"version": "1"}, "junk", None])
        self.assertEqual(out, {"Next.js": "14.2.3", "React": None, "Vue.js": None})

    def test_nothing(self):
        self.assertEqual(browser_detect.parse(None), {})


class DetectTests(unittest.TestCase):
    def setUp(self):
        browser_detect._down_until = 0.0
        enabled()

    def tearDown(self):
        enabled(False)
        browser_detect._down_until = 0.0

    def answer(self, body, status=200):
        return mock.Mock(status_code=status, json=lambda: body, raise_for_status=lambda: None)

    def test_off_by_default_and_never_calls_the_detector(self):
        enabled(False)
        with mock.patch.object(httpx, "post") as post:
            self.assertEqual(browser_detect.detect("https://a.com"), ({}, "skipped"))
        post.assert_not_called()

    def test_a_good_answer(self):
        body = {"status": "ok", "technologies": [{"name": "Next.js", "version": "14.2.3"}]}
        with mock.patch.object(httpx, "post", return_value=self.answer(body)) as post:
            self.assertEqual(browser_detect.detect("https://a.com"), ({"Next.js": "14.2.3"}, "ok"))
        self.assertEqual(post.call_args.kwargs["json"], {"url": "https://a.com"})

    def test_an_unreachable_detector_is_left_alone_for_a_while(self):
        with mock.patch.object(httpx, "post", side_effect=httpx.ConnectError("no")) as post:
            self.assertEqual(browser_detect.detect("https://a.com"), ({}, "unavailable"))
            self.assertEqual(browser_detect.detect("https://b.com"), ({}, "unavailable"))
        self.assertEqual(post.call_count, 1)

    def test_a_timeout_does_not_open_the_circuit(self):
        with mock.patch.object(httpx, "post", side_effect=httpx.ReadTimeout("slow")):
            self.assertEqual(browser_detect.detect("https://a.com"), ({}, "timeout"))
        self.assertFalse(browser_detect._is_down())

    def test_the_detector_reporting_a_failure(self):
        for body, want in (({"status": "timeout"}, "timeout"), ({"status": "error"}, "error"),
                           ({"status": "weird"}, "error"), (["not", "a", "dict"], "error")):
            with mock.patch.object(httpx, "post", return_value=self.answer(body)):
                self.assertEqual(browser_detect.detect("https://a.com"), ({}, want), body)

    def test_garbage_never_raises(self):
        with mock.patch.object(httpx, "post", side_effect=ValueError("boom")):
            self.assertEqual(browser_detect.detect("https://a.com"), ({}, "error"))


class TechModuleTests(unittest.TestCase):
    def tearDown(self):
        enabled(False)
        browser_detect._down_until = 0.0

    def run_detect(self, browser, status="ok", html="<html></html>", headers=None):
        resp = mock.Mock(headers=headers or {}, text=html, cookies=mock.Mock(jar=[]))
        with mock.patch.object(tech_fingerprint, "fetch", return_value=resp), \
                mock.patch.object(tech_fingerprint, "_httpx_enrich", return_value=({}, "skipped")), \
                mock.patch.object(browser_detect, "detect", return_value=(browser, status)):
            return tech_fingerprint._detect("a.com")

    def test_the_browser_fills_in_a_version_the_static_scan_could_not_read(self):
        out = self.run_detect({"Next.js": "14.2.3", "React": None}, html='<script src="/_next/static/x.js">')
        self.assertEqual(out["versions"]["Next.js"], "14.2.3")
        self.assertIn("React", out["technologies"])
        self.assertEqual(out["browser"], "ok")

    def test_a_version_the_scan_measured_is_never_overridden(self):
        out = self.run_detect({"Nginx": "9.9.9"}, headers={"Server": "nginx/1.18.0"})
        self.assertEqual(out["versions"]["Nginx"], "1.18.0")

    def test_when_it_is_off_the_result_is_untouched(self):
        out = self.run_detect({}, status="skipped")
        self.assertNotIn("browser", out)

    def test_a_failed_detector_leaves_the_static_result_alone(self):
        out = self.run_detect({}, status="unavailable", html='<script src="/_next/static/x.js">')
        self.assertEqual((out["browser"], out["status"], "Next.js" in out["technologies"]), ("unavailable", "ok", True))


if __name__ == "__main__":
    unittest.main()
