import asyncio
import json
import unittest
from types import SimpleNamespace
from unittest import mock

from modules import admin_discovery as ad
from modules import triage


def resp(body: bytes, status=200):
    return SimpleNamespace(status_code=status, content=body, headers={"content-type": "text/html"})


def probe_one(path, body, status=200):
    async def fake_afetch(url, **kw):
        p = "/" + url.split("/", 3)[3]
        return resp(body, status) if p == path else resp(b"nope", 404)
    with mock.patch.object(ad, "afetch", fake_afetch):
        async def go():
            baseline = await ad._calibrate(None, "https://x.example")
            return await ad._probe(None, "https://x.example", path, baseline)
        return asyncio.run(go())


def item(path, status, size):
    return {"path": path, "status": status, "size": size, "severity": "high"}


class UniformAuthTests(unittest.TestCase):
    def test_paths_that_all_ask_for_credentials_alike_are_one_rule_of_the_host(self):
        found = [item(p, 401, 17) for p in ("/admin", "/admin/login", "/admin/index.php", "/console")]
        kept, demoted = ad.demote_uniform(found)
        self.assertEqual(kept, [])
        self.assertEqual(len(demoted), 4)
        self.assertTrue(all(d["restricted"] and d["severity"] == "info" for d in demoted))

    def test_a_lone_401_or_different_bodies_stay_findings(self):
        kept, demoted = ad.demote_uniform([item("/jenkins", 401, 1468)])
        self.assertEqual((len(kept), demoted), (1, []))
        mixed = [item("/a", 401, 17), item("/b", 401, 2400), item("/c", 401, 9000)]
        kept, demoted = ad.demote_uniform(mixed)
        self.assertEqual((len(kept), demoted), (3, []))

    def test_other_statuses_are_not_touched(self):
        found = [item(p, 200, 5000) for p in ("/a", "/b", "/c")]
        self.assertEqual(ad.demote_uniform(found), (found, []))


class BigPageTests(unittest.TestCase):
    SHELL = b"<html><script>var routes=['login','dashboard','admin panel']</script>" + b"x" * 40000 + b"</html>"
    LOGIN = (b"<html><title>Sign in</title><form><input type=\"password\"></form></html>")

    def test_a_big_page_with_only_loose_words_is_an_app_shell(self):
        self.assertIsNone(probe_one("/admin/login", self.SHELL))

    def test_a_big_page_with_a_password_field_still_counts(self):
        hit = probe_one("/admin/login", self.LOGIN + b"x" * 30000)
        self.assertIsNotNone(hit)

    def test_a_small_login_carries_a_reviewable_snippet(self):
        hit = probe_one("/admin", self.LOGIN)
        self.assertIn("password_field=True", hit["snippet"])
        self.assertIn("Sign in", hit["snippet"])
        self.assertLessEqual(len(hit["snippet"]), 200)


class ActuatorTests(unittest.TestCase):
    def test_index_that_lists_sensitive_endpoints(self):
        body = json.dumps({"_links": {"self": {}, "health": {}, "env": {}, "heapdump": {}}}).encode()
        self.assertEqual(ad.actuator_exposure(body), "sensitive")

    def test_index_with_only_health_and_info_is_limited(self):
        body = json.dumps({"_links": {"self": {}, "health": {}, "info": {}}}).encode()
        self.assertEqual(ad.actuator_exposure(body), "limited")

    def test_something_else_is_not_judged(self):
        self.assertIsNone(ad.actuator_exposure(b"<html>actuator</html>"))

    def test_limited_actuator_is_demoted_to_a_low_note_not_a_critical_exposure(self):
        body = json.dumps({"_links": {"self": {}, "health": {}, "info": {}}, "note": "actuator Spring Boot"}).encode()
        hit = probe_one("/actuator", body)
        self.assertTrue(hit["limited"] and hit["restricted"])
        self.assertEqual(hit["severity"], "info")

    def test_sensitive_actuator_stays_critical(self):
        body = json.dumps({"_links": {"self": {}, "env": {}, "beans": {}}, "note": "actuator Spring Boot"}).encode()
        self.assertEqual(probe_one("/actuator", body)["severity"], "critical")


class AdminTriageTests(unittest.TestCase):
    def finding(self, previous=None):
        return SimpleNamespace(
            id=5, module="admin", status="open", category="exposure", host="portal.example.com",
            text="1 admin panel(s) confirmed: /admin/login",
            evidence={"http_status": 200, "size_bytes": 2939,
                      "snippet": "title='Sign in'; password_field=True; forms=1; text=Usuario"},
            triage=previous)

    def test_the_snippet_summary_reaches_the_model(self):
        [(_, item_, _)] = triage.candidates([self.finding()])
        self.assertIn("password_field=True", item_["snippet"])

    def test_the_prompt_tells_a_shell_from_a_real_login(self):
        self.assertIn("password_field", triage.SYSTEM_PROMPT)

    def test_verdicts_given_before_the_snippet_existed_are_asked_again(self):
        old = triage.evidence_hash("portal.example.com", "/admin/login", {"http_status": 200, "size_bytes": 2939})
        self.assertEqual(len(triage.candidates([self.finding({"verdict": "confirmed", "hash": old})])), 1)
        [(_, _, h)] = triage.candidates([self.finding()])
        self.assertEqual(triage.candidates([self.finding({"verdict": "confirmed", "hash": h})]), [])


if __name__ == "__main__":
    unittest.main()
