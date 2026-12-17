import json
import unittest
from unittest.mock import patch

import httpx

from modules import breach_check, intelx

PHONEBOOK = {"status": 1, "selectors": [
    {"selectorvalue": "Ana@acme.com"}, {"selectorvalue": "bob@acme.com"},
    {"selectorvalue": "x@other.com"}, {"selectorvalue": "carl@acme.com"}]}
RECORDS = {
    "ana@acme.com": {"status": 1, "records": [
        {"name": "dump1.txt", "bucket": "leaks.public.general", "date": "2019-04-02T00:00:00Z"},
        {"name": "p", "bucket": "pastes", "date": "2021-01-10T00:00:00Z"}]},
    "bob@acme.com": {"status": 2, "records": []},
}


def handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    assert request.headers["x-key"] == "k"
    if path == "/phonebook/search":
        return httpx.Response(200, json={"id": "pb"})
    if path == "/phonebook/search/result":
        return httpx.Response(200, json=PHONEBOOK)
    if path == "/intelligent/search":
        term = json.loads(request.content)["term"]
        return httpx.Response(200, json={"id": term})
    if path == "/intelligent/search/result":
        return httpx.Response(200, json=RECORDS.get(request.url.params["id"], {"status": 2, "records": []}))
    if path == "/intelligent/search/terminate":
        return httpx.Response(200, json={})
    return httpx.Response(404)


REAL_CLIENT = httpx.Client


def client(transport=None, **kw):
    return REAL_CLIENT(transport=httpx.MockTransport(transport or handler), **kw)


class IntelXTests(unittest.TestCase):
    def setUp(self):
        intelx.set_config({"intelx_enabled": True, "intelx_max_emails": 20})
        env = patch.dict("os.environ", {"INTELX_API_KEY": "k"})
        env.start()
        self.addCleanup(env.stop)
        self.addCleanup(lambda: intelx.set_config(None))

    def run_with(self, transport=None):
        with patch.object(httpx, "Client", lambda **kw: client(transport, **kw)):
            return intelx.run("acme.com")

    def test_finds_emails_and_leaks(self):
        out = self.run_with()
        self.assertTrue(out["checked"])
        self.assertEqual(out["emails"], ["ana@acme.com", "bob@acme.com", "carl@acme.com"])  # other.com dropped
        self.assertEqual(out["searched"], 3)
        self.assertEqual([r["email"] for r in out["leaked"]], ["ana@acme.com"])
        leak = out["leaked"][0]
        self.assertEqual((leak["records"], leak["first"], leak["last"]), (2, "2019-04-02", "2021-01-10"))
        self.assertEqual(leak["kinds"], ["leak", "paste"])

    def test_cap_limits_searches(self):
        intelx.set_config({"intelx_enabled": True, "intelx_max_emails": 1})
        out = self.run_with()
        self.assertEqual(out["searched"], 1)
        self.assertTrue(out["truncated"])
        self.assertEqual(len(out["emails"]), 3)

    def test_off_or_no_key_makes_no_request(self):
        def boom(request):
            raise AssertionError("no request expected")
        intelx.set_config({"intelx_enabled": False})
        self.assertFalse(self.run_with(boom)["checked"])
        intelx.set_config({"intelx_enabled": True})
        with patch.dict("os.environ", {"INTELX_API_KEY": ""}):
            out = self.run_with(boom)
        self.assertFalse(out["checked"])
        self.assertIn("INTELX_API_KEY", out["note"])

    def test_bad_key_and_no_credits_are_reported_not_raised(self):
        for code, text in ((401, "rejected"), (402, "credits"), (429, "rate limit")):
            out = self.run_with(lambda r, c=code: httpx.Response(c))
            self.assertIn(text, out["error"])
            self.assertEqual(out["leaked"], [])

    def test_network_error_is_reported(self):
        def down(request):
            raise httpx.ConnectError("x")
        self.assertIn("failed", self.run_with(down)["error"])

    def test_config_validation(self):
        intelx.set_config({"intelx_enabled": "yes", "intelx_max_emails": 500})
        self.assertTrue(intelx._config["enabled"])
        self.assertEqual(intelx._config["max_emails"], intelx.DEFAULT_MAX_EMAILS)


class BreachIntegrationTests(unittest.TestCase):
    def test_leaked_emails_raise_risk_and_merge(self):
        fake = {"checked": True, "emails": ["ana@acme.com", "bob@acme.com"], "searched": 2, "truncated": False,
                "leaked": [{"email": "ana@acme.com", "records": 2, "kinds": ["leak"], "sources": ["leaks.public"],
                            "names": [], "first": "2019-04-02", "last": "2019-04-02"}]}
        with patch.object(breach_check, "_hibp_domain_check", return_value={"breaches": [], "checked": False}), \
             patch.object(breach_check, "_dehashed_public", return_value={"combo_count": 0, "samples": []}), \
             patch.object(breach_check, "_extract_emails_from_certs", return_value=["crt@acme.com"]), \
             patch.object(breach_check, "_leakcheck_domain", return_value={}), \
             patch.object(breach_check, "_hunter_email_finder", return_value={}), \
             patch.object(breach_check, "_check_pastebin_mentions", return_value={}), \
             patch.object(breach_check.intelx_module, "run", return_value=fake):
            out = breach_check.run("acme.com")
        self.assertEqual(out["risk"], "high")
        self.assertEqual(out["leaked_emails"], ["ana@acme.com"])
        self.assertEqual(out["all_emails"], ["ana@acme.com", "bob@acme.com", "crt@acme.com"])
        self.assertTrue(any(f.startswith("IntelX: 1 of 2") for f in out["findings"]))
        self.assertEqual(out["intelx"]["leaked"][0]["records"], 2)


if __name__ == "__main__":
    unittest.main()
