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


class LookupTests(unittest.TestCase):
    CONTENT = (b"other@acme.com:zzz\nAna@acme.com:S3cret!pass\nhttp://x.io|ana@acme.com|p@ss;word\n"
               b"nothing here\nana@acme.com\n")

    def setUp(self):
        env = patch.dict("os.environ", {"INTELX_API_KEY": "k"})
        env.start()
        self.addCleanup(env.stop)

    def transport(self, content=None, status=200):
        content = self.CONTENT if content is None else content

        def handle(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/intelligent/search":
                return httpx.Response(200, json={"id": "s1"})
            if path == "/intelligent/search/result":
                return httpx.Response(200, json={"status": 1, "records": [
                    {"name": "dump.txt", "bucket": "leaks.public", "date": "2020-05-01T00:00:00Z",
                     "storageid": "abc", "systemid": "id1"},
                    {"name": "no-file", "bucket": "pastes", "date": "2021-01-01T00:00:00Z"}]})
            if path == "/intelligent/search/terminate":
                return httpx.Response(200, json={})
            if path == "/file/read":
                self.read_params = dict(request.url.params)
                return httpx.Response(status, content=content)
            return httpx.Response(404)
        return handle

    def run_lookup(self, **kw):
        with patch.object(httpx, "Client", lambda **k: client(self.transport(**kw), **k)):
            return intelx.lookup("ana@acme.com")

    def test_returns_only_matching_lines_with_the_secret_split_off(self):
        out = self.run_lookup()
        self.assertEqual(out["status"], "ok")
        rec = out["records"][0]
        self.assertEqual((rec["source"], rec["date"]), ("leaks.public", "2020-05-01"))
        secrets = [l["secret"] for l in rec["lines"]]
        self.assertEqual(secrets, ["S3cret!pass", "p@ss;word", None])
        self.assertTrue(all("other@acme.com" not in l["line"] for l in rec["lines"]))
        self.assertEqual(self.read_params, {"type": "0", "storageid": "abc", "bucket": "leaks.public"})
        self.assertEqual(out["records"][1]["lines"], [])  # no storageid: nothing to open

    def test_reads_at_most_the_byte_cap_and_the_line_cap(self):
        big = b"".join(b"ana@acme.com:pw%d\n" % i for i in range(50)) \
            + b"x" * (intelx.LOOKUP_READ_BYTES + 10) + b"\nana@acme.com:late\n"
        lines = self.run_lookup(content=big)["records"][0]["lines"]
        self.assertEqual([l["secret"] for l in lines], [f"pw{i}" for i in range(intelx.LOOKUP_LINES)])
        # past the byte cap nothing is read: the "late" line is never reached
        capped = b"x" * (intelx.LOOKUP_READ_BYTES + 10) + b"\nana@acme.com:late\n"
        self.assertEqual(self.run_lookup(content=capped)["records"][0]["lines"], [])

    def test_invalid_term_and_missing_key(self):
        self.assertEqual(intelx.lookup("not an email")["error"], "invalid_term")
        with patch.dict("os.environ", {"INTELX_API_KEY": ""}):
            self.assertEqual(intelx.lookup("ana@acme.com")["status"], "not_configured")

    def test_errors_are_reported_not_raised(self):
        with patch.object(httpx, "Client", lambda **k: client(lambda r: httpx.Response(402), **k)):
            self.assertIn("credits", intelx.lookup("ana@acme.com")["error"])


class LineSplittingTests(unittest.TestCase):
    """What counts as "this email's credential" in a leaked file."""

    def lines(self, data: bytes):
        return intelx._matching_lines([data], "ana@acme.com")

    def test_other_addresses_are_never_attributed_to_the_email(self):
        for other in (b"bana@acme.com:HISPASS", b"ana@acme.com.br:X", b"ana@acme.com-old:X",
                      b"xana@acme.com|X", b"ana@acme.company:X"):
            self.assertEqual(self.lines(other + b"\n"), [], other)

    def test_only_a_glued_separator_makes_a_secret(self):
        self.assertIsNone(self.lines(b"Contacto: ana@acme.com Ana Perez, Gerente\n")[0]["secret"])
        self.assertIsNone(self.lines(b"ana@acme.com,Ana,Perez,2019\n")[0]["secret"])
        self.assertIsNone(self.lines(b"escribe a ana@acme.com.\n")[0]["secret"])
        self.assertIsNone(self.lines(b"ana@acme.com\n")[0]["secret"])

    def test_combo_formats(self):
        self.assertEqual(self.lines(b"ana@acme.com:pw1\n")[0]["secret"], "pw1")
        self.assertEqual(self.lines(b"ANA@ACME.COM;Pa|ss\r\n")[0]["secret"], "Pa|ss")
        self.assertEqual(self.lines(b"ana@acme.com|p@ss\n")[0]["secret"], "p@ss")
        self.assertEqual(self.lines(b"https://x.io/l:ana@acme.com:Cl4ve:con:dos\n")[0]["secret"], "Cl4ve:con:dos")

    def test_last_line_without_newline_and_chunk_boundaries(self):
        self.assertEqual(self.lines(b"junk\nana@acme.com:LAST")[0]["secret"], "LAST")
        data = b"junk\nana@acme.com:SPLIT\nmore\n"
        parts = [data[i:i + 5] for i in range(0, len(data), 5)]  # cut mid-line, mid-address
        self.assertEqual(intelx._matching_lines(parts, "ana@acme.com")[0]["secret"], "SPLIT")

    def test_duplicates_are_listed_once(self):
        self.assertEqual(len(self.lines(b"ana@acme.com:pw\nana@acme.com:pw\n")), 1)
