import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest import mock

from modules import cors_check


def serve(acao_for, credentials):
    """A fake fetch: the server answers each Origin as acao_for(origin) says."""
    def fetch(url, client=None, headers=None, method="GET", timeout=10, **kw):
        origin = (headers or {}).get("Origin")
        h = {}
        if method != "HEAD":
            acao = acao_for(origin)
            if acao:
                h["Access-Control-Allow-Origin"] = acao
            if credentials:
                h["Access-Control-Allow-Credentials"] = "true"
        return SimpleNamespace(status_code=200, headers=h)
    return fetch


@contextmanager
def fake_client(*a, **k):
    yield object()


def run(acao_for, credentials):
    with mock.patch.object(cors_check, "fetch", serve(acao_for, credentials)), \
            mock.patch.object(cors_check, "make_client", fake_client):
        return cors_check.run("acme.com")


class CorsSeverityTests(unittest.TestCase):
    def test_a_reflected_origin_with_credentials_is_critical_and_keeps_its_text(self):
        out = run(lambda o: o, credentials=True)
        self.assertEqual(out["risk"], "critical")
        self.assertTrue(out["reflected_with_credentials"])
        self.assertIn("CORS: Server reflects arbitrary Origin in Access-Control-Allow-Origin — cross-origin requests allowed from any domain", out["findings"])
        self.assertIn("CORS: Null origin allowed — can be exploited via sandboxed iframes", out["findings"])

    def test_without_credentials_nothing_private_can_be_read_so_it_is_only_medium(self):
        out = run(lambda o: o, credentials=False)
        self.assertEqual(out["risk"], "medium")
        self.assertFalse(out["reflected_with_credentials"])
        self.assertTrue(all(f.startswith("[MEDIUM] CORS:") and "no Allow-Credentials" in f for f in out["findings"]), out["findings"])
        self.assertTrue(out["reflected_origin"] and out["misconfigured"])      # still reported

    def test_a_server_that_only_allows_its_own_origin_is_clean(self):
        out = run(lambda o: "https://acme.com", credentials=True)
        self.assertEqual((out["risk"], out["findings"]), ("low", []))


if __name__ == "__main__":
    unittest.main()
