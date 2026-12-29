import asyncio
import unittest
from types import SimpleNamespace
from unittest import mock

from modules import smart_fuzz as sf


def hit(path, title=None, location=None, severity="low"):
    h = sf._make_hit(path, f"https://x.test{path}", 200 if title else 307, 1000, severity, False, "")
    if title:
        h["_title"] = title
    if location:
        h["_location"] = location
    return h


class TemplateClusterTests(unittest.TestCase):
    def test_profile_pages_built_from_the_word_are_dropped(self):
        found = [hit(f"/{w}", f"Perfil acme.test | ${w}") for w in ("bank", "dev", "cache", "acme-pay.app")]
        found.append(hit("/.env"))
        kept, notes = sf.drop_template_clusters(found)
        self.assertEqual([f["path"] for f in kept], ["/.env"])
        self.assertIn("dynamic route", notes[0])
        self.assertIn("perfil acme.test | ${word}", notes[0])

    def test_two_pages_are_not_a_cluster(self):
        kept, notes = sf.drop_template_clusters([hit("/admin", "Admin - Acme"), hit("/login", "Login - Acme")])
        self.assertEqual(len(kept), 2)
        self.assertEqual(notes, [])

    def test_one_app_shell_title_on_many_paths(self):
        found = [hit(f"/p{i}", "Acme App") for i in range(sf._TITLE_CLUSTER_MIN)]
        found.append(hit("/phpinfo.php", "phpinfo()"))
        kept, notes = sf.drop_template_clusters(found)
        self.assertEqual([f["path"] for f in kept], ["/phpinfo.php"])
        self.assertIn("shell", notes[0])

    def test_many_redirects_to_one_target(self):
        found = [hit(f"/api/v1/{w}", location="/maintenance") for w in ("users", "config", "status", "health", "swagger")]
        kept, notes = sf.drop_template_clusters(found)
        self.assertEqual(kept, [])
        self.assertIn("/maintenance", notes[0])

    def test_titles_are_read_from_the_page(self):
        self.assertEqual(sf.page_title(b"<html><head><title>\n  Perfil acme.test | $bank </title>"),
                         "Perfil acme.test | $bank")
        self.assertIsNone(sf.page_title(b"<html>no title</html>"))


class ErrorRedirectTests(unittest.TestCase):
    BASELINE = {"redirect_wall_target": None}

    def probe(self, location):
        resp = SimpleNamespace(status_code=307, content=b"", headers={"location": location})
        stats = {"requests": 0, "errors": 0, "error_streak": 0, "wall_redirect": 0}

        async def go():
            with mock.patch.object(sf, "afetch", mock.AsyncMock(return_value=resp)):
                return await sf._probe_path(None, "https://x.test", "/api/v1/users", "medium", False,
                                            asyncio.Semaphore(1), self.BASELINE, 0, stats)
        return asyncio.run(go()), stats

    def test_a_redirect_to_an_error_page_is_not_a_path(self):
        for location in ("/500", "https://x.test/404.html", "/es/error", "/errors/forbidden"):
            found, stats = self.probe(location)
            self.assertIsNone(found, location)
            self.assertEqual((stats["error_redirect"], stats["wall_redirect"]), (1, 0))

    def test_a_redirect_to_a_login_still_is(self):
        found, _ = self.probe("/login?next=/api/v1/users")
        self.assertEqual(found["evidence"], "redirect -> /login?next=/api/v1/users")


if __name__ == "__main__":
    unittest.main()
