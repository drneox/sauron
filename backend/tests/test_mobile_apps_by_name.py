import unittest
from unittest import mock

import main
from modules import mobile_apps


def app(name, developer, store="google_play"):
    return {"name": name, "store": store, "os": "android", "version": "1", "developer": developer,
            "url": f"https://x/{name}", "updated": None}


def run(by_name, found_official=(), found_suspicious=(), developers=None, lookup=()):
    """mobile_apps.run with the stores and the AI faked."""
    with mock.patch.object(mobile_apps, "_search_apple", return_value=([], [])), \
            mock.patch.object(mobile_apps, "_search_google_play",
                              return_value=(list(found_official), list(found_suspicious))), \
            mock.patch.object(mobile_apps, "_lookup_apple_developer", return_value=[]), \
            mock.patch.object(mobile_apps, "_search_google_play_developer", return_value=list(lookup)), \
            mock.patch.object(mobile_apps, "_llm_classify_apps", return_value={}):
        return mobile_apps.run("acme.com", app_developers=developers, by_name=by_name)


class ByNameTests(unittest.TestCase):
    def test_default_keeps_adding_what_the_name_search_finds(self):
        out = run(True, found_official=[app("Acme Pay", "Acme Corp")])
        self.assertEqual([a["name"] for a in out["apps"]], ["Acme Pay"])

    def test_off_adds_nothing_found_by_name(self):
        out = run(False, found_official=[app("Acme Pay", "Somebody Else")])
        self.assertEqual(out["apps"], [])

    def test_off_still_lists_the_apps_of_a_confirmed_developer(self):
        dev = [{"store": "google_play", "name": "Acme Corp"}]
        out = run(False, developers=dev, found_official=[app("Random", "Not Acme Ltd")],
                  lookup=[app("Acme Pay", "Acme Corp")])
        self.assertEqual([a["name"] for a in out["apps"]], ["Acme Pay"])
        self.assertTrue(out["apps"][0]["official_developer"])

    def test_off_keeps_the_impersonation_alert_but_not_as_an_asset(self):
        fake = app("Acme Login", "Evil Ltd")
        out = run(False, found_suspicious=[fake])
        self.assertEqual(len(out["suspicious"]), 1)
        self.assertIs(out["suspicious"][0]["inventory"], False)
        self.assertTrue(any("Acme Login" in f for f in out["findings"]))

    def test_on_marks_nothing_as_finding_only(self):
        out = run(True, found_suspicious=[app("Acme Login", "Evil Ltd")])
        self.assertNotIn("inventory", out["suspicious"][0])


class PersistenceTests(unittest.TestCase):
    def apps_persisted(self, suspicious):
        from types import SimpleNamespace
        dom = SimpleNamespace(domain="acme.com", app_rejections=[], id=1, company_id=1)
        result = {"domain": "acme.com", "modules": {"mobile_apps": {"apps": [], "suspicious": suspicious}}}
        return [k for k in main._extract_asset_candidates(dom, result) if k[0] == "app"]

    def test_a_finding_only_app_is_not_an_asset(self):
        fake = {**app("Acme Login", "Evil Ltd"), "inventory": False, "llm_verdict": None}
        self.assertEqual(self.apps_persisted([fake]), [])

    def test_a_normal_suspicious_app_still_is(self):
        fake = {**app("Acme Login", "Evil Ltd"), "llm_verdict": None}
        self.assertEqual(len(self.apps_persisted([fake])), 1)


class SettingsTests(unittest.TestCase):
    def test_defaults_to_on_and_only_an_explicit_false_turns_it_off(self):
        self.assertTrue(main._merge_settings({})["mobile_apps_by_name"])
        self.assertTrue(main._merge_settings({"mobile_apps_by_name": "garbage"})["mobile_apps_by_name"])
        self.assertFalse(main._merge_settings({"mobile_apps_by_name": False})["mobile_apps_by_name"])


if __name__ == "__main__":
    unittest.main()
