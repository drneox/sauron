import unittest

import main


class TechVersionFromJsTests(unittest.TestCase):
    FRONT = {"detected": [{"npm": "nextjs", "name": "nextjs", "version": "12.0.2"},
                          {"npm": "Next.js", "name": "Next.js", "version": "unknown"},
                          {"npm": "Gatsby", "name": "Gatsby", "version": "unknown"}]}

    def test_names_compare_loosely_and_unknown_is_ignored(self):
        self.assertEqual(main._frontend_versions(self.FRONT), {"nextjs": "12.0.2"})
        self.assertEqual(main._tech_key("Next.js"), "nextjs")

    def test_fills_only_what_the_fingerprint_did_not_know(self):
        results = {"tech": {"technologies": ["Next.js", "Nginx"], "versions": {"Nginx": "1.25"}},
                   "frontend_cve": self.FRONT}
        main._fill_tech_versions(results)
        self.assertEqual(results["tech"]["versions"], {"Nginx": "1.25", "Next.js": "12.0.2"})
        self.assertEqual(results["tech"]["versions_from"], {"Next.js": "frontend_cve"})
        results["tech"]["versions"]["Next.js"] = "13.0.0"
        main._fill_tech_versions(results)
        self.assertEqual(results["tech"]["versions"]["Next.js"], "13.0.0")     # the fingerprint wins


if __name__ == "__main__":
    unittest.main()
