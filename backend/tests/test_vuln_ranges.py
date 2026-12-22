import unittest

from modules import vuln_feeds as vf


def entry(*ranges, default="unknown", comparable=True):
    return {"tech": "Next.js", "comparable": comparable, "product": "next.js", "default": default,
            "versions": [{"version": r} for r in ranges]}


NEXT = entry(">= 11.1.4, < 12.3.5", ">= 14.0.0, < 14.2.25", ">= 15.0.0, < 15.2.3", ">= 13.0.0, < 13.5.9")


class ExpressionRangeTests(unittest.TestCase):
    def test_a_version_past_every_affected_branch_is_not_affected(self):
        for v in ("16.4.6", "15.2.3", "14.2.25", "13.5.9", "12.3.5", "10.0.0", "11.1.3"):
            self.assertEqual(vf.classify(v, [NEXT]), "not_affected", v)

    def test_a_version_inside_a_branch_is_affected(self):
        for v in ("14.2.10", "12.3.4", "13.0.0", "15.1.0", "11.1.4"):
            self.assertEqual(vf.classify(v, [NEXT]), "affected", v)

    def test_a_partial_version_cannot_settle_a_bound_it_only_matches_by_prefix(self):
        self.assertEqual(vf.classify("14.2", [entry(">= 14.0.0, < 14.2.25")]), "verify")

    def test_one_bound_clearly_missed_is_enough(self):
        self.assertEqual(vf.classify("13", [entry(">= 14.0.0, < 14.2.25")]), "not_affected")

    def test_inclusive_upper_bound_and_exact(self):
        self.assertEqual(vf.classify("2.0", [entry(">= 1.0, <= 2.0")]), "affected")
        self.assertEqual(vf.classify("2.0.1", [entry(">= 1.0, <= 2.0")]), "not_affected")
        self.assertEqual(vf.classify("1.5.0", [entry("= 1.5.0")]), "verify")   # no comma: left as before

    def test_what_is_not_a_comparator_expression_stays_undecided(self):
        for text in (">= 1.0, ~> 2", ">= 1.0, < two", "1.0 through 2.0, < 3", ">= *, < 3"):
            self.assertEqual(vf.classify("5.0.0", [entry(text)]), "verify", text)

    def test_the_ranges_written_the_old_way_still_work(self):
        old = {"tech": "Nginx", "comparable": True, "product": "nginx", "default": "unaffected",
               "versions": [{"version": "1.0.0", "lessThan": "1.20.0"}]}
        self.assertEqual(vf.classify("1.18.0", [old]), "affected")
        self.assertEqual(vf.classify("1.24.0", [old]), "not_affected")
        self.assertEqual(vf.classify("1.18.0", [entry("< 1.20.0")]), "affected")

    def test_a_missing_version_or_a_default_of_affected_stays_to_verify(self):
        self.assertEqual(vf.classify(None, [NEXT]), "verify")
        self.assertEqual(vf.classify("16.4.6", [entry(">= 1.0, < 2.0", default="affected")]), "verify")


if __name__ == "__main__":
    unittest.main()
