import unittest

from modules import pdf_report


class TechLabelsTests(unittest.TestCase):
    def test_each_technology_carries_its_version_and_those_with_one_go_first(self):
        data = {"technologies": ["Apache", "jQuery", "PHP", "WordPress"],
                "versions": {"jQuery": "3.7.1", "WordPress": "7.1.5"}}
        self.assertEqual(pdf_report.tech_labels(data), ["jQuery 3.7.1", "WordPress 7.1.5", "Apache", "PHP"])

    def test_without_versions_it_is_the_plain_names(self):
        self.assertEqual(pdf_report.tech_labels({"technologies": ["b", "a"]}), ["a", "b"])
        self.assertEqual(pdf_report.tech_labels({}), [])

    def test_the_section_still_builds(self):
        elems = pdf_report._build_tech({"technologies": ["jQuery"], "versions": {"jQuery": "3.7.1"}, "findings": []}, {"finding": None})
        self.assertTrue(elems)


if __name__ == "__main__":
    unittest.main()
