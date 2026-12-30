import unittest
from datetime import datetime, timedelta, timezone

import main

NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)


class ScansPerCompanyTests(unittest.TestCase):
    def test_counts_by_company_kind_and_recency(self):
        rows = [
            (1, "full", "completed", NOW - timedelta(days=1)),
            (1, "host", "completed", NOW - timedelta(days=40)),
            (2, "module", "failed", NOW - timedelta(days=2)),
            (3, "full", "interrupted", NOW - timedelta(days=3)),
            (3, None, "running", NOW),
            (9, "full", "completed", NOW),          # a domain outside the scope
        ]
        out = main._scans_per_company(rows, {1: 10, 2: 10, 3: 20}, {10: "Acme", 20: "Beta"}, NOW)
        acme, beta = out
        self.assertEqual((acme["company"], acme["total"], acme["recent"]), ("Acme", 3, 2))
        self.assertEqual((acme["full"], acme["host"], acme["module"], acme["failed"]), (1, 1, 1, 1))
        self.assertEqual((beta["total"], beta["failed"], beta["running"], beta["full"]), (2, 1, 1, 2))
        self.assertEqual(beta["last_at"], NOW.isoformat())

    def test_naive_dates_count_as_utc(self):
        out = main._scans_per_company([(1, "full", "completed", datetime(2026, 5, 31))], {1: 1}, {1: "A"}, NOW)
        self.assertEqual(out[0]["recent"], 1)


if __name__ == "__main__":
    unittest.main()
