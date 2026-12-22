import asyncio
import unittest
from datetime import datetime, timezone

from tortoise import Tortoise

import main
from db import Company, Domain, Finding, Scan

NOW = datetime(2026, 10, 1, 12, 0, tzinfo=timezone.utc)


def run(coro_fn):
    async def runner():
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        main._alert_score_sig.clear()
        try:
            return await coro_fn()
        finally:
            await Tortoise.close_connections()
    return asyncio.run(runner())


async def _setup():
    company = await Company.create(name="acme")
    dom = await Domain.create(domain="example.com", company_id=company.id)
    modules = {"headers": {"risk": "low", "findings": []}}
    card = main._overall_score(modules)
    result = {"domain": "example.com", "kind": "full", "modules": modules, "scorecard": card, "findings": []}
    scan = await Scan.create(id="s1", domain_id=dom.id, kind="full", scan_target="example.com", status="completed",
                             started_at=NOW, completed_at=NOW, scorecard=card, result=result)
    return company, dom, scan, card


async def _alert(dom, company, host, state="affected", risk="critical", status="open", n=1):
    text = f"CVE-2025-000{n} — something"
    return await Finding.create(
        company_id=company.id, domain_id=dom.id, fingerprint=main._finding_fingerprint(host, "vuln_alert", text),
        module="vuln_alert", text=text, host=host, risk=risk, category="vulnerability", status=status,
        evidence={"cve": f"CVE-2025-000{n}", "state": state}, first_seen_scan_id="s1", last_seen_scan_id="s1",
        first_seen_at=NOW, last_seen_at=NOW)


class AlertsInScoreTests(unittest.TestCase):
    def test_confirmed_cve_lowers_the_grade(self):
        async def go():
            company, dom, _, card = await _setup()
            await _alert(dom, company, "a.example.com")
            changed = await main._rescore_alert_scores()
            return card, changed, await Scan.get(id="s1")
        card, changed, fresh = run(go)
        self.assertEqual(changed, 1)
        self.assertLess(fresh.scorecard["score"], card["score"])
        self.assertEqual(fresh.scorecard["overall_risk"], "critical")
        self.assertEqual(fresh.result["scorecard"], fresh.scorecard)
        self.assertNotIn("vuln_alert", fresh.result["modules"])     # transient, never stored

    def test_only_confirmed_hosts_count(self):
        async def go():
            company, dom, _, card = await _setup()
            await _alert(dom, company, "a.example.com", state="verify", risk="high")
            await main._rescore_alert_scores()
            return card, await Scan.get(id="s1")
        card, fresh = run(go)
        self.assertEqual(fresh.scorecard, card)

    def test_false_positive_and_accepted_stop_counting(self):
        async def go():
            company, dom, _, card = await _setup()
            f1 = await _alert(dom, company, "a.example.com")
            f2 = await _alert(dom, company, "b.example.com", n=2)
            await main._rescore_alert_scores()
            hit = (await Scan.get(id="s1")).scorecard["score"]
            await Finding.filter(id=f1.id).update(status="false_positive")
            await Finding.filter(id=f2.id).update(status="accepted")
            await main._rescore_alert_scores()
            return card, hit, await Scan.get(id="s1")
        card, hit, fresh = run(go)
        self.assertLess(hit, card["score"])
        self.assertEqual(fresh.scorecard["score"], card["score"])
        self.assertEqual(fresh.scorecard["overall_risk"], card["overall_risk"])

    def test_unchanged_findings_skip_the_rescore(self):
        async def go():
            company, dom, _, _ = await _setup()
            await _alert(dom, company, "a.example.com")
            first = await main._rescore_alert_scores()
            return first, await main._rescore_alert_scores()
        first, second = run(go)
        self.assertEqual((first, second), (1, 0))

    def test_only_the_latest_full_scan_is_touched(self):
        async def go():
            company, dom, scan, card = await _setup()
            later = datetime(2026, 10, 2, tzinfo=timezone.utc)
            await Scan.create(id="s2", domain_id=dom.id, kind="full", scan_target="example.com", status="completed",
                              started_at=later, completed_at=later, scorecard=card, result=dict(scan.result))
            await _alert(dom, company, "a.example.com")
            await main._rescore_alert_scores()
            return card, await Scan.get(id="s1"), await Scan.get(id="s2")
        card, old, new = run(go)
        self.assertEqual(old.scorecard, card)
        self.assertLess(new.scorecard["score"], card["score"])


if __name__ == "__main__":
    unittest.main()
