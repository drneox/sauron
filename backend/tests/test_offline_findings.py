import asyncio
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from fastapi import HTTPException
from tortoise import Tortoise

import main
import offline_findings as off
from db import AppSetting, Company, Domain, Finding, Scan

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
T0 = "2026-12-20T00:00:00+00:00"
T1 = "2026-12-20T06:00:00+00:00"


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


class RuleTests(unittest.TestCase):
    def test_outage_bookkeeping(self):
        first = {"alive": False, "at": T0, "reason": "no_response", **off.next_record(None, False, T0)}
        self.assertEqual((first["down_since"], first["down_checks"]), (T0, 1))
        second = off.next_record(first, False, T1)
        self.assertEqual((second["down_since"], second["down_checks"]), (T0, 2))
        self.assertEqual(off.next_record(first, False, T0)["down_checks"], 1)    # the same probe told twice
        self.assertEqual(off.next_record(second, True, T1), {"down_since": None, "down_checks": 0})

    def test_confirmed_by_two_probes_or_a_day(self):
        one = {"alive": False, "at": T0, "down_since": T0, "down_checks": 1}
        self.assertFalse(off.confirmed_down(one, datetime(2026, 12, 20, 10, tzinfo=timezone.utc)))
        self.assertTrue(off.confirmed_down(one, datetime(2026, 12, 21, 1, tzinfo=timezone.utc)))
        self.assertTrue(off.confirmed_down({**one, "down_checks": 2}, datetime(2026, 12, 20, 1, tzinfo=timezone.utc)))
        self.assertFalse(off.confirmed_down({"alive": True, "at": T0}, NOW))
        # A record written before the bookkeeping existed: down since its probe
        self.assertTrue(off.confirmed_down({"alive": False, "at": "2026-12-01T00:00:00+00:00"}, NOW))

    def test_retirement_suggested_on_no_dns_or_a_long_outage(self):
        rec = {"alive": False, "at": T0, "down_since": T0, "down_checks": 2, "reason": "no_response"}
        self.assertFalse(off.retire_suggested(rec, NOW))
        self.assertTrue(off.retire_suggested({**rec, "reason": "no_dns"}, NOW))
        self.assertTrue(off.retire_suggested(rec, NOW + timedelta(days=31)))

    def test_only_findings_that_need_the_host(self):
        self.assertTrue(off.applies("headers", "no_response"))
        self.assertTrue(off.applies("vuln_alert", "no_response"))
        for module in ("dns", "email", "breach", "js_secrets", "secret_verification", "mobile_apps"):
            self.assertFalse(off.applies(module, "no_dns"), module)
        self.assertFalse(off.applies("ports", "no_response"))      # other ports may still answer
        self.assertTrue(off.applies("ports", "no_dns"))


DOWN = {"alive": False, "at": T0, "reason": "no_response", "down_since": T0, "down_checks": 2}


async def _finding(dom, host, module, text, status="open", **extra):
    return await Finding.create(
        domain_id=dom.id, fingerprint=main._finding_fingerprint(host, module, text), module=module, text=text,
        host=host, risk=extra.pop("risk", "high"), category=extra.pop("category", "misconfiguration"),
        status=status, first_seen_scan_id="s1", last_seen_scan_id="s1", first_seen_at=NOW, last_seen_at=NOW, **extra)


async def _setup(alive: dict):
    company = await Company.create(name="acme")
    dom = await Domain.create(domain="example.com", company_id=company.id)
    await AppSetting.create(key=main.COVERAGE_ALIVE_KEY, value=alive)
    return company, dom


class SyncTests(unittest.TestCase):
    def test_down_host_findings_go_on_hold_and_come_back(self):
        async def go():
            _, dom = await _setup({"old.example.com": DOWN})
            web = await _finding(dom, "old.example.com", "headers", "Missing HSTS")
            accepted = await _finding(dom, "old.example.com", "cookies", "Cookie without Secure", status="accepted")
            dns = await _finding(dom, "old.example.com", "dns", "Dangling CNAME")
            secret = await _finding(dom, "old.example.com", "js_secrets", "Generic Secret in app.js")
            other = await _finding(dom, "app.example.com", "headers", "Missing HSTS")
            stats = await main._sync_offline_findings()
            held = {f.id: (f.status, f.status_before) for f in await Finding.all()}
            await main._record_alive_verdicts({"old.example.com": {"alive": True, "checked_at": T1}})
            back = {f.id: (f.status, f.status_before, f.offline_since) for f in await Finding.all()}
            return stats, held, back, (web, accepted, dns, secret, other)
        stats, held, back, (web, accepted, dns, secret, other) = run(go)
        self.assertEqual(stats, {"held": 2, "restored": 0})
        self.assertEqual(held[web.id], ("offline", "open"))
        self.assertEqual(held[accepted.id], ("offline", "accepted"))
        self.assertEqual(held[dns.id][0], "open")
        self.assertEqual(held[secret.id][0], "open")
        self.assertEqual(held[other.id][0], "open")
        self.assertEqual(back[web.id], ("open", None, None))
        self.assertEqual(back[accepted.id], ("accepted", None, None))

    def test_unconfirmed_outage_changes_nothing(self):
        async def go():
            _, dom = await _setup({})
            f = await _finding(dom, "old.example.com", "headers", "Missing HSTS")
            await main._record_alive_verdicts({"old.example.com": {"alive": False,
                                                                   "checked_at": datetime.now(timezone.utc).isoformat(),
                                                                   "reason": "no_response"}})
            return await Finding.get(id=f.id)
        self.assertEqual(run(go).status, "open")

    def test_a_scan_that_sees_it_again_restores_it(self):
        async def go():
            _, dom = await _setup({"old.example.com": DOWN})
            f = await _finding(dom, "old.example.com", "headers", "Missing HSTS", status="accepted")
            await main._sync_offline_findings()
            result = {"kind": "host", "domain": "old.example.com", "modules": {"headers": {"status": "ok"}},
                      "findings": [{"module": "headers", "finding": "Missing HSTS", "risk": "high"}]}
            await main._upsert_findings(dom, result, "s2")
            return await Finding.get(id=f.id)
        rec = run(go)
        self.assertEqual((rec.status, rec.status_before, rec.offline_since), ("accepted", None, None))


class ModuleScanTests(unittest.TestCase):
    def test_a_cve_rescan_records_the_host_status_and_brings_findings_back(self):
        async def go():
            _, dom = await _setup({"old.example.com": DOWN})
            f = await _finding(dom, "old.example.com", "vuln_alert", "CVE-2025-0001 — x", category="vulnerability")
            await main._sync_offline_findings()
            held = (await Finding.get(id=f.id)).status
            result = {"kind": "module", "domain": "old.example.com",
                      "modules": {"alive": {"status": "ok", "alive": True, "checked_at": T1}}}
            await main._record_alive_from_scan(result)
            return held, (await Finding.get(id=f.id)).status
        self.assertEqual(run(go), ("offline", "open"))


class StatusTests(unittest.TestCase):
    def test_only_false_positive_while_offline(self):
        async def go():
            _, dom = await _setup({"old.example.com": DOWN})
            f = await _finding(dom, "old.example.com", "headers", "Missing HSTS")
            await main._sync_offline_findings()
            user = SimpleNamespace(email="op@example.com", id=None, role="operator")
            with self.assertRaises(HTTPException) as err:
                await main.update_finding_status(f.id, main.FindingStatusUpdate(status="accepted"), user)
            done = await main.update_finding_status(f.id, main.FindingStatusUpdate(status="false_positive"), user)
            return err.exception.status_code, done
        code, done = run(go)
        self.assertEqual(code, 409)
        self.assertEqual((done["status"], done["status_before"], done["offline_since"]), ("false_positive", None, None))

    def test_retire_closes_only_what_needs_the_host(self):
        async def go():
            company, dom = await _setup({"old.example.com": DOWN})
            web = await _finding(dom, "old.example.com", "headers", "Missing HSTS")
            dns = await _finding(dom, "old.example.com", "dns", "Dangling CNAME")
            await main._sync_offline_findings()
            user = SimpleNamespace(email="op@example.com", id=None, role="operator")
            out = await main.retire_host(company.id, "old.example.com", user)
            return out, await Finding.get(id=web.id), await Finding.get(id=dns.id)
        out, web, dns = run(go)
        self.assertEqual(out["retired"], 1)
        self.assertEqual((web.status, web.status_before), ("retired", "open"))
        self.assertIsNotNone(web.fixed_at)
        self.assertEqual(dns.status, "open")


class ScoreAndReportTests(unittest.TestCase):
    def test_held_lines_leave_the_domain_grade_but_not_the_hosts_own(self):
        async def go():
            _, dom = await _setup({"old.example.com": DOWN})
            text = "[old.example.com] Missing Content-Security-Policy"
            await _finding(dom, "old.example.com", "subdomain_eval", text)
            modules = {"subdomain_eval": {"risk": "high", "findings": [text]}}
            await main._sync_offline_findings()
            other = await main._dismissed_lines(dom.id, modules, "example.com")
            own = await main._dismissed_lines(dom.id, modules, "old.example.com")
            return other, own
        other, own = run(go)
        self.assertEqual(other, {"subdomain_eval": {0}})
        self.assertEqual(own, {})

    def test_cve_report_counts_offline_apart(self):
        async def go():
            company, dom = await _setup({"old.example.com": DOWN})
            for n, (host, status) in enumerate([("old.example.com", "open"), ("app.example.com", "fixed")]):
                await _finding(dom, host, "vuln_alert", f"CVE-2025-0001 — something {n}", status=status,
                               category="vulnerability", evidence={"cve": "CVE-2025-0001", "state": "affected"})
            await main._sync_offline_findings()
            report = await main._cve_report([company])
            return report, main._cve_report_rows(report, [company])
        report, rows = run(go)
        cve = report["cves"][0]
        self.assertEqual((cve["open"], cve["fixed"], cve["offline"], cve["progress"]), (0, 1, 1, 100))
        self.assertEqual(report["totals"]["offline"], 1)
        held = next(r for r in rows if r["host"] == "old.example.com")
        self.assertEqual((held["status"], held["status_before"], held["host_status"], held["offline_since"]),
                         ("offline", "open", "down (no_response)", "2026-12-20"))
        # Columns are only ever appended: these three keep their place after the original ones
        self.assertEqual(list(rows[0])[13:16], ["status_before", "host_status", "offline_since"])
        self.assertEqual(list(rows[0]), main.CVE_CSV_COLUMNS)


if __name__ == "__main__":
    unittest.main()
