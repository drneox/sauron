import asyncio
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import mock

from tortoise import Tortoise

import main
from db import Company, Domain, Finding

NOW = datetime(2026, 12, 20, tzinfo=timezone.utc)


def run(coro_fn):
    async def runner():
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        try:
            return await coro_fn()
        finally:
            await Tortoise.close_connections()
    return asyncio.run(runner())


async def _f(dom, host, module, status="open", n=0):
    text = f"CVE-2025-000{n} — x"
    await Finding.create(domain_id=dom.id, fingerprint=main._finding_fingerprint(host, module, text), module=module,
                         text=text, host=host, risk="high", category="vulnerability", status=status,
                         first_seen_scan_id="s", last_seen_scan_id="s", first_seen_at=NOW, last_seen_at=NOW)


async def _setup():
    acme = await Company.create(name="acme")
    other = await Company.create(name="other")
    a = await Domain.create(domain="acme.com", company_id=acme.id)
    o = await Domain.create(domain="other.org", company_id=other.id)
    await _f(a, "app.acme.com", "vuln_alert", n=1)
    await _f(a, "app.acme.com", "vuln_alert", n=2)          # same host, another CVE: still one scan
    await _f(a, "web.acme.com", "frontend_cve", n=3)
    await _f(a, "old.acme.com", "vuln_alert", status="offline", n=4)
    await _f(a, "gone.acme.com", "vuln_alert", status="fixed", n=5)
    await _f(o, "x.other.org", "vuln_alert", n=6)
    await _f(a, "app.acme.com", "headers", n=7)              # not a CVE


REQ = SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"))
USER = SimpleNamespace(email="op@example.com", id=None, role="operator")


class RescanAllTests(unittest.TestCase):
    def test_one_scan_per_host_with_a_cve_to_settle(self):
        async def go():
            await _setup()
            calls = []

            async def fake(host, domain_id, user, extra=()):
                calls.append((host, extra))
                return f"scan-{host}"
            with mock.patch.object(main, "_queue_alert_rescan", fake), \
                    mock.patch.object(main, "_in_flight_hosts", lambda: {"x.other.org"}):
                plan = await main.rescan_all_cves(main.AllCvesRescanRequest(dry_run=True), REQ, USER)
                out = await main.rescan_all_cves(main.AllCvesRescanRequest(), REQ, USER)
                calls_all = list(calls)
                calls.clear()
                await main.rescan_all_cves(main.AllCvesRescanRequest(companies=["acme"]), REQ, USER)
            return plan, out, calls_all, calls
        plan, out, calls_all, acme_only = run(go)
        self.assertEqual((plan["hosts"], plan["already_running"]), (4, 1))
        self.assertEqual((out["queued"], out["already_running"], out["not_queued"]), (3, 1, 0))
        self.assertEqual(dict(calls_all), {"app.acme.com": (), "old.acme.com": (), "web.acme.com": ("frontend_cve",)})
        self.assertEqual({h for h, _ in acme_only}, {"app.acme.com", "old.acme.com", "web.acme.com"})


    def test_progress_follows_the_batch_including_hosts_already_queued(self):
        async def go():
            await _setup()

            async def fake(host, domain_id, user, extra=()):
                return f"scan-{host}"
            flight = {"busy-scan": {"domain": "x.other.org", "status": "running"}}
            with mock.patch.object(main, "_queue_alert_rescan", fake), \
                    mock.patch.object(main, "_in_flight_hosts", lambda: {"x.other.org"}), \
                    mock.patch.dict(main.SCANS, flight, clear=True):
                await main.rescan_all_cves(main.AllCvesRescanRequest(), REQ, USER)
                main.SCANS["scan-app.acme.com"] = {"status": "completed"}
                main.SCANS["scan-old.acme.com"] = {"status": "queued"}
                return await main.rescan_all_cves_status(None, USER)
        b = run(go)["batch"]
        self.assertEqual((b["total"], b["running"], b["queued"], b["completed"], b["failed"]), (4, 1, 1, 1, 1))
        self.assertFalse(b["finished"])


if __name__ == "__main__":
    unittest.main()
