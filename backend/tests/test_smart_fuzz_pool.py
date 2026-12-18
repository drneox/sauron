import asyncio
import unittest
from unittest import mock

from modules import smart_fuzz as sf


def paths(n):
    return [(f"/p{i}", False) for i in range(n)]


def fake_probe(behaviour):
    """A stand-in for _probe_path: behaviour(i) -> 'ok' | 'error' | '403' | 'redirect' | 'hit'."""
    async def probe(client, base, path, severity, directed, semaphore, baseline, delay, stats):
        async with semaphore:
            await asyncio.sleep(0)
            kind = behaviour(int(path[2:]))
            if kind == "error":
                stats["errors"] += 1
                stats["error_streak"] += 1
                return None
            stats["requests"] += 1
            stats["error_streak"] = 0
            if kind == "403":
                stats["wall_403"] += 1
            elif kind == "redirect":
                stats["wall_redirect"] += 1
            elif kind == "hit":
                return {"path": path, "status": 200, "size": 1, "severity": "low", "directed": False}
            return None
    return probe


def fresh_stats():
    return {"requests": 0, "errors": 0, "error_streak": 0, "waf_pages": 0, "wall_403": 0, "wall_redirect": 0}


async def run_pool(behaviour, n=500, budget=2000):
    stats = fresh_stats()
    with mock.patch.object(sf, "_probe_path", fake_probe(behaviour)):
        out = await sf._probe_all(None, "https://acme.com", paths(n), budget, 0.0, {}, stats, "acme.com")
    return out, stats


class WorkerPoolTests(unittest.IsolatedAsyncioTestCase):
    async def test_one_slow_probe_does_not_hold_back_the_rest(self):
        """With batches of 48 and a barrier, probe 0 blocked everything after its
        batch: probe 100 could never run while probe 0 waited for it."""
        gate = asyncio.Event()
        stats = fresh_stats()

        async def probe(client, base, path, severity, directed, semaphore, baseline, delay, st):
            i = int(path[2:])
            async with semaphore:
                if i == 0:
                    await gate.wait()           # the slow one: only returns once probe 100 ran
                    st["requests"] += 1
                    return None
                if i == 100:
                    gate.set()
                st["requests"] += 1
                return None

        with mock.patch.object(sf, "_probe_path", probe):
            await asyncio.wait_for(
                sf._probe_all(None, "https://acme.com", paths(150), 2000, 0.0, {}, stats, "acme.com"), 5)
        self.assertEqual(stats["requests"], 150)

    async def test_a_host_that_stops_answering_is_cut_instead_of_waited_for(self):
        (waf, unreachable, found), stats = await run_pool(lambda i: "error", n=500)
        self.assertTrue(unreachable)
        self.assertFalse(waf)
        self.assertLessEqual(stats["errors"], sf._ERROR_STREAK + sf._CONCURRENCY)   # not 500

    async def test_a_majority_of_failures_cuts_even_without_a_streak(self):
        (waf, unreachable, _), stats = await run_pool(lambda i: "error" if i % 5 in (0, 1, 2) else "ok")
        self.assertTrue(unreachable)
        self.assertLess(stats["requests"] + stats["errors"], 500)

    async def test_an_occasional_timeout_does_not_cut_a_healthy_host(self):
        (waf, unreachable, _), stats = await run_pool(lambda i: "error" if i % 10 == 0 else "ok")
        self.assertFalse(unreachable)
        self.assertEqual(stats["requests"] + stats["errors"], 500)

    async def test_failed_probes_spend_the_budget(self):
        (_, unreachable, _), stats = await run_pool(lambda i: "error" if i % 5 == 0 else "ok", n=500, budget=100)
        self.assertFalse(unreachable)
        self.assertLessEqual(stats["requests"] + stats["errors"], 100 + sf._CONCURRENCY)

    async def test_the_403_and_redirect_walls_still_cut(self):
        (waf, unreachable, _), stats = await run_pool(lambda i: "403", n=500)
        self.assertTrue(waf)
        self.assertFalse(unreachable)
        self.assertLess(stats["requests"], 500)
        (waf, _, _), _ = await run_pool(lambda i: "redirect", n=500)
        self.assertTrue(waf)

    async def test_hits_from_every_worker_are_kept(self):
        (_, _, found), _ = await run_pool(lambda i: "hit" if i % 50 == 0 else "ok", n=200)
        self.assertEqual(sorted(h["path"] for h in found), ["/p0", "/p100", "/p150", "/p50"])


class UnreachableResultTests(unittest.IsolatedAsyncioTestCase):
    async def test_the_result_says_so_and_stays_a_lower_bound(self):
        baseline = {"waf_blocked": False, "waf_on_baseline": False, "returns_403": False, "returns_200": False,
                    "hashes_200": set()}

        async def down(*a, **k):
            raise OSError("timed out")

        with mock.patch.object(sf, "afetch", down), \
                mock.patch.object(sf, "_get_baseline", mock.AsyncMock(return_value=baseline)):
            out = await sf._run_async("acme.com", paths(400), 2000, 0.0, ["common"])
        self.assertTrue(out["unreachable"])
        self.assertEqual(out["requests_made"], 0)
        self.assertLess(out["probe_errors"], 400)
        self.assertTrue(any("stopped answering reliably" in f for f in out["findings"]))
        self.assertEqual(out["status"], "ok")


if __name__ == "__main__":
    unittest.main()
