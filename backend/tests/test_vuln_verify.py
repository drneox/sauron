import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import yaml
from tortoise import Tortoise

import vuln_alerts
from db import AuditEvent, VulnAlert, VulnCheckResult
from modules import vuln_verify

CVE = "CVE-2026-151070"

GOOD = """
id: whatever
info:
  name: PHP 8.2.x below 8.2.37
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: regex
        part: header
        regex:
          - '(?i)x-powered-by:\\s*php/8\\.2\\.([0-9]|[0-2][0-9]|3[0-6])\\b'
"""


def variant(**http):
    doc = yaml.safe_load(GOOD)
    doc["http"][0].update(http)
    return yaml.safe_dump(doc)


UNSAFE_OFFICIAL = """
id: CVE-2026-151070
info:
  name: Example product path traversal
  severity: critical
http:
  - method: GET
    path:
      - "{{BaseURL}}/static/..%2f..%2fconfig/settings.ini"
    matchers:
      - type: word
        part: body
        words: ["[settings]"]
"""

class ValidatorTests(unittest.TestCase):
    def test_matchers_are_joined_with_and_unless_the_template_says_otherwise(self):
        two = variant(matchers=[{"type": "status", "status": [200]},
                                {"type": "word", "part": "body", "words": ["Drupal 10"]}])
        template, errors = vuln_verify.validate(two, CVE)
        self.assertEqual(errors, [])
        self.assertEqual(template["http"][0]["matchers-condition"], "and")  # nuclei alone would use "or"
        explicit = variant(**{"matchers-condition": "or"}, matchers=[{"type": "word", "words": ["a"]}])
        self.assertEqual(vuln_verify.validate(explicit, CVE)[0]["http"][0]["matchers-condition"], "or")
        self.assertIsNone(vuln_verify.validate(variant(**{"matchers-condition": "xor"}), CVE)[0])

    def test_a_banner_check_is_accepted_and_rebuilt(self):
        template, errors = vuln_verify.validate(GOOD, CVE)
        self.assertEqual(errors, [])
        self.assertEqual(template["id"], "sauron-verify-cve-2026-151070")  # the model's id is not trusted
        self.assertEqual(template["http"][0]["method"], "GET")
        self.assertEqual(template["info"]["author"], "sauron-asm")

    def test_what_is_rejected(self):
        bad = {
            "post": variant(method="POST"),
            "raw request": variant(raw=["GET / HTTP/1.1"]),
            "body": variant(body="a=b"),
            "payloads": variant(payloads={"x": ["1"]}),
            "traversal": variant(path=["{{BaseURL}}/a%2e%2e/etc/passwd"]),
            "dotdot": variant(path=["{{BaseURL}}/../../x"]),
            "quote": variant(path=["{{BaseURL}}/?q='"]),
            "other host": variant(path=["http://evil.example/"]),
            "helper function": variant(path=["{{base64('x')}}"]),
            "oast": variant(path=["{{BaseURL}}/{{interactsh-url}}"]),
            "jndi header": variant(headers={"X-Api": "${jndi:ldap://x/a}"}),
            "dsl matcher": variant(matchers=[{"type": "dsl", "dsl": ["status_code==200"]}]),
            "no matchers": variant(matchers=[]),
            "bad regex": variant(matchers=[{"type": "regex", "regex": ["(unclosed"]}]),
            "unknown key": variant(unsafe=True),
        }
        for name, text in bad.items():
            template, errors = vuln_verify.validate(text, CVE)
            self.assertIsNone(template, name)
            self.assertTrue(errors, name)

    def test_other_protocols_and_oversize_are_rejected(self):
        for protocol in ("code", "javascript", "headless", "network", "dns", "file"):
            doc = yaml.safe_load(GOOD) | {protocol: [{"x": 1}]}
            self.assertIsNone(vuln_verify.validate(yaml.safe_dump(doc), CVE)[0], protocol)
        self.assertIsNone(vuln_verify.validate(GOOD + "# " + "x" * 7000, CVE)[0])
        self.assertIsNone(vuln_verify.validate("not: [valid", CVE)[0])
        self.assertIsNone(vuln_verify.validate("- just\n- a list", CVE)[0])

    def test_blocked_tags(self):
        doc = yaml.safe_load(GOOD)
        doc["info"]["tags"] = "cve,intrusive"
        self.assertIsNone(vuln_verify.validate(yaml.safe_dump(doc), CVE)[0])

    def test_an_official_template_that_exploits_is_not_used(self):
        official = """
id: CVE-2026-53519
info:
  name: Path Traversal
  severity: critical
http:
  - method: GET
    path:
      - "{{BaseURL}}/dashboard%2e%2e/data/config.yaml"
    matchers:
      - type: word
        part: body
        words: ["jwt_secret_key:"]
"""
        template, errors = vuln_verify.validate(official, "CVE-2026-53519")
        self.assertIsNone(template)
        self.assertTrue(any("attack" in e for e in errors))

    def test_find_official(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "http" / "cves" / "2026" / f"{CVE}.yaml"
            target.parent.mkdir(parents=True)
            target.write_text(GOOD)
            with patch.dict("os.environ", {"NUCLEI_TEMPLATES_DIR": tmp}):
                self.assertEqual(vuln_verify.find_official(CVE), target)
                self.assertIsNone(vuln_verify.find_official("CVE-2026-1"))


class GenerateTests(unittest.IsolatedAsyncioTestCase):
    def reply(self, content):
        resp = unittest.mock.MagicMock(status_code=200)
        resp.json.return_value = {"choices": [{"message": {"content": content}}]}
        return resp

    async def run_generate(self, *contents):
        import json
        http = AsyncMock()
        http.post.side_effect = [self.reply(c if isinstance(c, str) else json.dumps(c)) for c in contents]
        with patch.dict("os.environ", {"AI_API_KEY": "k"}):
            return await vuln_verify.generate(http, CVE, "t", "d", [], ""), http

    async def test_valid_answer(self):
        (template, why), _ = await self.run_generate({"verifiable": True, "reason": "", "template": GOOD})
        self.assertIsNotNone(template)

    async def test_model_says_not_verifiable(self):
        (template, why), _ = await self.run_generate({"verifiable": False, "reason": "memory corruption"})
        self.assertEqual((template, why), (None, "memory corruption"))

    async def test_rejected_template_gets_one_retry_with_the_complaint(self):
        bad = {"verifiable": True, "template": variant(method="POST")}
        (template, why), http = await self.run_generate(bad, bad)
        self.assertIsNone(template)
        self.assertIn("POST", why)
        self.assertEqual(http.post.await_count, 2)
        self.assertIn("validator rejected", http.post.await_args.kwargs["json"]["messages"][-1]["content"])

    async def test_without_a_key_nothing_is_sent(self):
        http = AsyncMock()
        with patch.dict("os.environ", {"AI_API_KEY": ""}):
            template, why = await vuln_verify.generate(http, CVE, "t", "d", [], "")
        self.assertIsNone(template)
        http.post.assert_not_awaited()


class WorkflowTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.alert = await VulnAlert.create(
            cve_id=CVE, title="t", description="d",
            affected=[{"tech": "PHP", "comparable": True, "product": "PHP", "default": "unaffected",
                       "versions": [{"version": "0", "lessThan": "8.2.37"}]}])
        self.inventory = [{"host": "a.example.com", "company": "c", "company_id": 1, "tech": "PHP", "version": "8.2.1"},
                          {"host": "b.example.com", "company": "c", "company_id": 1, "tech": "PHP", "version": "8.4.29"}]

    async def asyncTearDown(self):
        vuln_alerts._checking.clear()  # a mocked queue never runs the job that clears it
        await Tortoise.close_connections()

    async def prepare(self, generated=None, why="not verifiable"):
        with patch.object(vuln_verify, "find_official", return_value=None), \
                patch.object(vuln_verify, "generate", AsyncMock(return_value=(generated, why))):
            return await vuln_alerts.prepare_check(CVE)

    async def test_nothing_runs_before_approval(self):
        template, _ = vuln_verify.validate(GOOD, CVE)
        alert = await self.prepare(template)
        self.assertEqual((alert.check_status, alert.check_source), ("pending", "ai"))
        with self.assertRaises(vuln_alerts.CheckError):
            await vuln_alerts.request_check_run(AsyncMock(), CVE, self.inventory)

    async def test_an_unavailable_check_drops_the_results_of_the_old_template(self):
        from datetime import datetime, timezone
        await VulnCheckResult.create(alert=self.alert, host="a.example.com", status="not_confirmed",
                                     detail="x", template_hash="old", checked_at=datetime.now(timezone.utc))
        alert = await self.prepare(None, why="No se puede verificar desde fuera.")
        self.assertEqual(alert.check_status, "unavailable")
        self.assertEqual(await VulnCheckResult.filter(alert_id=alert.id).count(), 0)

    async def test_approval_is_bound_to_the_text_that_was_reviewed(self):
        template, _ = vuln_verify.validate(GOOD, CVE)
        alert = await self.prepare(template)
        with self.assertRaises(vuln_alerts.CheckError):
            await vuln_alerts.approve_check(CVE, "0" * 64, "me@example.com")
        approved = await vuln_alerts.approve_check(CVE, alert.check_hash, "me@example.com")
        self.assertEqual((approved.check_status, approved.check_by), ("approved", "me@example.com"))

    async def test_run_checks_only_the_hosts_that_may_have_the_flaw(self):
        template, _ = vuln_verify.validate(GOOD, CVE)
        alert = await self.prepare(template)
        await vuln_alerts.approve_check(CVE, alert.check_hash, "me")
        queue = AsyncMock()
        self.assertEqual(await vuln_alerts.request_check_run(queue, CVE, self.inventory), 1)  # b is patched
        job = queue.enqueue_job.await_args.args[1]
        with patch.object(vuln_verify, "run_check", AsyncMock(
                return_value={"a.example.com": {"status": "confirmed", "detail": "x"}})) as run:
            await job()
        self.assertEqual(run.await_args.args[2], ["a.example.com"])
        saved = await VulnCheckResult.get()
        self.assertEqual((saved.host, saved.status, saved.template_hash), ("a.example.com", "confirmed", alert.check_hash))
        self.assertIsNone(vuln_alerts.checking(CVE))

    async def prepare_with_official(self, raw, generated=None, why="not verifiable"):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / f"{CVE}.yaml"
            target.write_text(raw)
            with patch.object(vuln_verify, "find_official", return_value=target), \
                    patch.object(vuln_verify, "generate", AsyncMock(return_value=(generated, why))) as gen:
                return await vuln_alerts.prepare_check(CVE), gen

    async def test_an_official_template_that_is_not_read_only_is_kept_for_manual_download_only(self):
        alert, gen = await self.prepare_with_official(UNSAFE_OFFICIAL)
        self.assertEqual((alert.check_status, alert.check_source), ("manual", "official"))
        self.assertEqual(alert.check_template, UNSAFE_OFFICIAL)              # unchanged, as published
        self.assertEqual(alert.check_hash, vuln_verify.digest(UNSAFE_OFFICIAL))
        self.assertEqual(alert.check_note, "; ".join(vuln_verify.validate(UNSAFE_OFFICIAL, CVE)[1]))
        gen.assert_not_awaited()
        out = vuln_alerts.serialize(alert, self.inventory)
        self.assertEqual(out["check"]["template"], UNSAFE_OFFICIAL)         # the download needs the text

    async def test_a_manual_template_can_never_be_approved_or_run(self):
        alert, _ = await self.prepare_with_official(UNSAFE_OFFICIAL)
        with self.assertRaises(vuln_alerts.CheckError):
            await vuln_alerts.approve_check(CVE, alert.check_hash, "me@example.com")
        with self.assertRaises(vuln_alerts.CheckError):
            await vuln_alerts.request_check_run(AsyncMock(), CVE, self.inventory)
        self.assertEqual((await VulnAlert.get(id=alert.id)).check_status, "manual")

    async def test_a_manual_template_is_never_picked_up_by_the_automatic_pass(self):
        await self.prepare_with_official(UNSAFE_OFFICIAL)
        queue = AsyncMock()
        stats = await vuln_alerts.auto_verify(queue, self.inventory, auto=True)
        self.assertEqual(stats, {"prepared": 0, "approved": 0, "queued_hosts": 0})
        queue.enqueue_job.assert_not_awaited()

    async def test_automatic_preparation_audits_manual_without_approval(self):
        queue = AsyncMock()
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / f"{CVE}.yaml"
            target.write_text(variant(method="POST"))
            with patch.object(vuln_verify, "find_official", return_value=target):
                stats = await vuln_alerts.auto_verify(queue, self.inventory, auto=True)
        self.assertEqual(stats, {"prepared": 1, "approved": 0, "queued_hosts": 0})
        queue.enqueue_job.assert_not_awaited()
        event = await AuditEvent.get(action="vuln_alerts.check.prepare", target=CVE)
        self.assertEqual(event.detail, {"source": "official", "status": "manual"})

    async def test_rejected_official_is_preserved_without_ai_fallback(self):
        raw = variant(method="POST").replace("\n", "\r\n")
        alert, gen = await self.prepare_with_official(raw)
        gen.assert_not_awaited()
        self.assertEqual((alert.check_status, alert.check_template), ("manual", raw))
        self.assertEqual(alert.check_hash, vuln_verify.digest(raw))
        self.assertIn("method POST", alert.check_note)

    async def test_run_revalidates_before_invoking_nuclei(self):
        with patch.object(vuln_verify, "_nuclei_available") as binary:
            for method in ("OPTIONS", "POST"):
                with self.assertRaisesRegex(ValueError, f"method {method}"):
                    await vuln_verify.run_check(variant(method=method), CVE, ["a.example.com"])
            binary.assert_not_called()

    async def test_queued_job_skips_a_replaced_check(self):
        alert, _ = await self.prepare_with_official(GOOD)
        await vuln_alerts.approve_check(CVE, alert.check_hash, "me@example.com")
        queue = AsyncMock()
        await vuln_alerts.request_check_run(queue, CVE, self.inventory)
        await vuln_alerts.reject_check(CVE)
        await self.prepare_with_official(UNSAFE_OFFICIAL)
        with patch.object(vuln_verify, "run_check") as run:
            await queue.enqueue_job.await_args.args[1]()
            run.assert_not_awaited()

    async def test_without_an_official_template_there_is_nothing_to_download(self):
        alert = await self.prepare(None, "memory corruption cannot be seen from outside")
        self.assertEqual((alert.check_status, alert.check_template), ("unavailable", ""))

    async def test_a_valid_official_template_is_still_an_approvable_check_not_a_manual_one(self):
        alert, gen = await self.prepare_with_official(GOOD)
        self.assertEqual((alert.check_status, alert.check_source), ("pending", "official"))
        gen.assert_not_awaited()

    async def test_discarding_a_manual_template_clears_it(self):
        await self.prepare_with_official(UNSAFE_OFFICIAL)
        await vuln_alerts.reject_check(CVE)
        alert = await VulnAlert.get()
        self.assertEqual((alert.check_status, alert.check_template), ("rejected", ""))

    async def test_unavailable_keeps_the_reason(self):
        alert = await self.prepare(None, "memory corruption cannot be seen from outside")
        self.assertEqual(alert.check_status, "unavailable")
        self.assertIn("memory corruption", alert.check_note)

    async def test_rejecting_clears_template_and_results(self):
        template, _ = vuln_verify.validate(GOOD, CVE)
        alert = await self.prepare(template)
        await VulnCheckResult.create(alert=alert, host="a", status="confirmed", checked_at=alert.created_at)
        await vuln_alerts.reject_check(CVE)
        alert = await VulnAlert.get()
        self.assertEqual((alert.check_status, alert.check_template), ("rejected", ""))
        self.assertEqual(await VulnCheckResult.all().count(), 0)


if __name__ == "__main__":
    unittest.main()


class ReachableBaseTests(unittest.TestCase):
    def fetch(self, final_url):
        import httpx
        resp = httpx.Response(200, request=httpx.Request("GET", final_url))
        return patch.object(vuln_verify.common, "fetch", return_value=resp)

    def test_redirect_within_the_same_site_moves_the_base(self):
        with self.fetch("https://www.acme.com/"):
            self.assertEqual(vuln_verify._reachable_base_url("acme.com"), ("https://www.acme.com", ""))

    def test_redirect_to_another_registered_domain_is_not_followed(self):
        with self.fetch("https://login.other.net/"):
            self.assertEqual(vuln_verify._reachable_base_url("acme.com"), ("https://acme.com", ""))

    def test_no_redirect_keeps_the_host(self):
        with self.fetch("https://acme.com/"):
            self.assertEqual(vuln_verify._reachable_base_url("acme.com"), ("https://acme.com", ""))


class ClipTests(unittest.TestCase):
    def test_short_text_is_untouched_and_long_text_ends_on_a_boundary(self):
        self.assertEqual(vuln_verify.clip("corto"), "corto")
        long = "Primera frase completa. " * 40
        out = vuln_verify.clip(long, 100)
        self.assertTrue(out.endswith("completa."), out)
        self.assertLessEqual(len(out), 100)
        words = vuln_verify.clip("palabra " * 100, 50)
        self.assertTrue(words.endswith("palabra…"), words)


class AutoVerifyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.alert = await VulnAlert.create(
            cve_id=CVE, title="t", description="d",
            affected=[{"tech": "PHP", "comparable": True, "product": "PHP", "default": "unaffected",
                       "versions": [{"version": "0", "lessThan": "8.2.37"}]}])
        self.inventory = [{"host": h, "company": "c", "company_id": 1, "tech": "PHP", "version": "8.2.1"}
                          for h in ("a.example.com", "b.example.com")]
        self.template, _ = vuln_verify.validate(GOOD, CVE)
        self.queue = AsyncMock()

    async def asyncTearDown(self):
        vuln_alerts._checking.clear()  # a mocked queue never runs the job that clears it
        await Tortoise.close_connections()

    def generating(self, template):
        return patch.multiple(vuln_verify, find_official=lambda cve: None,
                              generate=AsyncMock(return_value=(template, "razón")))

    async def approve(self):
        text = vuln_verify.dump(self.template)
        await VulnAlert.filter(id=self.alert.id).update(
            check_status="approved", check_source="ai", check_template=text, check_hash=vuln_verify.digest(text))
        return vuln_verify.digest(text)

    async def test_off_by_default_nothing_is_written_or_approved(self):
        with self.generating(self.template):
            stats = await vuln_alerts.auto_verify(self.queue, self.inventory, auto=False)
        self.assertEqual(stats, {"prepared": 0, "approved": 0, "queued_hosts": 0})
        self.assertEqual((await VulnAlert.get(id=self.alert.id)).check_status, "none")

    async def test_auto_writes_approves_and_queues_the_exposed_hosts(self):
        with self.generating(self.template):
            stats = await vuln_alerts.auto_verify(self.queue, self.inventory, auto=True)
        alert = await VulnAlert.get(id=self.alert.id)
        self.assertEqual((alert.check_status, alert.check_by), ("approved", vuln_alerts.AUTO_APPROVER))
        self.assertEqual(stats, {"prepared": 1, "approved": 1, "queued_hosts": 2})
        self.queue.enqueue_job.assert_awaited_once()

    async def test_a_check_that_is_not_verifiable_stays_unavailable_and_is_not_retried(self):
        with self.generating(None):
            await vuln_alerts.auto_verify(self.queue, self.inventory, auto=True)
        self.assertEqual((await VulnAlert.get(id=self.alert.id)).check_status, "unavailable")
        gen = AsyncMock(return_value=(self.template, ""))
        with patch.object(vuln_verify, "find_official", return_value=None), patch.object(vuln_verify, "generate", gen):
            await vuln_alerts.auto_verify(self.queue, self.inventory, auto=True)
        gen.assert_not_awaited()

    async def test_a_check_a_person_rejected_is_never_reapproved(self):
        await VulnAlert.filter(id=self.alert.id).update(check_status="rejected")
        with self.generating(self.template):
            await vuln_alerts.auto_verify(self.queue, self.inventory, auto=True)
        self.assertEqual((await VulnAlert.get(id=self.alert.id)).check_status, "rejected")

    async def test_alerts_without_exposed_hosts_are_left_alone(self):
        with self.generating(self.template):
            stats = await vuln_alerts.auto_verify(self.queue, [], auto=True)
        self.assertEqual(stats["prepared"], 0)

    async def test_only_hosts_without_a_result_for_this_template_are_queued(self):
        from datetime import datetime, timezone
        digest = await self.approve()
        await VulnCheckResult.create(alert=self.alert, host="a.example.com", status="not_confirmed", detail="",
                                     template_hash=digest, checked_at=datetime.now(timezone.utc))
        self.assertEqual(await vuln_alerts.request_check_run(self.queue, CVE, self.inventory, only_new=True), 1)
        job = self.queue.enqueue_job.await_args.args[1]
        with patch.object(vuln_verify, "run_check", AsyncMock(
                return_value={"b.example.com": {"status": "not_confirmed", "detail": ""}})) as run:
            await job()
        self.assertEqual(run.await_args.args[2], ["b.example.com"])  # a is never re-run

    async def test_nothing_new_means_nothing_queued(self):
        from datetime import datetime, timezone
        digest = await self.approve()
        for h in ("a.example.com", "b.example.com"):
            await VulnCheckResult.create(alert=self.alert, host=h, status="confirmed", detail="",
                                         template_hash=digest, checked_at=datetime.now(timezone.utc))
        stats = await vuln_alerts.auto_verify(self.queue, self.inventory, auto=False)
        self.assertEqual(stats["queued_hosts"], 0)
        self.queue.enqueue_job.assert_not_awaited()

    async def test_a_changed_template_checks_every_host_again(self):
        from datetime import datetime, timezone
        await self.approve()
        await VulnCheckResult.create(alert=self.alert, host="a.example.com", status="confirmed", detail="",
                                     template_hash="an-older-template", checked_at=datetime.now(timezone.utc))
        self.assertEqual(await vuln_alerts.request_check_run(self.queue, CVE, self.inventory, only_new=True), 2)
