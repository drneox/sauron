import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import yaml
from tortoise import Tortoise

import vuln_alerts
from db import VulnAlert, VulnCheckResult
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


class ValidatorTests(unittest.TestCase):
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
