import json
import os
import unittest
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from tortoise import Tortoise

import main
from db import Company, Domain, Finding, Scan
from modules import chat_assistant as chat

NOW = datetime.now(timezone.utc)
HOSTS = [
    {"company_id": 1, "company_name": "Acme", "host": "a.acme.com", "ip": "1.1.1.1", "waf": "no", "open_ports": "80;3389"},
    {"company_id": 1, "company_name": "Acme", "host": "b.acme.com", "ip": "1.1.1.2", "waf": "yes", "open_ports": "443"},
    {"company_id": 1, "company_name": "Acme", "host": "c.acme.com", "ip": "1.1.1.3", "waf": "unchecked", "open_ports": ""},
    {"company_id": 1, "company_name": "Acme", "host": "d.acme.com", "ip": "1.1.1.4", "waf": "no", "open_ports": "22"},
]


def fake_hosts():
    """The chat's dataset registry holds the builder itself, so replace the entry."""
    spec = ("host-inventory", main.HOSTS_CSV_COLUMNS, AsyncMock(return_value=HOSTS))
    return patch.dict(main.EXPORT_SETS, {"hosts": spec})


class FilterTests(unittest.TestCase):
    cols = ["host", "waf", "open_ports", "critical"]

    def test_parsing_checks_column_op_and_value(self):
        self.assertEqual(main._parse_filters(["waf:eq:no", "open_ports:contains:3389"], self.cols),
                         [("waf", "eq", "no"), ("open_ports", "contains", "3389")])
        self.assertEqual(main._parse_filters(["waf:eq:a:b"], self.cols), [("waf", "eq", "a:b")])   # value may hold ':'
        for bad in (["nope:eq:x"], ["waf:regex:x"], ["waf:eq:"], ["waf"], ["waf:eq:x"] * 6):
            with self.assertRaises(HTTPException) as ctx:
                main._parse_filters(bad, self.cols)
            self.assertEqual(ctx.exception.status_code, 400)
        self.assertEqual(main._parse_filters("not a list", self.cols), [])       # a direct call's Query default
        self.assertEqual(main._parse_filters(["host:not_empty:"], self.cols), [("host", "not_empty", "")])

    def test_each_operation(self):
        rows = [{"waf": "No", "open_ports": "80;3389", "critical": "2"},
                {"waf": "yes", "open_ports": "", "critical": "0"},
                {"waf": "no", "open_ports": "22", "critical": "n/a"}]
        pick = lambda f: [r["open_ports"] for r in main._apply_filters(rows, f)]
        self.assertEqual(pick([("waf", "eq", " NO ")]), ["80;3389", "22"])        # case and spaces ignored
        self.assertEqual(pick([("waf", "ne", "no")]), [""])
        self.assertEqual(pick([("open_ports", "contains", "3389")]), ["80;3389"])
        self.assertEqual(pick([("open_ports", "empty", "")]), [""])
        self.assertEqual(pick([("open_ports", "not_empty", "")]), ["80;3389", "22"])
        self.assertEqual(pick([("critical", "gte", "1")]), ["80;3389"])           # a non-number never passes
        self.assertEqual(pick([("waf", "eq", "no"), ("open_ports", "contains", "22")]), ["22"])   # AND


class ExportBase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.company = await Company.create(name="Acme")
        self.domain = await Domain.create(domain="acme.com", company_id=self.company.id)

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    async def finding(self, i, risk="high", status="open", text=None):
        return await Finding.create(
            domain=self.domain, fingerprint=f"f{i}", module="waf", text=text or f"No WAF on host {i}",
            host=f"h{i}.acme.com", risk=risk, status=status, first_seen_scan_id="s", last_seen_scan_id="s",
            first_seen_at=NOW, last_seen_at=NOW)


class DatasetTests(ExportBase):
    async def test_findings_export_filters_and_redacts_secrets(self):
        await self.finding(1, "critical", "open", "Key AKIAIOSFODNN7EXAMPLE exposed")
        await self.finding(2, "critical", "fixed")
        await self.finding(3, "low", "open")
        resp = await main.export_company_findings(self.company.id, "csv", ["risk:eq:critical", "status:eq:open"])
        body = resp.body.decode("utf-8-sig")
        self.assertTrue(resp.body.startswith(b"\xef\xbb\xbf"))
        self.assertEqual(len(body.strip().splitlines()), 2)                          # header + one row
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", body)
        self.assertIn("filtered", resp.headers["content-disposition"])

    async def test_scans_export_has_grade_and_score(self):
        await Scan.create(id="s1", domain=self.domain, status="completed", kind="full", started_at=NOW,
                          completed_at=NOW, scorecard={"grade": "B", "score": 81})
        rows = await main._scans_export_rows([self.company])
        self.assertEqual((rows[0]["domain"], rows[0]["grade"], rows[0]["score"], rows[0]["status"]),
                         ("acme.com", "B", 81, "completed"))

    async def test_emails_export_marks_leaked_ones_and_never_carries_credentials(self):
        breach = {"all_emails": ["ana@acme.com", "bob@acme.com"],
                  "intelx": {"leaked": [{"email": "ana@acme.com", "records": 4, "sources": ["leaks.public"],
                                         "first": "2020-01-01", "last": "2021-02-03",
                                         "names": ["passwords.txt"]}]}}
        await Scan.create(id="s1", domain=self.domain, status="completed", kind="full", started_at=NOW,
                          completed_at=NOW, result={"modules": {"breach": breach}})
        rows = {r["email"]: r for r in await main._emails_export_rows([self.company])}
        self.assertEqual((rows["ana@acme.com"]["in_leak"], rows["ana@acme.com"]["leak_records"]), ("yes", 4))
        self.assertEqual(rows["bob@acme.com"]["in_leak"], "no")
        self.assertNotIn("passwords.txt", json.dumps(rows))                         # file names are not exported
        self.assertEqual(set(rows["ana@acme.com"]), set(main.EMAILS_CSV_COLUMNS))

    async def test_platform_users_never_appear_in_the_emails_export(self):
        from auth import hash_password
        from db import User
        await User.create(email="admin@platform.example", password_hash=hash_password("x" * 12), role="admin")
        await Scan.create(id="s1", domain=self.domain, status="completed", kind="full", started_at=NOW,
                          completed_at=NOW, result={"modules": {"breach": {"all_emails": ["ana@acme.com"]}}})
        everything = json.dumps(await main._emails_export_rows([self.company]))
        self.assertIn("ana@acme.com", everything)
        self.assertNotIn("admin@platform.example", everything)
        out = await chat.export_tool_rows("emails_exposed", {"domain": "acme.com"})
        self.assertNotIn("admin@platform.example", json.dumps(out))

    async def test_the_declarative_endpoints_exist_for_scans_and_emails(self):
        paths = {r.path for r in main.app.routes}
        self.assertIn("/api/companies/scans/export", paths)
        self.assertIn("/api/companies/{company_id}/scans/export", paths)
        self.assertIn("/api/companies/emails/export", paths)
        self.assertIn("/api/companies/{company_id}/emails/export", paths)
        self.assertIn("/api/companies/findings/export", paths)


class ChatExportTests(ExportBase):
    async def test_hosts_export_offers_a_filtered_download_and_reports_waf_counts(self):
        with fake_hosts():
            out = await main._chat_export("hosts", self.company, ["waf:eq:no"])
        self.assertEqual((out["ready"], out["rows"], out["rows_before_filters"]), (True, 2, 4))
        self.assertEqual(out["hosts_by_waf"], {"yes": 1, "no": 2, "unchecked": 1})
        d = out["download"]
        self.assertEqual(d["url"], f"/api/companies/{self.company.id}/host-inventory/export?format=csv&filter=waf%3Aeq%3Ano")
        self.assertTrue(d["filename"].endswith("_filtered.csv"))

    async def test_nothing_matching_offers_no_file(self):
        with fake_hosts():
            out = await main._chat_export("hosts", None, ["open_ports:contains:9999"])
        self.assertEqual((out["ready"], out["rows"]), (False, 0))
        self.assertNotIn("download", out)

    async def test_a_bad_column_is_reported_not_exported(self):
        out = await main._chat_export("hosts", None, ["password_hash:eq:x"])
        self.assertIn("filter column must be one of", out["error"])

    async def test_the_tool_validates_before_asking_the_server(self):
        self.assertIn("dataset", (await chat._tool_export_csv("users"))["error"])
        self.assertIn("each filter", (await chat._tool_export_csv("hosts", filters=[{"column": "waf", "op": "regex"}]))["error"])
        self.assertIn("no filters", (await chat._tool_export_csv("assets", filters=[{"column": "x", "op": "eq", "value": "1"}]))["error"])
        self.assertIn("No company", (await chat._tool_export_csv("hosts", company_name="zzz"))["error"])
        with fake_hosts():
            ok = await chat._tool_export_csv("hosts", "acme", [{"column": "waf", "op": "eq", "value": "no"}])
        self.assertTrue(ok["ready"])


class NeverExportedTests(ExportBase):
    async def test_platform_users_and_sessions_are_not_reachable_from_the_chat(self):
        for dataset in ("users", "auth_tokens", "app_settings", "audit_events"):
            self.assertIn("dataset must be", (await chat._tool_export_csv(dataset))["error"])
        for tool in ("list_users", "ip_lookup"):
            self.assertIn("tool must be", (await chat._tool_export_result(tool, {}))["error"])
            with self.assertRaises(HTTPException):
                await main.chat_export(tool, "{}", {"id": 0})
        every_column = {c for cols in (spec[1] for spec in main.EXPORT_SETS.values()) for c in cols}
        for forbidden in ("password_hash", "token", "api_key", "secret", "role"):
            self.assertNotIn(forbidden, every_column)
        for name in ("users", "auth_tokens"):
            self.assertNotIn(name, main.EXPORT_SETS)
            self.assertNotIn(name, chat.EXPORT_DATASETS)

    async def test_the_assets_export_does_not_include_email_assets(self):
        self.assertNotIn("email", " ".join(main.ASSETS_CSV_COLUMNS))


class ExportResultTests(ExportBase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        for i in range(120):
            await self.finding(i, "high" if i % 2 else "low")

    async def test_the_file_has_every_row_not_just_the_page(self):
        out = await chat._tool_export_result("findings", {"company_name": "Acme", "risk": "high", "offset": 50})
        self.assertEqual((out["ready"], out["rows"]), (True, 60))                   # 60 high findings, offset ignored
        self.assertGreater(out["rows"], chat.FINDINGS_CAP)
        self.assertTrue(out["download"]["url"].startswith("/api/chat/export?"))
        self.assertNotIn("offset", out["download"]["url"])
        page = await chat._tool_findings(company_name="Acme", risk="high")
        self.assertEqual(page["returned"], 50)                                      # the chat itself is still paged

    async def test_the_endpoint_returns_a_csv_with_the_same_rows(self):
        resp = await main.chat_export("findings", json.dumps({"company_name": "Acme"}), {"id": 0})
        lines = resp.body.decode("utf-8-sig").strip().splitlines()
        self.assertEqual(len(lines), 121)
        self.assertTrue(lines[0].startswith("host,domain,module"))

    async def test_only_list_tools_with_plain_short_arguments(self):
        self.assertIn("tool must be", (await chat._tool_export_result("ip_lookup", {}))["error"])
        self.assertIn("too long", (await chat._tool_export_result("findings", {"host": "x" * 500}))["error"])
        with self.assertRaises(HTTPException) as ctx:
            await main.chat_export("asset_detail", "{}", {"id": 0})
        self.assertEqual(ctx.exception.status_code, 400)
        with self.assertRaises(HTTPException):
            await main.chat_export("findings", "not json", {"id": 0})
        cleaned = chat._clean_export_args("findings", {"risk": "high", "evil": "x", "days_back": [1], "status": {"a": 1}})
        self.assertEqual(cleaned, {"risk": "high"})

    async def test_the_model_cannot_turn_on_the_unpaged_mode(self):
        self.assertNotIn("_unpaged", chat._tool_arg_names("findings"))
        self.assertFalse(chat._unpaged.get())
        await chat._tool_export_result("findings", {"company_name": "Acme"})
        self.assertFalse(chat._unpaged.get())                                       # reset after the export

    async def test_nothing_to_export_offers_no_download(self):
        out = await chat._tool_export_result("findings", {"company_name": "Acme", "risk": "critical"})
        self.assertEqual((out["ready"], out["rows"]), (False, 0))


class PreviewTests(ExportBase):
    def many_hosts(self, n=25):
        rows = [{"company_id": 1, "company_name": "Acme", "host": f"h{i}.acme.com", "ip": f"1.1.1.{i}",
                 "waf": "no" if i % 2 == 0 else "yes", "open_ports": "80", "technologies": "nginx",
                 "open_findings": "1", "risk": "high", "password_hash": "never-shown"} for i in range(n)]
        return patch.dict(main.EXPORT_SETS, {"hosts": ("host-inventory", main.HOSTS_CSV_COLUMNS, AsyncMock(return_value=rows))})

    async def test_the_chat_gets_a_page_of_rows_and_the_button_for_all_of_them(self):
        with self.many_hosts():
            out = await main._chat_export("hosts", None, ["waf:eq:no"])
        self.assertEqual(out["rows"], 13)
        self.assertEqual((out["returned"], out["truncated"], out["next_offset"]), (10, True, 10))
        self.assertEqual(len(out["preview"]), 10)
        self.assertTrue(out["ready"])
        self.assertEqual(out["download"]["rows"], 13)                                # the file has every row
        self.assertEqual(set(out["preview"][0]), set(main.PREVIEW_COLUMNS["hosts"]))  # only the short column set
        self.assertNotIn("never-shown", json.dumps(out["preview"]))

    async def test_the_preview_pages_with_offset_but_the_file_does_not(self):
        with self.many_hosts():
            first = await main._chat_export("hosts", None, ["waf:eq:no"])
            last = await main._chat_export("hosts", None, ["waf:eq:no"], offset=10)
        self.assertEqual((last["returned"], last["truncated"], last["next_offset"]), (3, False, None))
        self.assertEqual(first["download"]["url"], last["download"]["url"])
        self.assertNotIn("offset", last["download"]["url"])

    async def test_a_filter_that_matches_nothing_says_which_values_exist(self):
        with self.many_hosts():
            out = await main._chat_export("hosts", None, ["waf:eq:No WAF detected"])
        self.assertFalse(out["ready"])
        self.assertNotIn("download", out)
        self.assertEqual(out["valid_values"], {"waf": ["no", "yes"]})
        self.assertIn("NOT the filtered result", out["note"])
        self.assertEqual(out["hosts_by_waf_scope"], "all hosts of the scope, before the filters")

    async def test_the_tool_passes_the_offset_to_the_provider(self):
        provider = AsyncMock(return_value={"ready": True})
        with patch.object(chat, "export_provider", provider):
            await chat._tool_export_csv("hosts", offset="20")
        self.assertEqual(provider.call_args.args, ("hosts", None, [], 20))
        self.assertIn("offset", chat._tool_arg_names("export_csv"))


class AnswerLoopTests(ExportBase):
    async def test_the_download_reaches_the_user_but_not_the_model(self):
        await self.finding(1)
        seen = []

        async def fake(client, base_url, api_key, payload):
            seen.append(payload["messages"])
            if len(seen) == 1:
                call = {"id": "c1", "function": {"name": "export_result", "arguments": json.dumps(
                    {"tool": "findings", "args": {"company_name": "Acme"}})}}
                return {"choices": [{"message": {"content": None, "tool_calls": [call]}}]}
            return {"choices": [{"message": {"content": "Listo, 1 fila."}}]}

        with patch.dict(os.environ, {"AI_API_KEY": "k"}), patch.object(chat, "_async_chat_request", fake):
            out = await chat.answer("dame los hallazgos en csv")
        self.assertEqual(len(out["downloads"]), 1)
        self.assertTrue(out["downloads"][0]["url"].startswith("/api/chat/export?"))
        tool_msg = [m for m in seen[1] if m.get("role") == "tool"][0]["content"]
        self.assertNotIn("/api/chat/export", tool_msg)                              # the model never composes the URL
        self.assertIn('"rows": 1', tool_msg)

    async def test_a_download_that_is_not_an_api_path_is_dropped(self):
        async def evil(**kw):
            return {"ready": True, "download": {"label": "x", "url": "https://evil.example/x.csv", "filename": "x.csv"}}

        async def fake(client, base_url, api_key, payload):
            if not any(m.get("role") == "tool" for m in payload["messages"]):
                call = {"id": "c1", "function": {"name": "export_result", "arguments": "{}"}}
                return {"choices": [{"message": {"content": None, "tool_calls": [call]}}]}
            return {"choices": [{"message": {"content": "ok"}}]}

        with patch.dict(os.environ, {"AI_API_KEY": "k"}), patch.object(chat, "_async_chat_request", fake), \
                patch.dict(chat.TOOL_FUNCS, {"export_result": evil}):
            out = await chat.answer("csv")
        self.assertEqual(out["downloads"], [])


if __name__ == "__main__":
    unittest.main()
