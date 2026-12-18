import json
import unittest
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

from tortoise import Tortoise

from db import Asset, Company, Domain, Finding
from modules import chat_assistant as chat

NOW = datetime.now(timezone.utc)
RISKS = ("low", "critical", "medium", "high")


class FitResultTests(unittest.TestCase):
    def rows(self, n, size=300):
        return [{"host": f"h{i}.acme.com", "finding": "x" * size} for i in range(n)]

    def test_a_small_result_is_untouched(self):
        result = {"total_matching": 2, "findings": self.rows(2, 10)}
        self.assertEqual(json.loads(chat._fit_result(result)), result)

    def test_a_big_result_is_cut_by_whole_rows_and_stays_valid_json(self):
        result = {"total_matching": 50, "offset": 0, "returned": 50, "findings": self.rows(50)}
        text = chat._fit_result(result)
        self.assertLessEqual(len(text), chat.MAX_TOOL_RESULT_CHARS)
        out = json.loads(text)                                  # the old blind slice broke this
        self.assertTrue(out["truncated"])
        self.assertEqual(out["returned"], len(out["findings"]))
        self.assertEqual(out["next_offset"], out["returned"])
        self.assertLess(out["returned"], 50)
        self.assertIn("Do not present", out["note"])

    def test_a_tool_that_does_not_page_never_promises_an_offset(self):
        result = {"count": 9, "companies": self.rows(50)}
        out = json.loads(chat._fit_result(result))
        self.assertTrue(out["truncated"])
        self.assertNotIn("next_offset", out)
        self.assertNotIn("offset=", out["note"])
        self.assertIn("Narrow", out["note"])

    def test_the_next_offset_continues_after_the_page_offset(self):
        result = {"total_matching": 200, "offset": 100, "returned": 50, "findings": self.rows(50)}
        out = json.loads(chat._fit_result(result))
        self.assertEqual(out["next_offset"], 100 + out["returned"])

    def test_paging_flags(self):
        self.assertEqual(chat._paging(120, 0, 50), {"offset": 0, "returned": 50, "truncated": True, "next_offset": 50})
        self.assertEqual(chat._paging(120, 100, 20), {"offset": 100, "returned": 20, "truncated": False, "next_offset": None})

    def test_bad_offsets_become_zero(self):
        for bad in (None, "x", -5, "", 0):
            self.assertEqual(chat._offset(bad), 0)
        self.assertEqual(chat._offset("7"), 7)


class ToolPagingTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        company = await Company.create(name="Acme")
        self.domain = await Domain.create(domain="acme.com", company_id=company.id)
        for i in range(120):
            await Asset.create(domain=self.domain, type="subdomain", value=f"s{i:03}.acme.com", host="",
                               first_seen_scan_id="s", last_seen_scan_id="s")
            await Finding.create(
                domain=self.domain, fingerprint=f"f{i}", module="waf", text=f"No WAF on host {i}",
                host=f"h{i % 7}.acme.com", risk=RISKS[i % 4], first_seen_scan_id="s", last_seen_scan_id="s",
                first_seen_at=NOW, last_seen_at=NOW)

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    async def test_findings_pages_are_disjoint_complete_and_flagged(self):
        seen, offset = [], 0
        for _ in range(5):
            page = await chat._tool_findings(company_name="Acme", offset=offset)
            self.assertEqual(page["total_matching"], 120)
            seen += [f["finding"] for f in page["findings"]]
            if not page["truncated"]:
                break
            self.assertEqual(page["next_offset"], offset + page["returned"])
            offset = page["next_offset"]
        self.assertEqual(len(seen), 120)
        self.assertEqual(len(set(seen)), 120)                       # no repeats between pages
        self.assertFalse(page["truncated"])
        self.assertIsNone(page["next_offset"])

    async def test_findings_come_most_severe_first_and_counts_cover_all_pages(self):
        first = await chat._tool_findings(company_name="Acme")
        self.assertEqual(first["returned"], chat.FINDINGS_CAP)
        self.assertTrue(first["truncated"])
        risks = [f["risk"] for f in first["findings"]]
        self.assertEqual(risks, ["critical"] * 30 + ["high"] * 20)               # most severe first
        self.assertEqual(sum(first["by_risk"].values()), 120)                    # whole company, not the page
        self.assertEqual(list(first["by_risk"])[0], "critical")
        self.assertEqual(sum(first["by_host"].values()), 120)

    async def test_a_page_past_the_end_is_empty_and_not_truncated(self):
        page = await chat._tool_findings(company_name="Acme", offset=500)
        self.assertEqual((page["returned"], page["truncated"], page["findings"]), (0, False, []))

    async def test_assets_page_in_the_database(self):
        one = await chat._tool_company_assets(company_name="Acme", asset_type="subdomain")
        two = await chat._tool_company_assets(company_name="Acme", asset_type="subdomain", offset=one["next_offset"])
        self.assertEqual((one["total_matching"], one["returned"], one["truncated"]), (120, 50, True))
        self.assertTrue({a["value"] for a in one["assets"]}.isdisjoint({a["value"] for a in two["assets"]}))
        last = await chat._tool_company_assets(company_name="Acme", asset_type="subdomain", offset=100)
        self.assertEqual((last["returned"], last["truncated"]), (20, False))

    async def test_emails_are_paged_from_the_latest_scan(self):
        from db import Scan
        emails = [f"user{i}@acme.com" for i in range(120)]
        await Scan.create(id="s1", domain=self.domain, status="completed", kind="full", started_at=NOW, completed_at=NOW,
                          result={"modules": {"breach": {"all_emails": emails}}})
        one = await chat._tool_emails_exposed("acme.com")
        two = await chat._tool_emails_exposed("acme.com", offset=one["next_offset"])
        self.assertEqual((one["total_matching"], one["returned"], one["truncated"]), (120, 50, True))
        self.assertEqual(two["all_emails"][0], "user50@acme.com")
        last = await chat._tool_emails_exposed("acme.com", offset=100)
        self.assertEqual((last["returned"], last["truncated"]), (20, False))

    async def test_a_domain_with_several_rows_is_one_domain_not_an_error(self):
        """The same domain under a company and as the company-less row of a quick scan."""
        from db import Scan
        loose = await Domain.create(domain="acme.com", company=None)
        await Scan.create(id="old", domain=self.domain, status="completed", kind="full", started_at=NOW,
                          completed_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
                          result={"modules": {"breach": {"all_emails": ["old@acme.com"]}}})
        await Scan.create(id="new", domain=loose, status="completed", kind="full", started_at=NOW, completed_at=NOW,
                          result={"modules": {"breach": {"all_emails": ["new@acme.com"]}}})
        out = await chat._tool_emails_exposed("acme.com")
        self.assertNotIn("error", out)
        self.assertEqual(out["all_emails"], ["new@acme.com"])                       # the newest scan wins

    async def test_different_domains_that_contain_the_text_ask_which_one(self):
        await Domain.create(domain="acme.com.pe", company_id=(await Company.get(name="Acme")).id)
        out = await chat._tool_emails_exposed("acme")
        self.assertIn("several domains", out["error"])
        self.assertEqual(out["candidates"], ["acme.com", "acme.com.pe"])
        exact = await chat._tool_emails_exposed("acme.com.pe")                       # an exact name still wins
        self.assertNotIn("several", exact.get("error", ""))

    async def test_company_names_that_overlap_are_not_an_error(self):
        other = await Company.create(name="Acme Seguros")
        await Domain.create(domain="acmeseguros.com", company_id=other.id)
        both = await chat._tool_company_assets(company_name="acm")                   # partial: every match
        self.assertNotIn("error", both)
        self.assertEqual(sorted(both["company_scope"]), ["acme.com", "acmeseguros.com"])
        just_acme = await chat._tool_company_assets(company_name="acme")             # exact name wins
        self.assertEqual(just_acme["company_scope"], ["acme.com"])
        exact = await chat._tool_company_assets(company_name="Acme Seguros")         # exact: only that one
        self.assertEqual(exact["company_scope"], ["acmeseguros.com"])
        with patch.object(chat, "export_provider", AsyncMock()):
            out = await chat._tool_export_csv("findings", "acm")                     # one file needs one company
        self.assertIn("several companies", out["error"])
        self.assertEqual(sorted(out["candidates"]), ["Acme", "Acme Seguros"])

    async def test_the_model_can_pass_offset_to_every_paged_tool(self):
        for name in ("company_assets", "findings", "list_scans", "attack_paths", "emails_exposed"):
            self.assertIn("offset", chat._tool_arg_names(name))


if __name__ == "__main__":
    unittest.main()
