import unittest

from fastapi import HTTPException
from pydantic import ValidationError
from tortoise import Tortoise

import asset_import
import main
from db import Asset, AuditEvent, Company, Domain, Schedule, Scan, User


def parse(text):
    return asset_import.parse(text, main._normalize_domain, main._public_ipv4)


def shape(rows):
    return [(r.kind, r.value, r.error) for r in rows]


class ParseTests(unittest.TestCase):
    def test_kind_and_value_columns_with_header(self):
        rows = parse("tipo,valor\ndominio,Example.com\nip,93.184.216.34\n")
        self.assertEqual(shape(rows), [("domain", "example.com", None), ("ip", "93.184.216.34", None)])

    def test_single_column_detects_the_kind(self):
        rows = parse("example.com\n93.184.216.34\n")
        self.assertEqual(shape(rows), [("domain", "example.com", None), ("ip", "93.184.216.34", None)])

    def test_semicolon_and_bom_as_excel_writes_them(self):
        rows = parse("\ufefftipo;valor\nip;93.184.216.34\n")
        self.assertEqual(shape(rows), [("ip", "93.184.216.34", None)])

    def test_header_row_is_not_data_and_blank_and_comment_lines_are_skipped(self):
        rows = parse("# my assets\n\ntype,value\n\ndomain,a.com\n")
        self.assertEqual(shape(rows), [("domain", "a.com", None)])

    def test_private_and_malformed_addresses_are_rejected_per_row(self):
        rows = parse("ip,10.0.0.1\nip,203.0.113.999\nip,::1\ndomain,not a domain\n")
        self.assertEqual([r.error for r in rows],
                         ["invalid_ip", "invalid_ip", "invalid_ip", "invalid_domain"])

    def test_declared_kind_must_match_the_value(self):
        rows = parse("ip,example.com\ndomain,93.184.216.34\n")
        self.assertEqual([r.error for r in rows], ["invalid_ip", "kind_mismatch"])

    def test_repeats_inside_the_file_are_flagged(self):
        rows = parse("a.com\nA.COM\n93.184.216.34\n93.184.216.34\n")
        self.assertEqual([r.error for r in rows], [None, "duplicate_in_file", None, "duplicate_in_file"])

    def test_line_numbers_follow_the_file(self):
        rows = parse("tipo,valor\nip,93.184.216.34\n\nbad value here\n")
        self.assertEqual([r.line for r in rows], [2, 4])

    def test_too_many_rows(self):
        text = "\n".join(f"h{i}.example.com" for i in range(asset_import.MAX_ROWS + 1))
        with self.assertRaises(asset_import.TooManyRows):
            parse(text)

    def test_an_ip_is_never_taken_for_a_header(self):
        self.assertEqual(shape(parse("93.184.216.34\n")), [("ip", "93.184.216.34", None)])


class ImportEndpointTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.user = await User.create(email="op@x.test", password_hash="x", role="operator")
        self.company = await Company.create(name="Acme")

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    async def run_import(self, text, apply=False, company=None):
        return await main.import_company_assets((company or self.company).id,
                                                main.AssetImportRequest(csv=text, apply=apply), self.user)

    async def test_preview_changes_nothing(self):
        await Domain.create(company=self.company, domain="acme.com")
        out = await self.run_import("tipo,valor\ndominio,new.acme.com\nip,93.184.216.34\nip,10.0.0.1\n")
        self.assertFalse(out["applied"])
        self.assertEqual(out["summary"]["new"], 2)
        self.assertEqual(out["summary"]["error"], 1)
        self.assertEqual(await Domain.filter(company=self.company).count(), 1)
        self.assertEqual(await Asset.filter(type="ip").count(), 0)
        self.assertEqual(await AuditEvent.filter(action="assets.import").count(), 0)

    async def test_apply_adds_domains_with_a_schedule_and_ips_as_manual_assets(self):
        dom = await Domain.create(company=self.company, domain="acme.com")
        out = await self.run_import("dominio,new.acme.com\nip,93.184.216.34\n", apply=True)
        self.assertEqual((out["summary"]["domains"], out["summary"]["ips"]), (1, 1))
        new = await Domain.get(company=self.company, domain="new.acme.com")
        self.assertTrue(await Schedule.filter(domain_id=new.id).exists())
        ip = await Asset.get(type="ip", value="93.184.216.34")
        self.assertEqual(ip.domain_id, dom.id)   # the company's oldest domain
        self.assertTrue(ip.metadata["manual"])
        self.assertEqual(ip.metadata["open_ports"], [])

    async def test_no_scan_is_ever_created(self):
        await Domain.create(company=self.company, domain="acme.com")
        await self.run_import("x.acme.com\n93.184.216.34\n", apply=True)
        self.assertEqual(await Scan.all().count(), 0)

    async def test_existing_things_are_skipped_not_duplicated(self):
        dom = await Domain.create(company=self.company, domain="acme.com")
        await Asset.create(domain=dom, type="ip", value="93.184.216.34", metadata={},
                           first_seen_scan_id="s", last_seen_scan_id="s")
        out = await self.run_import("acme.com\n93.184.216.34\n", apply=True)
        self.assertEqual(out["summary"], {"new": 0, "exists": 2, "error": 0, "domains": 0, "ips": 0})
        self.assertEqual(await Asset.filter(type="ip").count(), 1)

    async def test_an_ip_known_to_another_company_is_still_new_here(self):
        other = await Company.create(name="Other")
        odom = await Domain.create(company=other, domain="other.com")
        await Asset.create(domain=odom, type="ip", value="93.184.216.34", metadata={},
                           first_seen_scan_id="s", last_seen_scan_id="s")
        await Domain.create(company=self.company, domain="acme.com")
        out = await self.run_import("93.184.216.34\n", apply=True)
        self.assertEqual(out["summary"]["ips"], 1)

    async def test_company_without_domains_takes_ips_under_the_first_new_domain(self):
        out = await self.run_import("ip,93.184.216.34\ndomain,acme.com\n", apply=True)
        self.assertEqual(out["summary"]["error"], 0)
        dom = await Domain.get(company=self.company)
        self.assertEqual((await Asset.get(type="ip")).domain_id, dom.id)

    async def test_company_without_domains_cannot_take_only_ips(self):
        out = await self.run_import("93.184.216.34\n", apply=True)
        self.assertEqual(out["rows"][0]["error"], "no_domain")
        self.assertEqual(await Asset.filter(type="ip").count(), 0)

    async def test_apply_is_audited_once_with_counts_and_no_values(self):
        await Domain.create(company=self.company, domain="acme.com")
        await self.run_import("a.acme.com\n93.184.216.34\n", apply=True)
        (ev,) = await AuditEvent.filter(action="assets.import")
        self.assertEqual(ev.detail["ips"], 1)
        self.assertNotIn("93.184.216.34", str(ev.detail))

    async def test_too_many_rows_is_a_422(self):
        text = "\n".join(f"h{i}.acme.com" for i in range(asset_import.MAX_ROWS + 1))
        with self.assertRaises(HTTPException) as cm:
            await self.run_import(text)
        self.assertEqual(cm.exception.status_code, 422)

    async def test_unknown_company_is_a_404(self):
        with self.assertRaises(HTTPException) as cm:
            await main.import_company_assets(999, main.AssetImportRequest(csv="a.com"), self.user)
        self.assertEqual(cm.exception.status_code, 404)


class SingleIpEndpointTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.user = await User.create(email="op@x.test", password_hash="x", role="operator")
        self.company = await Company.create(name="Acme")
        self.dom = await Domain.create(company=self.company, domain="acme.com")

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    async def add(self, ip):
        return await main.create_company_ip(self.company.id, main.IpCreateRequest(ip=ip), self.user)

    async def test_adds_a_manual_ip_asset_and_audits_it(self):
        out = await self.add(" 93.184.216.34 ")
        self.assertEqual(out["ip"], "93.184.216.34")
        asset = await Asset.get(type="ip")
        self.assertEqual(asset.domain_id, self.dom.id)
        self.assertTrue(asset.metadata["manual"])
        self.assertEqual(await Scan.all().count(), 0)
        self.assertEqual(await AuditEvent.filter(action="asset.create").count(), 1)

    async def test_duplicate_is_409(self):
        await self.add("93.184.216.34")
        with self.assertRaises(HTTPException) as cm:
            await self.add("93.184.216.34")
        self.assertEqual(cm.exception.status_code, 409)

    async def test_private_loopback_and_garbage_are_refused(self):
        for bad in ("10.0.0.1", "127.0.0.1", "169.254.1.1", "example.com", "::1", "999.1.1.1"):
            with self.assertRaises(ValidationError, msg=bad):
                main.IpCreateRequest(ip=bad)

    async def test_company_without_domains_is_422(self):
        await self.dom.delete()
        with self.assertRaises(HTTPException) as cm:
            await self.add("93.184.216.34")
        self.assertEqual(cm.exception.status_code, 422)


if __name__ == "__main__":
    unittest.main()
