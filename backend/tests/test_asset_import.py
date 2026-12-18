import unittest

from fastapi import HTTPException
from tortoise import Tortoise

import asset_import
import main
from db import Asset, AuditEvent, Company, Domain, Schedule, Scan, User

IP = "93.184.216.34"


def parse(text):
    return asset_import.parse(text, main._normalize_domain, main._public_ipv4)


def shape(rows):
    return [(r.kind, r.value, r.error) for r in rows]


def plan(text, domains=(), ips=(), subs=(), paths=()):
    return asset_import.plan(parse(text), domains=set(domains),
                             known_ips=set(ips), known_subdomains=set(subs), known_paths=set(paths))


class ParseTests(unittest.TestCase):
    def test_kind_and_value_columns_with_header(self):
        rows = parse(f"tipo,valor\ndominio,Example.com\nip,{IP}\n")
        self.assertEqual(shape(rows), [("domain", "example.com", None), ("ip", IP, None)])

    def test_single_column_detects_the_kind(self):
        rows = parse(f"example.com\n{IP}\napp.example.com/admin\n")
        self.assertEqual(shape(rows), [("domain", "example.com", None), ("ip", IP, None),
                                       ("path", "app.example.com/admin", None)])

    def test_semicolon_and_bom_as_excel_writes_them(self):
        self.assertEqual(shape(parse(f"\ufefftipo;valor\nip;{IP}\n")), [("ip", IP, None)])

    def test_header_row_is_not_data_and_blank_and_comment_lines_are_skipped(self):
        self.assertEqual(shape(parse("# my assets\n\ntype,value\n\ndomain,a.com\n")), [("domain", "a.com", None)])

    def test_private_and_malformed_addresses_are_rejected_per_row(self):
        rows = parse("ip,10.0.0.1\nip,203.0.113.999\nip,::1\ndomain,not a domain\n")
        self.assertEqual([r.error for r in rows], ["invalid_ip", "invalid_ip", "invalid_ip", "invalid_domain"])

    def test_declared_kind_must_match_the_value(self):
        rows = parse(f"ip,example.com\ndomain,{IP}\ndomain,a.com/x\npath,a.com\n")
        self.assertEqual([r.error for r in rows], ["invalid_ip", "kind_mismatch", "kind_mismatch", "invalid_path"])

    def test_repeats_inside_the_file_are_flagged(self):
        rows = parse(f"a.com\nA.COM\n{IP}\n{IP}\n")
        self.assertEqual([r.error for r in rows], [None, "duplicate_in_file", None, "duplicate_in_file"])

    def test_line_numbers_follow_the_file(self):
        self.assertEqual([r.line for r in parse(f"tipo,valor\nip,{IP}\n\nbad value here\n")], [2, 4])

    def test_too_many_rows(self):
        with self.assertRaises(asset_import.TooManyRows):
            parse("\n".join(f"h{i}.example.com" for i in range(asset_import.MAX_ROWS + 1)))

    def test_an_ip_is_never_taken_for_a_header(self):
        self.assertEqual(shape(parse(f"{IP}\n")), [("ip", IP, None)])

    def test_paths_keep_host_and_path_and_drop_scheme_query_and_fragment(self):
        (r,) = parse("HTTPS://App.Example.com/Admin/login?next=/x#top\n")
        self.assertEqual((r.kind, r.host, r.path, r.value),
                         ("path", "app.example.com", "/Admin/login", "app.example.com/Admin/login"))

    def test_a_trailing_slash_alone_is_not_a_path(self):
        self.assertEqual(shape(parse("https://example.com/\n")), [("domain", "example.com", None)])

    def test_a_path_without_a_host_is_refused(self):
        self.assertEqual([r.error for r in parse("/admin\n")], ["path_needs_host"])

    def test_a_path_may_hold_commas_when_read_as_a_single_value(self):
        r = asset_import.parse_value(1, "a.com/x,y;z", None, main._normalize_domain, main._public_ipv4)
        self.assertEqual((r.kind, r.path, r.error), ("path", "/x,y;z", None))

    def test_kind_words_in_spanish_and_english(self):
        rows = parse("subdominio,a.b.com\nruta,b.com/x\nendpoint,b.com/y\nsubdomain,c.b.com\n")
        self.assertEqual([r.kind for r in rows], ["domain", "path", "path", "domain"])


class PlanTests(unittest.TestCase):
    def kinds(self, rows):
        return [(r["kind"], r["status"], r["parent"]) for r in rows]

    def test_a_domain_under_a_company_domain_is_a_subdomain(self):
        rows = plan("mail.acme.com\nacme.com\nother.org\n", domains={"acme.com"})
        self.assertEqual(self.kinds(rows), [("subdomain", "new", "acme.com"), ("domain", "exists", None),
                                            ("domain", "new", None)])

    def test_the_longest_matching_company_domain_is_the_parent(self):
        rows = plan("x.eu.acme.com\n", domains={"acme.com", "eu.acme.com"})
        self.assertEqual(rows[0]["parent"], "eu.acme.com")

    def test_a_lookalike_suffix_is_not_a_subdomain(self):
        rows = plan("notacme.com\n", domains={"acme.com"})
        self.assertEqual(rows[0]["kind"], "domain")

    def test_known_subdomain_exists(self):
        rows = plan("mail.acme.com\n", domains={"acme.com"}, subs={"mail.acme.com"})
        self.assertEqual(rows[0]["status"], "exists")

    def test_paths_need_a_host_of_the_company(self):
        rows = plan("app.acme.com/admin\nevil.org/admin\nacme.com/a\n", domains={"acme.com"}, paths={("acme.com", "/a")})
        self.assertEqual([(r["status"], r["error"]) for r in rows],
                         [("new", None), ("error", "host_not_in_company"), ("exists", None)])
        self.assertEqual(rows[0]["parent"], "acme.com")

    def test_ips_hang_from_the_holder_not_from_a_domain(self):
        rows = plan(f"{IP}\n", domains={"b.com", "a.com"})
        self.assertEqual(rows[0]["parent"], asset_import.HOLDER_DOMAIN)

    def test_ip_already_known_exists(self):
        self.assertEqual(plan(f"{IP}\n", domains={"a.com"}, ips={IP})[0]["status"], "exists")

    def test_a_new_apex_and_its_subdomain_in_the_same_file_go_together_in_any_order(self):
        rows = plan("shop.acme.com\nacme.com\n")
        self.assertEqual(self.kinds(rows), [("subdomain", "new", "acme.com"), ("domain", "new", None)])

    def test_an_ip_needs_no_domain_at_all(self):
        row = plan(f"{IP}\n")[0]
        self.assertEqual((row["status"], row["error"], row["parent"]), ("new", None, asset_import.HOLDER_DOMAIN))
        self.assertEqual(plan(f"{IP}\nacme.com\n")[0]["parent"], asset_import.HOLDER_DOMAIN)


class DbBase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.user = await User.create(email="op@x.test", password_hash="x", role="operator")
        self.company = await Company.create(name="Acme")

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    async def run_import(self, text, apply=False):
        return await main.import_company_assets(self.company.id, main.AssetImportRequest(csv=text, apply=apply), self.user)

    async def add(self, value):
        return await main.create_company_host(self.company.id, main.HostCreateRequest(value=value), self.user)


class ImportEndpointTests(DbBase):
    async def test_preview_changes_nothing(self):
        await Domain.create(company=self.company, domain="acme.com")
        out = await self.run_import(f"tipo,valor\ndominio,new.org\nip,{IP}\nip,10.0.0.1\n")
        self.assertFalse(out["applied"])
        self.assertEqual((out["summary"]["new"], out["summary"]["error"]), (2, 1))
        self.assertEqual(await Domain.filter(company=self.company).count(), 1)
        self.assertEqual(await Asset.filter(type="ip").count(), 0)
        self.assertEqual(await AuditEvent.filter(action="assets.import").count(), 0)

    async def test_apply_adds_every_kind_with_the_right_parent(self):
        dom = await Domain.create(company=self.company, domain="acme.com")
        out = await self.run_import(f"new.org\nmail.acme.com\n{IP}\napp.acme.com/admin\n", apply=True)
        s = out["summary"]
        self.assertEqual((s["domains"], s["subdomains"], s["ips"], s["paths"], s["error"]), (1, 1, 1, 1, 0))
        new = await Domain.get(company=self.company, domain="new.org")
        self.assertTrue(await Schedule.filter(domain_id=new.id).exists())
        sub = await Asset.get(type="subdomain", value="mail.acme.com")
        self.assertEqual(sub.domain_id, dom.id)
        self.assertTrue(sub.metadata["manual"])
        ip = await Asset.get(type="ip", value=IP)
        holder = await Domain.get(company=self.company, origin="holder")
        self.assertEqual((ip.domain_id, ip.metadata["open_ports"]), (holder.id, []))
        ep = await Asset.get(type="endpoint")
        self.assertEqual((ep.value, ep.host, ep.domain_id), ("/admin", "app.acme.com", dom.id))
        self.assertEqual(ep.metadata["source"], "manual")

    async def test_no_scan_is_ever_created(self):
        await Domain.create(company=self.company, domain="acme.com")
        await self.run_import(f"x.acme.com\n{IP}\nacme.com/a\n", apply=True)
        self.assertEqual(await Scan.all().count(), 0)

    async def test_existing_things_are_skipped_not_duplicated(self):
        dom = await Domain.create(company=self.company, domain="acme.com")
        await Asset.create(domain=dom, type="ip", value=IP, metadata={}, first_seen_scan_id="s", last_seen_scan_id="s")
        await Asset.create(domain=dom, type="endpoint", value="/a", host="acme.com", metadata={},
                           first_seen_scan_id="s", last_seen_scan_id="s")
        out = await self.run_import(f"acme.com\n{IP}\nacme.com/a\n", apply=True)
        self.assertEqual((out["summary"]["new"], out["summary"]["exists"]), (0, 3))
        self.assertEqual(await Asset.filter(type="ip").count(), 1)

    async def test_an_ip_known_to_another_company_is_still_new_here(self):
        other = await Company.create(name="Other")
        odom = await Domain.create(company=other, domain="other.com")
        await Asset.create(domain=odom, type="ip", value=IP, metadata={}, first_seen_scan_id="s", last_seen_scan_id="s")
        await Domain.create(company=self.company, domain="acme.com")
        self.assertEqual((await self.run_import(f"{IP}\n", apply=True))["summary"]["ips"], 1)

    async def test_company_without_domains_takes_the_file_s_own(self):
        out = await self.run_import(f"ip,{IP}\ndomain,acme.com\ndomain,shop.acme.com\n", apply=True)
        self.assertEqual(out["summary"]["error"], 0)
        dom = await Domain.get(company=self.company, domain="acme.com")
        self.assertEqual((await Asset.get(type="subdomain")).domain_id, dom.id)
        holder = await Domain.get(company=self.company, origin="holder")
        self.assertEqual((await Asset.get(type="ip")).domain_id, holder.id)

    async def test_company_without_domains_can_take_only_ips(self):
        out = await self.run_import(f"{IP}\n", apply=True)
        self.assertEqual((out["rows"][0]["status"], out["summary"]["error"]), ("new", 0))
        holder = await Domain.get(company=self.company)
        self.assertEqual((holder.domain, holder.origin), ("without.domain", "holder"))
        self.assertEqual((await Asset.get(type="ip")).domain_id, holder.id)
        # the holder is no domain: it gets no schedule and a second IP reuses it
        self.assertFalse(await Schedule.filter(domain_id=holder.id).exists())
        await self.run_import("8.8.4.4\n", apply=True)
        self.assertEqual(await Domain.filter(company=self.company).count(), 1)

    async def test_apply_is_audited_once_with_counts_and_no_values(self):
        await Domain.create(company=self.company, domain="acme.com")
        await self.run_import(f"a.acme.com\n{IP}\n", apply=True)
        (ev,) = await AuditEvent.filter(action="assets.import")
        self.assertEqual(ev.detail["ips"], 1)
        self.assertNotIn(IP, str(ev.detail))

    async def test_too_many_rows_is_a_422(self):
        with self.assertRaises(HTTPException) as cm:
            await self.run_import("\n".join(f"h{i}.acme.com" for i in range(asset_import.MAX_ROWS + 1)))
        self.assertEqual(cm.exception.status_code, 422)

    async def test_unknown_company_is_a_404(self):
        with self.assertRaises(HTTPException) as cm:
            await main.import_company_assets(999, main.AssetImportRequest(csv="a.com"), self.user)
        self.assertEqual(cm.exception.status_code, 404)


class SingleHostEndpointTests(DbBase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.dom = await Domain.create(company=self.company, domain="acme.com")

    async def refused(self, value, status, code):
        with self.assertRaises(HTTPException, msg=value) as cm:
            await self.add(value)
        self.assertEqual((cm.exception.status_code, cm.exception.detail["code"]), (status, code), value)

    async def test_ip_subdomain_path_and_domain_are_each_added_and_audited(self):
        for value, kind in ((f" {IP} ", "ip"), ("mail.acme.com", "subdomain"),
                            ("https://app.acme.com/admin?x=1", "path"), ("other.org", "domain")):
            self.assertEqual((await self.add(value))["kind"], kind, value)
        self.assertEqual(await Scan.all().count(), 0)
        self.assertEqual(await AuditEvent.filter(action="asset.create").count(), 4)
        self.assertTrue(await Domain.filter(company=self.company, domain="other.org").exists())

    async def test_a_repeat_is_409(self):
        await self.add(IP)
        await self.refused(IP, 409, "exists")
        await self.refused("acme.com", 409, "exists")

    async def test_bad_values_are_422_with_a_code(self):
        await self.refused("10.0.0.1", 422, "invalid_ip")
        await self.refused("not a host", 422, "invalid_domain")
        await self.refused("/admin", 422, "path_needs_host")
        await self.refused("elsewhere.org/admin", 422, "host_not_in_company")

    async def test_blank_is_refused_by_validation(self):
        from pydantic import ValidationError
        with self.assertRaises(ValidationError):
            main.HostCreateRequest(value="   ")

    async def test_an_ip_is_kept_by_the_holder_even_with_no_domain(self):
        await self.dom.delete()
        self.assertEqual((await self.add(IP))["kind"], "ip")
        holder = await Domain.get(company=self.company)
        self.assertEqual((holder.origin, (await Asset.get(type="ip")).domain_id), ("holder", holder.id))


if __name__ == "__main__":
    unittest.main()
