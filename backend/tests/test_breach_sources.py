import unittest
from unittest import mock

from fastapi import HTTPException
from tortoise import Tortoise

import main
from db import AppSetting
from modules import breach_check

EMPTY_INTELX = {"checked": False, "emails": [], "searched": 0, "leaked": []}


def run_with_mocks(settings):
    """breach_check.run() with every network source replaced by a mock."""
    breach_check.set_config(settings)
    mocks = {
        "_hibp_domain_check": {"breaches": [], "paste_count": 0, "checked": True},
        "_dehashed_public": {"sources": [], "checked": True, "combo_count": 0},
        "_extract_emails_from_certs": ["a@acme.com"],
        "_leakcheck_domain": {"checked": True, "found": 0, "sources": [], "fields": []},
        "_hunter_email_finder": {"checked": True, "emails": [], "total": 0, "organization": None},
        "_check_pastebin_mentions": {"checked": True, "public_code_mentions": 0},
    }
    patches = {name: mock.patch.object(breach_check, name, return_value=value) for name, value in mocks.items()}
    started = {name: p.start() for name, p in patches.items()}
    intelx = mock.patch.object(breach_check.intelx_module, "run", return_value=EMPTY_INTELX)
    started["intelx"] = intelx.start()
    try:
        return breach_check.run("acme.com"), started
    finally:
        for p in patches.values():
            p.stop()
        intelx.stop()
        breach_check.set_config(None)


class SourceGatingTests(unittest.TestCase):
    def test_every_source_runs_by_default(self):
        out, calls = run_with_mocks(None)
        for name, m in calls.items():
            m.assert_called_once()
        self.assertEqual(out["disabled_sources"], [])
        self.assertEqual(out["all_emails"], ["a@acme.com"])

    def test_a_disabled_source_is_never_contacted(self):
        out, calls = run_with_mocks({"breach_sources": {"hibp": False, "crtsh": False, "grepapp": False}})
        for name in ("_hibp_domain_check", "_extract_emails_from_certs", "_check_pastebin_mentions"):
            calls[name].assert_not_called()
        for name in ("_dehashed_public", "_leakcheck_domain", "_hunter_email_finder"):
            calls[name].assert_called_once()
        self.assertEqual(out["disabled_sources"], ["crtsh", "grepapp", "hibp"])
        # Off looks like "found nothing", not like an error: no HIBP "skipped" finding, no emails from certs.
        self.assertEqual(out["all_emails"], [])
        self.assertFalse(any("HIBP" in f for f in out["findings"]))
        self.assertEqual(out["status"], "ok")

    def test_malformed_config_changes_nothing(self):
        for junk in ({"breach_sources": "off"}, {"breach_sources": {"hibp": "no"}}, {"breach_sources": None}, {}):
            _out, calls = run_with_mocks(junk)
            calls["_hibp_domain_check"].assert_called_once()

    def test_intelx_is_not_governed_by_this_map(self):
        # It has its own switch because it also feeds host discovery.
        self.assertNotIn("intelx", breach_check.SOURCES)
        _out, calls = run_with_mocks({"breach_sources": {name: False for name in breach_check.SOURCES}})
        calls["intelx"].assert_called_once()


class SettingsTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    async def update(self, **fields):
        return await main.update_settings(main.SettingsUpdateRequest(**fields), user=None)

    async def test_all_sources_are_on_until_switched_off(self):
        payload = main._settings_payload(await main._load_settings())
        self.assertEqual(payload["breach_sources"], {name: True for name in breach_check.SOURCES})
        self.assertEqual(set(payload["breach_providers"]), set(breach_check.SOURCES))
        self.assertTrue(payload["breach_providers"]["hibp"]["needs_key"])
        self.assertFalse(payload["breach_providers"]["proxynova"]["needs_key"])

    async def test_partial_updates_keep_the_other_switches(self):
        await self.update(breach_sources={"hibp": False})
        out = await self.update(breach_sources={"grepapp": False})
        self.assertFalse(out["breach_sources"]["hibp"])
        self.assertFalse(out["breach_sources"]["grepapp"])
        self.assertTrue(out["breach_sources"]["crtsh"])
        out = await self.update(breach_sources={"hibp": True})
        self.assertTrue(out["breach_sources"]["hibp"])
        self.assertFalse(out["breach_sources"]["grepapp"])

    async def test_stored_garbage_reads_back_as_all_on(self):
        await AppSetting.create(key="breach_sources", value="nonsense")
        self.assertEqual((await main._load_settings())["breach_sources"],
                         {name: True for name in breach_check.SOURCES})

    async def test_unknown_source_is_rejected(self):
        with self.assertRaises(HTTPException) as ctx:
            await self.update(breach_sources={"intelx": False})
        self.assertEqual(ctx.exception.status_code, 400)

    async def test_sources_cannot_change_while_the_module_is_off(self):
        await self.update(enabled_modules={"breach": False})
        with self.assertRaises(HTTPException) as ctx:
            await self.update(breach_sources={"hibp": False})
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertTrue((await main._load_settings())["breach_sources"]["hibp"])   # nothing was saved

        # Turning the module back on in the same request is allowed.
        out = await self.update(enabled_modules={"breach": True}, breach_sources={"hibp": False})
        self.assertFalse(out["breach_sources"]["hibp"])

    async def test_turning_one_module_off_does_not_switch_another_back_on(self):
        # The UI sends only the module that changed.
        await self.update(enabled_modules={"breach": False})
        out = await self.update(enabled_modules={"ports": False})
        self.assertFalse(out["enabled_modules"]["breach"])
        self.assertFalse(out["enabled_modules"]["ports"])
        out = await self.update(enabled_modules={"breach": True})
        self.assertTrue(out["enabled_modules"]["breach"])
        self.assertFalse(out["enabled_modules"]["ports"])

    async def test_a_gated_update_is_judged_against_the_stored_module_state(self):
        await self.update(enabled_modules={"breach": False})
        with self.assertRaises(HTTPException) as ctx:
            await self.update(enabled_modules={"ports": False}, breach_sources={"hibp": False})
        self.assertEqual(ctx.exception.status_code, 409)

    async def test_switches_set_while_the_module_was_on_survive_turning_it_off(self):
        await self.update(breach_sources={"hunter": False})
        out = await self.update(enabled_modules={"breach": False})
        self.assertFalse(out["breach_sources"]["hunter"])


if __name__ == "__main__":
    unittest.main()
