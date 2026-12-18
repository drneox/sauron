import unittest
from types import SimpleNamespace

from fastapi import HTTPException
from tortoise import Tortoise

import main
from auth import DEV_USER, hash_password, issue_token, resolve_token_user, verify_password
from db import AuditEvent, AuthToken, User

OLD, NEW = "old-password-1", "new-password-2"
REQ = SimpleNamespace(client=SimpleNamespace(host="10.0.0.9"))


class ChangePasswordTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        main._password_change_hits.clear()
        self.user = await User.create(email="v@acme.com", password_hash=hash_password(OLD), role="viewer")
        self.other = await User.create(email="o@acme.com", password_hash=hash_password(OLD), role="operator")

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    def change(self, current=OLD, new=NEW, user=None):
        return main.change_password(main.ChangePasswordRequest(current_password=current, new_password=new),
                                    REQ, user or self.user)

    async def test_any_role_changes_their_own_password_and_gets_a_fresh_session(self):
        old_token = await issue_token(self.user)
        other_token = await issue_token(self.other)
        out = await self.change()
        fresh = await User.get(id=self.user.id)
        self.assertTrue(verify_password(NEW, fresh.password_hash))
        self.assertFalse(verify_password(OLD, fresh.password_hash))
        self.assertIsNone(await resolve_token_user(old_token))                 # old session revoked
        self.assertEqual((await resolve_token_user(out["token"])).id, self.user.id)   # new one works
        self.assertIsNotNone(await resolve_token_user(other_token))            # nobody else is touched
        self.assertEqual(out["user"]["email"], "v@acme.com")
        self.assertEqual(await AuthToken.filter(user_id=self.user.id).count(), 1)

    async def test_the_current_password_is_required_and_a_wrong_one_is_400_not_401(self):
        with self.assertRaises(HTTPException) as ctx:
            await self.change(current="nope-nope-1")
        self.assertEqual(ctx.exception.status_code, 400)      # 401 would log the user out in the UI
        self.assertTrue(verify_password(OLD, (await User.get(id=self.user.id)).password_hash))

    async def test_new_password_rules(self):
        with self.assertRaises(HTTPException) as ctx:
            await self.change(new=OLD)
        self.assertEqual(ctx.exception.status_code, 400)
        with self.assertRaises(ValueError):
            main.ChangePasswordRequest(current_password=OLD, new_password="short")

    async def test_guessing_the_current_password_is_rate_limited(self):
        codes = []
        for _ in range(main.PASSWORD_CHANGE_RATE_MAX + 2):
            with self.assertRaises(HTTPException) as ctx:
                await self.change(current="wrong-wrong-1")
            codes.append(ctx.exception.status_code)
        self.assertEqual(codes[:main.PASSWORD_CHANGE_RATE_MAX], [400] * main.PASSWORD_CHANGE_RATE_MAX)
        self.assertEqual(set(codes[main.PASSWORD_CHANGE_RATE_MAX:]), {429})
        with self.assertRaises(HTTPException) as ctx:          # the limit is per user
            await self.change(current="wrong-wrong-1", user=self.other)
        self.assertEqual(ctx.exception.status_code, 400)

    async def test_without_auth_there_is_no_password_to_change(self):
        with self.assertRaises(HTTPException) as ctx:
            await self.change(user=DEV_USER)
        self.assertEqual(ctx.exception.status_code, 400)

    async def test_audited_without_the_password(self):
        with self.assertRaises(HTTPException):
            await self.change(current="wrong-wrong-1")
        await self.change()
        events = await AuditEvent.all().values("action", "detail")
        self.assertEqual({e["action"] for e in events}, {"auth.password_change_failed", "auth.password_change"})
        blob = str(events)
        for secret in (OLD, NEW, "wrong-wrong-1"):
            self.assertNotIn(secret, blob)


if __name__ == "__main__":
    unittest.main()
