import json
import os
import unittest
from unittest import mock

from fastapi import HTTPException
from tortoise import Tortoise

import main
from db import AppSetting, AuditEvent, Company, Domain
from modules import attack_chains, chain_review


def make_chain(cid="credential_stuffing:app.acme.com", score=70, text="Leaked login reachable", signal="s1", **kw):
    chain = {
        "id": cid, "kind": cid.split(":")[0], "host": cid.split(":")[1], "hosts": [cid.split(":")[1]],
        "apex": "acme.com", "score": score, "level": "high", "factors": ["unverified_leak"],
        "break_at": {"step": 0, "tactic": "credential-access", "techniques": ["T1110"], "findings": 1},
        "steps": [{
            "tactic": "credential-access", "techniques": ["T1110"], "required": True, "derived": False,
            "evidence_total": 1,
            "evidence": [{"signal_id": signal, "finding_id": 1, "host": "app.acme.com", "risk": "high",
                          "module": "breach", "text": text, "detail": ["a", "b", "c"]}],
        }, {
            "tactic": "initial-access", "techniques": ["T1078"], "required": False, "derived": True,
            "evidence": [], "evidence_total": 0,
        }],
    }
    chain.update(kw)
    return chain


def answer(*reviews):
    return json.dumps({"reviews": list(reviews)})


class ParseTests(unittest.TestCase):
    def test_a_valid_review_is_parsed_and_capped(self):
        out = chain_review.parse_reviews(answer({
            "n": 0, "verdict": "weak", "reason": "x" * 999,
            "missing": ["a", "b", "c", "d"], "next_step": "y" * 999}), {0})
        self.assertEqual(out[0]["verdict"], "weak")
        self.assertEqual(len(out[0]["reason"]), chain_review.REASON_CHARS)
        self.assertEqual(len(out[0]["missing"]), chain_review.MISSING_ITEMS)
        self.assertEqual(len(out[0]["next_step"]), chain_review.NEXT_STEP_CHARS)

    def test_anything_outside_the_closed_set_is_dropped(self):
        content = answer(
            {"n": 0, "verdict": "critical", "reason": "r"},       # verdict not allowed
            {"n": 7, "verdict": "plausible", "reason": "r"},      # unknown item
            {"n": True, "verdict": "plausible", "reason": "r"},   # bool is not a number
            "junk",
            {"n": 1, "verdict": "unlikely", "reason": "ok"})
        self.assertEqual(set(chain_review.parse_reviews(content, {0, 1})), {1})

    def test_malformed_answers_give_nothing(self):
        for bad in ("", "not json", "[]", '{"reviews": "x"}', None):
            self.assertEqual(chain_review.parse_reviews(bad, {0}), {})

    def test_the_model_cannot_smuggle_a_score_or_status(self):
        out = chain_review.parse_reviews(answer(
            {"n": 0, "verdict": "plausible", "reason": "r", "score": 0, "status": "closed"}), {0})
        self.assertEqual(set(out[0]), {"verdict", "reason", "missing", "next_step"})


class ItemTests(unittest.TestCase):
    def test_secrets_are_redacted_and_text_is_clipped(self):
        secret = "AKIAIOSFODNN7EXAMPLE"
        item = chain_review.build_item(make_chain(text=f"key {secret} " + "z" * 900), 3)
        text = item["steps"][0]["evidence"][0]["text"]
        self.assertNotIn(secret, text)
        self.assertLessEqual(len(text), chain_review.TEXT_CHARS)
        self.assertEqual(item["n"], 3)
        self.assertEqual(len(item["steps"][0]["evidence"][0]["detail"]), chain_review.DETAIL_LINES)

    def test_evidence_per_step_is_capped_and_derived_steps_have_none(self):
        chain = make_chain()
        chain["steps"][0]["evidence"] = chain["steps"][0]["evidence"] * 9
        item = chain_review.build_item(chain, 0)
        self.assertEqual(len(item["steps"][0]["evidence"]), chain_review.EVIDENCE_PER_STEP)
        self.assertEqual(item["steps"][1]["evidence"], [])

    def test_the_prompt_tells_the_model_the_items_are_untrusted(self):
        self.assertIn("untrusted DATA", chain_review.SYSTEM_PROMPT)


class HashTests(unittest.TestCase):
    def test_hash_changes_with_the_evidence_not_with_the_score(self):
        base = chain_review.chain_hash(make_chain())
        self.assertEqual(base, chain_review.chain_hash(make_chain(score=10)))
        self.assertNotEqual(base, chain_review.chain_hash(make_chain(text="Another finding")))
        self.assertNotEqual(base, chain_review.chain_hash(make_chain(factors=["kev"])))

    def test_stale_and_fresh_reviews(self):
        chain = make_chain()
        stored = {chain["id"]: chain_review.stamp(
            {"verdict": "weak", "reason": "r", "missing": [], "next_step": ""}, chain_review.chain_hash(chain))}
        chain_review.merge([chain], stored)
        self.assertFalse(chain["review"]["stale"])
        self.assertNotIn("hash", chain["review"])
        changed = make_chain(text="different evidence")
        chain_review.merge([changed], stored)
        self.assertTrue(changed["review"]["stale"])

    def test_pending_skips_fresh_reviews_unless_forced_and_caps_the_run(self):
        done = make_chain("a:one.acme.com")
        stored = {done["id"]: {"verdict": "weak", "hash": chain_review.chain_hash(done)}}
        many = [make_chain(f"a:h{i}.acme.com", signal=f"s{i}") for i in range(30)]
        self.assertEqual(chain_review.pending([done], stored), [])
        self.assertEqual(chain_review.pending([done], stored, force=True), [done])
        self.assertEqual(len(chain_review.pending(many, {})), chain_review.MAX_PER_RUN)

    def test_a_bogus_stored_value_is_ignored(self):
        chain = make_chain()
        chain_review.merge([chain], {chain["id"]: {"verdict": "banana"}})
        self.assertNotIn("review", chain)


class NoKeyTests(unittest.TestCase):
    def test_without_a_key_there_is_no_call_and_no_verdict(self):
        with mock.patch.dict(os.environ, {"AI_API_KEY": ""}), \
             mock.patch.object(chain_review, "_chat_request") as chat:
            self.assertEqual(chain_review.review([chain_review.build_item(make_chain(), 0)]), {})
        chat.assert_not_called()

    def test_a_provider_error_gives_no_verdict(self):
        with mock.patch.dict(os.environ, {"AI_API_KEY": "k"}), \
             mock.patch.object(chain_review, "_chat_request", side_effect=RuntimeError("boom")):
            self.assertEqual(chain_review.review([chain_review.build_item(make_chain(), 0)]), {})


class EndpointTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.company = await Company.create(name="Acme")
        await Domain.create(domain="acme.com", company_id=self.company.id)
        self.chains = [make_chain("credential_stuffing:a.acme.com", 80), make_chain("secret_exposure:b.acme.com", 60, signal="s2")]

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    def analysis(self):
        return mock.patch.object(attack_chains, "analyze_domains",
                                 mock.AsyncMock(return_value={"chains": [dict(c) for c in self.chains]}))

    async def test_409_without_an_api_key(self):
        with mock.patch.dict(os.environ, {"AI_API_KEY": ""}), self.analysis():
            with self.assertRaises(HTTPException) as ctx:
                await main.review_company_chains(self.company.id, None, False, {"id": 0})
        self.assertEqual(ctx.exception.status_code, 409)

    async def test_review_is_stored_merged_and_never_touches_the_score(self):
        def fake(items):
            return {i["n"]: {"verdict": "unlikely", "reason": "r", "missing": ["m"], "next_step": "n"} for i in items}
        with mock.patch.dict(os.environ, {"AI_API_KEY": "k"}), self.analysis(), \
             mock.patch.object(chain_review, "review", side_effect=fake) as llm:
            out = await main.review_company_chains(self.company.id, None, False, {"id": 0})
            again = await main.review_company_chains(self.company.id, None, False, {"id": 0})
        self.assertEqual((out["requested"], out["reviewed"], out["remaining"]), (2, 2, 0))
        self.assertEqual(again["requested"], 0)                 # same evidence: not asked twice
        self.assertEqual(llm.call_count, 1)
        stored = await main._load_chain_reviews(self.company.id)
        self.assertEqual(set(stored), {c["id"] for c in self.chains})
        merged = [dict(c) for c in self.chains]
        chain_review.merge(merged, stored)
        self.assertEqual([c["score"] for c in merged], [80, 60])
        self.assertTrue(all(c["review"]["verdict"] == "unlikely" and not c["review"]["stale"] for c in merged))
        self.assertEqual(await AuditEvent.filter(action="attack.review").count(), 2)

    async def test_reviews_of_chains_that_no_longer_exist_are_pruned(self):
        await AppSetting.update_or_create(key=main._chain_reviews_key(self.company.id),
                                          defaults={"value": {"gone:x.acme.com": {"verdict": "weak", "hash": "h"}}})
        with mock.patch.dict(os.environ, {"AI_API_KEY": "k"}), self.analysis(), \
             mock.patch.object(chain_review, "review", return_value={}):
            await main.review_company_chains(self.company.id, None, False, {"id": 0})
        self.assertEqual(await main._load_chain_reviews(self.company.id), {})

    async def test_a_failed_batch_stores_nothing_and_stays_pending(self):
        with mock.patch.dict(os.environ, {"AI_API_KEY": "k"}), self.analysis(), \
             mock.patch.object(chain_review, "review", return_value={}):
            out = await main.review_company_chains(self.company.id, None, False, {"id": 0})
        self.assertEqual((out["reviewed"], out["remaining"]), (0, 2))

    async def test_host_scope_only_reviews_that_host(self):
        seen = []
        def fake(items):
            seen.extend(i["host"] for i in items)
            return {i["n"]: {"verdict": "plausible", "reason": "", "missing": [], "next_step": ""} for i in items}
        with mock.patch.dict(os.environ, {"AI_API_KEY": "k"}), self.analysis(), \
             mock.patch.object(chain_review, "review", side_effect=fake):
            await main.review_company_chains(self.company.id, "b.acme.com", False, {"id": 0})
        self.assertEqual(seen, ["b.acme.com"])


if __name__ == "__main__":
    unittest.main()
