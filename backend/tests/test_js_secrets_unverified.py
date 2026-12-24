import unittest

import scoring
from main import _js_secrets_evidence
from modules import js_secrets, secret_verification


class UnverifiedSeverityTests(unittest.TestCase):
    def test_shapes_meant_for_the_browser_are_capped_until_something_verifies_them(self):
        e = js_secrets.effective_severity
        self.assertEqual(e("Google API Key", "critical"), "medium")
        self.assertEqual(e("Stripe Publishable", "medium"), "low")
        self.assertEqual(e("API Key candidate", "high"), "medium")
        self.assertEqual(e("APIM Subscription Key candidate", "high"), "medium")

    def test_private_shapes_keep_what_their_pattern_says(self):
        e = js_secrets.effective_severity
        for kind, sev in (("AWS Access Key", "critical"), ("GitHub Token", "critical"), ("Private Key", "critical"),
                          ("Stripe Secret", "critical"), ("Basic Auth in URL", "high"), ("Slack Token", "high")):
            self.assertEqual(e(kind, sev), sev, kind)

    def test_a_cap_never_raises_a_lower_severity(self):
        self.assertEqual(js_secrets.effective_severity("Google API Key", "low"), "low")


class LineSeverityTests(unittest.TestCase):
    def test_a_line_carries_its_own_severity_instead_of_the_modules_worst(self):
        # the module is critical because of one real key; the medium line must not read as critical
        self.assertEqual(scoring.line_risk("critical", "[MEDIUM] 3 potential secret(s) (medium) found in JS files"), "medium")
        self.assertEqual(scoring.line_risk("critical", "[HIGH] Source map with full source code exposed: https://x/a.map"), "high")

    def test_the_tag_does_not_change_the_category(self):
        fc = scoring.finding_category
        self.assertEqual(fc("js_secrets", "[HIGH] 1 high-severity secret(s) found in JS files"), "exposure")
        self.assertEqual(fc("js_secrets", "[HIGH] Source map with full source code exposed: https://x/a.map"), "exposure")
        self.assertEqual(fc("js_secrets", "JS bundle exposes 4 API endpoints and 0 cloud gateway hosts"), "info")

    def test_the_evidence_of_a_tagged_line_still_finds_its_secrets(self):
        mod = {"secrets_found": [{"type": "Basic Auth in URL", "severity": "high", "snippet": "https:***FIL", "file": "a.js", "line": 3},
                                 {"type": "Google API Key", "severity": "medium", "pattern_severity": "critical",
                                  "snippet": "AIzaSy***xyz", "file": "b.js", "line": 9}]}
        high = _js_secrets_evidence("[HIGH] 1 high-severity secret(s) found in JS files", mod)
        self.assertEqual(len(high["secrets"]), 1)
        self.assertIn("Basic Auth in URL", high["secrets"][0])
        medium = _js_secrets_evidence("[MEDIUM] 1 potential secret(s) (medium) found in JS files", mod)
        self.assertIn("Google API Key", medium["secrets"][0])

    def test_an_unverified_google_key_no_longer_caps_the_letter_but_a_private_key_does(self):
        google = scoring.overall_score({"js_secrets": {
            "risk": "medium", "findings": ["[MEDIUM] 1 potential secret(s) (medium) found in JS files"]}})
        private = scoring.overall_score({"js_secrets": {
            "risk": "critical", "findings": ["[CRITICAL] 1 critical secret(s) found in JS files (API keys, credentials)"]}})
        self.assertEqual(google["grade"], "B")
        self.assertEqual(private["grade"], "D")


class VerificationRiskTests(unittest.TestCase):
    def test_candidates_nobody_confirmed_are_notes_not_a_high_risk_module(self):
        out = secret_verification.run("acme.com", {"candidate_keys": [
            {"type": "JWT Token", "value": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig", "source": "a.js"}]})
        self.assertEqual(out["risk"], "low")

    def test_a_key_the_gateway_accepts_is_critical(self):
        from unittest import mock
        raw = {"candidate_keys": [{"type": "APIM Subscription Key candidate", "value": "k" * 32,
                                   "host_hints": ["acme.azure-api.net"], "source": "a.js"}]}
        with mock.patch.object(secret_verification, "_verify_apim_key",
                               return_value={"host": "acme.azure-api.net", "verdict": "valid", "evidence": "HTTP 200"}):
            out = secret_verification.run("acme.com", raw)
        self.assertEqual(out["risk"], "critical")
        self.assertEqual(scoring.finding_category("secret_verification", out["findings"][0]), "exposure")


if __name__ == "__main__":
    unittest.main()
