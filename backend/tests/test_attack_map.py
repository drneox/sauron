import unittest

from modules import attack_map as am


class CatalogTests(unittest.TestCase):
    def test_every_technique_is_internally_consistent(self):
        for tid, info in am.TECHNIQUES.items():
            self.assertTrue(info["name"], tid)
            self.assertIn(info["primary"], info["tactics"], tid)
            for tactic in info["tactics"]:
                self.assertIn(tactic, am.TACTIC_IDS, f"{tid}: unknown tactic {tactic}")

    def test_every_kind_maps_to_catalogued_techniques(self):
        for kind, techs in am.KIND_TECHNIQUES.items():
            self.assertTrue(techs, kind)
            for t in techs:
                self.assertIn(t, am.TECHNIQUES, f"{kind} -> {t}")

    def test_rules_only_use_known_kinds(self):
        for _mods, _pat, kind, _risk, _alone in am.RULES:
            self.assertIn(kind, am.KIND_TECHNIQUES)

    def test_revoked_techniques_are_not_used(self):
        # Revoked in ATT&CK v20 (replaced by T1684.002 / T1684.001).
        self.assertNotIn("T1672", am.TECHNIQUES)
        self.assertNotIn("T1656", am.TECHNIQUES)
        self.assertIn("T1684.002", am.TECHNIQUES)

    def test_url_uses_the_sub_technique_path(self):
        self.assertEqual(am.technique_url("T1190"), "https://attack.mitre.org/techniques/T1190/")
        self.assertEqual(am.technique_url("T1552.001"), "https://attack.mitre.org/techniques/T1552/001/")


class ClassificationTests(unittest.TestCase):
    def kinds(self, module, text, risk="high"):
        return am.kinds_for(module, text, risk)

    def test_remote_services_and_databases(self):
        self.assertEqual(self.kinds("ports", "Port 3389 (RDP) is externally reachable — potentially dangerous"),
                         ["remote_service"])
        self.assertEqual(self.kinds("ports", "RDP (3389) exposed to internet — primary ransomware entry point"),
                         ["remote_service"])
        self.assertEqual(self.kinds("ports", "Port 3306 (MySQL) is externally reachable — potentially dangerous"),
                         ["db_exposed"])
        self.assertEqual(self.kinds("ports", "Port 25 (SMTP) is externally reachable — potentially dangerous", "medium"), [])

    def test_admin_panels_only_when_really_exposed(self):
        self.assertEqual(self.kinds("admin", "2 admin panel(s) confirmed: /wp-login.php"), ["admin_exposed"])
        self.assertEqual(self.kinds("admin", "3 critical management endpoint(s) exposed: /actuator/env", "critical"),
                         ["admin_exposed"])
        self.assertEqual(self.kinds(
            "admin", "11 path(s) blocked or redirected to login (protected, not exposed): /admin", "low"), [])

    def test_exposed_files_split_between_secrets_keys_and_admin_tools(self):
        self.assertEqual(self.kinds("exposed", "[HIGH] .env.local exposed (access forbidden — likely exists) → /.env.local"),
                         ["exposed_secret"])
        self.assertEqual(self.kinds("smart_fuzz", "[CRITICAL] Path discovered: /cosign.key (HTTP 200, 114 bytes)", "critical"),
                         ["exposed_key"])
        self.assertIn("admin_exposed", self.kinds("exposed", "[CRITICAL] phpMyAdmin exposed (confirmed via path bypass) → /phpmyadmin/", "critical"))

    def test_fuzzed_paths_count_only_when_they_actually_answered(self):
        admin = "[MEDIUM] Path discovered [LLM-directed]: /admin (HTTP {}, 153 bytes)"
        self.assertEqual(self.kinds("smart_fuzz", admin.format(200), "medium"), ["admin_exposed"])
        self.assertEqual(self.kinds("smart_fuzz", admin.format(401), "medium"), ["admin_exposed"])
        for status in (301, 403, 404):
            self.assertEqual(self.kinds("smart_fuzz", admin.format(status), "medium"), ["public_content"], status)
        key = "[CRITICAL] Path discovered: /cosign.key (HTTP {}, 114 bytes)"
        self.assertEqual(self.kinds("smart_fuzz", key.format(200), "critical"), ["exposed_key"])
        self.assertEqual(self.kinds("smart_fuzz", key.format(403), "critical"), ["public_content"])

    def test_generic_discovered_path_is_only_recon(self):
        self.assertEqual(self.kinds("smart_fuzz", "[MEDIUM] Path discovered [LLM-directed]: /sitemap.xml (HTTP 200, 90 bytes)", "medium"),
                         ["public_content"])

    def test_leaks_and_emails(self):
        self.assertEqual(self.kinds("breach", "LeakCheck: 40 records found across Stealer Logs"), ["leaked_credentials"])
        self.assertEqual(self.kinds("breach", "524 email:password combos found in combo lists for this domain"),
                         ["leaked_credentials"])
        self.assertEqual(self.kinds("breach", "2 email address(es) discovered across all sources", "info"),
                         ["exposed_emails"])

    def test_email_authentication_gaps(self):
        for text in ("No SPF record found — email spoofing possible",
                     "No DMARC record found — email authentication not enforced",
                     "DMARC policy is 'none' — monitoring only, no enforcement",
                     "SPF uses '~all' (SoftFail) — better to use '-all'"):
            self.assertEqual(self.kinds("email", text), ["email_spoofing"], text)
        self.assertEqual(self.kinds("email", "DMARC policy is 'quarantine' — consider upgrading to 'reject'", "medium"), [])

    def test_tags_other_modules_prepend_are_ignored(self):
        self.assertEqual(self.kinds("subdomain_eval", "[admin.example.com] Header 'Server: Apache/2.4.52 (Ubuntu)' reveals server technology", "low"),
                         ["tech_disclosure"])
        self.assertEqual(self.kinds("agent", "[enumerate_subdomains] Sensitive subdomain exposed: admin1.example.com", "info"),
                         ["sensitive_subdomain"])

    def test_banner_without_a_version_is_not_disclosure(self):
        self.assertEqual(self.kinds("headers", "Header 'Server: AkamaiGHost' reveals server technology", "info"), [])

    def test_frontend_cve_severity_decides_the_kind(self):
        self.assertEqual(self.kinds("frontend_cve", "[CRITICAL] nextjs 12.0.2: Remote Code Execution", "critical"),
                         ["exploitable_vuln"])
        self.assertEqual(self.kinds("frontend_cve", "[MEDIUM] jquery 1.12.4: XSS", "medium"), ["tech_disclosure"])

    def test_inventory_style_findings_stay_unmapped(self):
        self.assertEqual(self.kinds("dnssec", "DNSSEC not configured — zone is unsigned", "low"), [])
        self.assertEqual(self.kinds("blacklist", "IP 203.0.113.9 listed on CBL (bot/malware infected)", "critical"), [])
        self.assertEqual(self.kinds("reverse_ip", "100 unrelated domain(s) co-hosted on the same IP", "info"), [])
        self.assertEqual(self.kinds("cookies", "No cookies detected", "low"), [])

    def test_transport_and_cookies(self):
        self.assertEqual(self.kinds("tls", "HSTS header missing — no forced HTTPS enforcement", "medium"), ["weak_transport"])
        self.assertEqual(self.kinds("cookies", "Cookies without HttpOnly (accessible via JS/XSS): PHPSESSID", "high"),
                         ["session_cookie"])

    def test_risk_floor_filters_noise(self):
        # An informational leak mention is not credential exposure.
        self.assertEqual(self.kinds("breach", "LeakCheck: no records", "info"), [])

    def test_techniques_follow_kinds_without_duplicates(self):
        self.assertEqual(am.techniques_for("ports", "Port 22 (SSH) is externally reachable", "high"), ["T1133", "T1110"])
        self.assertEqual(am.techniques_for_kinds(["admin_exposed", "remote_service"]), ["T1190", "T1110", "T1133"])


class NavigatorTests(unittest.TestCase):
    def test_layer_has_the_fields_navigator_requires(self):
        layer = am.navigator_layer([{"id": "T1190", "score": 4, "comment": "3 hallazgos"},
                                    {"id": "T9999", "score": 1}], "Sauron · Acme")
        self.assertEqual(layer["domain"], "enterprise-attack")
        self.assertEqual(layer["versions"]["layer"], "4.5")
        self.assertEqual(layer["versions"]["attack"], "20")
        self.assertEqual([t["techniqueID"] for t in layer["techniques"]], ["T1190"])   # unknown IDs dropped
        self.assertEqual(layer["gradient"]["maxValue"], 4)


if __name__ == "__main__":
    unittest.main()
