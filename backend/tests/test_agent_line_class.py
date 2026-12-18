import unittest

import main


def line(text, risk="high"):
    return {"module": "agent", "finding": text, "risk": risk}


class AgentLineClassTests(unittest.TestCase):
    def test_a_subdomain_line_from_the_agent_is_inventory_like_the_subdomains_module(self):
        """The same line was HIGH from the agent (the step's worst risk) and INFO
        from the deterministic subdomains module."""
        text = "Sensitive subdomain exposed: admin.joinnus.com"
        det = main._finding_category("subdomains", text), main.finding_risk("high", main._finding_category("subdomains", text), text)
        agent = main._agent_line_class(line(f"[enumerate_subdomains] {text}"))
        self.assertEqual(det, ("info", "info"))
        self.assertEqual(agent, det)

    def test_a_tag_on_the_line_still_lowers_it(self):
        category, risk = main._agent_line_class(line("[fuzz_paths] [MEDIUM] Path discovered: /x (HTTP 200)", "critical"))
        self.assertEqual(risk, "medium")

    def test_tools_with_two_modules_or_free_text_keep_the_agent_class(self):
        for text in ("[probe_sensitive_files] Exposed: /.env", "[mystery] something", "no tool tag at all"):
            category, risk = main._agent_line_class(line(text, "high"))
            self.assertEqual((category, risk), (main._finding_category("agent", text), "high"), text)


if __name__ == "__main__":
    unittest.main()
