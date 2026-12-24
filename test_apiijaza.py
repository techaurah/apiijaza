import datetime
import unittest

from apiijaza import audit, roman_urdu, summarise

TODAY = datetime.date(2026, 12, 24)

GOOD = {
    "site": "https://example.com",
    "purpose": "Read our own public job listings into a spreadsheet once a day.",
    "permission_basis": "own_site",
    "terms_checked_on": "2026-12-20",
    "robots_checked": True,
    "rate_limit_per_minute": 20,
    "max_requests": 200,
    "backoff_on_429": True,
    "stop_on_status": [401, 403, 429],
    "user_agent": "ExampleJobsClient/1.0 (+https://example.com/contact)",
    "contact": "https://example.com/contact",
    "methods": ["GET"],
    "writes_enabled": False,
    "auth": {"source": "env", "env_var": "EXAMPLE_TOKEN"},
    "personal_data_fields": [],
    "cache": True,
}


def codes(plan):
    return {item["code"] for item in audit(plan, today=TODAY)}


class ApiIjazaTests(unittest.TestCase):
    def test_good_plan_passes(self):
        findings = audit(dict(GOOD), today=TODAY)
        self.assertEqual(findings, [])
        counts, verdict = summarise(findings)
        self.assertEqual(verdict, "pass")
        self.assertIn("Ijaza saaf", roman_urdu(counts, verdict))

    def test_missing_permission_blocks(self):
        plan = dict(GOOD)
        del plan["permission_basis"]
        self.assertIn("permission_basis_missing", codes(plan))

    def test_public_data_cannot_write(self):
        plan = dict(GOOD, permission_basis="public_data", methods=["GET", "POST"],
                    write_approval=True)
        self.assertIn("public_data_writes", codes(plan))

    def test_writes_need_approval(self):
        plan = dict(GOOD, methods=["POST"], writes_enabled=True)
        self.assertIn("writes_without_approval", codes(plan))

    def test_rate_limit_missing_and_high(self):
        plan = dict(GOOD)
        del plan["rate_limit_per_minute"]
        self.assertIn("rate_limit_missing", codes(plan))
        self.assertIn("rate_limit_high", codes(dict(GOOD, rate_limit_per_minute=600)))

    def test_browser_impersonation_flagged(self):
        plan = dict(GOOD, user_agent="Mozilla/5.0 Chrome/120.0 Safari/537.36")
        self.assertIn("user_agent_impersonation", codes(plan))

    def test_secret_in_plan_flagged_not_echoed(self):
        plan = dict(GOOD, note="token sk-1234567890abcdefghij")
        findings = audit(plan, today=TODAY)
        self.assertIn("secret_in_plan", {f["code"] for f in findings})
        self.assertNotIn("sk-1234", str(findings))

    def test_stale_terms_and_missing_stop(self):
        plan = dict(GOOD, terms_checked_on="2025-01-01", stop_on_status=[401])
        found = codes(plan)
        self.assertIn("terms_check_stale", found)
        self.assertIn("stop_conditions_missing", found)

    def test_personal_data_needs_retention(self):
        plan = dict(GOOD, personal_data_fields=["email"])
        self.assertIn("retention_missing", codes(plan))
        plan = dict(GOOD, personal_data_fields=["password"], retention_days=7)
        self.assertIn("sensitive_fields_collected", codes(plan))


if __name__ == "__main__":
    unittest.main()
