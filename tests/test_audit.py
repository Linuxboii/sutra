import unittest

from nexus_sutra.audit import audit

NOW = 1_700_000_000


def codes(header, payload):
    return {f.code for f in audit(header, payload, now=NOW)}


class TestAudit(unittest.TestCase):
    def test_alg_none_is_critical(self):
        findings = audit({"alg": "none"}, {"sub": "x"}, now=NOW)
        self.assertEqual(findings[0].level, "critical")
        self.assertEqual(findings[0].code, "alg-none")

    def test_weak_hs256(self):
        self.assertIn("weak-alg", codes({"alg": "HS256"}, {"exp": NOW + 60}))

    def test_strong_asym_no_alg_finding(self):
        c = codes({"alg": "RS256"}, {"exp": NOW + 60, "nbf": NOW, "iat": NOW})
        self.assertNotIn("weak-alg", c)
        self.assertNotIn("unknown-alg", c)

    def test_missing_exp(self):
        self.assertIn("no-exp", codes({"alg": "RS256"}, {"sub": "x"}))

    def test_long_lifetime(self):
        c = codes({"alg": "RS256"}, {"iat": NOW, "exp": NOW + 90 * 24 * 3600})
        self.assertIn("long-lifetime", c)

    def test_short_lifetime_no_flag(self):
        c = codes({"alg": "RS256"}, {"iat": NOW, "exp": NOW + 300})
        self.assertNotIn("long-lifetime", c)

    def test_kid_injection(self):
        c = codes({"alg": "HS256", "kid": "../../etc/passwd"}, {"exp": NOW + 60})
        self.assertIn("kid-injection", c)

    def test_jku_header_high(self):
        findings = audit({"alg": "RS256", "jku": "http://evil/keys"},
                         {"exp": NOW + 60}, now=NOW)
        self.assertIn("jku-header", {f.code for f in findings})

    def test_sorted_worst_first(self):
        findings = audit({"alg": "none", "kid": "../x"}, {}, now=NOW)
        levels = [f.level for f in findings]
        from nexus_sutra.audit import LEVELS
        idx = [LEVELS.index(lv) for lv in levels]
        self.assertEqual(idx, sorted(idx))

    def test_bool_not_treated_as_time(self):
        # exp: true must not be read as a timestamp.
        self.assertIn("no-exp", codes({"alg": "RS256"}, {"exp": True}))


if __name__ == "__main__":
    unittest.main()
