"""Unit tests for agent_oauth_token_scope_linter."""
import io
import json
import unittest
from contextlib import redirect_stdout

from agent_oauth_token_scope_linter import (
    ScopeLintError,
    audit_agent_token,
    compute_least_privilege_scopes,
    expand_implied_scopes,
    ToolAccessSpec,
)
from agent_oauth_token_scope_linter.cli import main


class TestAgentOAuthTokenScopeLinter(unittest.TestCase):
    def test_least_privilege_compliant_token(self) -> None:
        tools = [{"name": "read_repo", "access_mode": "read", "resources": ["repo"]}]
        report = audit_agent_token(["read:repo"], tools, ttl_seconds=1800)
        self.assertTrue(report.compliant)
        self.assertEqual(report.risk_score, 0)
        self.assertEqual(report.recommended_scopes, ("read:repo",))

    def test_flags_over_privileged_wildcard_and_admin_scopes(self) -> None:
        tools = [{"name": "read_issues", "access_mode": "read", "resources": ["issues"]}]
        report = audit_agent_token(["*", "admin:org", "repo"], tools, ttl_seconds=None)
        self.assertFalse(report.compliant)
        codes = {f.code for f in report.findings}
        self.assertIn("WILDCARD_SCOPE", codes)
        self.assertIn("OVER_PRIVILEGED_ADMIN", codes)
        self.assertIn("UNNEEDED_WRITE_SCOPE", codes)
        self.assertIn("MISSING_EXPIRY", codes)
        self.assertEqual(report.recommended_scopes, ("read:issues",))
        self.assertGreaterEqual(report.risk_score, 80)

    def test_detects_missing_scope_and_lattice_expansion(self) -> None:
        implied = expand_implied_scopes(["repo"])
        self.assertIn("read:repo", implied)
        self.assertIn("write:issues", implied)

        tools = [{"name": "send_mail", "access_mode": "write", "resources": ["gmail"]}]
        report = audit_agent_token(["read:user"], tools)
        self.assertIn("gmail.send", report.missing_scopes)
        self.assertFalse(report.compliant)

    def test_error_handling(self) -> None:
        with self.assertRaises(ScopeLintError):
            audit_agent_token(["read:repo"], [{"name": "bad", "access_mode": "destroy"}])
        with self.assertRaises(ScopeLintError):
            audit_agent_token("not-a-list", [])  # type: ignore[arg-type]
        lp = compute_least_privilege_scopes([ToolAccessSpec("t", "write", ("repo",))])
        self.assertEqual(lp, ("write:repo",))

    def test_cli_demo_and_strict(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertFalse(data["compliant"])
        self.assertEqual(data["recommended_scopes"], ["read:issues", "read:repo"])

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc_strict = main(["--demo", "--strict"])
        self.assertEqual(rc_strict, 1)


if __name__ == "__main__":
    unittest.main()
