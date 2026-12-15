"""CLI entrypoint for agent-oauth-token-scope-linter."""
import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .core import ScopeLintError, audit_agent_token


DEMO_TOOLS = [
    {"name": "search_issues", "access_mode": "read", "resources": ["issues"]},
    {"name": "list_repo_files", "access_mode": "read", "resources": ["repo"]},
]
DEMO_SCOPES = ["repo", "admin:org", "read:user"]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-oauth-token-scope-linter",
        description="Audit OAuth/PAT scopes against declared agent tool manifests and propose least-privilege scopes.",
    )
    parser.add_argument("--token-scopes", default=None, help="Comma-separated list of granted OAuth/PAT scopes")
    parser.add_argument("--manifest-file", default=None, help="Path to JSON file containing list of tool access specs")
    parser.add_argument("--ttl", type=int, default=3600, help="Token TTL in seconds (-1 for non-expiring)")
    parser.add_argument("--strict", action="store_true", help="Exit 1 if token is non-compliant")
    parser.add_argument("--demo", action="store_true", help="Run built-in over-privileged GitHub agent token demo")
    args = parser.parse_args(argv)

    try:
        scopes = [s.strip() for s in args.token_scopes.split(",") if s.strip()] if args.token_scopes else DEMO_SCOPES
        tools = json.loads(Path(args.manifest_file).read_text(encoding="utf-8")) if args.manifest_file else DEMO_TOOLS
        ttl = None if args.ttl < 0 else args.ttl

        report = audit_agent_token(granted_scopes=scopes, tools=tools, ttl_seconds=ttl)
        print(json.dumps(report.to_dict(), indent=2))
        if args.strict and not report.compliant:
            return 1
        return 0
    except (ScopeLintError, json.JSONDecodeError, OSError) as exc:
        print(json.dumps({"status": "error", "message": str(exc)}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
