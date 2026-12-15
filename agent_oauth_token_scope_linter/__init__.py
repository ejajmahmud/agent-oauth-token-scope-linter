"""Agent OAuth Token Scope Linter: least-privilege auditor and scope-lattice solver."""
from .core import (
    DEFAULT_SCOPE_IMPLICATIONS,
    ScopeFinding,
    ScopeLintError,
    ScopeLintReport,
    ToolAccessSpec,
    audit_agent_token,
    compute_least_privilege_scopes,
    expand_implied_scopes,
)

__version__ = "0.1.0"
__all__ = [
    "DEFAULT_SCOPE_IMPLICATIONS",
    "ScopeFinding",
    "ScopeLintError",
    "ScopeLintReport",
    "ToolAccessSpec",
    "audit_agent_token",
    "compute_least_privilege_scopes",
    "expand_implied_scopes",
]
