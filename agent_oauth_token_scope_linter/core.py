"""Core OAuth/PAT scope implication lattice, over-privilege linter, and minimal-scope solver."""
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple


# Directed implication graph: broad scope -> narrower scopes it grants
DEFAULT_SCOPE_IMPLICATIONS: Dict[str, Tuple[str, ...]] = {
    "*": ("admin:org", "admin:repo", "repo", "write:issues", "write:files", "read:user", "read:email", "billing:admin"),
    "full_access": ("*",),
    "admin:org": ("write:org", "read:org", "manage:members"),
    "write:org": ("read:org",),
    "admin:repo": ("repo", "delete_repo", "write:repo", "read:repo"),
    "repo": ("write:repo", "read:repo", "write:issues", "read:issues", "read:packages"),
    "write:repo": ("read:repo",),
    "write:issues": ("read:issues",),
    "write:files": ("read:files",),
    "drive": ("drive.file", "drive.readonly"),
    "drive.file": ("drive.readonly",),
    "gmail.modify": ("gmail.send", "gmail.readonly"),
    "chat:write": ("channels:read", "users:read"),
}

RESOURCE_MODE_TO_SCOPE: Dict[Tuple[str, str], str] = {
    ("repo", "read"): "read:repo",
    ("repo", "write"): "write:repo",
    ("repo", "admin"): "admin:repo",
    ("issues", "read"): "read:issues",
    ("issues", "write"): "write:issues",
    ("org", "read"): "read:org",
    ("org", "write"): "write:org",
    ("org", "admin"): "admin:org",
    ("files", "read"): "read:files",
    ("files", "write"): "write:files",
    ("user", "read"): "read:user",
    ("email", "read"): "read:email",
    ("drive", "read"): "drive.readonly",
    ("drive", "write"): "drive.file",
    ("gmail", "read"): "gmail.readonly",
    ("gmail", "write"): "gmail.send",
}

ACCESS_RANK = {"read": 1, "write": 2, "admin": 3}


class ScopeLintError(Exception):
    """Raised when tool manifests or scope inputs are malformed."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ToolAccessSpec:
    """Declared agent tool capability requirement."""

    name: str
    access_mode: str  # "read", "write", "admin"
    resources: Tuple[str, ...]
    required_scopes: Tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, raw: Dict[str, object]) -> "ToolAccessSpec":
        name = str(raw.get("name", "")).strip()
        if not name:
            raise ScopeLintError("INVALID_TOOL_SPEC", "Tool entry must have a non-empty 'name'.")
        mode = str(raw.get("access_mode", "read")).strip().lower()
        if mode not in ACCESS_RANK:
            raise ScopeLintError("INVALID_ACCESS_MODE", f"Tool '{name}' has invalid access_mode '{mode}'.")
        resources_raw = raw.get("resources", ())
        req_raw = raw.get("required_scopes", ())
        resources = tuple(str(r).strip().lower() for r in resources_raw if str(r).strip()) if isinstance(resources_raw, (list, tuple)) else ()
        req_scopes = tuple(str(s).strip() for s in req_raw if str(s).strip()) if isinstance(req_raw, (list, tuple)) else ()
        return cls(name=name, access_mode=mode, resources=resources, required_scopes=req_scopes)


@dataclass(frozen=True)
class ScopeFinding:
    """Security or least-privilege finding from scope auditing."""

    severity: str
    code: str
    scope: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "severity": self.severity,
            "code": self.code,
            "scope": self.scope,
            "message": self.message,
        }


@dataclass(frozen=True)
class ScopeLintReport:
    """Comprehensive OAuth/PAT token scope audit report."""

    compliant: bool
    risk_score: int
    granted_scopes: Tuple[str, ...]
    effective_scopes: Tuple[str, ...]
    required_scopes: Tuple[str, ...]
    recommended_scopes: Tuple[str, ...]
    excess_scopes: Tuple[str, ...]
    missing_scopes: Tuple[str, ...]
    findings: Tuple[ScopeFinding, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "compliant": self.compliant,
            "risk_score": self.risk_score,
            "granted_scopes": list(self.granted_scopes),
            "effective_scopes": list(self.effective_scopes),
            "required_scopes": list(self.required_scopes),
            "recommended_scopes": list(self.recommended_scopes),
            "excess_scopes": list(self.excess_scopes),
            "missing_scopes": list(self.missing_scopes),
            "findings": [f.to_dict() for f in self.findings],
        }


def _classify_scope_privilege(scope: str) -> str:
    low = scope.lower()
    if low in {"*", "full_access", "all"} or low.endswith(":*"):
        return "wildcard"
    if any(tok in low for tok in ("admin", "delete", "manage", "sudo", "billing", "owner")):
        return "admin"
    if any(tok in low for tok in ("write", "modify", "send", "edit", "create", "update", "post")) or low in {"repo", "drive", "drive.file"}:
        return "write"
    return "read"


def expand_implied_scopes(
    scopes: Iterable[str],
    implications: Optional[Dict[str, Tuple[str, ...]]] = None,
) -> Set[str]:
    """Compute transitive closure of all scopes implied by the granted scope set."""
    graph = implications if implications is not None else DEFAULT_SCOPE_IMPLICATIONS
    visited: Set[str] = set()
    stack: List[str] = [s.strip() for s in scopes if str(s).strip()]
    while stack:
        current = stack.pop()
        if current in visited:
            continue
        visited.add(current)
        for child in graph.get(current, ()):
            if child not in visited:
                stack.append(child)
    return visited


def compute_least_privilege_scopes(
    tools: Sequence[ToolAccessSpec],
    implications: Optional[Dict[str, Tuple[str, ...]]] = None,
) -> Tuple[str, ...]:
    """Resolve required scopes from tool manifests and prune redundant parent/child scopes."""
    required: Set[str] = set()
    for tool in tools:
        if tool.required_scopes:
            required.update(tool.required_scopes)
        for res in tool.resources:
            mapped = RESOURCE_MODE_TO_SCOPE.get((res, tool.access_mode))
            if mapped:
                required.add(mapped)
            else:
                required.add(f"{tool.access_mode}:{res}")

    # Prune any scope already implied by another required scope (keeping minimal covering set)
    graph = implications if implications is not None else DEFAULT_SCOPE_IMPLICATIONS
    minimal: Set[str] = set(required)
    for scope in list(required):
        implied_children = expand_implied_scopes([scope], graph) - {scope}
        # Only prune children if the parent itself was explicitly required
        for child in implied_children:
            if child in minimal and scope in minimal:
                minimal.discard(child)
    return tuple(sorted(minimal))


def audit_agent_token(
    granted_scopes: Sequence[str],
    tools: Sequence[object],
    ttl_seconds: Optional[int] = 3600,
    max_recommended_ttl: int = 86400,
    implications: Optional[Dict[str, Tuple[str, ...]]] = None,
) -> ScopeLintReport:
    """Audit granted OAuth/PAT scopes against declared agent tool capabilities."""
    if not isinstance(granted_scopes, (list, tuple, set)):
        raise ScopeLintError("INVALID_SCOPES", "granted_scopes must be a sequence of strings.")

    cleaned_granted = tuple(sorted({str(s).strip() for s in granted_scopes if str(s).strip()}))
    parsed_tools: List[ToolAccessSpec] = []
    for item in tools:
        if isinstance(item, ToolAccessSpec):
            parsed_tools.append(item)
        elif isinstance(item, dict):
            parsed_tools.append(ToolAccessSpec.from_dict(item))
        else:
            raise ScopeLintError("INVALID_TOOL_SPEC", "Tool manifest entries must be dicts or ToolAccessSpec.")

    graph = implications if implications is not None else DEFAULT_SCOPE_IMPLICATIONS
    effective = expand_implied_scopes(cleaned_granted, graph)
    recommended = compute_least_privilege_scopes(parsed_tools, graph)
    required_set = set(recommended)

    max_tool_rank = max((ACCESS_RANK[t.access_mode] for t in parsed_tools), default=1)
    findings: List[ScopeFinding] = []
    risk_score = 0

    for scope in cleaned_granted:
        priv = _classify_scope_privilege(scope)
        if priv == "wildcard":
            findings.append(ScopeFinding("critical", "WILDCARD_SCOPE", scope, f"Wildcard scope '{scope}' grants unrestricted access."))
            risk_score += 50
        elif priv == "admin" and max_tool_rank < 3:
            findings.append(ScopeFinding("high", "OVER_PRIVILEGED_ADMIN", scope, f"Admin scope '{scope}' exceeds declared read/write tool manifest."))
            risk_score += 35
        elif priv == "write" and max_tool_rank < 2:
            findings.append(ScopeFinding("high", "UNNEEDED_WRITE_SCOPE", scope, f"Write-capable scope '{scope}' granted to read-only agent."))
            risk_score += 25

    excess = sorted(s for s in effective if s not in required_set and s not in {"*", "full_access"})
    for scope in cleaned_granted:
        children = expand_implied_scopes([scope], graph)
        if not (children & required_set):
            findings.append(ScopeFinding("medium", "UNUSED_GRANTED_SCOPE", scope, f"Granted scope '{scope}' is unused by any declared tool."))
            risk_score += 10

    missing = sorted(req for req in required_set if req not in effective and "*" not in effective)
    for req in missing:
        findings.append(ScopeFinding("medium", "MISSING_REQUIRED_SCOPE", req, f"Token lacks required scope '{req}' for declared tools."))
        risk_score += 10

    if ttl_seconds is None:
        findings.append(ScopeFinding("medium", "MISSING_EXPIRY", "<token>", "Token has no expiration TTL (long-lived static secret)."))
        risk_score += 15
    elif ttl_seconds > max_recommended_ttl:
        findings.append(ScopeFinding("low", "EXCESS_TTL", "<token>", f"Token TTL {ttl_seconds}s exceeds recommended max {max_recommended_ttl}s."))
        risk_score += 10

    capped_risk = min(100, risk_score)
    has_blocking = any(f.severity in {"critical", "high"} for f in findings) or bool(missing)
    return ScopeLintReport(
        compliant=not has_blocking and len(findings) == 0,
        risk_score=capped_risk,
        granted_scopes=cleaned_granted,
        effective_scopes=tuple(sorted(effective)),
        required_scopes=recommended,
        recommended_scopes=recommended,
        excess_scopes=tuple(excess),
        missing_scopes=tuple(missing),
        findings=tuple(findings),
    )
