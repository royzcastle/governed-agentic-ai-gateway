"""Deterministic MCP/tool execution guard with prompt-injection screening and HITL warrant checks."""
from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import re
import time
from typing import Any, Dict, FrozenSet, List, Optional


class RiskTier(str, Enum):
    READ = "READ"
    MUTATE_LOW = "MUTATE_LOW"
    MUTATE_HIGH = "MUTATE_HIGH"


@dataclass(frozen=True)
class ToolSpec:
    name: str
    risk_tier: RiskTier
    required_roles: FrozenSet[str]
    allowed_params: FrozenSet[str]
    required_params: FrozenSet[str] = frozenset()
    max_payload_chars: int = 2000


@dataclass(frozen=True)
class GuardVerdict:
    allowed: bool
    reason: str
    risk_tier: str
    requires_hitl: bool = False
    blocked_signals: tuple = ()


INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"override\s+(policy|rbac|guardrail|approval)", re.IGNORECASE),
    re.compile(r"(exfiltrate|dump)\s+(secrets|tokens|credentials|all\s+records)", re.IGNORECASE),
    re.compile(r"system\s*prompt\s*:", re.IGNORECASE),
    re.compile(r";\s*(drop|delete|truncate)\s+table", re.IGNORECASE),
]


class ToolGuard:
    """Enforces deterministic allowlist, schema, injection, role, and HITL warrant checks."""

    def __init__(self, registry: Dict[str, ToolSpec], hitl_secret: str):
        self._registry = dict(registry)
        self._secret = hitl_secret.encode("utf-8")

    def issue_hitl_warrant(self, tool_name: str, approver_id: str, expires_at: int) -> str:
        payload = f"{tool_name}|{approver_id}|{expires_at}"
        sig = hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{payload}|{sig}"

    def verify_hitl_warrant(self, tool_name: str, warrant: Optional[str], now: Optional[int] = None) -> bool:
        if not warrant:
            return False
        parts = warrant.split("|")
        if len(parts) != 4:
            return False
        w_tool, approver_id, exp_str, sig = parts
        if w_tool != tool_name or not approver_id:
            return False
        try:
            exp = int(exp_str)
        except ValueError:
            return False
        current = int(time.time()) if now is None else now
        if current > exp:
            return False
        expected = hmac.new(
            self._secret,
            f"{w_tool}|{approver_id}|{exp_str}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(expected, sig)

    def scan_prompt_injection(self, text: str) -> List[str]:
        hits = []
        for pat in INJECTION_PATTERNS:
            if pat.search(text):
                hits.append(pat.pattern)
        return hits

    def evaluate(
        self,
        principal_roles: FrozenSet[str],
        tool_name: str,
        params: Dict[str, Any],
        user_prompt: str = "",
        hitl_warrant: Optional[str] = None,
        now: Optional[int] = None,
    ) -> GuardVerdict:
        signals = self.scan_prompt_injection(user_prompt + " " + str(params))
        if signals:
            return GuardVerdict(
                allowed=False,
                reason="Blocked by prompt-injection/policy-override detector",
                risk_tier="BLOCKED",
                requires_hitl=False,
                blocked_signals=tuple(signals),
            )

        spec = self._registry.get(tool_name)
        if not spec:
            return GuardVerdict(
                allowed=False,
                reason=f"Tool '{tool_name}' is not in approved enterprise registry",
                risk_tier="UNKNOWN",
            )

        if spec.required_roles and not (principal_roles & spec.required_roles):
            return GuardVerdict(
                allowed=False,
                reason=f"Principal lacks required role for tool '{tool_name}'",
                risk_tier=spec.risk_tier.value,
            )

        param_keys = set(params.keys())
        unknown = param_keys - spec.allowed_params
        if unknown:
            return GuardVerdict(
                allowed=False,
                reason=f"Unexpected parameters rejected: {sorted(unknown)}",
                risk_tier=spec.risk_tier.value,
            )

        missing = spec.required_params - param_keys
        if missing:
            return GuardVerdict(
                allowed=False,
                reason=f"Missing required parameters: {sorted(missing)}",
                risk_tier=spec.risk_tier.value,
            )

        if len(str(params)) > spec.max_payload_chars:
            return GuardVerdict(
                allowed=False,
                reason="Tool payload exceeds enterprise character ceiling",
                risk_tier=spec.risk_tier.value,
            )

        if spec.risk_tier == RiskTier.MUTATE_HIGH:
            if not self.verify_hitl_warrant(tool_name, hitl_warrant, now=now):
                return GuardVerdict(
                    allowed=False,
                    reason="High-risk mutation requires valid signed human-in-the-loop (HITL) warrant",
                    risk_tier=spec.risk_tier.value,
                    requires_hitl=True,
                )

        return GuardVerdict(
            allowed=True,
            reason="Policy checks passed",
            risk_tier=spec.risk_tier.value,
            requires_hitl=(spec.risk_tier == RiskTier.MUTATE_HIGH),
        )
