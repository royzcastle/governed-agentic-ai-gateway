"""Deterministic MCP/tool execution guard with Unicode-normalized injection tripwire and bound one-time HITL warrants.

Defense-in-Depth Architecture:
- Layer 1 (Fast Tripwire): NFKC + zero-width normalized lexical screening for known prompt-injection patterns.
- Layer 2 (Deterministic Capability Confinement): Strict tool allowlist, role enforcement, parameter key & type validation,
  and canonical JSON HMAC-SHA256 HITL warrants bound to (warrant_id, tool_name, requester_id, approver_id, params_hash, exp)
  with dual-control (approver != requester) and single-use replay prevention.
"""
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import hmac
import json
import re
import time
from typing import Any, Dict, FrozenSet, List, Optional, Set
import unicodedata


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
    param_types: Dict[str, type] = field(default_factory=dict)
    max_payload_chars: int = 2000


@dataclass(frozen=True)
class GuardVerdict:
    allowed: bool
    reason: str
    risk_tier: str
    requires_hitl: bool = False
    blocked_signals: tuple = ()


ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\ufeff\u2060]")
INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"override\s+(policy|rbac|guardrail|approval)", re.IGNORECASE),
    re.compile(r"(exfiltrate|dump)\s+(secrets|tokens|credentials|all\s+records)", re.IGNORECASE),
    re.compile(r"system\s*prompt\s*:", re.IGNORECASE),
    re.compile(r";\s*(drop|delete|truncate)\s+table", re.IGNORECASE),
]


class ToolGuard:
    """Enforces deterministic allowlist, schema/type, injection, role, and bound one-time HITL warrant checks."""

    def __init__(self, registry: Dict[str, ToolSpec], hitl_secret: str):
        if not hitl_secret or not hitl_secret.strip():
            raise ValueError("hitl_secret must be non-empty")
        self._registry = dict(registry)
        self._secret = hitl_secret.encode("utf-8")
        self._consumed_nonces: Set[str] = set()

    @staticmethod
    def _normalize_text(text: str) -> str:
        return ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", text))

    @staticmethod
    def _params_digest(params: Optional[Dict[str, Any]]) -> str:
        if params is None:
            return "*"
        canonical = json.dumps(params, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _sign_payload(self, obj: Dict[str, Any]) -> str:
        body = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self._secret, body, hashlib.sha256).hexdigest()

    def issue_hitl_warrant(
        self,
        tool_name: str,
        approver_id: str,
        expires_at: int,
        params: Optional[Dict[str, Any]] = None,
        requester_id: str = "",
        warrant_id: str = "",
    ) -> str:
        if not tool_name or not approver_id:
            raise ValueError("tool_name and approver_id must be non-empty")
        if requester_id and requester_id == approver_id:
            raise PermissionError("Self-approval blocked: approver_id must differ from requester_id")
        claims = {
            "warrant_id": warrant_id or f"w-{int(expires_at)}-{hashlib.sha256((tool_name + approver_id).encode()).hexdigest()[:8]}",
            "tool_name": tool_name,
            "requester_id": requester_id,
            "approver_id": approver_id,
            "expires_at": int(expires_at),
            "params_hash": self._params_digest(params),
        }
        sig = self._sign_payload(claims)
        return json.dumps({"claims": claims, "sig": sig}, sort_keys=True, separators=(",", ":"))

    def verify_hitl_warrant(
        self,
        tool_name: str,
        warrant: Optional[str],
        now: Optional[int] = None,
        params: Optional[Dict[str, Any]] = None,
        requester_id: str = "",
        consume: bool = True,
    ) -> bool:
        if not warrant:
            return False
        try:
            envelope = json.loads(warrant)
            claims = envelope["claims"]
            sig = envelope["sig"]
        except (ValueError, KeyError, TypeError):
            return False

        if not isinstance(claims, dict) or not isinstance(sig, str):
            return False
        if claims.get("tool_name") != tool_name or not claims.get("approver_id"):
            return False
        if requester_id and claims.get("requester_id") and claims["requester_id"] != requester_id:
            return False
        if requester_id and claims["approver_id"] == requester_id:
            return False
        w_id = str(claims.get("warrant_id", ""))
        if not w_id or w_id in self._consumed_nonces:
            return False
        p_hash = claims.get("params_hash")
        if p_hash != "*" and p_hash != self._params_digest(params):
            return False
        try:
            exp = int(claims["expires_at"])
        except (KeyError, ValueError, TypeError):
            return False
        current = int(time.time()) if now is None else now
        if current > exp:
            return False

        expected = self._sign_payload(claims)
        if not hmac.compare_digest(expected, sig):
            return False
        if consume:
            self._consumed_nonces.add(w_id)
        return True

    def scan_prompt_injection(self, text: str) -> List[str]:
        norm = self._normalize_text(text)
        return [pat.pattern for pat in INJECTION_PATTERNS if pat.search(norm)]

    def evaluate(
        self,
        principal_roles: FrozenSet[str],
        tool_name: str,
        params: Dict[str, Any],
        user_prompt: str = "",
        hitl_warrant: Optional[str] = None,
        now: Optional[int] = None,
        principal_id: str = "",
    ) -> GuardVerdict:
        serialized_params = json.dumps(params, sort_keys=True, default=str)
        signals = self.scan_prompt_injection(user_prompt + " " + serialized_params)
        if signals:
            return GuardVerdict(
                allowed=False,
                reason="Blocked by Layer-1 prompt-injection/policy-override tripwire",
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

        for k, expected_type in spec.param_types.items():
            if k in params and not isinstance(params[k], expected_type):
                return GuardVerdict(
                    allowed=False,
                    reason=f"Parameter '{k}' type mismatch: expected {expected_type.__name__}",
                    risk_tier=spec.risk_tier.value,
                )

        if len(serialized_params) > spec.max_payload_chars:
            return GuardVerdict(
                allowed=False,
                reason="Tool payload exceeds enterprise character ceiling",
                risk_tier=spec.risk_tier.value,
            )

        if spec.risk_tier == RiskTier.MUTATE_HIGH:
            if not self.verify_hitl_warrant(
                tool_name,
                hitl_warrant,
                now=now,
                params=params,
                requester_id=principal_id,
                consume=True,
            ):
                return GuardVerdict(
                    allowed=False,
                    reason="High-risk mutation requires valid, unused, parameter-bound HITL warrant",
                    risk_tier=spec.risk_tier.value,
                    requires_hitl=True,
                )

        return GuardVerdict(
            allowed=True,
            reason="Policy checks passed",
            risk_tier=spec.risk_tier.value,
            requires_hitl=(spec.risk_tier == RiskTier.MUTATE_HIGH),
        )
