"""Per-tenant FinOps token/cost circuit breaker with automatic model-tier fallback and post-call reconciliation."""
from dataclasses import dataclass
from typing import Dict, Optional


@dataclass
class TenantBudget:
    tenant_id: str
    daily_usd_cap: float
    soft_throttle_ratio: float = 0.75
    spent_usd: float = 0.0
    request_count: int = 0
    window_day: str = ""


@dataclass(frozen=True)
class BudgetDecision:
    allowed: bool
    assigned_tier: str
    estimated_cost_usd: float
    remaining_usd: float
    reason: str


MODEL_COST_PER_1K = {
    "frontier": 0.015,
    "standard": 0.003,
    "mini": 0.0006,
}


class FinOpsCircuitBreaker:
    """Prevents runaway agentic loops via soft-throttle tier downgrade, hard caps, UTC day rollover, and token reconciliation."""

    def __init__(self, budgets: Dict[str, TenantBudget]):
        self._budgets = budgets

    def authorize_and_charge(
        self,
        tenant_id: str,
        requested_tier: str,
        est_tokens: int,
        utc_day: Optional[str] = None,
    ) -> BudgetDecision:
        if est_tokens < 0:
            raise ValueError("est_tokens must be non-negative")
        if tenant_id not in self._budgets:
            return BudgetDecision(False, "none", 0.0, 0.0, "Unknown tenant budget")

        b = self._budgets[tenant_id]
        if utc_day and b.window_day and utc_day != b.window_day:
            b.spent_usd = 0.0
            b.request_count = 0
            b.window_day = utc_day
        elif utc_day and not b.window_day:
            b.window_day = utc_day

        tier = requested_tier if requested_tier in MODEL_COST_PER_1K else "standard"
        ratio = b.spent_usd / b.daily_usd_cap if b.daily_usd_cap > 0 else 1.0

        if ratio >= 1.0:
            return BudgetDecision(
                allowed=False,
                assigned_tier="blocked",
                estimated_cost_usd=0.0,
                remaining_usd=0.0,
                reason="Hard daily FinOps cap reached; circuit breaker OPEN",
            )

        reason = "Authorized at requested model tier"
        if ratio >= b.soft_throttle_ratio and tier == "frontier":
            tier = "standard"
            reason = "Soft throttle active (>=75% cap); auto-routed frontier -> standard"

        est_cost = round((est_tokens / 1000.0) * MODEL_COST_PER_1K[tier], 6)
        if b.spent_usd + est_cost > b.daily_usd_cap:
            if tier != "mini":
                mini_cost = round((est_tokens / 1000.0) * MODEL_COST_PER_1K["mini"], 6)
                if b.spent_usd + mini_cost <= b.daily_usd_cap:
                    tier = "mini"
                    est_cost = mini_cost
                    reason = "Near hard cap; degraded to mini tier to preserve continuity"
                else:
                    return BudgetDecision(
                        allowed=False,
                        assigned_tier="blocked",
                        estimated_cost_usd=est_cost,
                        remaining_usd=round(max(0.0, b.daily_usd_cap - b.spent_usd), 6),
                        reason="Projected call exceeds remaining daily FinOps cap",
                    )
            else:
                return BudgetDecision(
                    allowed=False,
                    assigned_tier="blocked",
                    estimated_cost_usd=est_cost,
                    remaining_usd=round(max(0.0, b.daily_usd_cap - b.spent_usd), 6),
                    reason="Projected call exceeds remaining daily FinOps cap",
                )

        b.spent_usd = round(b.spent_usd + est_cost, 6)
        b.request_count += 1
        return BudgetDecision(
            allowed=True,
            assigned_tier=tier,
            estimated_cost_usd=est_cost,
            remaining_usd=round(max(0.0, b.daily_usd_cap - b.spent_usd), 6),
            reason=reason,
        )

    def reconcile_actual_tokens(
        self,
        tenant_id: str,
        estimated_cost_usd: float,
        actual_tokens: int,
        assigned_tier: str,
    ) -> float:
        """True-up pre-authorized estimated cost against post-execution actual token usage."""
        if actual_tokens < 0:
            raise ValueError("actual_tokens must be non-negative")
        b = self._budgets[tenant_id]
        rate = MODEL_COST_PER_1K.get(assigned_tier, MODEL_COST_PER_1K["standard"])
        actual_cost = round((actual_tokens / 1000.0) * rate, 6)
        delta = round(actual_cost - estimated_cost_usd, 6)
        b.spent_usd = round(max(0.0, b.spent_usd + delta), 6)
        return b.spent_usd
