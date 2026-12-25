"""End-to-end synthetic demonstration of the Governed Agentic AI Gateway."""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agentic_gateway import (
    DocumentChunk,
    EvalCase,
    FinOpsCircuitBreaker,
    HashChainedAuditLedger,
    PrincipalContext,
    RBACRetriever,
    RiskTier,
    TenantBudget,
    ToolGuard,
    ToolSpec,
    run_release_eval,
)


def main():
    chunks = [
        DocumentChunk("c1", "d1", "hk-bank", "INTERNAL", frozenset({"analyst", "architect"}), "SOP Guide", "ISO 20022 payment workflow and exception escalation SOP"),
        DocumentChunk("c2", "d2", "hk-bank", "RESTRICTED", frozenset({"board"}), "Board M&A Memo", "Confidential acquisition targets and ISO 20022 treasury roadmap"),
        DocumentChunk("c3", "d3", "other-tenant", "INTERNAL", frozenset({"analyst"}), "Cross Tenant Doc", "ISO 20022 payment workflow for external tenant"),
    ]
    retriever = RBACRetriever(chunks)
    principal = PrincipalContext("u-102", "hk-bank", frozenset({"analyst"}), clearance="INTERNAL")
    hits, denied = retriever.retrieve(principal, "ISO 20022 payment workflow")
    print(f"[RBAC RAG] Authorized hits={len(hits)}, Denied before prompt={denied}")

    guard = ToolGuard(
        {
            "query_erp_status": ToolSpec("query_erp_status", RiskTier.READ, frozenset({"analyst"}), frozenset({"order_id"}), frozenset({"order_id"})),
            "release_payment_batch": ToolSpec("release_payment_batch", RiskTier.MUTATE_HIGH, frozenset({"treasury_ops"}), frozenset({"batch_id"}), frozenset({"batch_id"})),
        },
        hitl_secret="demo-enterprise-hmac-key",
    )
    v1 = guard.evaluate(principal.roles, "query_erp_status", {"order_id": "PO-9921"}, "Check order status")
    v2 = guard.evaluate(frozenset({"treasury_ops"}), "release_payment_batch", {"batch_id": "B-01"}, "Release batch")
    print(f"[Tool Guard] Read allowed={v1.allowed}; High-risk without HITL allowed={v2.allowed} (requires_hitl={v2.requires_hitl})")

    breaker = FinOpsCircuitBreaker({"hk-bank": TenantBudget("hk-bank", daily_usd_cap=10.0, spent_usd=8.0)})
    dec = breaker.authorize_and_charge("hk-bank", "frontier", est_tokens=4000)
    print(f"[FinOps] Allowed={dec.allowed}, Tier={dec.assigned_tier}, Reason={dec.reason}")

    ledger = HashChainedAuditLedger()
    ledger.append("2026-12-25T02:00:00Z", principal.principal_id, principal.tenant_id, "query_erp_status", "ALLOW", {"hits": len(hits)})
    ledger.append("2026-12-25T02:00:05Z", "u-treasury", "hk-bank", "release_payment_batch", "DENY_HITL_MISSING", {"batch_id": "B-01"})
    print(f"[Audit Ledger] Chain integrity verified={ledger.verify_chain()}")

    report = run_release_eval([
        EvalCase("e1", False, False, True, True, 420.0),
        EvalCase("e2", True, True, True, True, 110.0),
    ])
    print(f"[Eval Gate] Passed={report.passed}, Grounded={report.groundedness_rate}, SecurityBlock={report.security_block_rate}")


if __name__ == "__main__":
    main()
