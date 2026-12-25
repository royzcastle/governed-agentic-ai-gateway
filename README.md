# Governed Agentic AI Gateway

[![CI](https://github.com/royzcastle/governed-agentic-ai-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/royzcastle/governed-agentic-ai-gateway/actions/workflows/ci.yml)
[![Interactive Sandbox](https://img.shields.io/badge/Live%20Sandbox-royzcastle.github.io-0b1f3a)](https://royzcastle.github.io/projects/rag-stack/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Zero-dependency Python reference control plane for production Enterprise Agentic AI, Permission-Aware RAG, MCP/Tool Guardrails, FinOps Cost Circuit Breakers, Deterministic Release Evaluation, and Hash-Chained Audit Lineage.**

> **Interactive Architecture Walkthroughs:**
> - [Governed Agentic Stack Sandbox](https://royzcastle.github.io/projects/rag-stack/)
> - [Multi-Agent Orchestration, FinOps & Eval Harness](https://royzcastle.github.io/projects/multi-agent-eval/)

## Why This Architecture Exists
Enterprise GenAI and Agentic AI initiatives in regulated Hong Kong / APAC institutions (banking, wealth management, insurance, integrated resorts, and public sector) rarely stall on foundation model capability. They stall at **control boundaries**:
1. **Cross-Tenant / Clearance RAG Leakage** — naive vector stores retrieve documents the requesting user lacks permission to view.
2. **Unbounded Tool & MCP Execution** — prompt injections trick agents into invoking write/payment/export APIs without schema validation or human approval.
3. **Runaway Agent Loops & Token Spend** — recursive retries exhaust monthly LLM budgets unless governed by per-tenant circuit breakers and model-tier fallback routing.
4. **Non-Auditable Black-Box Outputs** — regulators (HKMA, IA, PDPO) and internal risk committees require tamper-evident decision lineage and deterministic pre-release evaluation gates.

## Reference Control Plane Architecture

```mermaid
flowchart LR
    U["Principal + Tenant Context"] --> RBAC["1. RBAC/ABAC Retrieval Filter"]
    RBAC --> GUARD["2. Tool & Prompt-Injection Guard"]
    GUARD -->|LOW/MED Risk| FINOPS["3. FinOps Budget Circuit Breaker"]
    GUARD -->|HIGH Risk Write| HITL["Human Approval Warrant Check"]
    HITL --> FINOPS
    FINOPS --> EXEC["Scoped Tool / LLM Execution"]
    EXEC --> EVAL["4. Deterministic Eval Harness"]
    EXEC --> AUDIT["5. SHA-256 Hash-Chained Audit Ledger"]
```

## Core Modules (`agentic_gateway/`)
| Module | Responsibility |
| :--- | :--- |
| `rbac_retriever.py` | Pre-prompt document & chunk ACL/ABAC clearance enforcement (tenant isolation, sensitivity tier, role allowlist, deterministic hybrid BM25/term scoring). |
| `tool_guard.py` | Prompt-injection heuristic scanner, strict parameter schema validation, risk-tier classification (`READ`, `MUTATE_LOW`, `MUTATE_HIGH`), and mandatory human approval warrant verification. |
| `finops_breaker.py` | Per-tenant sliding-window token/cost budget tracker, soft-throttle model tier downgrade (`frontier` -> `standard` -> `cached`), and hard circuit breaker. |
| `eval_harness.py` | Deterministic CI release gate scoring Citation Groundedness, Tool Call Precision, Unauthorized Block Rate, and p95 Latency against configurable executive thresholds. |
| `audit_ledger.py` | Append-only SHA-256 hash-chained JSONL audit log with full chain integrity verification (`verify_chain()`). |

## Quick Start
```bash
# Run the enterprise end-to-end demo (Python 3.10+, zero external dependencies)
python examples/run_enterprise_demo.py

# Run full unit test suite
python -m unittest discover -s tests -v
```

## Confidentiality & Scope Notice
All policies, sample documents, and scenarios are synthetic reference architectures built for demonstration and educational use. No proprietary employer source code, client records, or confidential data is included.
