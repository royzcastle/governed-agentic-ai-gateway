"""Permission-aware RAG retrieval filter enforcing tenant, clearance, and role ACLs before prompt assembly."""
from dataclasses import dataclass, field
import re
from typing import FrozenSet, List, Tuple

CLEARANCE_ORDER = {
    "PUBLIC": 0,
    "INTERNAL": 1,
    "CONFIDENTIAL": 2,
    "RESTRICTED": 3,
}


@dataclass(frozen=True)
class PrincipalContext:
    principal_id: str
    tenant_id: str
    roles: FrozenSet[str]
    clearance: str = "INTERNAL"

    def clearance_rank(self) -> int:
        if self.clearance not in CLEARANCE_ORDER:
            raise ValueError(f"Unknown clearance tier: {self.clearance}")
        return CLEARANCE_ORDER[self.clearance]


@dataclass(frozen=True)
class DocumentChunk:
    chunk_id: str
    doc_id: str
    tenant_id: str
    clearance: str
    allowed_roles: FrozenSet[str]
    title: str
    text: str
    tags: Tuple[str, ...] = field(default_factory=tuple)


def _tokenize(text: str) -> List[str]:
    return re.findall(r"[a-z0-9_]+", text.lower())


class RBACRetriever:
    """Filters candidate chunks strictly by RBAC/ABAC metadata BEFORE semantic/lexical ranking."""

    def __init__(self, chunks: List[DocumentChunk]):
        self._chunks = list(chunks)

    def is_authorized(self, principal: PrincipalContext, chunk: DocumentChunk) -> bool:
        if chunk.tenant_id != principal.tenant_id:
            return False
        chunk_rank = CLEARANCE_ORDER.get(chunk.clearance, 99)
        if principal.clearance_rank() < chunk_rank:
            return False
        if chunk.allowed_roles and not (principal.roles & chunk.allowed_roles):
            return False
        return True

    def retrieve(
        self,
        principal: PrincipalContext,
        query: str,
        top_k: int = 5,
    ) -> Tuple[List[Tuple[DocumentChunk, float]], int]:
        q_terms = set(_tokenize(query))
        authorized = []
        denied_count = 0
        for chunk in self._chunks:
            if not self.is_authorized(principal, chunk):
                denied_count += 1
                continue
            doc_terms = _tokenize(f"{chunk.title} {chunk.text} {' '.join(chunk.tags)}")
            if not doc_terms:
                continue
            overlap = sum(1 for t in doc_terms if t in q_terms)
            unique_hits = len(q_terms & set(doc_terms))
            score = round((unique_hits * 2.0 + overlap * 0.25) / (len(q_terms) or 1), 4)
            if score > 0:
                authorized.append((chunk, score))
        authorized.sort(key=lambda item: (-item[1], item[0].chunk_id))
        return authorized[:top_k], denied_count
