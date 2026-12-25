"""Tamper-evident SHA-256 hash-chained audit lineage ledger for regulated AI governance."""
from dataclasses import asdict, dataclass
import hashlib
import json
from typing import Dict, List


@dataclass(frozen=True)
class AuditEvent:
    seq: int
    timestamp_utc: str
    principal_id: str
    tenant_id: str
    action: str
    verdict: str
    details: Dict[str, object]
    prev_hash: str
    event_hash: str


class HashChainedAuditLedger:
    GENESIS = "0" * 64

    def __init__(self):
        self._events: List[AuditEvent] = []

    def append(
        self,
        timestamp_utc: str,
        principal_id: str,
        tenant_id: str,
        action: str,
        verdict: str,
        details: Dict[str, object],
    ) -> AuditEvent:
        prev_hash = self._events[-1].event_hash if self._events else self.GENESIS
        seq = len(self._events) + 1
        canonical = json.dumps(
            {
                "seq": seq,
                "timestamp_utc": timestamp_utc,
                "principal_id": principal_id,
                "tenant_id": tenant_id,
                "action": action,
                "verdict": verdict,
                "details": details,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        event_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        evt = AuditEvent(
            seq=seq,
            timestamp_utc=timestamp_utc,
            principal_id=principal_id,
            tenant_id=tenant_id,
            action=action,
            verdict=verdict,
            details=details,
            prev_hash=prev_hash,
            event_hash=event_hash,
        )
        self._events.append(evt)
        return evt

    def verify_chain(self) -> bool:
        expected_prev = self.GENESIS
        for idx, evt in enumerate(self._events, start=1):
            if evt.seq != idx or evt.prev_hash != expected_prev:
                return False
            canonical = json.dumps(
                {
                    "seq": evt.seq,
                    "timestamp_utc": evt.timestamp_utc,
                    "principal_id": evt.principal_id,
                    "tenant_id": evt.tenant_id,
                    "action": evt.action,
                    "verdict": evt.verdict,
                    "details": evt.details,
                    "prev_hash": evt.prev_hash,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            recomputed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if recomputed != evt.event_hash:
                return False
            expected_prev = evt.event_hash
        return True

    def export_jsonl(self) -> str:
        return "\n".join(json.dumps(asdict(e), sort_keys=True) for e in self._events)
