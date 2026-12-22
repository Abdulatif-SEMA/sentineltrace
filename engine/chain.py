from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any


GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class EventRecord:
    seq: int
    timestamp: str
    source: str
    event_type: str
    actor: str
    ip: str
    payload: dict[str, Any]
    prev_hash: str
    record_hash: str


def compute_record_hash(
    seq: int,
    timestamp: str,
    source: str,
    event_type: str,
    actor: str,
    ip: str,
    payload: dict[str, Any],
    prev_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "seq": seq,
            "timestamp": timestamp,
            "source": source,
            "event_type": event_type,
            "actor": actor,
            "ip": ip,
            "payload": payload,
            "prev_hash": prev_hash,
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class HashChainLedger:
    def __init__(self) -> None:
        self.records: list[EventRecord] = []

    def append(
        self,
        timestamp: str,
        source: str,
        event_type: str,
        actor: str,
        ip: str,
        payload: dict[str, Any] | None = None,
    ) -> EventRecord:
        seq = len(self.records) + 1
        prev_hash = self.records[-1].record_hash if self.records else GENESIS_HASH
        clean_payload = payload or {}
        record_hash = compute_record_hash(
            seq=seq,
            timestamp=timestamp,
            source=source,
            event_type=event_type,
            actor=actor,
            ip=ip,
            payload=clean_payload,
            prev_hash=prev_hash,
        )
        record = EventRecord(
            seq=seq,
            timestamp=timestamp,
            source=source,
            event_type=event_type,
            actor=actor,
            ip=ip,
            payload=clean_payload,
            prev_hash=prev_hash,
            record_hash=record_hash,
        )
        self.records.append(record)
        return record

    def verify(self) -> tuple[bool, int | None]:
        expected_prev = GENESIS_HASH
        for record in self.records:
            if record.prev_hash != expected_prev:
                return False, record.seq
            recalculated = compute_record_hash(
                seq=record.seq,
                timestamp=record.timestamp,
                source=record.source,
                event_type=record.event_type,
                actor=record.actor,
                ip=record.ip,
                payload=record.payload,
                prev_hash=record.prev_hash,
            )
            if recalculated != record.record_hash:
                return False, record.seq
            expected_prev = record.record_hash
        return True, None