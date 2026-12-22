from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime
from typing import Any


def _parse_iso(ts: str) -> float:
    normalized = ts.replace("Z", "+00:00")
    return datetime.fromisoformat(normalized).timestamp()


@dataclass(frozen=True)
class Alert:
    rule_id: str
    severity: str       # low | medium | high | critical
    score: int          # 0..100
    actor: str
    ip: str
    reason: str
    window_start: str
    window_end: str
    evidence_seqs: list[int]


class SlidingWindowCorrelator:
    def __init__(
        self,
        window_seconds: int = 300,
        failed_login_threshold: int = 4,
        forbidden_threshold: int = 3,
        dedup_seconds: int = 120,
    ) -> None:
        self.window_seconds = window_seconds
        self.failed_login_threshold = failed_login_threshold
        self.forbidden_threshold = forbidden_threshold
        self.dedup_seconds = dedup_seconds

        self._failed_by_actor: dict[str, deque[tuple[float, int, str]]] = defaultdict(deque)
        self._failed_by_ip: dict[str, deque[tuple[float, int, str]]] = defaultdict(deque)
        self._forbidden_by_actor: dict[str, deque[tuple[float, int, str]]] = defaultdict(deque)
        self._ips_by_actor: dict[str, deque[tuple[float, int, str]]] = defaultdict(deque)
        self._last_alert_ts: dict[tuple[str, str], float] = {}

    @staticmethod
    def _trim(bucket: deque[tuple[float, int, str]], cutoff: float) -> None:
        while bucket and bucket[0][0] < cutoff:
            bucket.popleft()

    def _can_emit(self, key: tuple[str, str], ts_epoch: float) -> bool:
        prev = self._last_alert_ts.get(key)
        if prev is not None and (ts_epoch - prev) < self.dedup_seconds:
            return False
        self._last_alert_ts[key] = ts_epoch
        return True

    def process(self, record: Any) -> list[Alert]:
        ts_epoch = _parse_iso(record.timestamp)
        cutoff = ts_epoch - self.window_seconds
        alerts: list[Alert] = []

        # 1. Трекинг IP для одного пользователя (возможный session drift / hijacking)
        actor_ips = self._ips_by_actor[record.actor]
        actor_ips.append((ts_epoch, record.seq, record.ip))
        self._trim(actor_ips, cutoff)
        unique_ips = {ip for _, _, ip in actor_ips}
        if len(unique_ips) >= 3 and record.actor != "anonymous":
            key = ("IP_DRIFT", record.actor)
            if self._can_emit(key, ts_epoch):
                alerts.append(
                    Alert(
                        rule_id="ST-003",
                        severity="medium",
                        score=65,
                        actor=record.actor,
                        ip=record.ip,
                        reason=f"Аккаунт засветился с {len(unique_ips)} разных IP за {self.window_seconds}с",
                        window_start=datetime.fromtimestamp(actor_ips[0][0]).isoformat() + "Z",
                        window_end=record.timestamp,
                        evidence_seqs=[seq for _, seq, _ in actor_ips],
                    )
                )

        # 2. Неудачные входы по пользователю и по IP
        if record.event_type == "login_failed":
            by_actor = self._failed_by_actor[record.actor]
            by_actor.append((ts_epoch, record.seq, record.ip))
            self._trim(by_actor, cutoff)

            by_ip = self._failed_by_ip[record.ip]
            by_ip.append((ts_epoch, record.seq, record.actor))
            self._trim(by_ip, cutoff)

            if len(by_actor) >= self.failed_login_threshold:
                key = ("BRUTE_ACTOR", record.actor)
                if self._can_emit(key, ts_epoch):
                    alerts.append(
                        Alert(
                            rule_id="ST-001",
                            severity="high",
                            score=min(100, 60 + len(by_actor) * 8),
                            actor=record.actor,
                            ip=record.ip,
                            reason=f"{len(by_actor)} неудачных входов по аккаунту за {self.window_seconds}с",
                            window_start=datetime.fromtimestamp(by_actor[0][0]).isoformat() + "Z",
                            window_end=record.timestamp,
                            evidence_seqs=[seq for _, seq, _ in by_actor],
                        )
                    )

            if len(by_ip) >= self.failed_login_threshold + 2:
                key = ("SPRAY_IP", record.ip)
                if self._can_emit(key, ts_epoch):
                    targets = {target for _, _, target in by_ip}
                    alerts.append(
                        Alert(
                            rule_id="ST-002",
                            severity="critical",
                            score=92,
                            actor=",".join(sorted(targets)),
                            ip=record.ip,
                            reason=f"Spray/bruteforce с IP: {len(by_ip)} ошибок по {len(targets)} аккаунтам",
                            window_start=datetime.fromtimestamp(by_ip[0][0]).isoformat() + "Z",
                            window_end=record.timestamp,
                            evidence_seqs=[seq for _, seq, _ in by_ip],
                        )
                    )

        # 3. Повторные попытки доступа без прав
        if record.event_type == "forbidden_access":
            by_actor = self._forbidden_by_actor[record.actor]
            by_actor.append((ts_epoch, record.seq, record.ip))
            self._trim(by_actor, cutoff)

            if len(by_actor) >= self.forbidden_threshold:
                key = ("PRIV_PROBE", record.actor)
                if self._can_emit(key, ts_epoch):
                    alerts.append(
                        Alert(
                            rule_id="ST-004",
                            severity="high",
                            score=78,
                            actor=record.actor,
                            ip=record.ip,
                            reason=f"{len(by_actor)} отказов в доступе (RBAC/ABAC probe)",
                            window_start=datetime.fromtimestamp(by_actor[0][0]).isoformat() + "Z",
                            window_end=record.timestamp,
                            evidence_seqs=[seq for _, seq, _ in by_actor],
                        )
                    )

        return alerts