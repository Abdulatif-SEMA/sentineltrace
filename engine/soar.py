from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any


SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _iso_utc(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


@dataclass
class ActionLog:
    timestamp: str
    rule_id: str
    action: str
    target: str
    reason: str
    expires_at: str | None
    dry_run: bool
    details: dict[str, Any] = field(default_factory=dict)


class SOAREngine:
    def __init__(
        self,
        dry_run: bool = False,
        ip_block_minutes_high: int = 15,
        ip_block_minutes_critical: int = 60,
    ) -> None:
        self.dry_run = dry_run
        self.ip_block_minutes_high = ip_block_minutes_high
        self.ip_block_minutes_critical = ip_block_minutes_critical

        self.blocked_ips: dict[str, datetime] = {}
        self.revoked_actors: dict[str, datetime] = {}
        self.action_logs: list[ActionLog] = []

    def is_ip_blocked(self, ip: str, now: datetime | None = None) -> bool:
        current = now or _now_utc()
        exp = self.blocked_ips.get(ip)
        if exp is None:
            return False
        if exp <= current:
            del self.blocked_ips[ip]
            return False
        return True

    def is_actor_revoked(self, actor: str, now: datetime | None = None) -> bool:
        current = now or _now_utc()
        exp = self.revoked_actors.get(actor)
        if exp is None:
            return False
        if exp <= current:
            del self.revoked_actors[actor]
            return False
        return True

    def execute_playbook(self, alert: Any, now: datetime | None = None) -> list[ActionLog]:
        current = now or _now_utc()
        rank = SEVERITY_RANK.get(alert.severity, 0)
        executed: list[ActionLog] = []

        # Playbook 1: временный блок IP для high/critical или score >= 85
        if rank >= SEVERITY_RANK["high"] or alert.score >= 85:
            ttl_minutes = (
                self.ip_block_minutes_critical
                if (rank >= SEVERITY_RANK["critical"] or alert.score >= 90)
                else self.ip_block_minutes_high
            )
            expires_at = current + timedelta(minutes=ttl_minutes)
            if not self.dry_run:
                self.blocked_ips[alert.ip] = expires_at

            log = ActionLog(
                timestamp=_iso_utc(current),
                rule_id=alert.rule_id,
                action="block_ip",
                target=alert.ip,
                reason=alert.reason,
                expires_at=_iso_utc(expires_at),
                dry_run=self.dry_run,
                details={"score": alert.score, "evidence_seqs": alert.evidence_seqs},
            )
            self.action_logs.append(log)
            executed.append(log)

        # Playbook 2: отзыв сессий пользователя при critical
        if rank >= SEVERITY_RANK["critical"] and alert.actor:
            expires_at = current + timedelta(minutes=30)
            if not self.dry_run:
                self.revoked_actors[alert.actor] = expires_at

            log = ActionLog(
                timestamp=_iso_utc(current),
                rule_id=alert.rule_id,
                action="revoke_sessions",
                target=alert.actor,
                reason=alert.reason,
                expires_at=_iso_utc(expires_at),
                dry_run=self.dry_run,
                details={"score": alert.score, "evidence_seqs": alert.evidence_seqs},
            )
            self.action_logs.append(log)
            executed.append(log)

        return executed