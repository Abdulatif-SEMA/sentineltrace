from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

from engine.chain import HashChainLedger
from engine.correlator import Alert, SlidingWindowCorrelator
from engine.soar import ActionLog, SOAREngine


@dataclass
class PipelineStats:
    ingested: int = 0
    processed: int = 0
    alerts_emitted: int = 0
    actions_executed: int = 0
    retries: int = 0
    dropped: int = 0


class TelemetryPipeline:
    def __init__(
        self,
        ledger: HashChainLedger | None = None,
        correlator: SlidingWindowCorrelator | None = None,
        soar: SOAREngine | None = None,
        max_queue_size: int = 1000,
        batch_size: int = 50,
        max_retries: int = 2,
    ) -> None:
        self.ledger = ledger or HashChainLedger()
        self.correlator = correlator or SlidingWindowCorrelator()
        self.soar = soar or SOAREngine()

        self.queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=max_queue_size)
        self.batch_size = batch_size
        self.max_retries = max_retries
        self.stats = PipelineStats()
        self.alerts: list[Alert] = []
        self.actions: list[ActionLog] = []

    async def ingest(self, event: dict[str, Any], timeout: float = 0.05) -> bool:
        try:
            await asyncio.wait_for(self.queue.put(event), timeout=timeout)
            self.stats.ingested += 1
            return True
        except (asyncio.QueueFull, TimeoutError):
            self.stats.dropped += 1
            return False

    def _process_batch(self, batch: list[dict[str, Any]]) -> None:
        for ev in batch:
            record = self.ledger.append(
                timestamp=ev["timestamp"],
                source=ev.get("source", "auth"),
                event_type=ev["event_type"],
                actor=ev["actor"],
                ip=ev["ip"],
                payload=ev.get("payload"),
            )
            new_alerts = self.correlator.process(record)
            for alert in new_alerts:
                self.alerts.append(alert)
                self.stats.alerts_emitted += 1
                executed = self.soar.execute_playbook(alert)
                self.actions.extend(executed)
                self.stats.actions_executed += len(executed)
            self.stats.processed += 1

    async def drain(self) -> None:
        while not self.queue.empty():
            batch: list[dict[str, Any]] = []
            while len(batch) < self.batch_size and not self.queue.empty():
                batch.append(self.queue.get_nowait())

            attempt = 0
            try:
                while True:
                    try:
                        self._process_batch(batch)
                        break
                    except Exception:
                        if attempt >= self.max_retries:
                            self.stats.dropped += len(batch)
                            break
                        attempt += 1
                        self.stats.retries += 1
                        await asyncio.sleep(0.05 * attempt)
            finally:
                for _ in batch:
                    self.queue.task_done()