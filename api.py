from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from engine.pipeline import TelemetryPipeline


WEB_INDEX = Path(__file__).resolve().parent / "web" / "index.html"


class EventIn(BaseModel):
    timestamp: str
    source: str = "auth"
    event_type: str
    actor: str
    ip: str
    payload: dict[str, Any] = Field(default_factory=dict)


class BatchIn(BaseModel):
    events: list[EventIn]


pipeline = TelemetryPipeline(max_queue_size=5000, batch_size=100, max_retries=2)
_worker_task: asyncio.Task[None] | None = None
_stop_event = asyncio.Event()


async def _background_worker() -> None:
    while not _stop_event.is_set():
        await pipeline.drain()
        await asyncio.sleep(0.2)
    await pipeline.drain()


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _worker_task
    _stop_event.clear()
    _worker_task = asyncio.create_task(_background_worker())
    try:
        yield
    finally:
        _stop_event.set()
        if _worker_task is not None:
            await _worker_task


app = FastAPI(title="SentinelTrace API", version="0.1.0", lifespan=lifespan)


@app.get("/")
async def console() -> FileResponse:
    return FileResponse(WEB_INDEX)


@app.get("/health")
async def health() -> dict[str, Any]:
    valid, broken_seq = pipeline.ledger.verify()
    return {
        "status": "ok",
        "chain_valid": valid,
        "broken_seq": broken_seq,
        "queue_size": pipeline.queue.qsize(),
        "stats": pipeline.stats.__dict__,
    }


@app.post("/events")
async def ingest_event(event: EventIn) -> dict[str, Any]:
    accepted = await pipeline.ingest(event.model_dump())
    if not accepted:
        raise HTTPException(status_code=429, detail="Queue full or backpressure timeout")
    return {"accepted": True}


@app.post("/events/batch")
async def ingest_batch(batch: BatchIn) -> dict[str, Any]:
    accepted_count = 0
    for ev in batch.events:
        if await pipeline.ingest(ev.model_dump()):
            accepted_count += 1
    return {
        "received": len(batch.events),
        "accepted": accepted_count,
        "dropped": len(batch.events) - accepted_count,
    }


@app.post("/drain")
async def drain_now() -> dict[str, Any]:
    await pipeline.drain()
    return {"drained": True, "stats": pipeline.stats.__dict__}


@app.get("/alerts")
async def list_alerts() -> list[dict[str, Any]]:
    return [a.__dict__ for a in pipeline.alerts]


@app.get("/actions")
async def list_actions() -> list[dict[str, Any]]:
    return [a.__dict__ for a in pipeline.actions]


@app.get("/ledger/verify")
async def verify_ledger() -> dict[str, Any]:
    valid, broken_seq = pipeline.ledger.verify()
    return {"valid": valid, "broken_seq": broken_seq, "total_records": len(pipeline.ledger.records)}


@app.get("/soar/state")
async def soar_state() -> dict[str, Any]:
    return {
        "blocked_ips": {ip: exp.isoformat() for ip, exp in pipeline.soar.blocked_ips.items()},
        "revoked_actors": {actor: exp.isoformat() for actor, exp in pipeline.soar.revoked_actors.items()},
    }