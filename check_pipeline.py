import asyncio

from engine.pipeline import TelemetryPipeline


async def main() -> None:
    p = TelemetryPipeline(max_queue_size=100, batch_size=2)
    for i in range(5):
        await p.ingest(
            {
                "timestamp": f"2026-12-22T12:00:0{i}Z",
                "event_type": "login_failed",
                "actor": "admin",
                "ip": "10.0.0.8",
            }
        )
    await p.drain()
    print(p.stats)
    print("chain_ok:", p.ledger.verify())
    print("alerts:", len(p.alerts), "actions:", len(p.actions))


if __name__ == "__main__":
    asyncio.run(main())