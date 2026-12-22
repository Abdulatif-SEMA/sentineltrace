# SentinelTrace

A lightweight mini-SIEM / SOAR telemetry engine in Python featuring a tamper-evident hash-chain ledger, sliding-window correlation, automated containment playbooks, a FastAPI ingestion service, and a minimal web console.

## Architecture

```text
  [Events / Batch API]
           │
           ▼
  TelemetryPipeline (asyncio.Queue, batching, retries, backpressure)
           │
           ├──▶ HashChainLedger (SHA-256 canonical chain + verification)
           │
           ├──▶ SlidingWindowCorrelator (ST-001..ST-004 + deduplication)
           │           │
           │           ▼
           └──▶ SOAREngine (TTL IP blocks, session revocation, audit log)
                       │
                       ▼
              FastAPI + Web Console (/)