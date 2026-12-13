# kboot-mesh

Microservices runtime & governance package for **KBoot**:

- Lease-fenced `ServiceRegistry` & client-side Round-Robin load balancing
- `CircuitBreaker` (`Closed → Open → HalfOpen` with strict probe cap, formally verified by `CircuitBreaker.tla`)
- Typed JSON inter-service RPC client (`rpc_call_raw`, `rpc_post_json`) with `X-Trace-Id` & `Idempotency-Key` propagation and transient failover
- Multi-process `Idempotency-Key` deduplication store & idempotent Webhook Inbox (formally verified by `IdempotencyInbox.tla`)
- Signed Transactional Outbox → HTTP Webhook cross-service event relay

MIT © Kense Labs
