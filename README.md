# kboot-mesh

100% Pure-K microservices runtime and governance package for [**KBoot**](https://github.com/kense-labs/kboot) — the full-stack web and microservices framework for the [K programming language](https://github.com/kense-labs/klang).

## Core Capabilities

- **Module**: `kboot_mesh` (`kboot_mesh.k`) — formally verified by `CircuitBreaker.tla` and `IdempotencyInbox.tla`, and race-tested across a live 5-process `kpm` cluster.
- **Discovery & Resilience**: `@Service` / `@RpcEndpoint`, lease-fenced `ServiceRegistry` with client-side Round-Robin failover, and `CircuitBreaker` (`Closed → Open → HalfOpen` with bounded probe cap).
- **Distributed Messaging**: Typed JSON inter-service RPC client (`rpc_call_raw`, `rpc_post_json`) with `X-Trace-Id` & `Idempotency-Key` propagation, cross-process `Idempotency-Key` deduplication store, and HMAC-SHA256 signed Transactional Outbox → Webhook Relay & Consumer Inbox.

## Development & Testing

Mounted as a Git submodule at `packages/kboot-mesh` inside [`kense-labs/kboot`](https://github.com/kense-labs/kboot):

```bash
git clone --recursive https://github.com/kense-labs/kboot.git
cd kboot/packages/kboot-mesh
k test --locked
```

## License

MIT © Kense Labs
