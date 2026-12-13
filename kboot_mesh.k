// KBoot Mesh — Microservices Runtime & Governance Sub-Package for KBoot.
// Provides:
//   1. Compile-time Microservices Decorators (@Service, @RpcEndpoint)
//   2. Lease-Fenced ServiceRegistry & Round-Robin Discovery (multi-process safe)
//   3. CircuitBreaker (Closed -> Open -> HalfOpen with strict probe cap; verified by CircuitBreaker.tla)
//   4. Typed Inter-Service JSON RPC Client (X-Trace-Id, Idempotency-Key, transient failover retries)
//   5. Multi-Process Idempotency-Key Deduplication Store & Idempotent Webhook Inbox
//      (verified by IdempotencyInbox.tla)
//   6. Signed Outbox -> HTTP Webhook Cross-Service Event Relay

namespace kboot_mesh;

import std;
import json;
import kboot_ddd;
import kboot_config;
import kboot_auth;
import kboot_validation;
import kboot_http;
import kboot_orm;

// ---------------------------------------------------------------------------
// Compile-Time Microservices Decorators
// ---------------------------------------------------------------------------

decorator Service(name: const u8[:], version: const u8[:]) on struct;
decorator RpcEndpoint(service: const u8[:], method: const u8[:], path: const u8[:]) on fn;

// ---------------------------------------------------------------------------
// Mesh Persistence Tables (Service Registry, Idempotency Keys & Consumer Inbox)
// ---------------------------------------------------------------------------

fn init_mesh_tables(db: const kboot_orm::Db&) -> kboot_ddd::DomainError {
    return kboot_orm::db_exec(db, """
        CREATE TABLE IF NOT EXISTS _kboot_service_instances (
            service_name TEXT NOT NULL,
            instance_id TEXT NOT NULL,
            host TEXT NOT NULL,
            port INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'up',
            lease_expires_at_ms INTEGER NOT NULL,
            last_heartbeat_ms INTEGER NOT NULL,
            meta_json TEXT NOT NULL DEFAULT '{}',
            PRIMARY KEY (service_name, instance_id)
        );
        CREATE INDEX IF NOT EXISTS idx_kboot_svc_lookup
            ON _kboot_service_instances(service_name, status, lease_expires_at_ms);

        CREATE TABLE IF NOT EXISTS _kboot_idempotency (
            scope_key TEXT PRIMARY KEY,
            request_hash TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'in_progress',
            http_status INTEGER NOT NULL DEFAULT 0,
            response_body TEXT NOT NULL DEFAULT '',
            created_at_ms INTEGER NOT NULL,
            completed_at_ms INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS _kboot_inbox (
            event_id TEXT PRIMARY KEY,
            event_type TEXT NOT NULL,
            source_service TEXT NOT NULL DEFAULT '',
            payload_json TEXT NOT NULL DEFAULT '{}',
            received_at_ms INTEGER NOT NULL
        );
        """);
}

// ---------------------------------------------------------------------------
// 1. Lease-Fenced Service Registry & Client-Side Round-Robin Load Balancing
// ---------------------------------------------------------------------------

struct ServiceInstance {
    service_name: u8[..63] = "",
    instance_id: u8[..63] = "",
    host: u8[..127] = "127.0.0.1",
    port: i32 = 8000,
    status: u8[..15] = "up",
    lease_expires_at_ms: i64 = 0,
}

fn service_register(db: const kboot_orm::Db&, service_name: const u8[:], instance_id: const u8[:],
                    host: const u8[:], port: i32, ttl_ms: i64, now_ms: i64) -> kboot_ddd::DomainError {
    let exp = now_ms + (if ttl_ms > 0 { ttl_ms } else { 15000 });
    let stmt, err = kboot_orm::db_prepare(db, """
        INSERT INTO _kboot_service_instances
            (service_name, instance_id, host, port, status, lease_expires_at_ms, last_heartbeat_ms)
        VALUES (?, ?, ?, ?, 'up', ?, ?)
        ON CONFLICT(service_name, instance_id) DO UPDATE SET
            host = excluded.host,
            port = excluded.port,
            status = 'up',
            lease_expires_at_ms = excluded.lease_expires_at_ms,
            last_heartbeat_ms = excluded.last_heartbeat_ms
        """);
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, service_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, instance_id);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, host);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, port);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, exp);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, now_ms);
    let _ = kboot_orm::sqlite_step(stmt);
    return kboot_ddd::ok_err();
}

fn service_heartbeat(db: const kboot_orm::Db&, service_name: const u8[:], instance_id: const u8[:],
                     ttl_ms: i64, now_ms: i64) -> bool {
    let exp = now_ms + (if ttl_ms > 0 { ttl_ms } else { 15000 });
    let stmt, err = kboot_orm::db_prepare(db, """
        UPDATE _kboot_service_instances
        SET status = 'up', lease_expires_at_ms = ?, last_heartbeat_ms = ?
        WHERE service_name = ? AND instance_id = ?
        """);
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, exp);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, now_ms);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, service_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, instance_id);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return kboot_orm::sqlite_changes(db.handle) > 0;
}

fn service_deregister(db: const kboot_orm::Db&, service_name: const u8[:], instance_id: const u8[:]) -> bool {
    let stmt, err = kboot_orm::db_prepare(db,
        "UPDATE _kboot_service_instances SET status = 'draining', lease_expires_at_ms = 0 WHERE service_name = ? AND instance_id = ?");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, service_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, instance_id);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return kboot_orm::sqlite_changes(db.handle) > 0;
}

fn service_discover_healthy(db: const kboot_orm::Db&, service_name: const u8[:], now_ms: i64,
                            out: ServiceInstance[>..<]&) -> i64 {
    out.clear();
    let stmt, err = kboot_orm::db_prepare(db, """
        SELECT instance_id, host, port, lease_expires_at_ms
        FROM _kboot_service_instances
        WHERE service_name = ? AND status = 'up' AND lease_expires_at_ms > ?
        ORDER BY instance_id ASC
        """);
    if kboot_ddd::is_err(err) { return 0; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, service_name);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, now_ms);
    loop {
        if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW { break; }
        var iid: u8[>..] = []; kboot_orm::stmt_text(stmt, 0, iid);
        var host: u8[>..] = []; kboot_orm::stmt_text(stmt, 1, host);
        let port = kboot_orm::sqlite_col_int(stmt, 2) as! i32;
        let exp = kboot_orm::sqlite_col_int(stmt, 3);
        out.push(ServiceInstance {
            service_name: kboot_ddd::clip(service_name, 63),
            instance_id: kboot_ddd::clip(iid[..], 63),
            host: kboot_ddd::clip(host[..], 127),
            port: port,
            status: "up",
            lease_expires_at_ms: exp,
        });
    }
    return out.len;
}

fn service_pick_round_robin(db: const kboot_orm::Db&, service_name: const u8[:], now_ms: i64,
                            rr_cursor: i64&, inst_out: ServiceInstance&) -> bool {
    var list: ServiceInstance[>..<] = [];
    let n = service_discover_healthy(db, service_name, now_ms, list);
    if n == 0 { return false; }
    let idx = rr_cursor % n;
    rr_cursor += 1;
    inst_out = list[idx];
    return true;
}

// ---------------------------------------------------------------------------
// 2. Circuit Breaker (Closed -> Open -> HalfOpen with Strict Probe Limit)
// Formally verified by `specs/tla/CircuitBreaker.tla`.
// ---------------------------------------------------------------------------

let CB_CLOSED: i32 = 0;
let CB_OPEN: i32 = 1;
let CB_HALF_OPEN: i32 = 2;

struct CircuitBreaker {
    state: i32 = 0,
    failure_count: i64 = 0,
    failure_threshold: i64 = 5,
    open_until_ms: i64 = 0,
    reset_timeout_ms: i64 = 10000,
    half_open_in_flight: i64 = 0,
    half_open_max_probes: i64 = 1,
    half_open_successes: i64 = 0,
    success_threshold: i64 = 2,
}

fn cb_allow(cb: CircuitBreaker&, now_ms: i64) -> bool {
    if cb.state == CB_CLOSED {
        return true;
    }
    if cb.state == CB_OPEN {
        if now_ms >= cb.open_until_ms {
            cb.state = CB_HALF_OPEN;
            cb.half_open_in_flight = 1;
            cb.half_open_successes = 0;
            return true;
        }
        return false;
    }
    // CB_HALF_OPEN: strictly cap concurrent probe requests
    if cb.half_open_in_flight < cb.half_open_max_probes {
        cb.half_open_in_flight += 1;
        return true;
    }
    return false;
}

fn cb_record_success(cb: CircuitBreaker&) {
    if cb.state == CB_CLOSED {
        cb.failure_count = 0;
        return;
    }
    if cb.state == CB_HALF_OPEN {
        if cb.half_open_in_flight > 0 { cb.half_open_in_flight -= 1; }
        cb.half_open_successes += 1;
        if cb.half_open_successes >= cb.success_threshold {
            cb.state = CB_CLOSED;
            cb.failure_count = 0;
            cb.half_open_in_flight = 0;
            cb.half_open_successes = 0;
            cb.open_until_ms = 0;
        }
    }
}

fn cb_record_failure(cb: CircuitBreaker&, now_ms: i64) {
    if cb.state == CB_CLOSED {
        cb.failure_count += 1;
        if cb.failure_count >= cb.failure_threshold {
            cb.state = CB_OPEN;
            cb.open_until_ms = now_ms + cb.reset_timeout_ms;
            cb.half_open_in_flight = 0;
            cb.half_open_successes = 0;
        }
        return;
    }
    if cb.state == CB_HALF_OPEN {
        cb.state = CB_OPEN;
        cb.open_until_ms = now_ms + cb.reset_timeout_ms;
        cb.half_open_in_flight = 0;
        cb.half_open_successes = 0;
    }
}

// ---------------------------------------------------------------------------
// 3. Multi-Process Idempotency-Key Store & Idempotent Webhook Inbox
// Formally verified by `specs/tla/IdempotencyInbox.tla`.
// ---------------------------------------------------------------------------

let IDEM_CONFLICT: i32 = -1;     // same key reused with a different request payload hash
let IDEM_IN_PROGRESS: i32 = 0;   // another replica is currently executing this key
let IDEM_ACQUIRED: i32 = 1;      // caller won atomic ownership and must execute + complete
let IDEM_REPLAY: i32 = 2;        // already completed -> cached (http_status, response_body) returned

// Atomically claim or replay an Idempotency-Key across concurrent OS processes.
fn idempotency_begin(db: const kboot_orm::Db&, scope_key: const u8[:], request_hash: const u8[:],
                     now_ms: i64, cached_status_out: i32&, cached_body_out: u8[>..]&) -> i32, kboot_ddd::DomainError {
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return IDEM_IN_PROGRESS, eb; }

    let ins, ei = kboot_orm::db_prepare(db, """
        INSERT OR IGNORE INTO _kboot_idempotency
            (scope_key, request_hash, status, http_status, response_body, created_at_ms, completed_at_ms)
        VALUES (?, ?, 'in_progress', 0, '', ?, 0)
        """);
    if kboot_ddd::is_err(ei) { let _ = kboot_orm::db_rollback(db); return IDEM_IN_PROGRESS, ei; }
    let _ = kboot_orm::sqlite_bind_text(ins, 1, scope_key);
    let _ = kboot_orm::sqlite_bind_text(ins, 2, request_hash);
    let _ = kboot_orm::sqlite_bind_int(ins, 3, now_ms);
    let _ = kboot_orm::sqlite_step(ins);
    kboot_orm::sqlite_finalize(ins);

    if kboot_orm::sqlite_changes(db.handle) > 0 {
        let ec = kboot_orm::db_commit(db);
        if kboot_ddd::is_err(ec) { return IDEM_IN_PROGRESS, ec; }
        return IDEM_ACQUIRED, kboot_ddd::ok_err();
    }

    // Key already exists: inspect stored request_hash & status
    let sel, es = kboot_orm::db_prepare(db,
        "SELECT request_hash, status, http_status, response_body FROM _kboot_idempotency WHERE scope_key = ? LIMIT 1");
    if kboot_ddd::is_err(es) { let _ = kboot_orm::db_rollback(db); return IDEM_IN_PROGRESS, es; }
    let _ = kboot_orm::sqlite_bind_text(sel, 1, scope_key);
    if kboot_orm::sqlite_step(sel) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(sel);
        let _ = kboot_orm::db_rollback(db);
        return IDEM_IN_PROGRESS, kboot_ddd::ok_err();
    }
    var stored_hash: u8[>..] = []; kboot_orm::stmt_text(sel, 0, stored_hash);
    var status: u8[>..] = []; kboot_orm::stmt_text(sel, 1, status);
    let http_st = kboot_orm::sqlite_col_int(sel, 2) as! i32;
    var body: u8[>..] = []; kboot_orm::stmt_text(sel, 3, body);
    kboot_orm::sqlite_finalize(sel);
    let _ = kboot_orm::db_commit(db);

    if stored_hash[..] != request_hash {
        return IDEM_CONFLICT, kboot_ddd::ok_err();
    }
    if status[..] == "completed" {
        cached_status_out = http_st;
        cached_body_out.clear();
        cached_body_out.append(body[..]);
        return IDEM_REPLAY, kboot_ddd::ok_err();
    }
    return IDEM_IN_PROGRESS, kboot_ddd::ok_err();
}

// Finalize a claimed Idempotency-Key with its deterministic cached HTTP response.
fn idempotency_complete(db: const kboot_orm::Db&, scope_key: const u8[:], http_status: i32,
                        response_body: const u8[:], now_ms: i64) -> bool, kboot_ddd::DomainError {
    let upd, eu = kboot_orm::db_prepare(db, """
        UPDATE _kboot_idempotency
        SET status = 'completed', http_status = ?, response_body = ?, completed_at_ms = ?
        WHERE scope_key = ? AND status = 'in_progress'
        """);
    if kboot_ddd::is_err(eu) { return false, eu; }
    let _ = kboot_orm::sqlite_bind_int(upd, 1, http_status);
    let _ = kboot_orm::sqlite_bind_text(upd, 2, response_body);
    let _ = kboot_orm::sqlite_bind_int(upd, 3, now_ms);
    let _ = kboot_orm::sqlite_bind_text(upd, 4, scope_key);
    let _ = kboot_orm::sqlite_step(upd);
    kboot_orm::sqlite_finalize(upd);
    return kboot_orm::sqlite_changes(db.handle) > 0, kboot_ddd::ok_err();
}

// Abort an in-progress Idempotency-Key if execution failed before producing a final side effect.
fn idempotency_abort(db: const kboot_orm::Db&, scope_key: const u8[:]) -> bool {
    let del, ed = kboot_orm::db_prepare(db,
        "DELETE FROM _kboot_idempotency WHERE scope_key = ? AND status = 'in_progress'");
    if kboot_ddd::is_err(ed) { return false; }
    let _ = kboot_orm::sqlite_bind_text(del, 1, scope_key);
    let _ = kboot_orm::sqlite_step(del);
    kboot_orm::sqlite_finalize(del);
    return kboot_orm::sqlite_changes(db.handle) > 0;
}

// Atomic Consumer Inbox: returns true ONLY on the very first process to receive `event_id`.
fn mesh_inbox_accept(db: const kboot_orm::Db&, event_id: const u8[:], event_type: const u8[:],
                     source_service: const u8[:], payload_json: const u8[:], now_ms: i64) -> bool, kboot_ddd::DomainError {
    let ins, ei = kboot_orm::db_prepare(db, """
        INSERT OR IGNORE INTO _kboot_inbox (event_id, event_type, source_service, payload_json, received_at_ms)
        VALUES (?, ?, ?, ?, ?)
        """);
    if kboot_ddd::is_err(ei) { return false, ei; }
    let _ = kboot_orm::sqlite_bind_text(ins, 1, event_id);
    let _ = kboot_orm::sqlite_bind_text(ins, 2, event_type);
    let _ = kboot_orm::sqlite_bind_text(ins, 3, source_service);
    let _ = kboot_orm::sqlite_bind_text(ins, 4, payload_json);
    let _ = kboot_orm::sqlite_bind_int(ins, 5, now_ms);
    let _ = kboot_orm::sqlite_step(ins);
    kboot_orm::sqlite_finalize(ins);
    return kboot_orm::sqlite_changes(db.handle) > 0, kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 4. Inter-Service RPC Client (Round-Robin Failover, Trace Propagation, CircuitBreaker)
// ---------------------------------------------------------------------------

fn is_retryable_status(status: i32) -> bool {
    return status <= 0 || status == 502 || status == 503 || status == 504;
}

fn rpc_call_raw(db: const kboot_orm::Db&, service_name: const u8[:], method: const u8[:],
                path: const u8[:], body: const u8[:], trace_id: const u8[:],
                idempotency_key: const u8[:], bearer: const u8[:],
                cb: CircuitBreaker&, rr_cursor: i64&, timeout_ms: i32, max_attempts: i64,
                status_out: i32&, resp_body_out: u8[>..]&) -> kboot_ddd::DomainError {
    let now = kboot_ddd::now_ms();
    if !cb_allow(cb, now) {
        status_out = 503;
        return kboot_ddd::err_infra("circuit_open", "downstream circuit breaker is open");
    }

    var instances: ServiceInstance[>..<] = [];
    let count = service_discover_healthy(db, service_name, now, instances);
    if count == 0 {
        cb_record_failure(cb, now);
        status_out = 503;
        return kboot_ddd::err_infra("no_healthy_instances", "no healthy service instances found");
    }

    var hdrs: u8[>..] = [];
    if trace_id.len > 0 { format(hdrs, "X-Trace-Id: ", trace_id, "\r\n"); }
    if idempotency_key.len > 0 { format(hdrs, "Idempotency-Key: ", idempotency_key, "\r\n"); }
    if bearer.len > 0 { format(hdrs, "Authorization: Bearer ", bearer, "\r\n"); }

    let attempts = if max_attempts < 1 { 1 } else if max_attempts > count { count } else { max_attempts };
    let start_idx = rr_cursor % count;
    rr_cursor += 1;

    var last_status: i32 = -1;
    for a in attempts {
        let inst = instances[(start_idx + a) % count];
        var rh: u8[>..] = [];
        resp_body_out.clear();
        let st = kboot_http::client_request(
            inst.host[..], inst.port, method, path,
            if body.len > 0 { "application/json" } else { "" },
            hdrs[..], body, timeout_ms, rh, resp_body_out
        );
        last_status = st;
        if !is_retryable_status(st) {
            cb_record_success(cb);
            status_out = st;
            return kboot_ddd::ok_err();
        }
    }

    cb_record_failure(cb, kboot_ddd::now_ms());
    status_out = if last_status > 0 { last_status } else { 503 };
    return kboot_ddd::err_infra("downstream_failed", "all downstream service attempts failed");
}

// Zero-macro typed JSON RPC POST across microservices (`fields<T>` encode & decode).
fn rpc_post_json<ReqDto, RespDto>(db: const kboot_orm::Db&, service_name: const u8[:], path: const u8[:],
                                  req_dto: ReqDto, resp_dto: RespDto&,
                                  trace_id: const u8[:], idempotency_key: const u8[:], bearer: const u8[:],
                                  cb: CircuitBreaker&, rr_cursor: i64&, timeout_ms: i32,
                                  status_out: i32&) -> kboot_ddd::DomainError {
    var req_json: u8[>..] = [];
    kboot_validation::to_json(req_dto, req_json);
    var resp_raw: u8[>..] = [];
    let err = rpc_call_raw(db, service_name, "POST", path, req_json[..], trace_id, idempotency_key,
                           bearer, cb, rr_cursor, timeout_ms, 3, status_out, resp_raw);
    if kboot_ddd::is_err(err) { return err; }
    if status_out >= 200 && status_out < 300 && resp_raw.len > 0 {
        let _ = kboot_validation::from_json(resp_raw[..], resp_dto);
    }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 5. Cross-Service Signed Outbox -> HTTP Webhook Relay
// ---------------------------------------------------------------------------

fn webhook_sign(event_id: const u8[:], payload_json: const u8[:], secret: const u8[:], sig_out: u8[>..]&) {
    var msg: u8[>..] = [];
    format(msg, event_id, ".", payload_json);
    kboot_auth::hmac_sha256_hex(secret, msg[..], sig_out);
}

fn webhook_verify(event_id: const u8[:], payload_json: const u8[:], sig_hex: const u8[:], secret: const u8[:]) -> bool {
    if sig_hex.len != 64 { return false; }
    var expected: u8[>..] = [];
    webhook_sign(event_id, payload_json, secret, expected);
    return kboot_auth::ct_eq(expected[..], sig_hex);
}

// Claim one pending `_kboot_outbox` event (lease-fenced), sign with HMAC-SHA256, deliver via Mesh RPC,
// and mark published ONLY on 2xx response. Returns 1 if published, 0 if none pending, -1 on delivery failure.
fn mesh_relay_outbox_once(db: const kboot_orm::Db&, target_service: const u8[:], webhook_path: const u8[:],
                          webhook_secret: const u8[:], cb: CircuitBreaker&, rr_cursor: i64&,
                          now_ms: i64, lease_ms: i64, max_attempts: i64) -> i32, kboot_ddd::DomainError {
    var ev = kboot_orm::ClaimedOutboxEvent { .. };
    var payload: u8[>..] = [];
    let claimed, cerr = kboot_orm::outbox_claim_next(db, now_ms, lease_ms, ev, payload);
    if kboot_ddd::is_err(cerr) || !claimed { return 0, cerr; }

    var sig: u8[>..] = [];
    webhook_sign(ev.event_id[..], payload[..], webhook_secret, sig);

    // Wrap envelope so downstream verifies signature & event_id atomically
    var env_body: u8[>..] = [];
    env_body.append("{\"event_id\":"); json::format_string(env_body, ev.event_id[..]);
    env_body.append(",\"event_type\":"); json::format_string(env_body, ev.event_type[..]);
    env_body.append(",\"signature\":"); json::format_string(env_body, sig[..]);
    env_body.append(",\"payload\":"); env_body.append(if payload.len > 0 { payload[..] } else { "{}" });
    env_body.push('}');

    var status: i32 = 0;
    var rbody: u8[>..] = [];
    let rerr = rpc_call_raw(db, target_service, "POST", webhook_path, env_body[..],
                            ev.correlation_id[..], ev.event_id[..], "", cb, rr_cursor, 3000, 3, status, rbody);
    if !kboot_ddd::is_err(rerr) && status >= 200 && status < 300 {
        let _, perr = kboot_orm::outbox_mark_published(db, ev);
        return 1, perr;
    }
    let _, ferr = kboot_orm::outbox_mark_failed(db, ev, max_attempts, kboot_ddd::now_ms(), 1000);
    return -1, ferr;
}
