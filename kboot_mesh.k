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
import os;
import ffi;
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
decorator RpcEndpoint(service: const u8[:], method: const u8[:], path: const u8[:]) on async fn;
decorator RpcEndpointSync(service: const u8[:], method: const u8[:], path: const u8[:]) on fn;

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
            lease_expires_at_ms BIGINT NOT NULL,
            last_heartbeat_ms BIGINT NOT NULL,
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
            created_at_ms BIGINT NOT NULL,
            completed_at_ms BIGINT NOT NULL DEFAULT 0,
            lease_expires_at_ms BIGINT NOT NULL DEFAULT 0,
            lease_epoch BIGINT NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS _kboot_inbox (
            event_id TEXT PRIMARY KEY,
            event_type TEXT NOT NULL,
            source_service TEXT NOT NULL DEFAULT '',
            payload_json TEXT NOT NULL DEFAULT '{}',
            received_at_ms BIGINT NOT NULL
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

fn mesh_has_crlf_or_nul(s: const u8[:]) -> bool {
    for c in s {
        if c < 32 || c == 127 { return true; }
    }
    return false;
}

fn mesh_is_valid_host(host: const u8[:]) -> bool {
    if host.len == 0 || host.len > 127 { return false; }
    for c in host {
        let ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
        if !ok { return false; }
    }
    return true;
}

fn service_register(db: const kboot_orm::Db&, service_name: const u8[:], instance_id: const u8[:],
                    host: const u8[:], port: i32, ttl_ms: i64, now_ms: i64) -> kboot_ddd::DomainError {
    if !mesh_is_valid_host(host) {
        return kboot_ddd::err_validation("host", "invalid service host");
    }
    if port <= 0 || port > 65535 {
        return kboot_ddd::err_validation("port", "service port must be 1..65535");
    }
    let exp = kboot_orm::orm_sat_exp_ms(now_ms, if ttl_ms > 0 { ttl_ms } else { 15000 });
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
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE {
        return kboot_ddd::err_infra("service_register_failed", "failed registering service instance");
    }
    return kboot_ddd::ok_err();
}

fn service_heartbeat(db: const kboot_orm::Db&, service_name: const u8[:], instance_id: const u8[:],
                     ttl_ms: i64, now_ms: i64) -> bool {
    let exp = kboot_orm::orm_sat_exp_ms(now_ms, if ttl_ms > 0 { ttl_ms } else { 15000 });
    let stmt, err = kboot_orm::db_prepare(db, """
        UPDATE _kboot_service_instances
        SET lease_expires_at_ms = ?, last_heartbeat_ms = ?
        WHERE service_name = ? AND instance_id = ? AND status = 'up'
        """);
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, exp);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, now_ms);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, service_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, instance_id);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return false; }
    return kboot_orm::sqlite_changes(db.handle) > 0;
}

fn service_deregister(db: const kboot_orm::Db&, service_name: const u8[:], instance_id: const u8[:]) -> bool {
    let stmt, err = kboot_orm::db_prepare(db,
        "UPDATE _kboot_service_instances SET status = 'draining', lease_expires_at_ms = 0 WHERE service_name = ? AND instance_id = ?");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, service_name);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, instance_id);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE { return false; }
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
    let idx = (rr_cursor & 0x7FFFFFFFFFFFFFFF) % n;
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
    half_open_epoch: i64 = 0,
    closed_epoch: i64 = 1,
}

var g_mesh_cb_lock_buf: u8[16] = [0; 16];

fn mesh_cb_lock_ptr() -> u64 {
    return (ffi::slice_ptr(g_mesh_cb_lock_buf[..]) + 7) & 0xFFFFFFFFFFFFFFF8;
}

fn mesh_cb_lock() {
    let p = mesh_cb_lock_ptr();
    while !ffi::atomic_cas_i64(p, 0, 1) {}
}

fn mesh_cb_unlock() {
    ffi::atomic_store_i64(mesh_cb_lock_ptr(), 0);
}

checkfree fn cb_allow_token(cb: CircuitBreaker&, now_ms: i64, admitted_state_out: i32&, admitted_epoch_out: i64&) -> bool {
    mesh_cb_lock();
    if cb.state == CB_CLOSED {
        if cb.closed_epoch <= 0 { cb.closed_epoch = 1; }
        admitted_state_out = CB_CLOSED;
        admitted_epoch_out = cb.closed_epoch;
        mesh_cb_unlock();
        return true;
    }
    let max_p = if cb.half_open_max_probes > 0 { cb.half_open_max_probes } else { 1 };
    if cb.state == CB_OPEN {
        if now_ms >= cb.open_until_ms {
            cb.state = CB_HALF_OPEN;
            cb.half_open_epoch += 1;
            cb.half_open_in_flight = 1;
            cb.half_open_successes = 0;
            admitted_state_out = CB_HALF_OPEN;
            admitted_epoch_out = cb.half_open_epoch;
            mesh_cb_unlock();
            return true;
        }
        mesh_cb_unlock();
        return false;
    }
    // CB_HALF_OPEN: strictly cap concurrent probe requests
    if cb.half_open_in_flight < max_p {
        cb.half_open_in_flight += 1;
        admitted_state_out = CB_HALF_OPEN;
        admitted_epoch_out = cb.half_open_epoch;
        mesh_cb_unlock();
        return true;
    }
    mesh_cb_unlock();
    return false;
}

fn cb_allow(cb: CircuitBreaker&, now_ms: i64) -> bool {
    var st: i32 = 0;
    var ep: i64 = 0;
    return cb_allow_token(cb, now_ms, st, ep);
}

checkfree fn cb_record_success_impl(cb: CircuitBreaker&, fenced: bool, admitted_state: i32, admitted_epoch: i64) {
    mesh_cb_lock();
    if cb.state == CB_CLOSED {
        if cb.closed_epoch <= 0 { cb.closed_epoch = 1; }
        if !fenced || (admitted_state == CB_CLOSED && (admitted_epoch == cb.closed_epoch || admitted_epoch == 0)) {
            cb.failure_count = 0;
        }
        mesh_cb_unlock();
        return;
    }
    if cb.state == CB_HALF_OPEN {
        if fenced && (admitted_state != CB_HALF_OPEN || admitted_epoch != cb.half_open_epoch) {
            mesh_cb_unlock();
            return;
        }
        let succ_thr = if cb.success_threshold > 0 { cb.success_threshold } else { 1 };
        if cb.half_open_in_flight > 0 { cb.half_open_in_flight -= 1; }
        cb.half_open_successes += 1;
        if cb.half_open_successes >= succ_thr {
            cb.state = CB_CLOSED;
            cb.closed_epoch += 1;
            cb.failure_count = 0;
            cb.half_open_in_flight = 0;
            cb.half_open_successes = 0;
            cb.open_until_ms = 0;
        }
    }
    mesh_cb_unlock();
}

fn cb_record_success_token(cb: CircuitBreaker&, admitted_state: i32, admitted_epoch: i64) {
    cb_record_success_impl(cb, true, admitted_state, admitted_epoch);
}

fn cb_record_success_epoch(cb: CircuitBreaker&, epoch: i64) {
    if epoch > 0 {
        cb_record_success_token(cb, CB_HALF_OPEN, epoch);
        return;
    }
    cb_record_success_token(cb, CB_CLOSED, 0);
}

fn cb_record_success(cb: CircuitBreaker&) {
    cb_record_success_impl(cb, false, 0, 0);
}

checkfree fn cb_record_failure_impl(cb: CircuitBreaker&, now_ms: i64, fenced: bool, admitted_state: i32, admitted_epoch: i64) {
    mesh_cb_lock();
    let fail_thr = if cb.failure_threshold > 0 { cb.failure_threshold } else { 1 };
    let rst_ms = if cb.reset_timeout_ms >= 0 { cb.reset_timeout_ms } else { 0 };
    let open_until = if rst_ms > 0 { kboot_orm::orm_sat_exp_ms(now_ms, rst_ms) } else { now_ms };
    if cb.state == CB_CLOSED {
        if cb.closed_epoch <= 0 { cb.closed_epoch = 1; }
        if !fenced || (admitted_state == CB_CLOSED && (admitted_epoch == cb.closed_epoch || admitted_epoch == 0)) {
            cb.failure_count += 1;
            if cb.failure_count >= fail_thr {
                cb.state = CB_OPEN;
                cb.open_until_ms = open_until;
                cb.half_open_in_flight = 0;
                cb.half_open_successes = 0;
            }
        }
        mesh_cb_unlock();
        return;
    }
    if cb.state == CB_HALF_OPEN {
        if fenced && (admitted_state != CB_HALF_OPEN || admitted_epoch != cb.half_open_epoch) {
            mesh_cb_unlock();
            return;
        }
        cb.state = CB_OPEN;
        cb.open_until_ms = open_until;
        cb.half_open_in_flight = 0;
        cb.half_open_successes = 0;
    }
    mesh_cb_unlock();
}

fn cb_record_failure_token(cb: CircuitBreaker&, now_ms: i64, admitted_state: i32, admitted_epoch: i64) {
    cb_record_failure_impl(cb, now_ms, true, admitted_state, admitted_epoch);
}

fn cb_record_failure_epoch(cb: CircuitBreaker&, now_ms: i64, epoch: i64) {
    if epoch > 0 {
        cb_record_failure_token(cb, now_ms, CB_HALF_OPEN, epoch);
        return;
    }
    cb_record_failure_token(cb, now_ms, CB_CLOSED, 0);
}

fn cb_record_failure(cb: CircuitBreaker&, now_ms: i64) {
    cb_record_failure_impl(cb, now_ms, false, 0, 0);
}

// Fluent UFCS & Functional Scoped Execution on `CircuitBreaker&`
fn allow(cb: CircuitBreaker&, now_ms: i64) -> bool { return cb_allow(cb, now_ms); }
fn record_success(cb: CircuitBreaker&) -> CircuitBreaker& { cb_record_success(cb); return cb; }
fn record_failure(cb: CircuitBreaker&, now_ms: i64) -> CircuitBreaker& { cb_record_failure(cb, now_ms); return cb; }

// Execute `Body()` protected by this CircuitBreaker with automatic fenced token accounting!
fn call<Body>(cb: CircuitBreaker&, now_ms: i64) -> kboot_ddd::DomainError {
    var st: i32 = 0;
    var ep: i64 = 0;
    if !cb_allow_token(cb, now_ms, st, ep) {
        return kboot_ddd::err_infra("circuit_open", "upstream circuit breaker is open");
    }
    let err = Body();
    if kboot_ddd::is_err(err) {
        cb_record_failure_token(cb, now_ms, st, ep);
        return err;
    }
    cb_record_success_token(cb, st, ep);
    return err;
}

// ---------------------------------------------------------------------------
// 3. Multi-Process Idempotency-Key Store & Idempotent Webhook Inbox
// Formally verified by `specs/tla/IdempotencyInbox.tla`.
// ---------------------------------------------------------------------------

let IDEM_CONFLICT: i32 = -1;     // same key reused with a different request payload hash
let IDEM_IN_PROGRESS: i32 = 0;   // another replica is currently executing this key
let IDEM_ACQUIRED: i32 = 1;      // caller won atomic ownership and must execute + complete
let IDEM_REPLAY: i32 = 2;        // already completed -> cached (http_status, response_body) returned

// Atomically claim or replay an Idempotency-Key across concurrent OS processes with crash-recovery lease TTL
// and a monotonic `lease_epoch` fencing token (prevents stale slow-owner overwrite/abort after lease expiry).
fn idempotency_begin_impl(db: const kboot_orm::Db&, scope_key: const u8[:], request_hash: const u8[:],
                          now_ms: i64, lease_ttl_ms: i64, allow_reclaim: bool, lease_epoch_out: i64&,
                          cached_status_out: i32&, cached_body_out: u8[>..]&) -> i32, kboot_ddd::DomainError {
    lease_epoch_out = 0;
    if now_ms < 0 {
        return IDEM_IN_PROGRESS, kboot_ddd::err_validation("now_ms", "now_ms must be non-negative");
    }
    let ttl = if lease_ttl_ms > 0 { lease_ttl_ms } else { 60000 };
    let lease_exp = if now_ms > kboot_ddd::I64_MAX_VAL - ttl { kboot_ddd::I64_MAX_VAL } else { now_ms + ttl };
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return IDEM_IN_PROGRESS, eb; }

    let ins, ei = kboot_orm::db_prepare(db, """
        INSERT OR IGNORE INTO _kboot_idempotency
            (scope_key, request_hash, status, http_status, response_body, created_at_ms, completed_at_ms, lease_expires_at_ms, lease_epoch)
        VALUES (?, ?, 'in_progress', 0, '', ?, 0, ?, 1)
        """);
    if kboot_ddd::is_err(ei) { let _ = kboot_orm::db_rollback(db); return IDEM_IN_PROGRESS, ei; }
    let _ = kboot_orm::sqlite_bind_text(ins, 1, scope_key);
    let _ = kboot_orm::sqlite_bind_text(ins, 2, request_hash);
    let _ = kboot_orm::sqlite_bind_int(ins, 3, now_ms);
    let _ = kboot_orm::sqlite_bind_int(ins, 4, lease_exp);
    let rci = kboot_orm::sqlite_step(ins);
    kboot_orm::sqlite_finalize(ins);
    if rci != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        return IDEM_IN_PROGRESS, kboot_ddd::err_infra("idempotency_insert_failed", "failed inserting idempotency key");
    }

    if kboot_orm::sqlite_changes(db.handle) > 0 {
        let ec = kboot_orm::db_commit(db);
        if kboot_ddd::is_err(ec) { return IDEM_IN_PROGRESS, ec; }
        lease_epoch_out = 1;
        return IDEM_ACQUIRED, kboot_ddd::ok_err();
    }

    // Key already exists: inspect stored request_hash, status, lease & epoch
    let sel, es = kboot_orm::db_prepare(db,
        "SELECT request_hash, status, http_status, response_body, lease_expires_at_ms, lease_epoch FROM _kboot_idempotency WHERE scope_key = ? LIMIT 1");
    if kboot_ddd::is_err(es) { let _ = kboot_orm::db_rollback(db); return IDEM_IN_PROGRESS, es; }
    let _ = kboot_orm::sqlite_bind_text(sel, 1, scope_key);
    let sel_rc = kboot_orm::sqlite_step(sel);
    if sel_rc != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(sel);
        let _ = kboot_orm::db_rollback(db);
        if sel_rc == kboot_orm::SQLITE_DONE { return IDEM_IN_PROGRESS, kboot_ddd::ok_err(); }
        return IDEM_IN_PROGRESS, kboot_ddd::err_infra("idempotency_select_failed", "failed selecting idempotency key");
    }
    var stored_hash: u8[>..] = []; kboot_orm::stmt_text(sel, 0, stored_hash);
    var status: u8[>..] = []; kboot_orm::stmt_text(sel, 1, status);
    let http_st = kboot_orm::sqlite_col_int(sel, 2) as! i32;
    var body: u8[>..] = []; kboot_orm::stmt_text(sel, 3, body);
    let cur_lease_exp = kboot_orm::sqlite_col_int(sel, 4);
    let cur_epoch = kboot_orm::sqlite_col_int(sel, 5);
    kboot_orm::sqlite_finalize(sel);

    // Tombstone reuse: aborted rows preserve monotonic lease_epoch (prevents ABA epoch reuse!)
    if status[..] == "aborted" {
        if !allow_reclaim {
            let _ = kboot_orm::db_commit(db);
            return IDEM_IN_PROGRESS, kboot_ddd::err_conflict("idempotency_requires_fenced_api", "aborted idempotency key requires fenced API to reclaim");
        }
        let next_epoch = cur_epoch + 1;
        let rec_ab, er_ab = kboot_orm::db_prepare(db, """
            UPDATE _kboot_idempotency
            SET request_hash = ?, status = 'in_progress', http_status = 0, response_body = '',
                created_at_ms = ?, completed_at_ms = 0, lease_expires_at_ms = ?, lease_epoch = ?
            WHERE scope_key = ? AND status = 'aborted' AND lease_epoch = ?
            """);
        if kboot_ddd::is_err(er_ab) { let _ = kboot_orm::db_rollback(db); return IDEM_IN_PROGRESS, er_ab; }
        let _ = kboot_orm::sqlite_bind_text(rec_ab, 1, request_hash);
        let _ = kboot_orm::sqlite_bind_int(rec_ab, 2, now_ms);
        let _ = kboot_orm::sqlite_bind_int(rec_ab, 3, lease_exp);
        let _ = kboot_orm::sqlite_bind_int(rec_ab, 4, next_epoch);
        let _ = kboot_orm::sqlite_bind_text(rec_ab, 5, scope_key);
        let _ = kboot_orm::sqlite_bind_int(rec_ab, 6, cur_epoch);
        let rca = kboot_orm::sqlite_step(rec_ab);
        kboot_orm::sqlite_finalize(rec_ab);
        if rca != kboot_orm::SQLITE_DONE {
            let _ = kboot_orm::db_rollback(db);
            return IDEM_IN_PROGRESS, kboot_ddd::err_infra("idempotency_reclaim_failed", "failed reclaiming aborted idempotency key");
        }
        if kboot_orm::sqlite_changes(db.handle) > 0 {
            let ec = kboot_orm::db_commit(db);
            if kboot_ddd::is_err(ec) { return IDEM_IN_PROGRESS, ec; }
            lease_epoch_out = next_epoch;
            return IDEM_ACQUIRED, kboot_ddd::ok_err();
        }
        let ec = kboot_orm::db_commit(db);
        if kboot_ddd::is_err(ec) { return IDEM_IN_PROGRESS, ec; }
        return IDEM_IN_PROGRESS, kboot_ddd::ok_err();
    }
    if stored_hash[..] != request_hash {
        let ec = kboot_orm::db_commit(db);
        if kboot_ddd::is_err(ec) { return IDEM_IN_PROGRESS, ec; }
        return IDEM_CONFLICT, kboot_ddd::ok_err();
    }
    if status[..] == "completed" {
        let ec = kboot_orm::db_commit(db);
        if kboot_ddd::is_err(ec) { return IDEM_IN_PROGRESS, ec; }
        cached_status_out = http_st;
        cached_body_out.clear();
        cached_body_out.append(body[..]);
        return IDEM_REPLAY, kboot_ddd::ok_err();
    }
    // Crash recovery: reclaim expired in_progress lease and bump lease_epoch to fence stale owner
    if status[..] == "in_progress" && cur_lease_exp > 0 && cur_lease_exp <= now_ms {
        if !allow_reclaim {
            let _ = kboot_orm::db_commit(db);
            return IDEM_IN_PROGRESS, kboot_ddd::err_conflict("idempotency_requires_fenced_api", "expired idempotency lease requires fenced API to reclaim");
        }
        let next_epoch = cur_epoch + 1;
        let rec, er = kboot_orm::db_prepare(db, """
            UPDATE _kboot_idempotency
            SET created_at_ms = ?, lease_expires_at_ms = ?, lease_epoch = ?
            WHERE scope_key = ? AND status = 'in_progress' AND lease_expires_at_ms = ? AND lease_epoch = ?
            """);
        if kboot_ddd::is_err(er) { let _ = kboot_orm::db_rollback(db); return IDEM_IN_PROGRESS, er; }
        let _ = kboot_orm::sqlite_bind_int(rec, 1, now_ms);
        let _ = kboot_orm::sqlite_bind_int(rec, 2, lease_exp);
        let _ = kboot_orm::sqlite_bind_int(rec, 3, next_epoch);
        let _ = kboot_orm::sqlite_bind_text(rec, 4, scope_key);
        let _ = kboot_orm::sqlite_bind_int(rec, 5, cur_lease_exp);
        let _ = kboot_orm::sqlite_bind_int(rec, 6, cur_epoch);
        let rcr = kboot_orm::sqlite_step(rec);
        kboot_orm::sqlite_finalize(rec);
        if rcr != kboot_orm::SQLITE_DONE {
            let _ = kboot_orm::db_rollback(db);
            return IDEM_IN_PROGRESS, kboot_ddd::err_infra("idempotency_reclaim_failed", "failed reclaiming expired idempotency lease");
        }
        if kboot_orm::sqlite_changes(db.handle) > 0 {
            let ec = kboot_orm::db_commit(db);
            if kboot_ddd::is_err(ec) { return IDEM_IN_PROGRESS, ec; }
            lease_epoch_out = next_epoch;
            return IDEM_ACQUIRED, kboot_ddd::ok_err();
        }
    }
    let ec = kboot_orm::db_commit(db);
    if kboot_ddd::is_err(ec) { return IDEM_IN_PROGRESS, ec; }
    return IDEM_IN_PROGRESS, kboot_ddd::ok_err();
}

fn idempotency_begin_fenced(db: const kboot_orm::Db&, scope_key: const u8[:], request_hash: const u8[:],
                            now_ms: i64, lease_ttl_ms: i64, lease_epoch_out: i64&,
                            cached_status_out: i32&, cached_body_out: u8[>..]&) -> i32, kboot_ddd::DomainError {
    return idempotency_begin_impl(db, scope_key, request_hash, now_ms, lease_ttl_ms, true, lease_epoch_out, cached_status_out, cached_body_out);
}

fn idempotency_begin_with_ttl(db: const kboot_orm::Db&, scope_key: const u8[:], request_hash: const u8[:],
                              now_ms: i64, lease_ttl_ms: i64,
                              cached_status_out: i32&, cached_body_out: u8[>..]&) -> i32, kboot_ddd::DomainError {
    var ep: i64 = 0;
    return idempotency_begin_impl(db, scope_key, request_hash, now_ms, lease_ttl_ms, false, ep, cached_status_out, cached_body_out);
}

fn idempotency_begin(db: const kboot_orm::Db&, scope_key: const u8[:], request_hash: const u8[:],
                     now_ms: i64, cached_status_out: i32&, cached_body_out: u8[>..]&) -> i32, kboot_ddd::DomainError {
    return idempotency_begin_with_ttl(db, scope_key, request_hash, now_ms, 60000, cached_status_out, cached_body_out);
}

// Finalize a claimed Idempotency-Key ONLY if caller still holds an unexpired `lease_epoch`.
fn idempotency_complete_fenced(db: const kboot_orm::Db&, scope_key: const u8[:], lease_epoch: i64,
                               http_status: i32, response_body: const u8[:], now_ms: i64) -> bool, kboot_ddd::DomainError {
    let upd, eu = kboot_orm::db_prepare(db, """
        UPDATE _kboot_idempotency
        SET status = 'completed', http_status = ?, response_body = ?, completed_at_ms = ?, lease_expires_at_ms = 0
        WHERE scope_key = ? AND status = 'in_progress' AND lease_epoch = ?
          AND (lease_expires_at_ms = 0 OR lease_expires_at_ms > ?)
        """);
    if kboot_ddd::is_err(eu) { return false, eu; }
    let _ = kboot_orm::sqlite_bind_int(upd, 1, http_status);
    let _ = kboot_orm::sqlite_bind_text(upd, 2, response_body);
    let _ = kboot_orm::sqlite_bind_int(upd, 3, now_ms);
    let _ = kboot_orm::sqlite_bind_text(upd, 4, scope_key);
    let _ = kboot_orm::sqlite_bind_int(upd, 5, lease_epoch);
    let _ = kboot_orm::sqlite_bind_int(upd, 6, now_ms);
    let rc = kboot_orm::sqlite_step(upd);
    kboot_orm::sqlite_finalize(upd);
    if rc != kboot_orm::SQLITE_DONE {
        return false, kboot_ddd::err_infra("idempotency_complete_failed", "failed completing idempotency key");
    }
    return kboot_orm::sqlite_changes(db.handle) > 0, kboot_ddd::ok_err();
}

// Legacy non-reclaim complete (fenced to epoch 1 & unexpired lease so stale callers can never overwrite reclaimed rows).
fn idempotency_complete(db: const kboot_orm::Db&, scope_key: const u8[:], http_status: i32,
                        response_body: const u8[:], now_ms: i64) -> bool, kboot_ddd::DomainError {
    return idempotency_complete_fenced(db, scope_key, 1, http_status, response_body, now_ms);
}

// Abort an in-progress Idempotency-Key ONLY if caller still holds `lease_epoch`.
// Tombstones status='aborted' instead of DELETE so `lease_epoch` stays strictly monotonic (prevents ABA reuse!).
fn idempotency_abort_fenced(db: const kboot_orm::Db&, scope_key: const u8[:], lease_epoch: i64) -> bool {
    let upd, ed = kboot_orm::db_prepare(db,
        "UPDATE _kboot_idempotency SET status = 'aborted', lease_expires_at_ms = 0 WHERE scope_key = ? AND status = 'in_progress' AND lease_epoch = ?");
    if kboot_ddd::is_err(ed) { return false; }
    let _ = kboot_orm::sqlite_bind_text(upd, 1, scope_key);
    let _ = kboot_orm::sqlite_bind_int(upd, 2, lease_epoch);
    let rc = kboot_orm::sqlite_step(upd);
    kboot_orm::sqlite_finalize(upd);
    if rc != kboot_orm::SQLITE_DONE { return false; }
    return kboot_orm::sqlite_changes(db.handle) > 0;
}

// Legacy non-reclaim abort (fenced to epoch 1 so stale callers can never abort reclaimed rows).
fn idempotency_abort(db: const kboot_orm::Db&, scope_key: const u8[:]) -> bool {
    return idempotency_abort_fenced(db, scope_key, 1);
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
    let rc = kboot_orm::sqlite_step(ins);
    kboot_orm::sqlite_finalize(ins);
    if rc != kboot_orm::SQLITE_DONE {
        return false, kboot_ddd::err_infra("inbox_accept_failed", "failed inserting inbox event");
    }
    return kboot_orm::sqlite_changes(db.handle) > 0, kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 4. Inter-Service RPC Client (Round-Robin Failover, Trace Propagation, CircuitBreaker)
// ---------------------------------------------------------------------------

fn is_retryable_status(status: i32) -> bool {
    return status <= 0 || status == 502 || status == 503 || status == 504;
}

fn is_circuit_failure_status(status: i32) -> bool {
    return status <= 0 || status >= 500;
}

fn rpc_call_raw(db: const kboot_orm::Db&, service_name: const u8[:], method: const u8[:],
                path: const u8[:], body: const u8[:], trace_id: const u8[:],
                idempotency_key: const u8[:], bearer: const u8[:],
                cb: CircuitBreaker&, rr_cursor: i64&, timeout_ms: i32, max_attempts: i64,
                status_out: i32&, resp_body_out: u8[>..]&) -> kboot_ddd::DomainError {
    if method.len == 0 || path.len == 0 || path[0] != '/' || find(method, " ") >= 0 || find(path, " ") >= 0 ||
       mesh_has_crlf_or_nul(method) || mesh_has_crlf_or_nul(path) ||
       mesh_has_crlf_or_nul(trace_id) || mesh_has_crlf_or_nul(idempotency_key) ||
       mesh_has_crlf_or_nul(bearer) {
        status_out = 400;
        return kboot_ddd::err_validation("rpc_headers", "invalid control, path, or whitespace character in RPC request metadata");
    }

    let now = kboot_ddd::now_ms();
    var admitted_state: i32 = 0;
    var admitted_epoch: i64 = 0;
    if !cb_allow_token(cb, now, admitted_state, admitted_epoch) {
        status_out = 503;
        return kboot_ddd::err_infra("circuit_open", "downstream circuit breaker is open");
    }

    var instances: ServiceInstance[>..<] = [];
    let count = service_discover_healthy(db, service_name, now, instances);
    if count == 0 {
        cb_record_failure_token(cb, now, admitted_state, admitted_epoch);
        status_out = 503;
        return kboot_ddd::err_infra("no_healthy_instances", "no healthy service instances found");
    }

    var hdrs: u8[>..] = [];
    if trace_id.len > 0 { format(hdrs, "X-Trace-Id: ", trace_id, "\r\n"); }
    if idempotency_key.len > 0 { format(hdrs, "Idempotency-Key: ", idempotency_key, "\r\n"); }
    if bearer.len > 0 { format(hdrs, "Authorization: Bearer ", bearer, "\r\n"); }

    // For non-idempotent POST/PATCH without Idempotency-Key, only failover on pre-connect
    // refusal (st == -2, zero bytes sent) — never retry after bytes may have been delivered.
    let non_idemp = (method == "POST" || method == "PATCH") && idempotency_key.len == 0;
    let attempts = if max_attempts < 1 { 1 } else if max_attempts > count { count } else { max_attempts };
    let start_idx = (rr_cursor & 0x7FFFFFFFFFFFFFFF) % count;
    rr_cursor += 1;

    var last_status: i32 = -1;
    for a in attempts {
        let inst = instances[(start_idx + a) % count];
        if !mesh_is_valid_host(inst.host[..]) || inst.port <= 0 || inst.port > 65535 {
            continue;
        }
        var rh: u8[>..] = [];
        resp_body_out.clear();
        let st = kboot_http::client_request(
            inst.host[..], inst.port, method, path,
            if body.len > 0 { "application/json" } else { "" },
            hdrs[..], body, timeout_ms, rh, resp_body_out
        );
        last_status = st;
        if !is_retryable_status(st) {
            if is_circuit_failure_status(st) {
                cb_record_failure_token(cb, kboot_ddd::now_ms(), admitted_state, admitted_epoch);
            } else {
                cb_record_success_token(cb, admitted_state, admitted_epoch);
            }
            status_out = st;
            return kboot_ddd::ok_err();
        }
        if non_idemp && st != -2 {
            break;
        }
    }

    cb_record_failure_token(cb, kboot_ddd::now_ms(), admitted_state, admitted_epoch);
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
        if !kboot_validation::from_json(resp_raw[..], resp_dto) {
            return kboot_ddd::err_infra("rpc_decode_failed", "failed decoding JSON RPC response");
        }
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
    if secret.len == 0 || sig_hex.len != 64 { return false; }
    var expected: u8[>..] = [];
    webhook_sign(event_id, payload_json, secret, expected);
    return kboot_auth::ct_eq(expected[..], sig_hex);
}

// Claim one pending `_kboot_outbox` event (lease-fenced), sign with HMAC-SHA256, deliver via Mesh RPC,
// and mark published ONLY on 2xx response. Returns 1 if published, 0 if none pending, -1 on delivery failure.
fn mesh_relay_outbox_once(db: const kboot_orm::Db&, target_service: const u8[:], webhook_path: const u8[:],
                          webhook_secret: const u8[:], cb: CircuitBreaker&, rr_cursor: i64&,
                          now_ms: i64, lease_ms: i64, max_attempts: i64) -> i32, kboot_ddd::DomainError {
    if webhook_secret.len == 0 {
        return -1, kboot_ddd::err_validation("webhook_secret", "webhook signing secret must not be empty");
    }
    var ev = kboot_orm::ClaimedOutboxEvent { .. };
    var payload: u8[>..] = [];
    let claimed, cerr = kboot_orm::outbox_claim_next_bounded(db, now_ms, lease_ms, max_attempts, ev, payload);
    if kboot_ddd::is_err(cerr) { return -1, cerr; }
    if !claimed { return 0, kboot_ddd::ok_err(); }

    if payload.len > 0 && !kboot_ddd::is_valid_json_value(payload[..]) {
        let _, _ = kboot_orm::outbox_mark_failed(db, ev, 1, now_ms, 0);
        return -1, kboot_ddd::err_invariant("invalid_outbox_payload", "outbox event payload is not valid JSON");
    }
    let eff_payload = if payload.len > 0 { payload[..] } else { "{}" };

    var sig: u8[>..] = [];
    webhook_sign(ev.event_id[..], eff_payload, webhook_secret, sig);

    // Wrap envelope so downstream verifies signature & event_id atomically
    var env_body: u8[>..] = [];
    env_body.append("{\"event_id\":"); json::format_string(env_body, ev.event_id[..]);
    env_body.append(",\"event_type\":"); json::format_string(env_body, ev.event_type[..]);
    env_body.append(",\"signature\":"); json::format_string(env_body, sig[..]);
    env_body.append(",\"payload\":"); env_body.append(eff_payload);
    env_body.push('}');

    var status: i32 = 0;
    var rbody: u8[>..] = [];
    let rerr = rpc_call_raw(db, target_service, "POST", webhook_path, env_body[..],
                            ev.correlation_id[..], ev.event_id[..], "", cb, rr_cursor, 3000, 3, status, rbody);
    if !kboot_ddd::is_err(rerr) && status >= 200 && status < 300 {
        let marked, perr = kboot_orm::outbox_mark_published(db, ev);
        if kboot_ddd::is_err(perr) { return -1, perr; }
        if !marked { return -1, kboot_ddd::err_concurrency("outbox lease lost before publish confirmation"); }
        return 1, kboot_ddd::ok_err();
    }
    let _, ferr = kboot_orm::outbox_mark_failed(db, ev, max_attempts, now_ms, 1000);
    if kboot_ddd::is_err(rerr) { return -1, rerr; }
    if kboot_ddd::is_err(ferr) { return -1, ferr; }
    return -1, kboot_ddd::err_infra("webhook_rejected", "downstream webhook returned non-2xx status");
}

// ---------------------------------------------------------------------------
// Kense OS Stream Consumer Atomic Offset Ledger (KMQ -> KMeter / KRegistry)
// Formally verified by specs/tla/StreamConsumerOffset.tla
// ---------------------------------------------------------------------------

const STREAM_APPLIED: i32 = 1;
const STREAM_DUP_OK: i32 = 2;
const STREAM_CONFLICT: i32 = -1;
const STREAM_HALTED: i32 = -2;

fn init_stream_offset_tables(db: const kboot_orm::Db&) -> kboot_ddd::DomainError {
    return kboot_orm::db_exec(db, """
        CREATE TABLE IF NOT EXISTS _kboot_stream_offsets (
            consumer_group TEXT NOT NULL,
            topic TEXT NOT NULL,
            partition_id INTEGER NOT NULL,
            committed_offset INTEGER NOT NULL DEFAULT -1,
            halted INTEGER NOT NULL DEFAULT 0,
            halt_reason TEXT NOT NULL DEFAULT '',
            updated_at_ms INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (consumer_group, topic, partition_id)
        );
        CREATE TABLE IF NOT EXISTS _kboot_stream_seen (
            consumer_group TEXT NOT NULL,
            event_id TEXT NOT NULL,
            payload_hash TEXT NOT NULL,
            msg_offset INTEGER NOT NULL,
            applied_at_ms INTEGER NOT NULL,
            PRIMARY KEY (consumer_group, event_id)
        );
        """);
}

fn stream_committed_offset(db: const kboot_orm::Db&, consumer_group: const u8[:],
                           topic: const u8[:], partition_id: i64,
                           offset_out: i64&, halted_out: bool&) -> bool {
    let sel, es = kboot_orm::db_prepare(db, """
        SELECT committed_offset, halted FROM _kboot_stream_offsets
        WHERE consumer_group = ? AND topic = ? AND partition_id = ? LIMIT 1
        """);
    if kboot_ddd::is_err(es) { return false; }
    defer kboot_orm::sqlite_finalize(sel);
    let _ = kboot_orm::sqlite_bind_text(sel, 1, consumer_group);
    let _ = kboot_orm::sqlite_bind_text(sel, 2, topic);
    let _ = kboot_orm::sqlite_bind_int(sel, 3, partition_id);
    if kboot_orm::sqlite_step(sel) != kboot_orm::SQLITE_ROW {
        offset_out = -1;
        halted_out = false;
        return false;
    }
    offset_out = kboot_orm::sqlite_col_int(sel, 0);
    halted_out = kboot_orm::sqlite_col_int(sel, 1) != 0;
    return true;
}

// Atomically process a stream message and commit its offset in a single DB transaction.
// - Duplicate (consumer_group, event_id) with identical SHA-256 payload -> STREAM_DUP_OK (no double effect)
// - Same event_id with mismatched payload -> persists halted=1 and returns STREAM_CONFLICT (MTR-02)
// - Handler error -> rolls back everything; neither seen record nor offset advances.
fn stream_consume_atomic<Handler>(db: const kboot_orm::Db&, consumer_group: const u8[:],
                                  topic: const u8[:], partition_id: i64, msg_offset: i64,
                                  event_id: const u8[:], payload_json: const u8[:]) -> i32, kboot_ddd::DomainError {
    if consumer_group.len == 0 || topic.len == 0 || event_id.len == 0 || msg_offset < 0 {
        return 0, kboot_ddd::err_validation("stream_msg", "consumer_group, topic, event_id, and non-negative offset required");
    }
    var phash: u8[>..] = [];
    kboot_auth::sha256_hex(payload_json, phash);

    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return 0, eb; }

    // 1. Check whether consumer group is halted
    var cur_off: i64 = -1;
    var is_halted = false;
    let _ = stream_committed_offset(db, consumer_group, topic, partition_id, cur_off, is_halted);
    if is_halted {
        let _ = kboot_orm::db_rollback(db);
        return STREAM_HALTED, kboot_ddd::err_concurrency("consumer group is halted due to payload conflict");
    }

    // 2. Check idempotent seen table for duplicate / conflicting event_id
    let ssel, ses = kboot_orm::db_prepare(db,
        "SELECT payload_hash FROM _kboot_stream_seen WHERE consumer_group = ? AND event_id = ? LIMIT 1");
    if kboot_ddd::is_err(ses) {
        let _ = kboot_orm::db_rollback(db);
        return 0, ses;
    }
    let _ = kboot_orm::sqlite_bind_text(ssel, 1, consumer_group);
    let _ = kboot_orm::sqlite_bind_text(ssel, 2, event_id);
    if kboot_orm::sqlite_step(ssel) == kboot_orm::SQLITE_ROW {
        var existing_h: u8[>..] = [];
        kboot_orm::stmt_text(ssel, 0, existing_h);
        kboot_orm::sqlite_finalize(ssel);
        if existing_h[..] == phash[..] {
            let _ = kboot_orm::db_commit(db);
            return STREAM_DUP_OK, kboot_ddd::ok_err();
        }
        // Conflict detected: halt consumer group and persist halt flag atomically without advancing offset!
        let hup, heu = kboot_orm::db_prepare(db, """
            INSERT INTO _kboot_stream_offsets (consumer_group, topic, partition_id, committed_offset, halted, halt_reason, updated_at_ms)
            VALUES (?, ?, ?, ?, 1, 'payload_hash_conflict', ?)
            ON CONFLICT(consumer_group, topic, partition_id) DO UPDATE SET halted = 1, halt_reason = 'payload_hash_conflict', updated_at_ms = excluded.updated_at_ms
            """);
        if !kboot_ddd::is_err(heu) {
            let _ = kboot_orm::sqlite_bind_text(hup, 1, consumer_group);
            let _ = kboot_orm::sqlite_bind_text(hup, 2, topic);
            let _ = kboot_orm::sqlite_bind_int(hup, 3, partition_id);
            let _ = kboot_orm::sqlite_bind_int(hup, 4, cur_off);
            let _ = kboot_orm::sqlite_bind_int(hup, 5, kboot_ddd::now_ms());
            let _ = kboot_orm::sqlite_step(hup);
            kboot_orm::sqlite_finalize(hup);
        }
        let _ = kboot_orm::db_commit(db);
        return STREAM_CONFLICT, kboot_ddd::err_concurrency("stream event_id payload conflict; consumer group halted");
    }
    kboot_orm::sqlite_finalize(ssel);

    // 3. Execute business handler inside the SAME ACID transaction
    let herr = Handler(db);
    if kboot_ddd::is_err(herr) {
        let _ = kboot_orm::db_rollback(db);
        return 0, herr;
    }

    // 4. Record seen event and advance committed offset atomically
    let now = kboot_ddd::now_ms();
    let ins, ie = kboot_orm::db_prepare(db, """
        INSERT INTO _kboot_stream_seen (consumer_group, event_id, payload_hash, msg_offset, applied_at_ms)
        VALUES (?, ?, ?, ?, ?)
        """);
    if kboot_ddd::is_err(ie) {
        let _ = kboot_orm::db_rollback(db);
        return 0, ie;
    }
    let _ = kboot_orm::sqlite_bind_text(ins, 1, consumer_group);
    let _ = kboot_orm::sqlite_bind_text(ins, 2, event_id);
    let _ = kboot_orm::sqlite_bind_text(ins, 3, phash[..]);
    let _ = kboot_orm::sqlite_bind_int(ins, 4, msg_offset);
    let _ = kboot_orm::sqlite_bind_int(ins, 5, now);
    let irc = kboot_orm::sqlite_step(ins);
    kboot_orm::sqlite_finalize(ins);
    if irc != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        return 0, kboot_ddd::err_infra("stream_seen_insert_failed", "failed recording seen stream event");
    }

    let next_off = if msg_offset > cur_off { msg_offset } else { cur_off };
    let up, ue = kboot_orm::db_prepare(db, """
        INSERT INTO _kboot_stream_offsets (consumer_group, topic, partition_id, committed_offset, halted, halt_reason, updated_at_ms)
        VALUES (?, ?, ?, ?, 0, '', ?)
        ON CONFLICT(consumer_group, topic, partition_id) DO UPDATE SET
            committed_offset = CASE WHEN excluded.committed_offset > committed_offset THEN excluded.committed_offset ELSE committed_offset END,
            updated_at_ms = excluded.updated_at_ms
        """);
    if kboot_ddd::is_err(ue) {
        let _ = kboot_orm::db_rollback(db);
        return 0, ue;
    }
    let _ = kboot_orm::sqlite_bind_text(up, 1, consumer_group);
    let _ = kboot_orm::sqlite_bind_text(up, 2, topic);
    let _ = kboot_orm::sqlite_bind_int(up, 3, partition_id);
    let _ = kboot_orm::sqlite_bind_int(up, 4, next_off);
    let _ = kboot_orm::sqlite_bind_int(up, 5, now);
    let urc = kboot_orm::sqlite_step(up);
    kboot_orm::sqlite_finalize(up);
    if urc != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        return 0, kboot_ddd::err_infra("stream_offset_update_failed", "failed advancing stream offset");
    }

    let ec = kboot_orm::db_commit(db);
    if kboot_ddd::is_err(ec) { return 0, ec; }
    return STREAM_APPLIED, kboot_ddd::ok_err();
}

// KFS / S3 Artifact Integrity Digest Helper (M3 artifact publish & verify)
fn artifact_verify_sha256(content: const u8[:], expected_hex: const u8[:]) -> bool {
    if expected_hex.len != 64 { return false; }
    var actual: u8[>..] = [];
    kboot_auth::sha256_hex(content, actual);
    return ct_eq(actual[..], expected_hex);
}

// ---------------------------------------------------------------------------
// Kense OS Live Infrastructure Starters:
//   1. Remote OIDC ES256 JWKS TTL Cache (`JwksRemoteCache`)
//   2. Live KMQ HTTP REST Produce / Poll Client (`kmq_http_*`)
//   3. Live KFS / S3 Verified Object Client (`kfs_http_*`)
//   4. Traced & Tenant-Scoped CircuitBreaker Outbound HTTP Call (`mesh_http_call_traced`)
// ---------------------------------------------------------------------------

struct JwksRemoteCache {
    host: u8[..127] = "127.0.0.1",
    port: i32 = 8080,
    path: u8[..127] = "/.well-known/jwks.json",
    ttl_ms: i64 = 60000,
    last_fetch_ms: i64 = 0,
    last_ok: bool = false,
    ring: kboot_auth::JwksKeyRing = kboot_auth::JwksKeyRing { .. },
}

fn jwks_remote_refresh(cache: JwksRemoteCache&, now_ms: i64, timeout_ms: i32 = 3000) -> bool {
    var hdrs: u8[>..] = [];
    var body: u8[>..] = [];
    let st = kboot_http::client_request(
        cache.host[..], cache.port, "GET", cache.path[..], "", "", "", timeout_ms, hdrs, body);
    cache.last_fetch_ms = now_ms;
    if st != 200 || body.len == 0 {
        cache.last_ok = false;
        return false;
    }
    var fresh_ring = kboot_auth::JwksKeyRing { .. };
    let loaded = kboot_auth::jwks_load_json(fresh_ring, body[..]);
    if loaded <= 0 {
        cache.last_ok = false;
        return false;
    }
    cache.ring = fresh_ring;
    cache.last_ok = true;
    return true;
}

fn jwks_remote_verify_es256(cache: JwksRemoteCache&, token: const u8[:], now_sec: i64, now_ms: i64,
                            expected_iss: const u8[:], expected_aud: const u8[:],
                            leeway_sec: i64, payload_out: u8[>..]&) -> bool {
    let eff_ttl = if cache.last_ok { cache.ttl_ms } else { 5000 };
    let expired = (cache.last_fetch_ms == 0) || ((now_ms - cache.last_fetch_ms) >= eff_ttl);
    if expired {
        let _ = jwks_remote_refresh(cache, now_ms, 3000);
    }
    if cache.last_ok &&
       kboot_auth::jwt_verify_es256_jwks(token, cache.ring, now_sec, expected_iss, expected_aud, leeway_sec, payload_out) {
        return true;
    }
    // Single forced refresh on unknown kid (key rotation!) if we did not just refresh
    if !expired && jwks_remote_refresh(cache, now_ms, 3000) {
        return kboot_auth::jwt_verify_es256_jwks(token, cache.ring, now_sec, expected_iss, expected_aud, leeway_sec, payload_out);
    }
    return false;
}

// Inline RFC 4648 standard Base64 encoder (appended here to preserve top-of-file TLA+ line anchors).
fn mesh_base64_encode(out: u8[>..]&, data: const u8[:]) {
    let tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    var i: i64 = 0;
    while i + 2 < data.len {
        let v: i64 = ((data[i] as i64) << 16) | ((data[i + 1] as i64) << 8) | data[i + 2];
        out.push(tbl[(v >> 18) & 63]);
        out.push(tbl[(v >> 12) & 63]);
        out.push(tbl[(v >> 6) & 63]);
        out.push(tbl[v & 63]);
        i += 3;
    }
    let rem = data.len - i;
    if rem == 1 {
        let v: i64 = (data[i] as i64) << 16;
        out.push(tbl[(v >> 18) & 63]);
        out.push(tbl[(v >> 12) & 63]);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let v: i64 = ((data[i] as i64) << 16) | ((data[i + 1] as i64) << 8);
        out.push(tbl[(v >> 18) & 63]);
        out.push(tbl[(v >> 12) & 63]);
        out.push(tbl[(v >> 6) & 63]);
        out.push('=');
    }
}

// Live KMQ HTTP REST Producer (`POST /streams/{stream}/topics/{topic}/messages`, Apache Iggy protocol).
fn kmq_http_produce(host: const u8[:], port: i32, bearer_token: const u8[:],
                    stream_id: const u8[:], topic_id: const u8[:], partition_id: i64,
                    payload_raw: const u8[:], status_out: i32&, resp_out: u8[>..]&) -> bool {
    var path: u8[>..] = [];
    format(path, "/streams/", stream_id, "/topics/", topic_id, "/messages");
    var b64_pay: u8[>..] = [];
    mesh_base64_encode(b64_pay, payload_raw);
    var p_str: u8[>..] = [];
    format(p_str, partition_id);
    var body: u8[>..] = [];
    body.append("{\"partitioning\":{\"kind\":\"partition_id\",\"value\":");
    json::format_string(body, p_str[..]);
    body.append("},\"messages\":[{\"id\":0,\"payload\":");
    json::format_string(body, b64_pay[..]);
    body.append("}]}");

    var extra: u8[>..] = [];
    if bearer_token.len > 0 {
        format(extra, "Authorization: Bearer ", bearer_token, "\r\n");
    }
    var rh: u8[>..] = [];
    resp_out.clear();
    let st = kboot_http::client_request(host, port, "POST", path[..], "application/json", extra[..], body[..], 4000, rh, resp_out);
    status_out = st;
    return st >= 200 && st < 300;
}

// Live KMQ HTTP REST Poller (`GET /streams/{stream}/topics/{topic}/messages?...`).
fn kmq_http_poll(host: const u8[:], port: i32, bearer_token: const u8[:],
                 stream_id: const u8[:], topic_id: const u8[:], partition_id: i64,
                 offset: i64, count: i64, status_out: i32&, resp_out: u8[>..]&) -> bool {
    var path: u8[>..] = [];
    format(path, "/streams/", stream_id, "/topics/", topic_id,
           "/messages?partition_id=", partition_id, "&kind=offset&value=", offset, "&count=", count, "&auto_commit=false");
    var extra: u8[>..] = [];
    if bearer_token.len > 0 {
        format(extra, "Authorization: Bearer ", bearer_token, "\r\n");
    }
    var rh: u8[>..] = [];
    resp_out.clear();
    let st = kboot_http::client_request(host, port, "GET", path[..], "", extra[..], "", 4000, rh, resp_out);
    status_out = st;
    return st >= 200 && st < 300;
}

// Live KFS / S3 HTTP PUT Object returning computed SHA-256 hex digest.
fn kfs_http_put_object(host: const u8[:], port: i32, bucket: const u8[:], key: const u8[:],
                       content: const u8[:], extra_headers: const u8[:],
                       sha256_out: u8[>..]&, status_out: i32&) -> bool {
    sha256_out.clear();
    kboot_auth::sha256_hex(content, sha256_out);
    var path: u8[>..] = [];
    format(path, "/", bucket, "/", key);
    var rh: u8[>..] = [];
    var rb: u8[>..] = [];
    let st = kboot_http::client_request(host, port, "PUT", path[..], "application/octet-stream", extra_headers, content, 5000, rh, rb);
    status_out = st;
    return st >= 200 && st < 300;
}

// Live KFS / S3 HTTP GET Object with mandatory fail-closed SHA-256 verification.
fn kfs_http_get_object_verified(host: const u8[:], port: i32, bucket: const u8[:], key: const u8[:],
                                expected_sha256: const u8[:], extra_headers: const u8[:],
                                body_out: u8[>..]&, status_out: i32&) -> bool {
    var path: u8[>..] = [];
    format(path, "/", bucket, "/", key);
    var rh: u8[>..] = [];
    body_out.clear();
    let st = kboot_http::client_request(host, port, "GET", path[..], "", extra_headers, "", 5000, rh, body_out);
    status_out = st;
    if st < 200 || st >= 300 { return false; }
    if expected_sha256.len > 0 && !artifact_verify_sha256(body_out[..], expected_sha256) {
        body_out.clear();
        return false;
    }
    return true;
}

// CircuitBreaker-protected outbound HTTP call forwarding Kense OS ProjectScope & W3C traceparent headers.
fn mesh_http_call_traced(host: const u8[:], port: i32, method: const u8[:], path: const u8[:],
                         body: const u8[:], scope: const kboot_ddd::ProjectScope&,
                         trace: const kboot_http::TraceContext&, cb: CircuitBreaker&,
                         now_ms: i64, timeout_ms: i32, status_out: i32&,
                         resp_body_out: u8[>..]&) -> kboot_ddd::DomainError {
    var adm_st: i32 = 0;
    var adm_ep: i64 = 0;
    if !cb_allow_token(cb, now_ms, adm_st, adm_ep) {
        status_out = 503;
        return kboot_ddd::err_infra("circuit_open", "circuit breaker is open for target upstream");
    }
    var hdrs: u8[>..] = [];
    if scope.org_id.len > 0 { format(hdrs, "X-Kense-Org: ", scope.org_id[..], "\r\n"); }
    if scope.project_id.len > 0 { format(hdrs, "X-Kense-Project: ", scope.project_id[..], "\r\n"); }
    if scope.actor_id.len > 0 { format(hdrs, "X-Kense-Actor: ", scope.actor_id[..], "\r\n"); }
    format(hdrs, "X-Kense-Policy-Epoch: ", scope.policy_epoch, "\r\n");
    if scope.request_id.len > 0 { format(hdrs, "X-Request-Id: ", scope.request_id[..], "\r\n"); }
    if scope.idempotency_key.len > 0 { format(hdrs, "Idempotency-Key: ", scope.idempotency_key[..], "\r\n"); }
    if trace.trace_id.len == 32 && trace.span_id.len == 16 {
        var tp: u8[>..] = [];
        kboot_http::traceparent_format(trace, tp);
        format(hdrs, "traceparent: ", tp[..], "\r\n");
    }
    var rh: u8[>..] = [];
    resp_body_out.clear();
    let st = kboot_http::client_request(
        host, port, method, path, if body.len > 0 { "application/json" } else { "" },
        hdrs[..], body, timeout_ms, rh, resp_body_out);
    status_out = st;
    if st <= 0 || is_circuit_failure_status(st) {
        cb_record_failure_token(cb, now_ms, adm_st, adm_ep);
        return kboot_ddd::err_infra("upstream_failed", "upstream HTTP call failed or returned 5xx");
    }
    cb_record_success_token(cb, adm_st, adm_ep);
    return kboot_ddd::ok_err();
}

// Pure-K AWS Signature Version 4 header signer for KFS / S3 HTTP requests.
fn kfs_sigv4_headers(method: const u8[:], host: const u8[:], port: i32, uri_path: const u8[:],
                     region: const u8[:], access_key: const u8[:], secret_key: const u8[:],
                     amz_date: const u8[:], body: const u8[:], hdrs_out: u8[>..]&) {
    hdrs_out.clear();
    if amz_date.len < 8 { return; }
    let date_stamp = amz_date[..8];
    var payload_sha: u8[>..] = [];
    kboot_auth::sha256_hex(body, payload_sha);
    var host_hdr: u8[>..] = [];
    format(host_hdr, host, ":", port);

    var canon: u8[>..] = [];
    format(canon, method, "\n", uri_path, "\n\nhost:", host_hdr[..],
           "\nx-amz-content-sha256:", payload_sha[..],
           "\nx-amz-date:", amz_date,
           "\n\nhost;x-amz-content-sha256;x-amz-date\n", payload_sha[..]);
    var canon_sha: u8[>..] = [];
    kboot_auth::sha256_hex(canon[..], canon_sha);

    var scope: u8[>..] = [];
    format(scope, date_stamp, "/", region, "/s3/aws4_request");
    var sts: u8[>..] = [];
    format(sts, "AWS4-HMAC-SHA256\n", amz_date, "\n", scope[..], "\n", canon_sha[..]);

    var k_sec: u8[>..] = [];
    format(k_sec, "AWS4", secret_key);
    let k_date = kboot_auth::hmac_sha256(k_sec[..], date_stamp);
    let k_reg = kboot_auth::hmac_sha256(k_date[..], region);
    let k_svc = kboot_auth::hmac_sha256(k_reg[..], "s3");
    let k_sign = kboot_auth::hmac_sha256(k_svc[..], "aws4_request");
    let sig_raw = kboot_auth::hmac_sha256(k_sign[..], sts[..]);
    var sig_hex: u8[>..] = [];
    kboot_auth::hex_encode(sig_raw[..], sig_hex);

    format(hdrs_out, "x-amz-content-sha256: ", payload_sha[..],
           "\r\nx-amz-date: ", amz_date,
           "\r\nAuthorization: AWS4-HMAC-SHA256 Credential=", access_key, "/", scope[..],
           ", SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=", sig_hex[..], "\r\n");
}

// ---------------------------------------------------------------------------
// Live OTLP/HTTP Batch Exporter, Pure-K AI/LLM OpenAI-Compatible Client & RAG
// ---------------------------------------------------------------------------

// Flush all buffered OTLP spans to an OpenTelemetry Collector / KObserve HTTP `/v1/traces` endpoint.
// Clears the batch ONLY on a 2xx acknowledgement so transient collector outages never drop spans silently.
fn otlp_batch_flush_http(b: kboot_config::OtlpBatcher&, host: const u8[:], port: i32,
                         path: const u8[:] = "/v1/traces", timeout_ms: i32 = 3000) -> i32 {
    if b.spans.len == 0 { return 200; }
    var payload: u8[>..] = [];
    let _ = kboot_config::otlp_batch_render_json(b, payload);
    var rh: u8[>..] = []; var rb: u8[>..] = [];
    let st = kboot_http::client_request(host, port, "POST", path, "application/json", "", payload[..], timeout_ms, rh, rb);
    if st >= 200 && st < 300 {
        kboot_config::otlp_batch_clear(b);
    }
    return st;
}

struct LlmChatRequest {
    model: u8[..63] = "gemini-2.5-flash",
    system_prompt: u8[..511] = "",
    user_prompt: u8[..1023] = "",
    max_tokens: i64 = 512,
    tool_name: u8[..63] = "",
    tool_desc: u8[..255] = "",
}

root struct LlmChatResponse {
    status: i32 = 0,
    content: u8[>..] = [],
    tool_call_name: u8[..63] = "",
    tool_call_args: u8[>..] = [],
    prompt_tokens: i64 = 0,
    completion_tokens: i64 = 0,
    total_tokens: i64 = 0,
}

// Call any OpenAI-compatible Chat Completions endpoint (OpenAI, Gemini OpenAI-compat, vLLM, Ollama)
// supporting optional function/tool calling and structured token usage extraction.
fn llm_chat_openai_compat(host: const u8[:], port: i32, path: const u8[:], api_key: const u8[:],
                          req: const LlmChatRequest&, resp: LlmChatResponse&, timeout_ms: i32 = 15000) -> bool {
    resp.status = 0;
    resp.content.clear();
    resp.tool_call_name = "";
    resp.tool_call_args.clear();
    resp.prompt_tokens = 0;
    resp.completion_tokens = 0;
    resp.total_tokens = 0;
    var body: u8[>..] = [];
    body.append("{\"model\":"); json::format_string(body, req.model[..]);
    if req.max_tokens > 0 { body.append(",\"max_tokens\":"); format(body, req.max_tokens); }
    body.append(",\"messages\":[");
    var mcnt: i32 = 0;
    if req.system_prompt.len > 0 {
        body.append("{\"role\":\"system\",\"content\":"); json::format_string(body, req.system_prompt[..]); body.push('}');
        mcnt += 1;
    }
    if mcnt > 0 { body.push(','); }
    body.append("{\"role\":\"user\",\"content\":"); json::format_string(body, req.user_prompt[..]); body.append("}]");
    if req.tool_name.len > 0 {
        body.append(",\"tools\":[{\"type\":\"function\",\"function\":{\"name\":");
        json::format_string(body, req.tool_name[..]);
        body.append(",\"description\":"); json::format_string(body, req.tool_desc[..]);
        body.append(",\"parameters\":{\"type\":\"object\",\"properties\":{}}}}]");
    }
    body.push('}');

    var extra: u8[>..] = [];
    if api_key.len > 0 { format(extra, "Authorization: Bearer ", api_key, "\r\n"); }
    var rh: u8[>..] = []; var rb: u8[>..] = [];
    let st = kboot_http::client_request(host, port, "POST", path, "application/json", extra[..], body[..], timeout_ms, rh, rb);
    resp.status = st;
    if st < 200 || st >= 300 || rb.len == 0 { return false; }

    var r = json::reader(rb[..]);
    var sbuf: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "usage" {
            json::each_member(r) { uk =>
                if uk == "prompt_tokens" { resp.prompt_tokens = json::read_int(r); }
                else if uk == "completion_tokens" { resp.completion_tokens = json::read_int(r); }
                else if uk == "total_tokens" { resp.total_tokens = json::read_int(r); }
                else { json::skip(r); }
            }
        } else if k == "choices" {
            var first_choice = true;
            json::each_element(r) {
                if first_choice {
                    first_choice = false;
                    json::each_member(r) { ck =>
                        if ck == "message" {
                            json::each_member(r) { mk =>
                                if mk == "content" {
                                    if json::peek(r) == '"' {
                                        resp.content.clear();
                                        resp.content.append(json::read_string(r, sbuf));
                                    } else {
                                        json::skip(r);
                                    }
                                } else if mk == "tool_calls" {
                                    var first_tc = true;
                                    json::each_element(r) {
                                        if first_tc {
                                            first_tc = false;
                                            json::each_member(r) { tk =>
                                                if tk == "function" {
                                                    json::each_member(r) { fk =>
                                                        if fk == "name" { resp.tool_call_name = kboot_ddd::clip(json::read_string(r, sbuf), 63); }
                                                        else if fk == "arguments" {
                                                            resp.tool_call_args.clear();
                                                            resp.tool_call_args.append(json::read_string(r, sbuf));
                                                        } else { json::skip(r); }
                                                    }
                                                } else { json::skip(r); }
                                            }
                                        } else { json::skip(r); }
                                    }
                                } else { json::skip(r); }
                            }
                        } else { json::skip(r); }
                    }
                } else { json::skip(r); }
            }
        } else {
            json::skip(r);
        }
    }
    if resp.total_tokens == 0 { resp.total_tokens = resp.prompt_tokens + resp.completion_tokens; }
    return json::finish(r);
}

// Sliding-window overlapping RAG document chunker. Returns number of chunks pushed into `chunks_out`.
fn rag_chunk_text(text: const u8[:], chunk_size: i64, overlap: i64, chunks_out: u8[..511][>..<]&) -> i64 {
    chunks_out.clear();
    if text.len == 0 || chunk_size <= 0 { return 0; }
    let eff_sz = if chunk_size > 511 { 511 } else { chunk_size };
    let eff_ov = if overlap < 0 { 0 } else if overlap >= eff_sz { eff_sz - 1 } else { overlap };
    let step = eff_sz - eff_ov;
    var pos: i64 = 0;
    while pos < text.len {
        let end = if pos + eff_sz > text.len { text.len } else { pos + eff_sz };
        chunks_out.push(kboot_ddd::clip(text[pos..end], 511));
        if end >= text.len { break; }
        pos += step;
    }
    return chunks_out.len;
}

fn mesh_sqrt_f64(x: f64) -> f64 {
    if x <= 0.0 { return 0.0; }
    var g = if x >= 1.0 { x * 0.5 } else { 1.0 };
    for _ in 24 { g = 0.5 * (g + x / g); }
    return g;
}

// Cosine similarity between two equal-length dense embedding vectors (for in-memory RAG reranking).
fn vec_cosine_similarity(a: const f64[:], b: const f64[:]) -> f64 {
    if a.len == 0 || a.len != b.len { return 0.0; }
    var dot: f64 = 0.0;
    var na: f64 = 0.0;
    var nb: f64 = 0.0;
    for i in a.len {
        dot += a[i] * b[i];
        na += a[i] * a[i];
        nb += b[i] * b[i];
    }
    let denom = mesh_sqrt_f64(na) * mesh_sqrt_f64(nb);
    if denom <= 0.0 { return 0.0; }
    return dot / denom;
}

// ---------------------------------------------------------------------------
// P2/P3: External NotifyDispatcher (Pure-K RFC 5321 SMTP + Webhook Backoff)
// and Streaming OpenAI/Gemini SSE LLM Client (`llm_chat_stream_sse`)
// ---------------------------------------------------------------------------

const NOTIFY_DELIVERED:   i32 = 1;
const NOTIFY_RETRYABLE:   i32 = 2;
const NOTIFY_PERM_BOUNCE: i32 = 3;

fn notify_classify_delivery(status_code: i32) -> i32 {
    if status_code >= 200 && status_code < 300 { return NOTIFY_DELIVERED; }
    if status_code == 429 || status_code == 408 || status_code <= 0 ||
       (status_code >= 400 && status_code < 500 && status_code != 400 && status_code != 401 && status_code != 403 && status_code != 404 && status_code != 422) ||
       (status_code >= 500 && status_code < 600) {
        return NOTIFY_RETRYABLE;
    }
    return NOTIFY_PERM_BOUNCE;
}

fn smtp_read_code(sock: i64) -> i32 {
    var buf: u8[>..] = [];
    let n = kboot_http::tcp_read(sock, buf, 1024);
    if n < 3 { return -1; }
    let code, ok = parse_int(buf[..3], 10);
    return if ok { code as! i32 } else { -1 };
}

// Pure-K RFC 5321 SMTP mail client (EHLO -> MAIL FROM -> RCPT TO -> DATA -> QUIT) with bounce code classification.
fn smtp_send_plain(host: const u8[:], port: i32, mail_from: const u8[:], rcpt_to: const u8[:],
                   subject: const u8[:], body: const u8[:], timeout_ms: i32,
                   smtp_code_out: i32&) -> i32 {
    smtp_code_out = 0;
    if host.len == 0 || mail_from.len == 0 || rcpt_to.len == 0 ||
       find(mail_from, "\r") >= 0 || find(mail_from, "\n") >= 0 ||
       find(rcpt_to, "\r") >= 0 || find(rcpt_to, "\n") >= 0 ||
       find(subject, "\r") >= 0 || find(subject, "\n") >= 0 {
        return NOTIFY_PERM_BOUNCE;
    }
    let sock = kboot_http::tcp_connect(host, port, timeout_ms);
    if sock <= 0 { smtp_code_out = -1; return NOTIFY_RETRYABLE; }
    defer kboot_http::tcp_close(sock);

    let c0 = smtp_read_code(sock);
    smtp_code_out = c0;
    if c0 != 220 { return if c0 >= 500 { NOTIFY_PERM_BOUNCE } else { NOTIFY_RETRYABLE }; }

    if !kboot_http::tcp_write_all(sock, "EHLO kboot.local\r\n") { return NOTIFY_RETRYABLE; }
    let c1 = smtp_read_code(sock); smtp_code_out = c1;
    if c1 < 200 || c1 >= 300 { return if c1 >= 500 { NOTIFY_PERM_BOUNCE } else { NOTIFY_RETRYABLE }; }

    var cmd: u8[>..] = [];
    format(cmd, "MAIL FROM:<", mail_from, ">\r\n");
    if !kboot_http::tcp_write_all(sock, cmd[..]) { return NOTIFY_RETRYABLE; }
    let c2 = smtp_read_code(sock); smtp_code_out = c2;
    if c2 < 200 || c2 >= 300 { return if c2 >= 500 { NOTIFY_PERM_BOUNCE } else { NOTIFY_RETRYABLE }; }

    cmd.clear(); format(cmd, "RCPT TO:<", rcpt_to, ">\r\n");
    if !kboot_http::tcp_write_all(sock, cmd[..]) { return NOTIFY_RETRYABLE; }
    let c3 = smtp_read_code(sock); smtp_code_out = c3;
    if c3 < 200 || c3 >= 300 { return if c3 >= 500 { NOTIFY_PERM_BOUNCE } else { NOTIFY_RETRYABLE }; }

    if !kboot_http::tcp_write_all(sock, "DATA\r\n") { return NOTIFY_RETRYABLE; }
    let c4 = smtp_read_code(sock); smtp_code_out = c4;
    if c4 != 354 { return if c4 >= 500 { NOTIFY_PERM_BOUNCE } else { NOTIFY_RETRYABLE }; }

    var msg: u8[>..] = [];
    format(msg, "From: <", mail_from, ">\r\nTo: <", rcpt_to, ">\r\nSubject: ", subject,
           "\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n", body, "\r\n.\r\n");
    if !kboot_http::tcp_write_all(sock, msg[..]) { return NOTIFY_RETRYABLE; }
    let c5 = smtp_read_code(sock); smtp_code_out = c5;
    let _ = kboot_http::tcp_write_all(sock, "QUIT\r\n");
    if c5 >= 200 && c5 < 300 { return NOTIFY_DELIVERED; }
    return if c5 >= 500 { NOTIFY_PERM_BOUNCE } else { NOTIFY_RETRYABLE };
}

// HMAC-signed external webhook dispatcher with bounded retry & permanent bounce classification.
fn notify_dispatch_webhook(host: const u8[:], port: i32, path: const u8[:],
                           payload_json: const u8[:], hmac_secret: const u8[:],
                           max_attempts: i32, attempts_out: i32&, status_out: i32&) -> i32 {
    attempts_out = 0; status_out = 0;
    let lim = if max_attempts < 1 { 1 } else if max_attempts > 5 { 5 } else { max_attempts };
    var extra: u8[>..] = [];
    if hmac_secret.len > 0 {
        var sig: u8[>..] = [];
        kboot_auth::hmac_sha256_hex(hmac_secret, payload_json, sig);
        format(extra, "X-Kboot-Signature: sha256=", sig[..], "\r\n");
    }
    var rh: u8[>..] = []; var rb: u8[>..] = [];
    for _ in lim {
        attempts_out += 1;
        let st = kboot_http::client_request(host, port, "POST", path, "application/json", extra[..], payload_json, 3000, rh, rb);
        status_out = st;
        let cls = notify_classify_delivery(st);
        if cls != NOTIFY_RETRYABLE { return cls; }
    }
    return NOTIFY_RETRYABLE;
}

// Streaming OpenAI/Gemini-compatible SSE Chat Completions client.
// Invokes `OnToken(delta_text)` for each streamed token; returning false cancels the TCP stream immediately!
fn llm_chat_stream_sse<OnToken>(host: const u8[:], port: i32, path: const u8[:], api_key: const u8[:],
                                req: const LlmChatRequest&, status_out: i32&, tokens_seen_out: i64&) -> bool {
    tokens_seen_out = 0;
    var body: u8[>..] = [];
    body.append("{\"model\":"); json::format_string(body, req.model[..]);
    body.append(",\"stream\":true");
    if req.max_tokens > 0 { body.append(",\"max_tokens\":"); format(body, req.max_tokens); }
    body.append(",\"messages\":[");
    if req.system_prompt.len > 0 {
        body.append("{\"role\":\"system\",\"content\":"); json::format_string(body, req.system_prompt[..]); body.append("},");
    }
    body.append("{\"role\":\"user\",\"content\":"); json::format_string(body, req.user_prompt[..]); body.append("}]}");

    var extra: u8[>..] = [];
    if api_key.len > 0 { format(extra, "Authorization: Bearer ", api_key, "\r\n"); }

    return kboot_http::http_post_sse_stream(host, port, path, extra[..], body[..], 15000, status_out) { data =>
        var tok: u8[>..] = [];
        var r = json::reader(data);
        var sbuf: u8[>..] = [];
        json::each_member(r) { k =>
            if k == "choices" {
                json::each_element(r) {
                    json::each_member(r) { ck =>
                        if ck == "delta" {
                            json::each_member(r) { dk =>
                                if dk == "content" && json::peek(r) == '"' {
                                    tok.append(json::read_string(r, sbuf));
                                } else { json::skip(r); }
                            }
                        } else { json::skip(r); }
                    }
                }
            } else { json::skip(r); }
        }
        let _ = json::finish(r);
        if tok.len > 0 {
            tokens_seen_out += 1;
            OnToken(tok[..])
        } else {
            true
        }
    };
}

// ---------------------------------------------------------------------------
// Async-First Mesh RPC, Cancel-Safe CircuitBreaker, Async OTLP/KMQ/KFS/LLM
// (Formally verified by specs/tla/AsyncFanoutTimeout.tla)
// ---------------------------------------------------------------------------

// Format ProjectScope + W3C traceparent headers for `mesh_http_call_traced_async`.
fn mesh_format_traced_headers(scope: const kboot_ddd::ProjectScope&, trace: const kboot_http::TraceContext&, hdrs: u8[>..]&) {
    hdrs.clear();
    if scope.org_id.len > 0 { format(hdrs, "X-Kense-Org: ", scope.org_id[..], "\r\n"); }
    if scope.project_id.len > 0 { format(hdrs, "X-Kense-Project: ", scope.project_id[..], "\r\n"); }
    if scope.actor_id.len > 0 { format(hdrs, "X-Kense-Actor: ", scope.actor_id[..], "\r\n"); }
    format(hdrs, "X-Kense-Policy-Epoch: ", scope.policy_epoch, "\r\n");
    if scope.request_id.len > 0 { format(hdrs, "X-Request-Id: ", scope.request_id[..], "\r\n"); }
    if scope.idempotency_key.len > 0 { format(hdrs, "Idempotency-Key: ", scope.idempotency_key[..], "\r\n"); }
    if trace.trace_id.len == 32 && trace.span_id.len == 16 {
        var tp: u8[>..] = [];
        kboot_http::traceparent_format(trace, tp);
        format(hdrs, "traceparent: ", tp[..], "\r\n");
    }
}

// Non-blocking CircuitBreaker-protected outbound HTTP call forwarding pre-formatted headers.
// Cancel-safe: if cancelled mid-await (e.g. by `tasks::timeout` or `tasks::race`), the `defer` handler
// guarantees the HalfOpen probe slot is released and failure is recorded so the breaker never deadlocks!
async fn mesh_http_call_traced_async(host: const u8[:], port: i32, method: const u8[:], path: const u8[:],
                                     body: const u8[:], traced_headers: const u8[:], cb: CircuitBreaker&,
                                     now_ms: i64, timeout_ms: i32, resp_body_out: u8[>..]&) -> i32 {
    var adm_st: i32 = 0;
    var adm_ep: i64 = 0;
    if !cb_allow_token(cb, now_ms, adm_st, adm_ep) {
        return 503;
    }
    var cb_settled = false;
    defer {
        if !cb_settled {
            cb_record_failure_token(cb, now_ms, adm_st, adm_ep);
        }
    };

    var rh: u8[>..] = [];
    var rb: u8[>..] = [];
    let st = await kboot_http::client_request_async(
        host, port, method, path, if body.len > 0 { "application/json" } else { "" },
        traced_headers, body, timeout_ms, rh, rb);
    resp_body_out.clear();
    resp_body_out.append(rb[..]);
    cb_settled = true;
    if st <= 0 || is_circuit_failure_status(st) {
        cb_record_failure_token(cb, now_ms, adm_st, adm_ep);
    } else {
        cb_record_success_token(cb, adm_st, adm_ep);
    }
    return st;
}

async fn otlp_send_payload_http_async(payload: const u8[:], host: const u8[:], port: i32,
                                      path: const u8[:] = "/v1/traces", timeout_ms: i32 = 3000) -> i32 {
    if payload.len == 0 { return 200; }
    var rh: u8[>..] = []; var rb: u8[>..] = [];
    return await kboot_http::client_request_async(host, port, "POST", path, "application/json", "", payload, timeout_ms, rh, rb);
}

async fn kmq_http_produce_async(host: const u8[:], port: i32, bearer_token: const u8[:],
                                stream_id: const u8[:], topic_id: const u8[:], partition_id: i64,
                                payload_raw: const u8[:], status_out: i32&, resp_out: u8[>..]&) -> bool {
    var path: u8[>..] = [];
    format(path, "/streams/", stream_id, "/topics/", topic_id, "/messages");
    var b64_pay: u8[>..] = [];
    mesh_base64_encode(b64_pay, payload_raw);
    var p_str: u8[>..] = [];
    format(p_str, partition_id);
    var body: u8[>..] = [];
    body.append("{\"partitioning\":{\"kind\":\"partition_id\",\"value\":");
    json::format_string(body, p_str[..]);
    body.append("},\"messages\":[{\"id\":0,\"payload\":");
    json::format_string(body, b64_pay[..]);
    body.append("}]}");
    var extra: u8[>..] = [];
    if bearer_token.len > 0 { format(extra, "Authorization: Bearer ", bearer_token, "\r\n"); }
    var rh: u8[>..] = [];
    var rb: u8[>..] = [];
    let st = await kboot_http::client_request_async(host, port, "POST", path[..], "application/json", extra[..], body[..], 4000, rh, rb);
    resp_out.clear();
    resp_out.append(rb[..]);
    status_out = st;
    return st >= 200 && st < 300;
}

async fn kmq_http_poll_async(host: const u8[:], port: i32, bearer_token: const u8[:],
                             stream_id: const u8[:], topic_id: const u8[:], partition_id: i64,
                             offset: i64, count: i64, status_out: i32&, resp_out: u8[>..]&) -> bool {
    var path: u8[>..] = [];
    format(path, "/streams/", stream_id, "/topics/", topic_id,
           "/messages?partition_id=", partition_id, "&kind=offset&value=", offset, "&count=", count, "&auto_commit=false");
    var extra: u8[>..] = [];
    if bearer_token.len > 0 { format(extra, "Authorization: Bearer ", bearer_token, "\r\n"); }
    var rh: u8[>..] = [];
    var rb: u8[>..] = [];
    let st = await kboot_http::client_request_async(host, port, "GET", path[..], "", extra[..], "", 4000, rh, rb);
    resp_out.clear();
    resp_out.append(rb[..]);
    status_out = st;
    return st >= 200 && st < 300;
}

async fn kfs_http_put_object_async(host: const u8[:], port: i32, bucket: const u8[:], key: const u8[:],
                                   content: const u8[:], extra_headers: const u8[:],
                                   sha256_out: u8[>..]&, status_out: i32&) -> bool {
    var sha: u8[>..] = [];
    kboot_auth::sha256_hex(content, sha);
    var path: u8[>..] = [];
    format(path, "/", bucket, "/", key);
    var rh: u8[>..] = []; var rb: u8[>..] = [];
    let st = await kboot_http::client_request_async(host, port, "PUT", path[..], "application/octet-stream", extra_headers, content, 5000, rh, rb);
    sha256_out.clear();
    sha256_out.append(sha[..]);
    status_out = st;
    return st >= 200 && st < 300;
}

async fn kfs_http_get_object_verified_async(host: const u8[:], port: i32, bucket: const u8[:], key: const u8[:],
                                            expected_sha256: const u8[:], extra_headers: const u8[:],
                                            body_out: u8[>..]&, status_out: i32&) -> bool {
    var path: u8[>..] = [];
    format(path, "/", bucket, "/", key);
    var rh: u8[>..] = [];
    var rb: u8[>..] = [];
    let st = await kboot_http::client_request_async(host, port, "GET", path[..], "", extra_headers, "", 5000, rh, rb);
    status_out = st;
    if st < 200 || st >= 300 {
        body_out.clear();
        return false;
    }
    if expected_sha256.len > 0 && !artifact_verify_sha256(rb[..], expected_sha256) {
        body_out.clear();
        return false;
    }
    body_out.clear();
    body_out.append(rb[..]);
    return true;
}

fn llm_extract_sse_delta(data: const u8[:], tok_out: u8[>..]&) -> bool {
    tok_out.clear();
    var r = json::reader(data);
    var sbuf: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "choices" {
            json::each_element(r) {
                json::each_member(r) { ck =>
                    if ck == "delta" {
                        json::each_member(r) { dk =>
                            if dk == "content" && json::peek(r) == '"' {
                                tok_out.append(json::read_string(r, sbuf));
                            } else { json::skip(r); }
                        }
                    } else { json::skip(r); }
                }
            }
        } else { json::skip(r); }
    }
    let _ = json::finish(r);
    return tok_out.len > 0;
}

// Non-blocking cancellable OpenAI/Gemini SSE streaming LLM client.
// Set `max_tokens_stop > 0` to cancel cleanly mid-stream after N SSE chunks (0 = stream until `[DONE]`).
async fn llm_chat_stream_sse_async(host: const u8[:], port: i32, path: const u8[:], api_key: const u8[:],
                                   model: const u8[:], system_prompt: const u8[:], user_prompt: const u8[:],
                                   max_tokens: i64, max_tokens_stop: i64, status_out: i32&,
                                   text_out: u8[>..]&, tokens_seen_out: i64&) -> bool {
    var body: u8[>..] = [];
    body.append("{\"model\":"); json::format_string(body, model);
    body.append(",\"stream\":true");
    if max_tokens > 0 { body.append(",\"max_tokens\":"); format(body, max_tokens); }
    body.append(",\"messages\":[");
    if system_prompt.len > 0 {
        body.append("{\"role\":\"system\",\"content\":"); json::format_string(body, system_prompt); body.append("},");
    }
    body.append("{\"role\":\"user\",\"content\":"); json::format_string(body, user_prompt); body.append("}]}");
    var extra: u8[>..] = [];
    if api_key.len > 0 { format(extra, "Authorization: Bearer ", api_key, "\r\n"); }

    var frames: u8[>..] = [];
    var fcnt: i64 = 0;
    let ok = await kboot_http::http_post_sse_stream_async(
        host, port, path, extra[..], body[..], 15000, max_tokens_stop, status_out, frames, fcnt);
    text_out.clear();
    tokens_seen_out = 0;
    if !ok { return false; }

    var pos: i64 = 0;
    while pos < frames.len {
        let nl = find(frames[pos..], "\n");
        let end = if nl < 0 { frames.len } else { pos + nl };
        var tok: u8[>..] = [];
        if llm_extract_sse_delta(frames[pos..end], tok) {
            tokens_seen_out += 1;
            text_out.append(tok[..]);
        }
        if nl < 0 { break; }
        pos = end + 1;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Disposable, Combinator-Ready CircuitBreakerHandle (`using var cb = cb_handle_new(...)`)
// Heap-backed `u64` handle: zero borrowed inputs, safe across `tasks::join2` & `tasks::timeout`!
// Layout (11 x i64 = 88 bytes):
//   0: state, 1: failure_count, 2: failure_threshold, 3: open_until_ms, 4: reset_timeout_ms,
//   5: half_open_in_flight, 6: half_open_max_probes, 7: half_open_successes,
//   8: success_threshold, 9: half_open_epoch, 10: closed_epoch
// ---------------------------------------------------------------------------

struct CircuitBreakerHandle {
    ptr: u64 = 0,
}

fn cb_handle_new(failure_threshold: i64 = 5, reset_timeout_ms: i64 = 10000,
                 half_open_max_probes: i64 = 1, success_threshold: i64 = 2) -> CircuitBreakerHandle {
    let p = ffi::alloc(96);
    if p == 0 { return CircuitBreakerHandle { ptr: 0 }; }
    ffi::store_i64(p + 0, CB_CLOSED);
    ffi::store_i64(p + 8, 0);
    ffi::store_i64(p + 16, if failure_threshold > 0 { failure_threshold } else { 5 });
    ffi::store_i64(p + 24, 0);
    ffi::store_i64(p + 32, if reset_timeout_ms > 0 { reset_timeout_ms } else { 10000 });
    ffi::store_i64(p + 40, 0);
    ffi::store_i64(p + 48, if half_open_max_probes > 0 { half_open_max_probes } else { 1 });
    ffi::store_i64(p + 56, 0);
    ffi::store_i64(p + 64, if success_threshold > 0 { success_threshold } else { 2 });
    ffi::store_i64(p + 72, 0);
    ffi::store_i64(p + 80, 1);
    ffi::atomic_store_i64(p + 88, 0);
    return CircuitBreakerHandle { ptr: p };
}

fn cb_handle_lock(h: CircuitBreakerHandle) {
    while !ffi::atomic_cas_i64(h.ptr + 88, 0, 1) {}
}

fn cb_handle_unlock(h: CircuitBreakerHandle) {
    ffi::atomic_store_i64(h.ptr + 88, 0);
}

fn dispose(h: CircuitBreakerHandle&) {
    if h.ptr != 0 {
        ffi::free(h.ptr);
        h.ptr = 0;
    }
}

fn cb_handle_load(h: CircuitBreakerHandle) -> CircuitBreaker {
    if h.ptr == 0 { return CircuitBreaker { .. }; }
    return CircuitBreaker {
        state: ffi::load_i64(h.ptr + 0) as! i32,
        failure_count: ffi::load_i64(h.ptr + 8),
        failure_threshold: ffi::load_i64(h.ptr + 16),
        open_until_ms: ffi::load_i64(h.ptr + 24),
        reset_timeout_ms: ffi::load_i64(h.ptr + 32),
        half_open_in_flight: ffi::load_i64(h.ptr + 40),
        half_open_max_probes: ffi::load_i64(h.ptr + 48),
        half_open_successes: ffi::load_i64(h.ptr + 56),
        success_threshold: ffi::load_i64(h.ptr + 64),
        half_open_epoch: ffi::load_i64(h.ptr + 72),
        closed_epoch: ffi::load_i64(h.ptr + 80),
    };
}

fn cb_handle_store(h: CircuitBreakerHandle, cb: const CircuitBreaker&) {
    if h.ptr == 0 { return; }
    ffi::store_i64(h.ptr + 0, cb.state);
    ffi::store_i64(h.ptr + 8, cb.failure_count);
    ffi::store_i64(h.ptr + 16, cb.failure_threshold);
    ffi::store_i64(h.ptr + 24, cb.open_until_ms);
    ffi::store_i64(h.ptr + 32, cb.reset_timeout_ms);
    ffi::store_i64(h.ptr + 40, cb.half_open_in_flight);
    ffi::store_i64(h.ptr + 48, cb.half_open_max_probes);
    ffi::store_i64(h.ptr + 56, cb.half_open_successes);
    ffi::store_i64(h.ptr + 64, cb.success_threshold);
    ffi::store_i64(h.ptr + 72, cb.half_open_epoch);
    ffi::store_i64(h.ptr + 80, cb.closed_epoch);
}

fn cb_handle_allow(h: CircuitBreakerHandle, now_ms: i64, adm_st_out: i32&, adm_ep_out: i64&) -> bool {
    if h.ptr == 0 { adm_st_out = CB_CLOSED; adm_ep_out = 0; return true; }
    cb_handle_lock(h);
    var cb = cb_handle_load(h);
    let ok = cb_allow_token(cb, now_ms, adm_st_out, adm_ep_out);
    cb_handle_store(h, cb);
    cb_handle_unlock(h);
    return ok;
}

fn cb_handle_record_success(h: CircuitBreakerHandle, adm_st: i32, adm_ep: i64) {
    if h.ptr == 0 { return; }
    cb_handle_lock(h);
    var cb = cb_handle_load(h);
    cb_record_success_token(cb, adm_st, adm_ep);
    cb_handle_store(h, cb);
    cb_handle_unlock(h);
}

fn cb_handle_record_failure(h: CircuitBreakerHandle, now_ms: i64, adm_st: i32, adm_ep: i64) {
    if h.ptr == 0 { return; }
    cb_handle_lock(h);
    var cb = cb_handle_load(h);
    cb_record_failure_token(cb, now_ms, adm_st, adm_ep);
    cb_handle_store(h, cb);
    cb_handle_unlock(h);
}

// Combinator-ready, cancel-safe async Mesh HTTP RPC (directly usable inside `tasks::timeout` & `tasks::join2`!).
// Guaranteed by `defer` + `using var sock`: cancelling mid-await releases the HalfOpen probe slot and closes the socket!
async fn mesh_call_async(call: kboot_http::AsyncHttpCall, cb: CircuitBreakerHandle, now_ms: i64) -> kboot_http::AsyncResponse {
    var adm_st: i32 = 0;
    var adm_ep: i64 = 0;
    if !cb_handle_allow(cb, now_ms, adm_st, adm_ep) {
        var r503 = kboot_http::AsyncResponse { status: 503, .. };
        kboot_http::async_resp_json(r503, 503, "{\"error\":\"circuit_open\"}");
        return r503;
    }
    var cb_settled = false;
    defer {
        if !cb_settled {
            cb_handle_record_failure(cb, now_ms, adm_st, adm_ep);
        }
    };
    let resp = await kboot_http::client_call_async(call);
    cb_settled = true;
    if resp.status <= 0 || is_circuit_failure_status(resp.status) {
        cb_handle_record_failure(cb, now_ms, adm_st, adm_ep);
    } else {
        cb_handle_record_success(cb, adm_st, adm_ep);
    }
    return resp;
}

// Async-First JWKS Remote Fetch, SMTP Client, HMAC Webhook Dispatcher & Outbox Relay

async fn jwks_remote_fetch_async(host: const u8[:], port: i32, path: const u8[:],
                                 timeout_ms: i32, jwks_json_out: u8[>..]&) -> bool {
    var rh: u8[>..] = [];
    var rb: u8[>..] = [];
    let st = await kboot_http::client_request_async(host, port, "GET", path, "", "", "", timeout_ms, rh, rb);
    jwks_json_out.clear();
    if st < 200 || st >= 300 || rb.len == 0 { return false; }
    jwks_json_out.append(rb[..]);
    return true;
}

async fn smtp_read_code_async(sock: i64, timeout_ms: i32) -> i32 {
    var buf: u8[>..] = [];
    let n = await kboot_http::tcp_read_async(sock, buf, 1024, timeout_ms);
    if n < 3 { return -1; }
    let code, ok = parse_int(buf[..3], 10);
    return if ok { code as! i32 } else { -1 };
}

// Non-blocking cancellable Pure-K RFC 5321 SMTP client using `using var sock = await tcp_socket_connect_async(...)`.
async fn smtp_send_plain_async(host: const u8[:], port: i32, mail_from: const u8[:], rcpt_to: const u8[:],
                               subject: const u8[:], body: const u8[:], timeout_ms: i32,
                               smtp_code_out: i32&) -> i32 {
    smtp_code_out = 0;
    if host.len == 0 || mail_from.len == 0 || rcpt_to.len == 0 ||
       find(mail_from, "\r") >= 0 || find(mail_from, "\n") >= 0 ||
       find(rcpt_to, "\r") >= 0 || find(rcpt_to, "\n") >= 0 ||
       find(subject, "\r") >= 0 || find(subject, "\n") >= 0 {
        return NOTIFY_PERM_BOUNCE;
    }
    using var sock = await kboot_http::tcp_socket_connect_async(host, port, timeout_ms);
    if !kboot_http::tcp_socket_valid(sock) { smtp_code_out = -1; return NOTIFY_RETRYABLE; }

    let c0 = await smtp_read_code_async(sock.fd, timeout_ms);
    smtp_code_out = c0;
    if c0 != 220 { return if c0 >= 500 { NOTIFY_PERM_BOUNCE } else { NOTIFY_RETRYABLE }; }

    if (await kboot_http::tcp_write_async(sock.fd, "EHLO kboot.local\r\n", timeout_ms)) <= 0 { return NOTIFY_RETRYABLE; }
    let c1 = await smtp_read_code_async(sock.fd, timeout_ms); smtp_code_out = c1;
    if c1 < 200 || c1 >= 300 { return if c1 >= 500 { NOTIFY_PERM_BOUNCE } else { NOTIFY_RETRYABLE }; }

    var cmd: u8[>..] = [];
    format(cmd, "MAIL FROM:<", mail_from, ">\r\n");
    if (await kboot_http::tcp_write_async(sock.fd, cmd[..], timeout_ms)) != cmd.len { return NOTIFY_RETRYABLE; }
    let c2 = await smtp_read_code_async(sock.fd, timeout_ms); smtp_code_out = c2;
    if c2 < 200 || c2 >= 300 { return if c2 >= 500 { NOTIFY_PERM_BOUNCE } else { NOTIFY_RETRYABLE }; }

    cmd.clear(); format(cmd, "RCPT TO:<", rcpt_to, ">\r\n");
    if (await kboot_http::tcp_write_async(sock.fd, cmd[..], timeout_ms)) != cmd.len { return NOTIFY_RETRYABLE; }
    let c3 = await smtp_read_code_async(sock.fd, timeout_ms); smtp_code_out = c3;
    if c3 < 200 || c3 >= 300 { return if c3 >= 500 { NOTIFY_PERM_BOUNCE } else { NOTIFY_RETRYABLE }; }

    if (await kboot_http::tcp_write_async(sock.fd, "DATA\r\n", timeout_ms)) != 6 { return NOTIFY_RETRYABLE; }
    let c4 = await smtp_read_code_async(sock.fd, timeout_ms); smtp_code_out = c4;
    if c4 != 354 { return if c4 >= 500 { NOTIFY_PERM_BOUNCE } else { NOTIFY_RETRYABLE }; }

    var msg: u8[>..] = [];
    format(msg, "From: <", mail_from, ">\r\nTo: <", rcpt_to, ">\r\nSubject: ", subject,
           "\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n", body, "\r\n.\r\n");
    if (await kboot_http::tcp_write_async(sock.fd, msg[..], timeout_ms)) != msg.len { return NOTIFY_RETRYABLE; }
    let c5 = await smtp_read_code_async(sock.fd, timeout_ms); smtp_code_out = c5;
    let _ = await kboot_http::tcp_write_async(sock.fd, "QUIT\r\n", timeout_ms);
    if c5 >= 200 && c5 < 300 { return NOTIFY_DELIVERED; }
    return if c5 >= 500 { NOTIFY_PERM_BOUNCE } else { NOTIFY_RETRYABLE };
}

// Non-blocking HMAC-signed external webhook dispatcher with cooperative `await delay_ms` backoff.
async fn notify_dispatch_webhook_async(host: const u8[:], port: i32, path: const u8[:],
                                       payload_json: const u8[:], hmac_secret: const u8[:],
                                       max_attempts: i32, backoff_ms: i64,
                                       attempts_out: i32&, status_out: i32&) -> i32 {
    attempts_out = 0; status_out = 0;
    let lim = if max_attempts < 1 { 1 } else if max_attempts > 5 { 5 } else { max_attempts };
    var extra: u8[>..] = [];
    if hmac_secret.len > 0 {
        var sig: u8[>..] = [];
        kboot_auth::hmac_sha256_hex(hmac_secret, payload_json, sig);
        format(extra, "X-Kboot-Signature: sha256=", sig[..], "\r\n");
    }
    var rh: u8[>..] = []; var rb: u8[>..] = [];
    var delay = if backoff_ms > 0 { backoff_ms } else { 10 };
    for i in lim {
        attempts_out += 1;
        let st = await kboot_http::client_request_async(host, port, "POST", path, "application/json", extra[..], payload_json, 3000, rh, rb);
        status_out = st;
        let cls = notify_classify_delivery(st);
        if cls != NOTIFY_RETRYABLE { return cls; }
        if i + 1 < lim {
            let _ = await delay_ms(delay);
            delay = delay * 2;
        }
    }
    return NOTIFY_RETRYABLE;
}

// Async-first Outbox -> HTTP Webhook relay with cancel-safe CircuitBreakerHandle & lease-fenced publish.
// Returns 1 if published, 0 if none pending, -1 on delivery failure.
async fn mesh_relay_outbox_once_async(db: kboot_orm::Db, host: const u8[:], port: i32, webhook_path: const u8[:],
                                      webhook_secret: const u8[:], cb: CircuitBreakerHandle,
                                      now_ms: i64, lease_ms: i64, max_attempts: i64) -> i32 {
    if webhook_secret.len == 0 { return -1; }
    var ev = kboot_orm::ClaimedOutboxEvent { .. };
    var payload: u8[>..] = [];
    let claimed, cerr = kboot_orm::outbox_claim_next_bounded(db, now_ms, lease_ms, max_attempts, ev, payload);
    if kboot_ddd::is_err(cerr) { return -1; }
    if !claimed { return 0; }
    if payload.len > 0 && !kboot_ddd::is_valid_json_value(payload[..]) {
        let _, _ = kboot_orm::outbox_mark_failed(db, ev, 1, now_ms, 0);
        return -1;
    }
    let eff_payload = if payload.len > 0 { payload[..] } else { "{}" };
    var sig: u8[>..] = [];
    webhook_sign(ev.event_id[..], eff_payload, webhook_secret, sig);
    var env_body: u8[>..] = [];
    env_body.append("{\"event_id\":"); json::format_string(env_body, ev.event_id[..]);
    env_body.append(",\"event_type\":"); json::format_string(env_body, ev.event_type[..]);
    env_body.append(",\"signature\":"); json::format_string(env_body, sig[..]);
    env_body.append(",\"payload\":"); env_body.append(eff_payload);
    env_body.push('}');

    let call = kboot_http::async_http_call(host, port, "POST", webhook_path, "application/json", "", env_body[..], 3000);
    let resp = await mesh_call_async(call, cb, now_ms);
    if resp.status >= 200 && resp.status < 300 {
        let marked, perr = kboot_orm::outbox_mark_published(db, ev);
        if !kboot_ddd::is_err(perr) && marked { return 1; }
        return -1;
    }
    let _, _ = kboot_orm::outbox_mark_failed(db, ev, max_attempts, now_ms, 1000);
    return -1;
}

// ---------------------------------------------------------------------------
// Cancel-Safe Async Bulkhead Concurrency Isolation (`using` / `dispose()`),
// Resilient Traced Mesh RPC, Async OTLP Flush & Multi-Algo Async JWKS Cache
// Formally verified by specs/tla/AsyncBulkheadIsolation.tla
// ---------------------------------------------------------------------------
// Heap layout (64 bytes):
//   +0  lock (0/1)        +8  max_concurrent   +16 in_flight    +24 waiters
//   +32 rejected          +40 closed (0/1)     +48 generation   +56 freed (0/1)

struct Bulkhead {
    ptr: u64 = 0,
}

struct BulkheadPermit {
    bh: Bulkhead = Bulkhead { ptr: 0 },
    gen: i64 = 0,
    active: bool = false,
}

fn bh_lock(bh: Bulkhead) {
    while !ffi::atomic_cas_i64(bh.ptr + 0, 0, 1) {}
}

fn bh_unlock(bh: Bulkhead) {
    ffi::atomic_store_i64(bh.ptr + 0, 0);
}

fn bh_try_free_unlocked(ptr: u64) {
    let closed = ffi::atomic_load_i64(ptr + 40);
    let in_f = ffi::atomic_load_i64(ptr + 16);
    let waits = ffi::atomic_load_i64(ptr + 24);
    if closed != 0 && in_f == 0 && waits == 0 {
        if ffi::atomic_cas_i64(ptr + 56, 0, 1) {
            ffi::free(ptr);
        }
    }
}

fn bulkhead_open(max_concurrent: i64) -> Bulkhead {
    let cap = if max_concurrent < 1 { 1 } else { max_concurrent };
    let p = ffi::alloc(64);
    if p == 0 { return Bulkhead { ptr: 0 }; }
    ffi::atomic_store_i64(p + 0, 0);
    ffi::atomic_store_i64(p + 8, cap);
    ffi::atomic_store_i64(p + 16, 0);
    ffi::atomic_store_i64(p + 24, 0);
    ffi::atomic_store_i64(p + 32, 0);
    ffi::atomic_store_i64(p + 40, 0);
    ffi::atomic_store_i64(p + 48, 1);
    ffi::atomic_store_i64(p + 56, 0);
    return Bulkhead { ptr: p };
}

fn bulkhead_close(bh: Bulkhead) {
    if bh.ptr == 0 { return; }
    bh_lock(bh);
    ffi::atomic_store_i64(bh.ptr + 40, 1);
    let _ = ffi::atomic_add_i64(bh.ptr + 48, 1);
    bh_unlock(bh);
}

fn dispose(bh: Bulkhead&) {
    if bh.ptr == 0 { return; }
    let p = bh.ptr;
    bh.ptr = 0;
    bh_lock(Bulkhead { ptr: p });
    ffi::atomic_store_i64(p + 40, 1);
    let _ = ffi::atomic_add_i64(p + 48, 1);
    let can_free = ffi::atomic_load_i64(p + 16) == 0 && ffi::atomic_load_i64(p + 24) == 0;
    bh_unlock(Bulkhead { ptr: p });
    if can_free {
        bh_try_free_unlocked(p);
    }
}

fn bulkhead_stats(bh: Bulkhead, in_flight_out: i64&, waiters_out: i64&,
                  rejected_out: i64&, closed_out: bool&) {
    if bh.ptr == 0 {
        in_flight_out = 0; waiters_out = 0; rejected_out = 0; closed_out = true;
        return;
    }
    bh_lock(bh);
    in_flight_out = ffi::atomic_load_i64(bh.ptr + 16);
    waiters_out = ffi::atomic_load_i64(bh.ptr + 24);
    rejected_out = ffi::atomic_load_i64(bh.ptr + 32);
    closed_out = ffi::atomic_load_i64(bh.ptr + 40) != 0;
    bh_unlock(bh);
}

fn bulkhead_permit_valid(p: const BulkheadPermit&) -> bool {
    return p.active && p.bh.ptr != 0;
}

fn bulkhead_try_acquire(bh: Bulkhead) -> BulkheadPermit {
    if bh.ptr == 0 { return BulkheadPermit { .. }; }
    bh_lock(bh);
    let closed = ffi::atomic_load_i64(bh.ptr + 40);
    let cap = ffi::atomic_load_i64(bh.ptr + 8);
    let cur = ffi::atomic_load_i64(bh.ptr + 16);
    if closed == 0 && cur < cap {
        ffi::atomic_store_i64(bh.ptr + 16, cur + 1);
        let gen = ffi::atomic_load_i64(bh.ptr + 48);
        bh_unlock(bh);
        return BulkheadPermit { bh: bh, gen: gen, active: true };
    }
    let _ = ffi::atomic_add_i64(bh.ptr + 32, 1);
    bh_unlock(bh);
    return BulkheadPermit { .. };
}

fn dispose(p: BulkheadPermit&) {
    if !p.active || p.bh.ptr == 0 {
        p.active = false;
        return;
    }
    let ptr = p.bh.ptr;
    p.active = false;
    p.bh.ptr = 0;
    bh_lock(Bulkhead { ptr: ptr });
    let cur = ffi::atomic_load_i64(ptr + 16);
    if cur > 0 { ffi::atomic_store_i64(ptr + 16, cur - 1); }
    let can_free = ffi::atomic_load_i64(ptr + 40) != 0 &&
                   ffi::atomic_load_i64(ptr + 16) == 0 &&
                   ffi::atomic_load_i64(ptr + 24) == 0;
    bh_unlock(Bulkhead { ptr: ptr });
    if can_free {
        bh_try_free_unlocked(ptr);
    }
}

// Cooperative cancel-safe async Bulkhead acquire.
// Guaranteed by `defer`: cancelling mid-wait decrements `waiters` and never leaks a permit.
async fn bulkhead_acquire_async(bh: Bulkhead, timeout_ms: i64 = 1000) -> BulkheadPermit {
    if bh.ptr == 0 { return BulkheadPermit { .. }; }
    // Fast path: immediate grant without touching waiter counter
    bh_lock(bh);
    let closed0 = ffi::atomic_load_i64(bh.ptr + 40);
    let cap0 = ffi::atomic_load_i64(bh.ptr + 8);
    let cur0 = ffi::atomic_load_i64(bh.ptr + 16);
    if closed0 != 0 {
        let _ = ffi::atomic_add_i64(bh.ptr + 32, 1);
        bh_unlock(bh);
        return BulkheadPermit { .. };
    }
    if cur0 < cap0 {
        ffi::atomic_store_i64(bh.ptr + 16, cur0 + 1);
        let g0 = ffi::atomic_load_i64(bh.ptr + 48);
        bh_unlock(bh);
        return BulkheadPermit { bh: bh, gen: g0, active: true };
    }
    if timeout_ms <= 0 {
        let _ = ffi::atomic_add_i64(bh.ptr + 32, 1);
        bh_unlock(bh);
        return BulkheadPermit { .. };
    }
    let _ = ffi::atomic_add_i64(bh.ptr + 24, 1);
    bh_unlock(bh);

    var waiter_released = false;
    defer {
        if !waiter_released {
            bh_lock(bh);
            let w = ffi::atomic_load_i64(bh.ptr + 24);
            if w > 0 { ffi::atomic_store_i64(bh.ptr + 24, w - 1); }
            let _ = ffi::atomic_add_i64(bh.ptr + 32, 1);
            let can_free = ffi::atomic_load_i64(bh.ptr + 40) != 0 &&
                           ffi::atomic_load_i64(bh.ptr + 16) == 0 &&
                           ffi::atomic_load_i64(bh.ptr + 24) == 0;
            bh_unlock(bh);
            if can_free { bh_try_free_unlocked(bh.ptr); }
        }
    };

    let deadline_ns = clock_ns() + timeout_ms * 1000000;
    loop {
        if is_cancelled() { return BulkheadPermit { .. }; }
        let _ = await delay_ms(1);
        if is_cancelled() { return BulkheadPermit { .. }; }
        bh_lock(bh);
        let closed = ffi::atomic_load_i64(bh.ptr + 40);
        let cap = ffi::atomic_load_i64(bh.ptr + 8);
        let cur = ffi::atomic_load_i64(bh.ptr + 16);
        if closed != 0 {
            bh_unlock(bh);
            return BulkheadPermit { .. };
        }
        if cur < cap {
            ffi::atomic_store_i64(bh.ptr + 16, cur + 1);
            let w = ffi::atomic_load_i64(bh.ptr + 24);
            if w > 0 { ffi::atomic_store_i64(bh.ptr + 24, w - 1); }
            let g = ffi::atomic_load_i64(bh.ptr + 48);
            waiter_released = true;
            bh_unlock(bh);
            return BulkheadPermit { bh: bh, gen: g, active: true };
        }
        bh_unlock(bh);
        if clock_ns() >= deadline_ns { return BulkheadPermit { .. }; }
    }
}

// Attach a W3C `traceparent` header to an `AsyncHttpCall` (zero async frame overhead).
fn mesh_call_with_traceparent(call: kboot_http::AsyncHttpCall,
                              tc: const kboot_config::TraceContext&) -> kboot_http::AsyncHttpCall {
    var out = call;
    if tc.trace_id.len == 32 && tc.span_id.len == 16 {
        var tp: u8[>..] = [];
        kboot_config::w3c_format_traceparent(tc, tp);
        var hdrs: u8[>..] = [];
        if call.extra_headers_len > 0 {
            hdrs.append(call.extra_headers[..call.extra_headers_len]);
            if !ends_with(hdrs[..], "\r\n") { hdrs.append("\r\n"); }
        }
        format(hdrs, "traceparent: ", tp[..], "\r\n");
        let n = if hdrs.len < 1024 { hdrs.len } else { 1024 };
        for i in n { out.extra_headers[i] = hdrs[i]; }
        out.extra_headers_len = n as! i32;
    }
    return out;
}

// Resilient Async-First Mesh RPC combining:
//   Bulkhead (`using var permit`) + CircuitBreakerHandle + cooperative exponential retry!
// Compose with `mesh_call_with_traceparent(call, tc)` to forward W3C `traceparent` with minimal task frame size.
async fn mesh_call_resilient_async(call: kboot_http::AsyncHttpCall, bh: Bulkhead,
                                   cb: CircuitBreakerHandle, now_ms: i64,
                                   bulkhead_wait_ms: i64 = 200,
                                   max_retries: i32 = 2, base_backoff_ms: i64 = 10) -> kboot_http::AsyncResponse {
    using var permit = await bulkhead_acquire_async(bh, bulkhead_wait_ms);
    if !bulkhead_permit_valid(permit) {
        var r429 = kboot_http::AsyncResponse { status: 429, .. };
        kboot_http::async_resp_json(r429, 429, "{\"error\":\"bulkhead_saturated\"}");
        return r429;
    }

    let attempts = if max_retries < 1 { 1 } else if max_retries > 5 { 5 } else { max_retries };
    var delay = if base_backoff_ms > 0 { base_backoff_ms } else { 10 };
    for i in attempts {
        let resp = await mesh_call_async(call, cb, now_ms);
        if (resp.status > 0 && !is_retryable_status(resp.status)) || (i + 1 >= attempts) {
            return resp;
        }
        let _ = await delay_ms(delay);
        delay = delay * 2;
    }
    var r503 = kboot_http::AsyncResponse { status: 503, .. };
    kboot_http::async_resp_json(r503, 503, "{\"error\":\"upstream_failed\"}");
    return r503;
}

// Build a borrow-free `AsyncHttpCall` carrying an `OtlpBatcher` JSON payload for `tasks::join2` / `tasks::timeout`.
fn otlp_make_export_call(b: const kboot_config::OtlpBatcher&, host: const u8[:], port: i32,
                         path: const u8[:] = "/v1/traces", timeout_ms: i32 = 3000) -> kboot_http::AsyncHttpCall {
    var payload: u8[>..] = [];
    let _ = kboot_config::otlp_batch_render_json(b, payload);
    return kboot_http::async_http_call(host, port, "POST", path, "application/json", "", payload[..], timeout_ms);
}

// Combinator-ready Async-First OTLP/HTTP exporter to OpenTelemetry Collector / KObserve `/v1/traces`.
async fn otlp_export_call_async(call: kboot_http::AsyncHttpCall) -> i32 {
    if call.body_len == 0 { return 200; }
    let r = await kboot_http::client_call_async(call);
    return r.status;
}

// Multi-algorithm (ES256 + EdDSA) JWKS cache helpers paired with `jwks_remote_fetch_async`.
// Preserves sticky revocation tombstones via `kboot_auth::jwks_refresh_json`.
fn jwks_remote_needs_refresh(cache: const JwksRemoteCache&, now_ms: i64) -> bool {
    return !cache.last_ok || !kboot_auth::jwks_is_fresh(cache.ring, now_ms);
}

fn jwks_remote_apply_json(cache: JwksRemoteCache&, body: const u8[:], now_ms: i64) -> bool {
    cache.last_fetch_ms = now_ms;
    if body.len == 0 {
        cache.last_ok = false;
        return false;
    }
    let loaded = kboot_auth::jwks_refresh_json(cache.ring, body, now_ms, cache.ttl_ms);
    cache.last_ok = loaded > 0;
    return cache.last_ok;
}

fn jwks_remote_verify_multi(cache: const JwksRemoteCache&, token: const u8[:], now_sec: i64,
                            expected_iss: const u8[:], expected_aud: const u8[:],
                            leeway_sec: i64, payload_out: u8[>..]&) -> bool {
    if !cache.last_ok { return false; }
    return kboot_auth::jwt_verify_jwks(token, cache.ring, now_sec, expected_iss, expected_aud, leeway_sec, payload_out);
}

// ---------------------------------------------------------------------------
// Cancel-Safe Atomic Token-Bucket Rate Limiter (`TokenBucket`) &
// Full-Jitter Exponential Backoff (`RetryPolicy`)
// Formally verified by specs/tla/TokenBucketLimiter.tla
// ---------------------------------------------------------------------------

// Slab layout (8 x i64 words = 64 bytes):
// [0]=lock, [1]=capacity_milli, [2]=refill_per_sec, [3]=tokens_milli,
// [4]=last_refill_ms, [5]=total_consumed, [6]=total_rejected, [7]=closed
struct TokenBucket {
    ptr: u64 = 0,
}

fn tb_lock(tb: TokenBucket) {
    var spins: i64 = 0;
    while !ffi::atomic_cas_i64(tb.ptr, 0, 1) {
        spins += 1;
        if spins > 64 { sleep_ms(0); spins = 0; }
    }
}

fn tb_unlock(tb: TokenBucket) {
    ffi::atomic_store_i64(tb.ptr, 0);
}

fn token_bucket_open(capacity: i64, refill_per_sec: i64, now_ms: i64 = 0) -> TokenBucket {
    let cap = if capacity < 1 { 1 } else if capacity > 1000000 { 1000000 } else { capacity };
    let rate = if refill_per_sec < 0 { 0 } else if refill_per_sec > 1000000 { 1000000 } else { refill_per_sec };
    let eff_now = if now_ms > 0 { now_ms } else { kboot_ddd::now_ms() };
    let p = ffi::alloc(64);
    if p == 0 { return TokenBucket { ptr: 0 }; }
    ffi::atomic_store_i64(p + 0, 0);
    ffi::atomic_store_i64(p + 8, cap * 1000);
    ffi::atomic_store_i64(p + 16, rate);
    ffi::atomic_store_i64(p + 24, cap * 1000);
    ffi::atomic_store_i64(p + 32, eff_now);
    ffi::atomic_store_i64(p + 40, 0);
    ffi::atomic_store_i64(p + 48, 0);
    ffi::atomic_store_i64(p + 56, 0);
    return TokenBucket { ptr: p };
}

fn tb_refill_locked(tb: TokenBucket, now_ms: i64) {
    let last_ms = ffi::atomic_load_i64(tb.ptr + 32);
    if now_ms <= last_ms { return; }
    let elapsed_ms = now_ms - last_ms;
    let cap_m = ffi::atomic_load_i64(tb.ptr + 8);
    let rate = ffi::atomic_load_i64(tb.ptr + 16);
    let cur_m = ffi::atomic_load_i64(tb.ptr + 24);
    // Saturate elapsed_ms before multiply to prevent i64 overflow on long idle gaps.
    let safe_ms = if elapsed_ms > 1000000 { 1000000 } else { elapsed_ms };
    let add_m = safe_ms * rate;
    let next_m = if cur_m + add_m > cap_m { cap_m } else { cur_m + add_m };
    ffi::atomic_store_i64(tb.ptr + 24, next_m);
    ffi::atomic_store_i64(tb.ptr + 32, now_ms);
}

// Atomically refill and attempt to consume `cost` tokens. Returns false (never underflows) if insufficient.
fn token_bucket_try_take(tb: TokenBucket, cost: i64 = 1, now_ms: i64 = 0) -> bool {
    if tb.ptr == 0 || cost <= 0 { return false; }
    let eff_now = if now_ms > 0 { now_ms } else { kboot_ddd::now_ms() };
    let need_m = cost * 1000;
    tb_lock(tb);
    if ffi::atomic_load_i64(tb.ptr + 56) != 0 {
        tb_unlock(tb);
        return false;
    }
    tb_refill_locked(tb, eff_now);
    let cur_m = ffi::atomic_load_i64(tb.ptr + 24);
    if cur_m >= need_m {
        ffi::atomic_store_i64(tb.ptr + 24, cur_m - need_m);
        let _ = ffi::atomic_add_i64(tb.ptr + 40, cost);
        tb_unlock(tb);
        return true;
    }
    let _ = ffi::atomic_add_i64(tb.ptr + 48, 1);
    tb_unlock(tb);
    return false;
}

// Cancel-safe cooperative async wait until `cost` tokens become available or `timeout_ms` elapses.
async fn token_bucket_acquire_async(tb: TokenBucket, cost: i64 = 1, timeout_ms: i64 = 500) -> bool {
    if tb.ptr == 0 || cost <= 0 { return false; }
    if token_bucket_try_take(tb, cost, 0) { return true; }
    if timeout_ms <= 0 { return false; }
    let deadline_ns = clock_ns() + timeout_ms * 1000000;
    loop {
        if is_cancelled() { return false; }
        let _ = await delay_ms(1);
        if is_cancelled() { return false; }
        if token_bucket_try_take(tb, cost, 0) { return true; }
        if clock_ns() >= deadline_ns { return false; }
    }
}

fn token_bucket_stats(tb: TokenBucket, now_ms: i64, avail_out: i64&, consumed_out: i64&, rejected_out: i64&) {
    if tb.ptr == 0 {
        avail_out = 0; consumed_out = 0; rejected_out = 0;
        return;
    }
    let eff_now = if now_ms > 0 { now_ms } else { kboot_ddd::now_ms() };
    tb_lock(tb);
    tb_refill_locked(tb, eff_now);
    avail_out = ffi::atomic_load_i64(tb.ptr + 24) / 1000;
    consumed_out = ffi::atomic_load_i64(tb.ptr + 40);
    rejected_out = ffi::atomic_load_i64(tb.ptr + 48);
    tb_unlock(tb);
}

fn token_bucket_close(tb: TokenBucket&) {
    if tb.ptr == 0 { return; }
    let p = tb.ptr;
    tb.ptr = 0;
    ffi::atomic_store_i64(p + 56, 1);
    ffi::free(p);
}

fn dispose(tb: TokenBucket&) {
    token_bucket_close(tb);
}

struct RetryPolicy {
    max_attempts: i32 = 3,
    base_delay_ms: i64 = 25,
    max_delay_ms: i64 = 2000,
}

// Compute AWS-style Full-Jitter exponential backoff delay in `[0, min(max_delay_ms, base * 2^attempt_idx)]`.
fn retry_delay_jitter_ms(policy: const RetryPolicy&, attempt_idx: i32, seed: u64) -> i64 {
    let base = if policy.base_delay_ms > 0 { policy.base_delay_ms } else { 1 };
    let cap = if policy.max_delay_ms >= base { policy.max_delay_ms } else { base };
    var ceil = base;
    let steps = if attempt_idx < 0 { 0 } else if attempt_idx > 20 { 20 } else { attempt_idx };
    for _ in steps {
        if ceil >= cap / 2 { ceil = cap; break; }
        ceil = ceil * 2;
    }
    if ceil <= 1 { return ceil; }
    // SplitMix64 deterministic mixer for zero-dependency jitter
    var z = seed + 0x9E3779B97F4A7C15;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EB;
    z = z ^ (z >> 31);
    return (z % (ceil as u64)) as! i64;
}

fn endpoint_ipv4(ip:const u8[:]) -> bool {
    var dots=0; var digits=0; var value=0;
    for i in ip.len {
        let c=ip[i];
        if c=='.' {
            if digits==0 || dots==3 {return false;}
            dots++;digits=0;value=0;
        } else {
            if c<'0' || c>'9' || digits==3 || (digits>0 && value==0) {return false;}
            value=value*10+(c-'0');
            if value>255 {return false;}
            digits++;
        }
    }
    return dots==3 && digits>0;
}

// Standalone peers use loopback. An explicitly configured namespace
// always requires a valid projection, including during an outage.
fn peer_host(service:const u8[:],port:i32,host:u8[>..]&) -> bool {
    host.clear();
    if service.len == 0 || port <= 0 || port > 65535 { return false; }
    var ns:u8[>..]=[];
    if !env("KBOOT_ENDPOINT_NAMESPACE",ns) {host.append("127.0.0.1");return true;}
    return ns.len>0 && select_endpoint(service,port,ns[..],0,host);
}

// The controller publishes the namespaced K3s Endpoints object atomically.
// Re-read for each request so a removed endpoint is never cached by the caller.
fn select_endpoint(service:const u8[:],port:i32,ns:const u8[:],sequence:i64,host:u8[>..]&) -> bool {
    return select_endpoint_file("/data/endpoints.json", service, port, ns, sequence, host);
}

fn select_endpoint_file(path: const u8[:], service: const u8[:], port: i32,
                        ns: const u8[:], sequence: i64, host: u8[>..]&) -> bool {
    host.clear();
    if service.len == 0 || ns.len == 0 || sequence < 0 || port <= 0 || port > 65535 { return false; }
    let size = stat_size(path, true);
    if size <= 0 || size > 1048576 { return false; }
    var text: u8[>..] = [];
    if !read_file(path, text) || text.len > 1048576 { return false; }
    var nodes:json::Node[>..]=[]; var arena:u8[>..]=[];
    let root,err=json::parse(text[..],nodes,arena);
    if err.len!=0 || !root {return false;}
    let expires,valid_until=json::as_i64(json::member(root,"expiresMs"));
    let now=time_ns()/1000000;
    if !valid_until || expires<=now || expires>now+15000 {return false;}
    let list=json::member(root,"endpoints");
    let items=json::member(list,"items");
    guard items else {return false;}
    var item .= items.first;
    while item {
        let meta=json::member(item,"metadata");
        let name,_=json::as_string(json::member(meta,"name"));
        if name==service {break;}
        item .= item.next;
    }
    if !item {return false;}
    let kind,_=json::as_string(json::member(item,"kind"));
    let meta=json::member(item,"metadata");
    let name,_=json::as_string(json::member(meta,"name"));
    let scope,_=json::as_string(json::member(meta,"namespace"));
    if kind!="Endpoints" || name!=service || ns!=scope {return false;}
    let sets=json::member(item,"subsets");
    guard sets else {return false;}
    let set=sets.first;
    guard set else {return false;}
    let ports=json::member(set,"ports");
    let addrs=json::member(set,"addresses");
    guard ports else {return false;}
    guard addrs else {return false;}
    let p=ports.first;
    guard p else {return false;}
    let number,ok=json::as_i64(json::member(p,"port"));
    let proto,_=json::as_string(json::member(p,"protocol"));
    if !ok || number!=port || proto!="TCP" {return false;}
    var cur .= addrs.first;
    var count:i64=0;
    while cur {count++;cur .= cur.next;}
    if count==0 {return false;}
    cur .= addrs.first;
    for _ in (sequence%count) {if !cur {return false;} cur .= cur.next;}
    if !cur {return false;}
    let ip,_=json::as_string(json::member(cur,"ip"));
    let uid,_=json::as_string(json::member(cur,"uid"));
    let valid=endpoint_ipv4(ip);
    if !valid || uid.len==0 {return false;}
    host.append(ip);
    return true;
}
