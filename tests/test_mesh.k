import std;
import net;
import tasks;
import kboot_ddd;
import kboot_config;
import kboot_auth;
import kboot_http;
import kboot_orm;
import kboot_mesh from "..";

struct PingReq { msg: u8[..63] = "" }
struct PingResp { reply: u8[..63] = "", trace: u8[..63] = "" }

async fn bh_waiter_task(bh: kboot_mesh::Bulkhead, wait_ms: i64) -> bool {
    using var p = await kboot_mesh::bulkhead_acquire_async(bh, wait_ms);
    return kboot_mesh::bulkhead_permit_valid(p);
}

async fn mock_retry_trace_server(lfd: i64) -> bool {
    var saw_tp = false;
    for attempt in 2 {
        let pfd = await net::accept_async(lfd, 3000);
        if pfd <= 0 { return false; }
        using var peer = kboot_http::tcp_socket_wrap(pfd);
        using var req = kboot_http::Request { .. };
        if (await kboot_http::read_request_async(peer.fd, 3000, req)) != 1 { return false; }
        if req.traceparent_len > 0 && starts_with(req.traceparent[..req.traceparent_len], "00-4bf92f3577b34da6a3ce929d0e0e4736-") {
            saw_tp = true;
        }
        using var resp = kboot_http::Response { .. };
        if attempt == 0 {
            let _ = resp.json(503, "{\"error\":\"retry_me\"}");
        } else {
            let _ = resp.json(200, "{\"ok\":true}");
        }
        if !(await kboot_http::write_response_async(peer.fd, resp, 3000)) { return false; }
    }
    return saw_tp;
}

async fn mock_otlp_collector(lfd: i64) -> bool {
    let pfd = await net::accept_async(lfd, 3000);
    if pfd <= 0 { return false; }
    using var peer = kboot_http::tcp_socket_wrap(pfd);
    using var req = kboot_http::Request { .. };
    if (await kboot_http::read_request_async(peer.fd, 3000, req)) != 1 { return false; }
    let ok = req.path[..req.path_len] == "/v1/traces" &&
             find(req.body[..req.body_len], "\"resourceSpans\"") >= 0 &&
             find(req.body[..req.body_len], "\"POST /v1/pay\"") >= 0;
    using var resp = kboot_http::Response { .. };
    let _ = resp.json(if ok { 200 } else { 400 }, "{}");
    return (await kboot_http::write_response_async(peer.fd, resp, 3000)) && ok;
}

async fn mock_jwks_server(lfd: i64, jwks_body: u8[..511]) -> bool {
    let pfd = await net::accept_async(lfd, 3000);
    if pfd <= 0 { return false; }
    using var peer = kboot_http::tcp_socket_wrap(pfd);
    using var req = kboot_http::Request { .. };
    if (await kboot_http::read_request_async(peer.fd, 3000, req)) != 1 { return false; }
    using var resp = kboot_http::Response { .. };
    let _ = resp.json(200, jwks_body[..]);
    return await kboot_http::write_response_async(peer.fd, resp, 3000);
}

async fn run_async_mesh_resilience_tests() -> bool {
    // A. Bulkhead concurrency cap, saturation, deterministic `using` release, and mid-wait cancel safety
    {
        using var bh = kboot_mesh::bulkhead_open(2);
        var in_f: i64 = 0; var waits: i64 = 0; var rej: i64 = 0; var cl = false;
        {
            using var p1 = kboot_mesh::bulkhead_try_acquire(bh);
            using var p2 = kboot_mesh::bulkhead_try_acquire(bh);
            assert(kboot_mesh::bulkhead_permit_valid(p1) && kboot_mesh::bulkhead_permit_valid(p2));
            let p3 = kboot_mesh::bulkhead_try_acquire(bh);
            assert(!kboot_mesh::bulkhead_permit_valid(p3));
            // Cancel a parked waiter mid-await via `tasks::timeout` -> waiter counter MUST return to 0!
            let got, fin = await tasks::timeout(bh_waiter_task(bh, 5000), 25);
            assert(!fin && !got);
            kboot_mesh::bulkhead_stats(bh, in_f, waits, rej, cl);
            assert(in_f == 2 && waits == 0 && rej >= 2 && !cl);
        }
        kboot_mesh::bulkhead_stats(bh, in_f, waits, rej, cl);
        assert(in_f == 0 && waits == 0 && !cl);
    }

    // B. Resilient traced async RPC: Bulkhead + W3C traceparent injection + CircuitBreaker + 503->200 retry
    {
        let lfd = net::listen_tcp("127.0.0.1", 0);
        assert(lfd > 0);
        using var l = kboot_http::tcp_socket_wrap(lfd);
        let port = net::local_port(l.fd);
        using var bh = kboot_mesh::bulkhead_open(4);
        using var cb = kboot_mesh::cb_handle_new(5, 1000, 1);
        var tc = kboot_config::TraceContext { .. };
        assert(kboot_config::w3c_parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", tc));
        let call = kboot_mesh::mesh_call_with_traceparent(
            kboot_http::async_http_call("127.0.0.1", port, "GET", "/v1/pay", "", "", "", 3000), tc);
        let srv_ok, r = await tasks::join2(
            mock_retry_trace_server(l.fd),
            kboot_mesh::mesh_call_resilient_async(call, bh, cb, 1000, 200, 2, 5)
        );
        assert(srv_ok && r.status == 200 && find(r.body[..r.body_len], "\"ok\":true") >= 0);
        var in_f: i64 = 0; var waits: i64 = 0; var rej: i64 = 0; var cl = false;
        kboot_mesh::bulkhead_stats(bh, in_f, waits, rej, cl);
        assert(in_f == 0 && waits == 0);
    }

    // C. Async OTLP/HTTP batch flush against live in-process OTLP collector
    {
        let lfd = net::listen_tcp("127.0.0.1", 0);
        assert(lfd > 0);
        using var l = kboot_http::tcp_socket_wrap(lfd);
        let port = net::local_port(l.fd);
        var tc = kboot_config::w3c_new_root_context(true);
        var batch = kboot_config::OtlpBatcher { service: "pay-svc", max_batch: 16, .. };
        {
            using var sp = kboot_config::span_start("pay-svc", "POST /v1/pay", tc, "tenant", "orgA");
            assert(kboot_config::span_finish_into(sp, batch));
        }
        assert(batch.spans.len == 1);
        let otlp_call = kboot_mesh::otlp_make_export_call(batch, "127.0.0.1", port, "/v1/traces", 3000);
        let col_ok, st = await tasks::join2(
            mock_otlp_collector(l.fd),
            kboot_mesh::otlp_export_call_async(otlp_call)
        );
        if st >= 200 && st < 300 { kboot_config::otlp_batch_clear(batch); }
        assert(col_ok && st == 200 && batch.spans.len == 0);
    }

    // D. Async multi-algorithm (EdDSA) remote JWKS fetch & verification
    {
        var seed: u8[32] = [0; 32];
        var pub_k: u8[32] = [0; 32];
        assert(kboot_auth::ed25519_keygen(seed[..], pub_k[..]));
        var srv_ring = kboot_auth::JwksKeyRing { .. };
        assert(kboot_auth::jwks_add_ed25519(srv_ring, "ed-2026", pub_k[..]));
        var jwks_json: u8[>..] = [];
        kboot_auth::jwks_export_json(srv_ring, jwks_json);
        var tok: u8[>..] = [];
        assert(kboot_auth::jwt_sign_eddsa("ed-2026", "{\"sub\":\"u9\",\"iss\":\"kauth\",\"aud\":\"api\",\"exp\":5000}", seed[..], tok));

        let lfd = net::listen_tcp("127.0.0.1", 0);
        assert(lfd > 0);
        using var l = kboot_http::tcp_socket_wrap(lfd);
        let port = net::local_port(l.fd);
        var cache = kboot_mesh::JwksRemoteCache { port: port, ttl_ms: 60000, .. };
        assert(kboot_mesh::jwks_remote_needs_refresh(cache, 1000000));
        let jwks_call = kboot_http::async_http_call("127.0.0.1", port, "GET", "/.well-known/jwks.json", "", "", "", 3000);
        let j_ok, jresp = await tasks::join2(
            mock_jwks_server(l.fd, kboot_ddd::clip(jwks_json[..], 511)),
            kboot_http::client_call_async(jwks_call)
        );
        assert(j_ok && jresp.status == 200 && kboot_mesh::jwks_remote_apply_json(cache, jresp.body[..jresp.body_len], 1000000));
        assert(!kboot_mesh::jwks_remote_needs_refresh(cache, 1000000));
        var claims_out: u8[>..] = [];
        assert(kboot_mesh::jwks_remote_verify_multi(cache, tok[..], 1000, "kauth", "api", 0, claims_out));
        assert(find(claims_out[..], "\"sub\":\"u9\"") >= 0);
    }
    return true;
}

fn main() {
    assert(kboot_mesh::endpoint_ipv4("10.88.0.1"));
    assert(kboot_mesh::endpoint_ipv4("192.168.255.254"));
    assert(!kboot_mesh::endpoint_ipv4("10.88.00.1"));
    assert(!kboot_mesh::endpoint_ipv4("10.88.0.256"));
    assert(!kboot_mesh::endpoint_ipv4("10.88..1"));
    assert(!kboot_mesh::endpoint_ipv4("10.88.0.1."));
    assert(!kboot_mesh::endpoint_ipv4("10.88.0.1:80"));
    assert(!kboot_mesh::endpoint_ipv4("localhost"));

    var db, eopen = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(eopen));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(kboot_orm::init_framework_tables(db)));
    assert(!kboot_ddd::is_err(kboot_mesh::init_mesh_tables(db)));

    // 1. Service Registry & Round-Robin Discovery + TTL expiry
    assert(!kboot_ddd::is_err(kboot_mesh::service_register(db, "ledger", "l-0", "127.0.0.1", 19001, 5000, 1000)));
    assert(!kboot_ddd::is_err(kboot_mesh::service_register(db, "ledger", "l-1", "127.0.0.1", 19002, 5000, 1000)));
    var rr: i64 = 0;
    var i1 = kboot_mesh::ServiceInstance { .. };
    var i2 = kboot_mesh::ServiceInstance { .. };
    assert(kboot_mesh::service_pick_round_robin(db, "ledger", 2000, rr, i1));
    assert(kboot_mesh::service_pick_round_robin(db, "ledger", 2000, rr, i2));
    assert(i1.instance_id[..] != i2.instance_id[..]);
    assert(kboot_mesh::service_deregister(db, "ledger", "l-0"));
    assert(!kboot_mesh::service_heartbeat(db, "ledger", "l-0", 5000, 2000)); // draining instance must not resurrect!
    var list: kboot_mesh::ServiceInstance[>..<] = [];
    assert(kboot_mesh::service_discover_healthy(db, "ledger", 2000, list) == 1);
    assert(kboot_mesh::service_discover_healthy(db, "ledger", 7000, list) == 0); // expired!

    // 2. CircuitBreaker Closed -> Open -> HalfOpen (probe cap!) -> Closed
    var cb = kboot_mesh::CircuitBreaker { failure_threshold: 2, reset_timeout_ms: 1000, half_open_max_probes: 1, success_threshold: 2, .. };
    assert(kboot_mesh::cb_allow(cb, 100));
    kboot_mesh::cb_record_failure(cb, 100);
    assert(cb.state == kboot_mesh::CB_CLOSED);
    kboot_mesh::cb_record_failure(cb, 110);
    assert(cb.state == kboot_mesh::CB_OPEN);
    assert(!kboot_mesh::cb_allow(cb, 500)); // still open
    assert(kboot_mesh::cb_allow(cb, 1200)); // enters half-open, probe 1 admitted
    assert(cb.state == kboot_mesh::CB_HALF_OPEN);
    assert(!kboot_mesh::cb_allow(cb, 1201)); // 2nd concurrent probe blocked by cap!
    kboot_mesh::cb_record_success(cb);
    assert(cb.state == kboot_mesh::CB_HALF_OPEN);
    assert(kboot_mesh::cb_allow(cb, 1202));
    kboot_mesh::cb_record_success(cb);
    assert(cb.state == kboot_mesh::CB_CLOSED && cb.failure_count == 0);

    // 2b. Late CB_CLOSED response arriving during CB_HALF_OPEN must NOT corrupt probe state!
    var cb2 = kboot_mesh::CircuitBreaker { failure_threshold: 1, reset_timeout_ms: 1000, half_open_max_probes: 1, success_threshold: 1, .. };
    var st_closed: i32 = 0; var ep_closed: i64 = 0;
    assert(kboot_mesh::cb_allow_token(cb2, 100, st_closed, ep_closed));
    assert(st_closed == kboot_mesh::CB_CLOSED && ep_closed == 1);
    // Another request trips CB_OPEN, then timeout enters CB_HALF_OPEN with probe 1 in flight
    kboot_mesh::cb_record_failure_token(cb2, 100, kboot_mesh::CB_CLOSED, 0);
    assert(cb2.state == kboot_mesh::CB_OPEN);
    var st_ho: i32 = 0; var ep_ho: i64 = 0;
    assert(kboot_mesh::cb_allow_token(cb2, 1200, st_ho, ep_ho));
    assert(cb2.state == kboot_mesh::CB_HALF_OPEN && st_ho == kboot_mesh::CB_HALF_OPEN && ep_ho == 1);
    // Stale CB_CLOSED request finishes now with failure or success -> MUST be ignored!
    kboot_mesh::cb_record_failure_token(cb2, 1205, st_closed, ep_closed);
    assert(cb2.state == kboot_mesh::CB_HALF_OPEN && cb2.half_open_in_flight == 1);
    kboot_mesh::cb_record_success_token(cb2, st_closed, ep_closed);
    assert(cb2.state == kboot_mesh::CB_HALF_OPEN && cb2.half_open_successes == 0);
    // Real probe succeeds -> closes circuit
    kboot_mesh::cb_record_success_token(cb2, st_ho, ep_ho);
    assert(cb2.state == kboot_mesh::CB_CLOSED);
    // Pass-3 regression: cb_record_failure_epoch(cb, now, 0) during CB_HALF_OPEN must NOT forge half-open epoch!
    kboot_mesh::cb_record_failure_token(cb2, 1300, kboot_mesh::CB_CLOSED, 0);
    assert(cb2.state == kboot_mesh::CB_OPEN);
    assert(kboot_mesh::cb_allow_token(cb2, 2400, st_ho, ep_ho) && cb2.state == kboot_mesh::CB_HALF_OPEN);
    kboot_mesh::cb_record_failure_epoch(cb2, 2405, 0);
    assert(cb2.state == kboot_mesh::CB_HALF_OPEN);
    kboot_mesh::cb_record_success_token(cb2, st_ho, ep_ho);
    assert(cb2.state == kboot_mesh::CB_CLOSED);

    // 3. Idempotency-Key Store (Acquire -> In-Progress -> Complete -> Replay -> Hash Conflict)
    var st_out: i32 = 0;
    var body_out: u8[>..] = [];
    let r1, e1 = kboot_mesh::idempotency_begin(db, "debit:k1", "hashA", 1000, st_out, body_out);
    assert(!kboot_ddd::is_err(e1) && r1 == kboot_mesh::IDEM_ACQUIRED);
    let r2, _ = kboot_mesh::idempotency_begin(db, "debit:k1", "hashA", 1005, st_out, body_out);
    assert(r2 == kboot_mesh::IDEM_IN_PROGRESS);
    let r_bad, _ = kboot_mesh::idempotency_begin(db, "debit:k1", "hashB", 1006, st_out, body_out);
    assert(r_bad == kboot_mesh::IDEM_CONFLICT);
    let comp_ok, _ = kboot_mesh::idempotency_complete(db, "debit:k1", 200, "{\"ok\":true}", 1010);
    assert(comp_ok);
    let r3, _ = kboot_mesh::idempotency_begin(db, "debit:k1", "hashA", 1020, st_out, body_out);
    assert(r3 == kboot_mesh::IDEM_REPLAY && st_out == 200 && body_out[..] == "{\"ok\":true}");

    // 3b. Crash-recovery lease reclamation bumps lease_epoch and fences stale slow owners!
    var f_ep1: i64 = 0;
    var f_ep2: i64 = 0;
    let rc1, _ = kboot_mesh::idempotency_begin_fenced(db, "debit:crash", "hashC", 2000, 500, f_ep1, st_out, body_out);
    assert(rc1 == kboot_mesh::IDEM_ACQUIRED && f_ep1 == 1);
    let rc2, _ = kboot_mesh::idempotency_begin_with_ttl(db, "debit:crash", "hashC", 2200, 500, st_out, body_out);
    assert(rc2 == kboot_mesh::IDEM_IN_PROGRESS);
    let rc3, _ = kboot_mesh::idempotency_begin_fenced(db, "debit:crash", "hashC", 2600, 500, f_ep2, st_out, body_out);
    assert(rc3 == kboot_mesh::IDEM_ACQUIRED && f_ep2 == 2);
    // Stale owner (epoch 1) cannot complete OR abort epoch 2's row!
    let stale_comp, _ = kboot_mesh::idempotency_complete_fenced(db, "debit:crash", f_ep1, 200, "{\"stale\":1}", 2610);
    assert(!stale_comp);
    assert(!kboot_mesh::idempotency_abort_fenced(db, "debit:crash", f_ep1));
    // Current owner (epoch 2) completes cleanly
    let cur_comp, _ = kboot_mesh::idempotency_complete_fenced(db, "debit:crash", f_ep2, 200, "{\"winner\":2}", 2620);
    assert(cur_comp);

    // 3b2. Pass-3 P0 regression: ABA lease_epoch monotonicity across abort tombstone!
    var aba_ep1: i64 = 0; var aba_ep2: i64 = 0; var aba_ep3: i64 = 0;
    let ab1, _ = kboot_mesh::idempotency_begin_fenced(db, "debit:aba", "h1", 3000, 100, aba_ep1, st_out, body_out);
    assert(ab1 == kboot_mesh::IDEM_ACQUIRED && aba_ep1 == 1);
    let ab2, _ = kboot_mesh::idempotency_begin_fenced(db, "debit:aba", "h1", 3200, 100, aba_ep2, st_out, body_out);
    assert(ab2 == kboot_mesh::IDEM_ACQUIRED && aba_ep2 == 2);
    assert(kboot_mesh::idempotency_abort_fenced(db, "debit:aba", aba_ep2));
    let ab3, _ = kboot_mesh::idempotency_begin_fenced(db, "debit:aba", "h1", 3250, 100, aba_ep3, st_out, body_out);
    assert(ab3 == kboot_mesh::IDEM_ACQUIRED && aba_ep3 == 3); // monotonic! NEVER reset to 1!
    // Stale W1 (epoch 1) CANNOT complete or abort W3's epoch-3 lease!
    let aba_steal, _ = kboot_mesh::idempotency_complete_fenced(db, "debit:aba", aba_ep1, 200, "{\"stolen\":1}", 3260);
    assert(!aba_steal && !kboot_mesh::idempotency_abort_fenced(db, "debit:aba", aba_ep1));
    let aba_ok, _ = kboot_mesh::idempotency_complete_fenced(db, "debit:aba", aba_ep3, 200, "{\"w3\":true}", 3270);
    assert(aba_ok);

    // 3c. Reject CRLF and whitespace injection in RPC metadata & invalid service hosts/ports
    assert(kboot_ddd::is_err(kboot_mesh::service_register(db, "bad", "b-0", "evil\r\nHost: x", 80, 5000, 1000)));
    assert(kboot_ddd::is_err(kboot_mesh::service_register(db, "bad", "b-1", "127.0.0.1", 0, 5000, 1000)));
    var bad_st: i32 = 0;
    var bad_rb: u8[>..] = [];
    let crlf_err = kboot_mesh::rpc_call_raw(db, "ledger", "GET", "/ok", "", "trc\r\nX-Evil: 1", "", "", cb, rr, 1000, 1, bad_st, bad_rb);
    assert(kboot_ddd::is_err(crlf_err) && bad_st == 400);
    let sp_err = kboot_mesh::rpc_call_raw(db, "ledger", "GET", "/ok HTTP/1.1", "", "", "", "", cb, rr, 1000, 1, bad_st, bad_rb);
    assert(kboot_ddd::is_err(sp_err) && bad_st == 400);
    let tab_err = kboot_mesh::rpc_call_raw(db, "ledger", "GET", "/ok\tbad", "", "", "", "", cb, rr, 1000, 1, bad_st, bad_rb);
    assert(kboot_ddd::is_err(tab_err) && bad_st == 400);

    // Pass-4 regressions: CircuitBreaker closed_epoch fences stale pre-outage requests; expired idempotency lease cannot complete;
    // rpc_call_raw requires origin-form '/' path; mesh_relay_outbox_once rejects empty webhook_secret
    var cb3 = kboot_mesh::CircuitBreaker { failure_threshold: 2, reset_timeout_ms: 1000, half_open_max_probes: 1, success_threshold: 1, .. };
    var c_st: i32 = 0; var c_ep_old: i64 = 0;
    assert(kboot_mesh::cb_allow_token(cb3, 100, c_st, c_ep_old) && c_ep_old == 1);
    kboot_mesh::cb_record_failure_token(cb3, 100, kboot_mesh::CB_CLOSED, 1);
    kboot_mesh::cb_record_failure_token(cb3, 100, kboot_mesh::CB_CLOSED, 1);
    assert(cb3.state == kboot_mesh::CB_OPEN);
    var p_st: i32 = 0; var p_ep: i64 = 0;
    assert(kboot_mesh::cb_allow_token(cb3, 1200, p_st, p_ep));
    kboot_mesh::cb_record_success_token(cb3, p_st, p_ep);
    assert(cb3.state == kboot_mesh::CB_CLOSED && cb3.closed_epoch == 2);
    // Fresh failure + stale epoch-1 failure must NOT trip the recovered breaker!
    kboot_mesh::cb_record_failure_token(cb3, 1300, kboot_mesh::CB_CLOSED, 2);
    kboot_mesh::cb_record_failure_token(cb3, 1301, kboot_mesh::CB_CLOSED, c_ep_old);
    assert(cb3.state == kboot_mesh::CB_CLOSED && cb3.failure_count == 1);
    // Expired idempotency lease cannot be completed even with matching epoch
    var exp_ep: i64 = 0;
    let ex1, _ = kboot_mesh::idempotency_begin_fenced(db, "debit:exp_comp", "h1", 5000, 100, exp_ep, st_out, body_out);
    assert(ex1 == kboot_mesh::IDEM_ACQUIRED && exp_ep == 1);
    let exp_comp, _ = kboot_mesh::idempotency_complete_fenced(db, "debit:exp_comp", exp_ep, 200, "{}", 5200);
    assert(!exp_comp);
    let abs_err = kboot_mesh::rpc_call_raw(db, "ledger", "GET", "http://169.254.169.254/latest", "", "", "", "", cb, rr, 1000, 1, bad_st, bad_rb);
    assert(kboot_ddd::is_err(abs_err) && bad_st == 400);
    let _, empty_sec_err = kboot_mesh::mesh_relay_outbox_once(db, "ledger", "/hook", "", cb, rr, 1000, 5000, 3);
    assert(kboot_ddd::is_err(empty_sec_err));

    // 4. Idempotent Webhook Inbox & HMAC signature
    var sig: u8[>..] = [];
    kboot_mesh::webhook_sign("evt_1", "{\"amt\":100}", "wh-sec", sig);
    assert(kboot_mesh::webhook_verify("evt_1", "{\"amt\":100}", sig[..], "wh-sec"));
    assert(!kboot_mesh::webhook_verify("evt_1", "{\"amt\":100}", sig[..], ""));
    assert(!kboot_mesh::webhook_verify("evt_1", "{\"amt\":999}", sig[..], "wh-sec"));
    let first, _ = kboot_mesh::mesh_inbox_accept(db, "evt_1", "order.paid", "billing", "{\"amt\":100}", 2000);
    let dup, _ = kboot_mesh::mesh_inbox_accept(db, "evt_1", "order.paid", "billing", "{\"amt\":100}", 2001);
    assert(first && !dup);

    // 5. CircuitBreaker legacy & half-open failure helpers + idempotency_abort + negative now_ms
    var cb_ho = kboot_mesh::CircuitBreaker { failure_threshold: 1, reset_timeout_ms: 100, half_open_max_probes: 1, success_threshold: 1, .. };
    var hs: i32 = 0; var he: i64 = 0;
    assert(kboot_mesh::cb_allow_token(cb_ho, 100, hs, he));
    kboot_mesh::cb_record_failure_token(cb_ho, 100, hs, he);
    assert(cb_ho.state == kboot_mesh::CB_OPEN);
    assert(kboot_mesh::cb_allow_token(cb_ho, 300, hs, he) && hs == kboot_mesh::CB_HALF_OPEN);
    kboot_mesh::cb_record_failure_epoch(cb_ho, 310, he);
    assert(cb_ho.state == kboot_mesh::CB_OPEN);
    assert(kboot_mesh::cb_allow_token(cb_ho, 500, hs, he));
    kboot_mesh::cb_record_success_epoch(cb_ho, he);
    assert(cb_ho.state == kboot_mesh::CB_CLOSED);

    var ab_ep: i64 = 0;
    let ab_st, _ = kboot_mesh::idempotency_begin_fenced(db, "debit:abort1", "h1", 5000, 100, ab_ep, st_out, body_out);
    assert(ab_st == kboot_mesh::IDEM_ACQUIRED);
    assert(kboot_mesh::idempotency_abort(db, "debit:abort1"));
    let _, e_neg = kboot_mesh::idempotency_begin_fenced(db, "debit:neg", "h1", -1, 5000, ab_ep, st_out, body_out);
    assert(kboot_ddd::is_err(e_neg));

    // 6. Readonly DB error paths (PRAGMA query_only=ON)
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "PRAGMA query_only = ON;")));
    assert(kboot_ddd::is_err(kboot_mesh::service_register(db, "ro", "r0", "127.0.0.1", 8080, 5000, 1000)));
    let _, e_ro_id = kboot_mesh::idempotency_begin_fenced(db, "debit:ro", "h1", 5000, 1000, ab_ep, st_out, body_out);
    assert(kboot_ddd::is_err(e_ro_id));
    let _, e_ro_cmp = kboot_mesh::idempotency_complete_fenced(db, "debit:exp_comp", 1, 200, "{}", 200);
    assert(kboot_ddd::is_err(e_ro_cmp));
    let _, e_ro_inb = kboot_mesh::mesh_inbox_accept(db, "ev_ro", "t", "s", "{}", 100);
    assert(kboot_ddd::is_err(e_ro_inb));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "PRAGMA query_only = OFF;")));

    // Pass-5 regressions: legacy idempotency_begin rejects reclaiming aborted/expired rows (forces fenced API),
    // and mesh_relay_outbox_once returns -1 on claim error & immediately dead-letters invalid JSON payloads
    let _, e_leg_ab = kboot_mesh::idempotency_begin(db, "debit:abort1", "h1", 5010, st_out, body_out);
    assert(kboot_ddd::is_err(e_leg_ab) && kboot_ddd::error_http_status(e_leg_ab) == 409);
    let r_exp_init, e_exp_init = kboot_mesh::idempotency_begin_with_ttl(db, "debit:leg_exp", "h1", 6000, 100, st_out, body_out);
    assert(r_exp_init == kboot_mesh::IDEM_ACQUIRED && !kboot_ddd::is_err(e_exp_init));
    let _, e_leg_exp = kboot_mesh::idempotency_begin_with_ttl(db, "debit:leg_exp", "h1", 6200, 100, st_out, body_out);
    assert(kboot_ddd::is_err(e_leg_exp) && kboot_ddd::error_http_status(e_leg_exp) == 409);

    var cb_ro = kboot_mesh::CircuitBreaker { .. };
    var rr_ro: i64 = 0;
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "PRAGMA query_only = ON;")));
    let r_ro, e_ro_ob = kboot_mesh::mesh_relay_outbox_once(db, "svc", "/h", "sec", cb_ro, rr_ro, 1000, 5000, 3);
    assert(r_ro == -1 && kboot_ddd::is_err(e_ro_ob));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "PRAGMA query_only = OFF;")));

    // Fluent UFCS & functional scoped cb.call()
    var fcb = kboot_mesh::CircuitBreaker { failure_threshold: 2, reset_timeout_ms: 1000, success_threshold: 1, .. };
    assert(fcb.allow(100));
    assert(fcb.call(100) { kboot_ddd::ok_err() }.is_ok());
    assert(fcb.call(100) { kboot_ddd::err_infra("up", "down1") }.is_err());
    assert(fcb.call(100) { kboot_ddd::err_infra("up", "down2") }.is_err());
    assert(fcb.state == kboot_mesh::CB_OPEN);
    // Open breaker fails fast without invoking Body!
    var body_ran = false;
    let fast_fail = fcb.call(200) { body_ran = true; kboot_ddd::ok_err() };
    assert(fast_fail.is_err() && !body_ran);
    // After reset_timeout_ms, half-open probe succeeds and closes breaker
    assert(fcb.call(1200) { kboot_ddd::ok_err() }.is_ok() && fcb.state == kboot_mesh::CB_CLOSED);
    let _ = fcb.record_failure(1300).record_success();

    // Kense OS Stream Consumer Atomic Offset Ledger (MTR-02: idempotent dup, rollback, payload conflict halt)
    assert(kboot_mesh::init_stream_offset_tables(db).is_ok());
    var effect_count: i64 = 0;
    let st1, se1 = kboot_mesh::stream_consume_atomic(db, "kmeter-g1", "khub.events", 0, 10, "ev_10", "{\"repo\":\"r1\"}") { txdb =>
        let _ = txdb;
        effect_count += 1;
        kboot_ddd::ok_err()
    };
    assert(se1.is_ok() && st1 == kboot_mesh::STREAM_APPLIED && effect_count == 1);
    // Exact redelivery -> STREAM_DUP_OK without running handler again
    let st2, se2 = kboot_mesh::stream_consume_atomic(db, "kmeter-g1", "khub.events", 0, 10, "ev_10", "{\"repo\":\"r1\"}") { txdb =>
        let _ = txdb;
        effect_count += 1;
        kboot_ddd::ok_err()
    };
    assert(se2.is_ok() && st2 == kboot_mesh::STREAM_DUP_OK && effect_count == 1);
    // Handler error rolls back -> offset stays at 10, event not marked seen
    let st_err, se_err = kboot_mesh::stream_consume_atomic(db, "kmeter-g1", "khub.events", 0, 11, "ev_11", "{\"repo\":\"r2\"}") { txdb =>
        let _ = txdb;
        kboot_ddd::err_infra("db_down", "simulated failure")
    };
    assert(se_err.is_err() && st_err == 0);
    var coff: i64 = -1; var chalted = false;
    assert(kboot_mesh::stream_committed_offset(db, "kmeter-g1", "khub.events", 0, coff, chalted));
    assert(coff == 10 && !chalted);
    // Same event_id with DIFFERENT payload -> STREAM_CONFLICT and group halted!
    let st_c, se_c = kboot_mesh::stream_consume_atomic(db, "kmeter-g1", "khub.events", 0, 10, "ev_10", "{\"repo\":\"TAMPERED\"}") { txdb =>
        let _ = txdb;
        effect_count += 1;
        kboot_ddd::ok_err()
    };
    assert(se_c.is_err() && st_c == kboot_mesh::STREAM_CONFLICT && effect_count == 1);
    assert(kboot_mesh::stream_committed_offset(db, "kmeter-g1", "khub.events", 0, coff, chalted));
    assert(coff == 10 && chalted);
    // Subsequent fresh messages are rejected while halted!
    let st_h, se_h = kboot_mesh::stream_consume_atomic(db, "kmeter-g1", "khub.events", 0, 11, "ev_11", "{\"repo\":\"r2\"}") { txdb =>
        let _ = txdb;
        effect_count += 1;
        kboot_ddd::ok_err()
    };
    assert(se_h.is_err() && st_h == kboot_mesh::STREAM_HALTED && effect_count == 1);

    // KFS artifact SHA-256 verification
    var dig: u8[>..] = [];
    kboot_auth::sha256_hex("artifact-bytes-v1", dig);
    assert(kboot_mesh::artifact_verify_sha256("artifact-bytes-v1", dig[..]));
    assert(!kboot_mesh::artifact_verify_sha256("artifact-bytes-v2", dig[..]));

    // RFC 4648 Base64 helper & JwksRemoteCache / Traced Mesh fail-closed unit checks
    var b64: u8[>..] = [];
    kboot_mesh::mesh_base64_encode(b64, "foobar");
    assert(b64[..] == "Zm9vYmFy");
    b64.clear(); kboot_mesh::mesh_base64_encode(b64, "foob");
    assert(b64[..] == "Zm9vYg==");
    var jrc = kboot_mesh::JwksRemoteCache { port: 1, .. };
    var jp: u8[>..] = [];
    assert(!kboot_mesh::jwks_remote_verify_es256(jrc, "a.b.c", 100, 1000, "iss", "aud", 0, jp));

    // RAG sliding-window chunker + cosine similarity
    var chunks: u8[..511][>..<] = [];
    assert(kboot_mesh::rag_chunk_text("0123456789abcdef", 6, 2, chunks) == 4);
    assert(chunks[0][..] == "012345" && chunks[1][..] == "456789" && chunks[3][..] == "cdef");
    let va: f64[2] = [1.0, 0.0];
    let vb: f64[2] = [0.0, 1.0];
    let vc: f64[2] = [2.0, 0.0];
    assert(kboot_mesh::vec_cosine_similarity(va[..], vc[..]) > 0.999);
    assert(kboot_mesh::vec_cosine_similarity(va[..], vb[..]) < 0.001);

    assert(run_async_mesh_resilience_tests().join());

    // Atomic TokenBucket rate limiter (burst cap, monotonic refill, conservation) + Full-Jitter RetryPolicy
    {
        using var tb = kboot_mesh::token_bucket_open(3, 10, 1000);
        // Burst up to capacity 3 succeeds; 4th rejected without underflow
        assert(kboot_mesh::token_bucket_try_take(tb, 1, 1000));
        assert(kboot_mesh::token_bucket_try_take(tb, 2, 1000));
        assert(!kboot_mesh::token_bucket_try_take(tb, 1, 1000));
        // Backward clock tick MUST NOT mint tokens
        assert(!kboot_mesh::token_bucket_try_take(tb, 1, 500));
        // +200ms at 10 tok/s refills exactly 2 tokens
        assert(kboot_mesh::token_bucket_try_take(tb, 2, 1200));
        assert(!kboot_mesh::token_bucket_try_take(tb, 1, 1200));
        // Long idle (+10s) caps strictly at capacity=3 (no overflow)
        var avail: i64 = 0; var cons: i64 = 0; var rej: i64 = 0;
        kboot_mesh::token_bucket_stats(tb, 11200, avail, cons, rej);
        assert(avail == 3 && cons == 5 && rej == 3);
        // Async acquire succeeds cleanly on live clock
        using var tb_live = kboot_mesh::token_bucket_open(2, 200, 0);
        assert(kboot_mesh::token_bucket_acquire_async(tb_live, 2, 50).join());
        assert(kboot_mesh::token_bucket_acquire_async(tb_live, 1, 50).join());

        let rp = kboot_mesh::RetryPolicy { max_attempts: 4, base_delay_ms: 20, max_delay_ms: 100 };
        let d0 = kboot_mesh::retry_delay_jitter_ms(rp, 0, 12345);
        let d2 = kboot_mesh::retry_delay_jitter_ms(rp, 2, 67890);
        let d5 = kboot_mesh::retry_delay_jitter_ms(rp, 5, 99999);
        assert(d0 >= 0 && d0 < 20 && d2 >= 0 && d2 < 80 && d5 >= 0 && d5 < 100);
    }

    print("kboot_mesh tests passed");
}
