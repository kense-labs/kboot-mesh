import std;
import net;
import kboot_ddd;
import kboot_http;
import kboot_orm;
import kboot_mesh from "..";

struct PingReq { msg: u8[..63] = "" }
struct PingResp { reply: u8[..63] = "", trace: u8[..63] = "" }

fn main() {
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

    print("kboot_mesh tests passed");
}
