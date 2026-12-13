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

    // 4. Idempotent Webhook Inbox & HMAC signature
    var sig: u8[>..] = [];
    kboot_mesh::webhook_sign("evt_1", "{\"amt\":100}", "wh-sec", sig);
    assert(kboot_mesh::webhook_verify("evt_1", "{\"amt\":100}", sig[..], "wh-sec"));
    assert(!kboot_mesh::webhook_verify("evt_1", "{\"amt\":999}", sig[..], "wh-sec"));
    let first, _ = kboot_mesh::mesh_inbox_accept(db, "evt_1", "order.paid", "billing", "{\"amt\":100}", 2000);
    let dup, _ = kboot_mesh::mesh_inbox_accept(db, "evt_1", "order.paid", "billing", "{\"amt\":100}", 2001);
    assert(first && !dup);

    print("kboot_mesh tests passed");
}
