import os;
import std;
import kboot_mesh from "..";

fn snapshot(expires: i64) -> u8[>..] {
    return str("{\"expiresMs\":", expires, ",\"endpoints\":{\"items\":[",
        "{\"kind\":\"Endpoints\",\"metadata\":{\"namespace\":\"east\",\"name\":\"kmq\"},",
        "\"subsets\":[{\"ports\":[{\"port\":8200,\"protocol\":\"TCP\"}],",
        "\"addresses\":[{\"uid\":\"a\",\"ip\":\"10.0.1.1\"},{\"uid\":\"b\",\"ip\":\"10.0.1.2\"}]}]}]}}");
}

fn main() {
    var dir: u8[>..] = [];
    assert(create_temp_dir("kboot-endpoint-", dir));
    defer { let _ = remove_dir_all(dir[..]); }
    let path = str(dir[..], "/endpoints.json");
    var host: u8[>..] = [];
    host.append("old");
    assert(!kboot_mesh::select_endpoint_file(path, "kmq", 8200, "east", 0, host) && host.len == 0);
    assert(write_file(path, snapshot(time_ns() / 1000000 + 14000)));
    assert(kboot_mesh::select_endpoint_file(path, "kmq", 8200, "east", 0, host) && host[..] == "10.0.1.1");
    assert(kboot_mesh::select_endpoint_file(path, "kmq", 8200, "east", 3, host) && host[..] == "10.0.1.2");
    assert(!kboot_mesh::select_endpoint_file(path, "kmq", 8200, "west", 0, host) && host.len == 0);
    assert(!kboot_mesh::select_endpoint_file(path, "kmq", 8201, "east", 0, host));
    assert(!kboot_mesh::select_endpoint_file(path, "khub", 8200, "east", 0, host));
    assert(!kboot_mesh::select_endpoint_file(path, "kmq", 8200, "east", -1, host));
    assert(write_file(path, snapshot(time_ns() / 1000000)));
    assert(!kboot_mesh::select_endpoint_file(path, "kmq", 8200, "east", 0, host));
    assert(write_file(path, snapshot(time_ns() / 1000000 + 60000)));
    assert(!kboot_mesh::select_endpoint_file(path, "kmq", 8200, "east", 0, host));
    assert(write_file(path, snapshot(time_ns() / 1000000 + 14000)));
    assert(kboot_mesh::select_endpoint_file(path, "kmq", 8200, "east", 0, host));
    assert(delete_file(path));
    assert(!kboot_mesh::select_endpoint_file(path, "kmq", 8200, "east", 0, host) && host.len == 0);
}
