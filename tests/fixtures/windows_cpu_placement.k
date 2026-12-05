import knix_core from "../../src";
import fixtures from ".";
import fixtures.futex_waitv_calls;

namespace raw = knix_fixture_waitv;

let ATTR_BYTES: u64 = 56;
let LEGACY_ATTR_BYTES: u64 = 48;
let RESET_ON_FORK: u64 = 1;
let KEEP_POLICY: u64 = 8;
let KEEP_PARAMS: u64 = 16;
let UTIL_CLAMP_MIN: u64 = 32;
let UTIL_CLAMP_MAX: u64 = 64;
let LARGE_TID: u64 = 0x7fffffff;

extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);
extern fn sched_getcpu() -> i32;
extern fn sched_getaffinity(tid: i32, length: u64, mask: u64) -> i32;

fn get_affinity(tid: u64, length: u64, mask: u64) -> i64 { return raw::call(204, 123, tid, length, mask); }
fn set_affinity(tid: u64, length: u64, mask: u64) -> i64 { return raw::call(203, 122, tid, length, mask); }
fn get_attributes(tid: u64, address: u64, size: u64, flags: u64 = 0) -> i64 {
    return raw::call(315, 275, tid, address, size, flags);
}
fn set_attributes(tid: u64, address: u64, flags: u64 = 0) -> i64 { return raw::call(314, 274, tid, address, flags); }

fn cpu_calls(virtual_cpu: bool) -> i32 {
    var mask: u8[1024] = [0xa5; 1024];
    let pointer = raw::address(mask[..]);
    let tid = raw::call(186, 178) as u64;
    let copied = get_affinity(tid, mask.len as u64, pointer);
    if copied <= 0 || copied > mask.len || copied % 8 != 0 { return 71; }
    for byte in mask[copied..] { if byte != 0xa5 { return 72; } }
    if set_affinity(tid, copied as u64, pointer) != 0 ||
       get_affinity(0, 7, pointer) != -22 || get_affinity(0, copied as u64, 1) != -14 ||
       get_affinity(LARGE_TID, copied as u64, pointer) != -3 ||
       set_affinity(LARGE_TID, copied as u64, pointer) != -3 || set_affinity(0, copied as u64, 1) != -14 { return 73; }

    var cpu: u32[1] = [0xffffffff];
    var node: u32[1] = [0xffffffff];
    let cpu_ptr = raw::address(bytes_of(cpu));
    let node_ptr = raw::address(bytes_of(node));
    if raw::call(309, 168, cpu_ptr, node_ptr, 1) != 0 || cpu[0] >= ((copied * 8) as u32) || node[0] == 0xffffffff ||
       (mask[cpu[0] / 8] & ((1 as u8) << (cpu[0] % 8))) == 0 || raw::call(309, 168, 0, 0, 1) != 0 { return 74; }
    node[0] = 0xffffffff;
    if raw::call(309, 168, 1, node_ptr) != -14 || node[0] == 0xffffffff { return 75; }
    cpu[0] = 0xffffffff;
    if raw::call(309, 168, cpu_ptr, 1) != -14 || cpu[0] == 0xffffffff { return 76; }
    let libc_cpu = sched_getcpu();
    if sched_getaffinity(0, mask.len as u64, pointer) != 0 || libc_cpu < 0 || libc_cpu >= copied * 8 ||
       (mask[libc_cpu / 8] & ((1 as u8) << (libc_cpu % 8))) == 0 { return 69; }
    for byte in mask[copied..] { if byte != 0 { return 70; } }

    if !virtual_cpu { return 0; }
    if copied != 8 || mask[0] != 1 || cpu[0] != 0 || node[0] != 0 { return 77; }
    for byte in mask[1..8] { if byte != 0 { return 78; } }
    mask[0] = 2;
    if set_affinity(0, 1, pointer) != -22 || set_affinity(0, 0, pointer) != -22 ||
       get_affinity(0xffffffff, 8, pointer) != -3 { return 79; }
    mask[0] = 3;
    if set_affinity(0, 1, pointer) != 0 || get_affinity(0, 8, pointer) != 8 || mask[0] != 1 { return 80; }
    return 0;
}

fn attributes(native_kernel: bool = false) -> i32 {
    var attr: u64[9] = [0xaaaaaaaaaaaaaaaa; 9];
    let pointer = raw::address(bytes_of(attr));
    if get_attributes(0, pointer, LEGACY_ATTR_BYTES) != 0 || (attr[0] & 0xffffffff) != LEGACY_ATTR_BYTES ||
       (attr[0] >> 32) != 0 || attr[2] != 0 || attr[6] != 0xaaaaaaaaaaaaaaaa { return 81; }
    if get_attributes(0, pointer, ATTR_BYTES) != 0 || attr[0] != ATTR_BYTES || attr[7] != 0xaaaaaaaaaaaaaaaa { return 82; }
    if get_attributes(0, pointer, 64) != 0 || attr[0] != ATTR_BYTES ||
       (attr[7] != 0 && (!native_kernel || attr[7] != 0xaaaaaaaaaaaaaaaa)) ||
       attr[8] != 0xaaaaaaaaaaaaaaaa { return 83; }
    if get_attributes(0, pointer, 47) != -22 || get_attributes(0, pointer, 4097) != -22 ||
       get_attributes(0, pointer, ATTR_BYTES, 1) != -22 || get_attributes(0, 0, ATTR_BYTES) != -22 ||
       get_attributes(0xffffffff, pointer, ATTR_BYTES) != -22 || get_attributes(LARGE_TID, pointer, ATTR_BYTES) != -3 ||
       get_attributes(0, 1, ATTR_BYTES) != -14 { return 84; }

    attr = [0; 9];
    if set_attributes(0, 0) != -22 || set_attributes(0, 1) != -14 ||
       set_attributes(0, pointer, 1) != -22 || set_attributes(LARGE_TID, pointer) != -3 ||
       set_attributes(0, pointer) != 0 { return 85; }
    attr[0] = 47;
    if set_attributes(0, pointer) != -7 || attr[0] != ATTR_BYTES { return 86; }
    attr[0] = 4097;
    if set_attributes(0, pointer) != -7 || attr[0] != ATTR_BYTES { return 87; }
    attr[0] = 64;
    attr[7] = 1;
    if set_attributes(0, pointer) != -7 || attr[0] != ATTR_BYTES { return 88; }
    attr[0] = 64;
    attr[7] = 0;
    if set_attributes(0, pointer) != 0 { return 89; }
    attr[0] = LEGACY_ATTR_BYTES;
    attr[1] = UTIL_CLAMP_MIN;
    if set_attributes(0, pointer) != -22 { return 90; }
    attr[1] = (1 as u64) << 31;
    if set_attributes(0, pointer) != -22 { return 91; }
    attr[1] = RESET_ON_FORK;
    if set_attributes(0, pointer) != 0 || raw::call(145, 120) != 0x40000000 { return 92; }
    attr[0] = LEGACY_ATTR_BYTES | ((2 as u64) << 32);
    attr[1] = KEEP_POLICY | KEEP_PARAMS;
    attr[2] = (17 as u64) << 32;
    if set_attributes(0, pointer) != -22 { return 102; }
    attr[2] = 5;
    if set_attributes(0, pointer) != 0 || get_attributes(0, pointer, ATTR_BYTES) != 0 ||
       attr[0] != ATTR_BYTES || attr[1] != RESET_ON_FORK || attr[2] != 0 { return 93; }
    return if set_attributes(0, pointer) == 0 { 0 } else { 94 };
}

fn utilization_hints(native_kernel: bool = false) -> i32 {
    let minimum: u64 = 128;
    let maximum: u64 = 768;
    let bounds = minimum | (maximum << 32);
    var attr: u64[9] = [0; 9];
    let pointer = raw::address(bytes_of(attr));
    attr[0] = ATTR_BYTES;
    attr[1] = UTIL_CLAMP_MIN | UTIL_CLAMP_MAX;
    attr[6] = bounds;
    let status = set_attributes(0, pointer);
    if native_kernel && status == -95 { return 0; }
    if status != 0 || get_attributes(0, pointer, ATTR_BYTES) != 0 || attr[6] != bounds { return 103; }
    let priority: u32[1] = [0];
    if raw::call(142, 118, 0, raw::address(bytes_of(priority))) != 0 ||
       get_attributes(0, pointer, ATTR_BYTES) != 0 || attr[6] != bounds { return 104; }

    attr[1] = UTIL_CLAMP_MIN;
    attr[6] = maximum + 1;
    if set_attributes(0, pointer) != -22 || get_attributes(0, pointer, ATTR_BYTES) != 0 || attr[6] != bounds { return 105; }
    attr[1] = UTIL_CLAMP_MAX;
    attr[6] = (1025 as u64) << 32;
    if set_attributes(0, pointer) != -22 || get_attributes(0, pointer, ATTR_BYTES) != 0 || attr[6] != bounds { return 106; }
    attr[1] = UTIL_CLAMP_MIN;
    attr[6] = 0xffffffff;
    if set_attributes(0, pointer) != 0 || get_attributes(0, pointer, ATTR_BYTES) != 0 || attr[6] != (maximum << 32) { return 107; }
    attr[1] = UTIL_CLAMP_MAX;
    attr[6] = 0xffffffff00000000;
    return if set_attributes(0, pointer) == 0 && get_attributes(0, pointer, ATTR_BYTES) == 0 &&
              attr[6] == ((1024 as u64) << 32) { 0 } else { 108 };
}

fn realtime_attributes() -> i32 {
    var attr: u64[9] = [0; 9];
    let pointer = raw::address(bytes_of(attr));
    attr[0] = ATTR_BYTES | ((1 as u64) << 32);
    let bounds = ((768 as u64) << 32) | 256;
    attr[1] = RESET_ON_FORK | UTIL_CLAMP_MIN | UTIL_CLAMP_MAX;
    attr[2] = (28 as u64) << 32;
    attr[6] = bounds;
    if set_attributes(0, pointer) != 0 || raw::call(145, 120) != 0x40000001 ||
       get_attributes(0, pointer, ATTR_BYTES) != 0 || attr[0] != (ATTR_BYTES | ((1 as u64) << 32)) ||
       attr[1] != RESET_ON_FORK || attr[2] != ((28 as u64) << 32) || attr[3] != 0 || attr[6] != bounds { return 95; }
    let child = raw::call(56, 220, 17);
    if child == 0 { return if raw::call(145, 120) == 0 { cpu_calls(true) } else { 96 }; }
    if child < 0 { return 97; }
    let tid = child as u64;
    var mask: u64[1] = [0];
    let mask_ptr = raw::address(bytes_of(mask));
    if get_attributes(tid, pointer, ATTR_BYTES) != 0 || attr[0] != ATTR_BYTES || attr[1] != 0 || attr[6] != ((1024 as u64) << 32) ||
       get_affinity(tid, 8, mask_ptr) != 8 || mask[0] != 1 || set_affinity(tid, 8, mask_ptr) != 0 { return 98; }
    var child_status: u32[1] = [0xffffffff];
    if raw::call(61, 260, tid, raw::address(bytes_of(child_status))) != child || child_status[0] != 0 { return 99; }

    // Use the old setter between two extended operations to check that they see the same policy state.
    let priority: u32[1] = [29];
    if raw::call(142, 118, 0, raw::address(bytes_of(priority))) != 0 ||
       get_attributes(0, pointer, ATTR_BYTES) != 0 || attr[2] != ((29 as u64) << 32) || attr[6] != bounds { return 100; }
    attr[0] = ATTR_BYTES | ((2 as u64) << 32);
    attr[1] = 0;
    attr[2] = (35 as u64) << 32;
    if set_attributes(0, pointer) != 0 || raw::call(145, 120) != 2 || get_attributes(0, pointer, ATTR_BYTES) != 0 ||
       attr[1] != 0 || attr[2] != ((35 as u64) << 32) || attr[6] != bounds { return 101; }
    return 0;
}

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    if argc == 1 { return attributes(); }
    var mode: u8[1] = [0];
    knix_fixture_copy_memory(raw::address(mode[..]), argv[1], 1);
    if mode[0] == 'k' { return attributes(true); }
    if mode[0] == 'n' || mode[0] == 'u' { return utilization_hints(mode[0] == 'n'); }
    if mode[0] == 'r' { return realtime_attributes(); }
    return cpu_calls(mode[0] == 'g');
}
