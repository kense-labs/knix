import shim.elf64;
import shim.linux_stat;

namespace knix_sched_abi;

let OTHER: u64 = 0;
let FIFO: u64 = 1;
let ROUND_ROBIN: u64 = 2;
let BATCH: u64 = 3;
let IDLE: u64 = 5;
let DEADLINE: u64 = 6;
let RESET_ON_FORK: u64 = 0x40000000;

let ATTR_ORIGINAL_BYTES: i64 = 48;
let ATTR_BYTES: i64 = 56;
let ATTR_RESET_ON_FORK: u64 = 1;
let ATTR_KEEP_POLICY: u64 = 8;
let ATTR_KEEP_PARAMS: u64 = 16;
let ATTR_UTIL_CLAMP: u64 = 96;
let ATTR_KNOWN_FLAGS: u64 = 127;
let ATTR_IMPLEMENTED_FLAGS: u64 = ATTR_RESET_ON_FORK | ATTR_KEEP_POLICY | ATTR_KEEP_PARAMS;
let UTILIZATION_SCALE: u64 = 1024;

struct Attributes {
    policy: u64 = 0,
    flags: u64 = 0,
    nice: i32 = 0,
    priority: u32 = 0,
    runtime: u64 = 0,
}

fn decode_attributes(bytes: const u8[:]) -> Attributes {
    return Attributes { knix_elf::le32(bytes, 4), knix_elf::le64(bytes, 8), knix_elf::le32(bytes, 16) as! i32,
                        knix_elf::le32(bytes, 20), knix_elf::le64(bytes, 24) };
}

fn encode_attributes(bytes: u8[:], size: i64, attr: Attributes) {
    knix_stat::put_field(bytes, 0, size as u64, 4);
    knix_stat::put_field(bytes, 4, attr.policy, 4);
    knix_stat::put_field(bytes, 8, attr.flags, 8);
    knix_stat::put_field(bytes, 16, attr.nice as! u32, 4);
    knix_stat::put_field(bytes, 20, attr.priority, 4);
    knix_stat::put_field(bytes, 24, attr.runtime, 8);
    let realtime = attr.policy == FIFO || attr.policy == ROUND_ROBIN;
    if realtime { knix_stat::put_field(bytes, 48, UTILIZATION_SCALE, 4); }
    knix_stat::put_field(bytes, 52, UTILIZATION_SCALE, 4);
}
