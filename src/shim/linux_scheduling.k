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
let ATTR_RECLAIM: u64 = 2;
let ATTR_DL_OVERRUN: u64 = 4;
let ATTR_KEEP_POLICY: u64 = 8;
let ATTR_KEEP_PARAMS: u64 = 16;
let ATTR_UTIL_CLAMP_MIN: u64 = 32;
let ATTR_UTIL_CLAMP_MAX: u64 = 64;
let ATTR_UTIL_CLAMP: u64 = ATTR_UTIL_CLAMP_MIN | ATTR_UTIL_CLAMP_MAX;
let ATTR_KNOWN_FLAGS: u64 = 127;
let ATTR_IMPLEMENTED_FLAGS: u64 = ATTR_RESET_ON_FORK | ATTR_KEEP_POLICY | ATTR_KEEP_PARAMS | ATTR_UTIL_CLAMP;
let GETATTR_DL_DYNAMIC: u64 = 1;

struct Attributes {
    policy: u64 = 0,
    flags: u64 = 0,
    nice: i32 = 0,
    priority: u32 = 0,
    runtime: u64 = 0,
    utilization_minimum: i32 = 0,
    utilization_maximum: i32 = 0,
    deadline: u64 = 0,
    period: u64 = 0,
}

fn decode_attributes(bytes: const u8[:]) -> Attributes {
    return Attributes { knix_elf::le32(bytes, 4), knix_elf::le64(bytes, 8), knix_elf::le32(bytes, 16) as! i32,
                        knix_elf::le32(bytes, 20), knix_elf::le64(bytes, 24), knix_elf::le32(bytes, 48) as! i32,
                        knix_elf::le32(bytes, 52) as! i32, knix_elf::le64(bytes, 32), knix_elf::le64(bytes, 40) };
}

fn encode_attributes(bytes: u8[:], size: i64, attr: Attributes) {
    knix_stat::put_field(bytes, 0, size as u64, 4);
    knix_stat::put_field(bytes, 4, attr.policy, 4);
    knix_stat::put_field(bytes, 8, attr.flags, 8);
    knix_stat::put_field(bytes, 16, attr.nice as! u32, 4);
    knix_stat::put_field(bytes, 20, attr.priority, 4);
    knix_stat::put_field(bytes, 24, attr.runtime, 8);
    knix_stat::put_field(bytes, 32, attr.deadline, 8);
    knix_stat::put_field(bytes, 40, attr.period, 8);
    knix_stat::put_field(bytes, 48, attr.utilization_minimum as! u32, 4);
    knix_stat::put_field(bytes, 52, attr.utilization_maximum as! u32, 4);
}
