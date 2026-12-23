import shim.linux_stat;

namespace knix_statfs;

let BYTES: i64 = 120;
let READ_ONLY: u64 = 1;
let NO_SUID: u64 = 2;
let NO_DEV: u64 = 4;
let NO_EXEC: u64 = 8;
let VALID: u64 = 0x20;

let RAMFS: u64 = 0x858458f6;
let TMPFS: u64 = 0x01021994;
let DEVPTS: u64 = 0x1cd1;
let PROC: u64 = 0x9fa0;
let PIPEFS: u64 = 0x50495045;
let SOCKFS: u64 = 0x534f434b;
let ANON_INODE_FS: u64 = 0x09041934;
let PIDFS: u64 = 0x50494446;
let NTFS: u64 = 0x5346544e;
let MSDOS: u64 = 0x4d44;
let EXFAT: u64 = 0x2011bab0;

struct Statistics {
    magic: u64 = RAMFS,
    block_size: u64 = 4096,
    blocks: u64 = 0,
    free: u64 = 0,
    available: u64 = 0,
    identity: u64 = 0,
    name_limit: u64 = 255,
    flags: u64 = VALID,
}

fn encode(out: u8[:], stats: Statistics) {
    // Both 64-bit inode counts and the trailing spare fields are zero.
    for i in BYTES { out[i] = 0; }
    knix_stat::put_field(out, 0, stats.magic, 8);
    knix_stat::put_field(out, 8, stats.block_size, 8);
    knix_stat::put_field(out, 16, stats.blocks, 8);
    knix_stat::put_field(out, 24, stats.free, 8);
    knix_stat::put_field(out, 32, stats.available, 8);
    knix_stat::put_field(out, 56, stats.identity, 8);
    knix_stat::put_field(out, 64, stats.name_limit, 8);
    knix_stat::put_field(out, 72, stats.block_size, 8);
    knix_stat::put_field(out, 80, stats.flags, 8);
}
