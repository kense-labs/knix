import knix_core from "../../src";
import knix_core.platform.linux_kernel;

let CPU_ITERATIONS: i64 = 4194304;
let BLOCK_SIZE: i64 = 4096;
let INPUT_BLOCKS: i64 = 64;
let INPUT_READS: i64 = 256;
let FNV_PRIME: u64 = 1099511628211;
let AT_FDCWD: i64 = -100;

extern fn knix_fixture_compare(argument: u64, expected: const u8&) -> i32;

fn write_digest(value: u64) -> i32 {
    var bytes: u8[8] = [0; 8];
    for i in bytes.len { bytes[i] = (value >> (8 * i)) as! u8; }
    let write = knix_linux_kernel::number(1, 64);
    let address = knix_linux_kernel::buffer_address(bytes[..]);
    return if knix_linux_kernel::invoke(write, 1, address, 8) == 8 { 0 } else { 1 };
}

fn compute() -> i32 {
    var value: u64 = 0xd37c46951654c3;
    for _ in CPU_ITERATIONS {
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
    }
    return write_digest(value);
}

fn read_blocks(path: u64) -> i32 {
    let openat = knix_linux_kernel::number(257, 56);
    let pread = knix_linux_kernel::number(17, 67);
    let close = knix_linux_kernel::number(3, 57);
    let file = knix_linux_kernel::invoke(openat, AT_FDCWD as! u64, path, 0);
    if file < 0 { return 2; }

    var value: u64 = 14695981039346656037;
    var buffer: u8[BLOCK_SIZE] = [0; BLOCK_SIZE];
    let address = knix_linux_kernel::buffer_address(buffer[..]);
    for i in INPUT_READS {
        let offset = (i * 13 % INPUT_BLOCKS) * BLOCK_SIZE;
        if knix_linux_kernel::invoke(pread, file as u64, address, BLOCK_SIZE as u64, offset as u64) != BLOCK_SIZE {
            knix_linux_kernel::invoke(close, file as u64);
            return 3;
        }
        for byte in buffer { value = (value ^ byte) * FNV_PRIME; }
    }
    return if knix_linux_kernel::invoke(close, file as u64) == 0 { write_digest(value) } else { 4 };
}

export fn knix_fixture_main(argc: i32, argv: const u64[3]&) -> i32 {
    let startup = "startup\0";
    let cpu = "compute\0";
    let io = "read-blocks\0";
    if argc == 2 && knix_fixture_compare(argv[1], startup[0]) == 0 { return 0; }
    if argc == 2 && knix_fixture_compare(argv[1], cpu[0]) == 0 { return compute(); }
    if argc == 3 && knix_fixture_compare(argv[1], io[0]) == 0 { return read_blocks(argv[2]); }
    return 5;
}
