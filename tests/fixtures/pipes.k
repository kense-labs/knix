import knix_core;
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;

let NONBLOCK: u64 = 0x800;
let CLOEXEC: u64 = 0x80000;
let PAGE_SIZE: u64 = 4096;

fn call(number: u64, first: u64, second: u64 = 0, third: u64 = 0, fourth: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, first, second, third, fourth, 0, 0);
}

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn check_vector_fault(reader: u64, writer: u64, byte_address: u64) -> bool {
    let vectors: u64[4] = [address("ab"), 2, 0, 1];
    return call(knix_abi::SYS_WRITEV, writer, address(bytes_of(vectors)), 2) == knix_abi::ERR_FAULT &&
           call(knix_abi::SYS_READ, reader, byte_address, 1) == knix_abi::ERR_AGAIN;
}

fn check_wrap(reader: u64, writer: u64) -> bool {
    let capacity = call(knix_abi::SYS_FCNTL, writer, 1032);
    if capacity < (PAGE_SIZE as i64) || capacity > 1024 * 1024 { return false; }
    let size = capacity as u64;
    let mapped = knix_linux_kernel::invoke(knix_abi::SYS_MMAP as u32, 0, size, 3, 0x22, 0xffffffffffffffff);
    if mapped < 0 { return false; }
    let memory = mapped as u64;
    if call(knix_abi::SYS_WRITE, writer, memory, size) != capacity ||
       call(knix_abi::SYS_READ, reader, memory, PAGE_SIZE) != (PAGE_SIZE as i64) ||
       call(knix_abi::SYS_WRITE, writer, memory, PAGE_SIZE - 2) != ((PAGE_SIZE - 2) as i64) { return false; }

    let large: u64[4] = [address("ab"), 2, address("c"), 1];
    let tail: u64[4] = [address("x"), 1, address("y"), 1];
    if call(knix_abi::SYS_WRITEV, writer, address(bytes_of(large)), 2) != knix_abi::ERR_AGAIN ||
       call(knix_abi::SYS_WRITEV, writer, address(bytes_of(tail)), 2) != 2 ||
       call(knix_abi::SYS_READ, reader, memory, size - 2) != capacity - 2 { return false; }

    var bytes: u8[2] = [0; 2];
    return call(knix_abi::SYS_READ, reader, address(bytes[..]), 2) == 2 && bytes[..] == "xy" &&
           call(knix_abi::SYS_MUNMAP, memory, size) == 0;
}

fn check_slot_rollback() -> bool {
    for fd in 63 {
        if fd != 1 && fd != 2 && call(knix_abi::SYS_DUP2, 1, fd as u64) != fd { return false; }
    }
    var pair: u32[2] = [55, 56];
    return call(knix_abi::SYS_PIPE, address(bytes_of(pair))) == knix_abi::ERR_MFILE && pair[0] == 55 && pair[1] == 56 &&
           call(knix_abi::SYS_FCNTL, 1, 0) == 63;
}

fn fill_and_block(writer: u64) -> i32 {
    let capacity = call(knix_abi::SYS_FCNTL, writer, 1032);
    if capacity <= 0 { return 61; }
    let size = capacity as u64;
    let mapped = knix_linux_kernel::invoke(knix_abi::SYS_MMAP as u32, 0, size, 3, 0x22, 0xffffffffffffffff);
    if mapped < 0 || call(knix_abi::SYS_WRITE, writer, mapped as u64, size) != capacity { return 61; }
    call(knix_abi::SYS_WRITE, writer, address("x"), 1);
    return 62;
}

extern fn knix_fixture_compare(argument: u64, expected: const u8&) -> i32;

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    var endpoints: u32[2] = [55, 56];
    let pair = address(bytes_of(endpoints));
    var scratch: u8[2] = [0; 2];
    let buffer = address(scratch[..]);
    // Linux reserves fd 0 for an EOF stream. Windows leaves it available.
    let reserved = "reserved-stdin\0";
    let has_stdin = argc == 2 && knix_fixture_compare(argv[1], reserved[0]) == 0;
    if argc > 1 && !has_stdin {
        if call(knix_abi::SYS_PIPE, pair) != 0 { return 61; }
        if argc == 2 { call(knix_abi::SYS_READ, endpoints[0], buffer, 1); }
        else if argc == 3 {
            call(knix_abi::SYS_CLOSE, endpoints[0]);
            call(knix_abi::SYS_WRITE, endpoints[1], address("x"), 1);
        } else { return fill_and_block(endpoints[1]); }
        return 62;
    }

    if call(knix_abi::SYS_PIPE2, pair, 1) != knix_abi::ERR_INVAL || endpoints[0] != 55 || endpoints[1] != 56 ||
       call(knix_abi::SYS_PIPE2, 0, 0) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_PIPE2, pair, NONBLOCK | CLOEXEC) != 0 { return 63; }
    let reader = endpoints[0] as u64;
    let writer = endpoints[1] as u64;
    let first: u64 = if has_stdin { 3 } else { 0 };
    let second: u64 = if has_stdin { 4 } else { 3 };
    if reader != first || writer != second || call(knix_abi::SYS_FCNTL, reader, 1) != 1 ||
       call(knix_abi::SYS_FCNTL, writer, 3) != (NONBLOCK | 1) as i64 { return 64; }
    let copy = call(knix_abi::SYS_DUP, writer);
    if copy < 0 { return 65; }
    let alias = copy as u64;
    if call(knix_abi::SYS_FCNTL, alias, 1) != 0 || call(knix_abi::SYS_FCNTL, alias, 4, 0) != 0 ||
       call(knix_abi::SYS_FCNTL, writer, 3) != 1 || call(knix_abi::SYS_FCNTL, writer, 4, NONBLOCK) != 0 ||
       call(knix_abi::SYS_FCNTL, alias, 3) != (NONBLOCK | 1) as i64 { return 66; }
    if call(knix_abi::SYS_LSEEK, reader, 0, 0) != knix_abi::ERR_SPIPE ||
       call(knix_abi::SYS_READ, writer, buffer, 1) != knix_abi::ERR_BADF ||
       !check_vector_fault(reader, writer, buffer) || !check_wrap(reader, alias) { return 67; }

    if call(knix_abi::SYS_CLOSE, writer) != 0 || call(knix_abi::SYS_READ, reader, buffer, 1) != knix_abi::ERR_AGAIN ||
       call(knix_abi::SYS_CLOSE, alias) != 0 || call(knix_abi::SYS_READ, reader, buffer, 1) != 0 ||
       call(knix_abi::SYS_CLOSE, reader) != 0 { return 68; }

    let action: u64[4] = [1, 0, 0, 0];
    if call(knix_abi::SYS_RT_SIGACTION, 13, address(bytes_of(action)), 0, 8) != 0 ||
       call(knix_abi::SYS_PIPE, pair) != 0 || endpoints[0] != reader || endpoints[1] != writer ||
       call(knix_abi::SYS_CLOSE, endpoints[0]) != 0 || call(knix_abi::SYS_WRITE, endpoints[1], address("x"), 1) != knix_abi::ERR_PIPE {
        return 69;
    }
    if call(knix_abi::SYS_CLOSE, endpoints[1]) != 0 || !check_slot_rollback() { return 70; }
    return 42;
}
