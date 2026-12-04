import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;

let AT_FDCWD: u64 = 0xffffff9c;
let PAGE: u64 = 4096;
let SOURCE = "/work/shared-start.bin\0";
let TARGET = "/work/shared-end.bin\0";

extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);

fn address(data: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(data); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0, f: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, f);
}

fn open(path: const u8[:], flags: u64) -> i64 {
    return call(knix_abi::SYS_OPENAT, AT_FDCWD, address(path), flags, 0x1a4);
}

fn read_word(source: u64) -> u64 {
    var word: u64[1] = [0];
    knix_fixture_copy_memory(address(bytes_of(word)), source, 8);
    return word[0];
}

fn write_word(target: u64, value: u64) {
    let word: u64[1] = [value];
    knix_fixture_copy_memory(target, address(bytes_of(word)), 8);
}

fn bus_fault(source: u64) -> bool {
    let child = call(knix_abi::SYS_FORK);
    if child == 0 { call(knix_abi::SYS_EXIT_GROUP, read_word(source) & 255); }
    var status: u32[1] = [0];
    return child > 0 && call(knix_abi::SYS_WAIT4, child as u64, address(bytes_of(status))) == child && status[0] == 7;
}

fn shared_pages() -> i32 {
    let created = open(SOURCE, 0x242);
    if created < 0 { return 51; }
    let file = created as u64;
    if call(knix_abi::SYS_FTRUNCATE, file, 2 * PAGE + 16) != 0 { return 52; }
    let first = call(knix_abi::SYS_MMAP, 0, 2 * PAGE, 3, 1, file, PAGE);
    let opened = open(SOURCE, 0);
    if first < 0 || opened < 0 { return 53; }
    let read_file = opened as u64;
    let second = call(knix_abi::SYS_MMAP, 0, 2 * PAGE, 1, 1, read_file, PAGE);
    if second < 0 || call(knix_abi::SYS_CLOSE, read_file) != 0 ||
       call(knix_abi::SYS_CLOSE, file) != 0 { return 54; }
    let a = first as u64;
    let b = second as u64;
    if call(knix_abi::SYS_MPROTECT, b, PAGE, 3) != knix_abi::ERR_ACCES || read_word(b) != 0 { return 55; }

    let other = open(SOURCE, 2);
    if other < 0 { return 56; }
    let io = other as u64;
    write_word(a, 0x11223344);
    var disk: u64[1] = [0];
    if read_word(b) != 0x11223344 ||
       call(knix_abi::SYS_PREAD64, io, address(bytes_of(disk)), 8, PAGE) != 8 ||
       disk[0] != 0x11223344 { return 57; }
    let ordinary: u64[1] = [0x55566677];
    if call(knix_abi::SYS_PWRITE64, io, address(bytes_of(ordinary)), 8, PAGE + 8) != 8 ||
       read_word(a + 8) != ordinary[0] || read_word(b + 8) != ordinary[0] { return 58; }

    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        let inherited = read_word(b) == 0x11223344;
        write_word(a, 0x778899aa);
        call(knix_abi::SYS_EXIT_GROUP, if inherited { 9 } else { 79 });
    }
    var status: u32[1] = [0];
    if child < 0 || call(knix_abi::SYS_WAIT4, child as u64, address(bytes_of(status))) != child ||
       status[0] != 0x900 || read_word(b) != 0x778899aa { return 59; }
    if call(knix_abi::SYS_MSYNC, a, PAGE, 4) != 0 ||
       call(knix_abi::SYS_MSYNC, a + 1, PAGE, 4) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_MSYNC, a, PAGE, 5) != knix_abi::ERR_INVAL { return 60; }

    if call(knix_abi::SYS_FTRUNCATE, io, PAGE + 5) != 0 || !bus_fault(a + PAGE) { return 61; }
    write_word(a, 0xffffffa1b2c3d4);
    if call(knix_abi::SYS_MSYNC, a, 2 * PAGE, 4) != 0 ||
       call(knix_abi::SYS_LSEEK, io, 0, 2) != ((PAGE + 5) as i64) { return 62; }
    let grow = call(knix_abi::SYS_FORK);
    if grow == 0 {
        let extended = call(knix_abi::SYS_FTRUNCATE, io, 3 * PAGE);
        call(knix_abi::SYS_EXIT_GROUP, if extended == 0 { 0 } else { 78 });
    }
    if grow < 0 || call(knix_abi::SYS_WAIT4, grow as u64, address(bytes_of(status))) != grow ||
       status[0] != 0 || read_word(b) != 0xffa1b2c3d4 || read_word(b + PAGE) != 0 { return 68; }

    if call(knix_abi::SYS_RENAME, address(SOURCE), address(TARGET)) != 0 { return 63; }
    let truncated = open(TARGET, 0x202);
    if truncated < 0 || !bus_fault(b) ||
       call(knix_abi::SYS_FTRUNCATE, truncated as u64, 3 * PAGE) != 0 ||
       call(knix_abi::SYS_CLOSE, truncated as u64) != 0 || read_word(a) != 0 { return 64; }
    if call(knix_abi::SYS_MMAP, a, PAGE, 3, 0x32, 0xffffffffffffffff, 0) != first { return 65; }
    write_word(a, 0xaabbccdd);
    if read_word(b) != 0 { return 66; }

    write_word(a + PAGE, 0x47463524);
    if read_word(b + PAGE) != 0x47463524 ||
       call(knix_abi::SYS_MUNMAP, b, 2 * PAGE) != 0 ||
       call(knix_abi::SYS_CLOSE, io) != 0 { return 67; }
    return 0;
}

fn live_sync() -> i32 {
    let descriptor = open(TARGET, 0x242);
    if descriptor < 0 { return 70; }
    let file = descriptor as u64;
    if call(knix_abi::SYS_FTRUNCATE, file, 8) != 0 { return 71; }
    let mapped = call(knix_abi::SYS_MMAP, 0, PAGE, 3, 1, file, 0);
    if mapped < 0 || call(knix_abi::SYS_CLOSE, file) != 0 { return 72; }
    let page = mapped as u64;
    write_word(page, 0x21656c6261727564);
    if call(knix_abi::SYS_MSYNC, page, PAGE, 4) != 0 ||
       call(knix_abi::SYS_WRITE, 1, address("SHARED_SYNCED\n"), 14) != 14 { return 73; }
    var input: u8[16] = [0; 16];
    if call(knix_abi::SYS_READ, 0, address(input[..]), 16) <= 0 { return 74; }
    write_word(page, 0x2121746978656e6f);
    return 0;
}

export fn knix_fixture_main(argc: i32) -> i32 {
    return if argc > 1 { live_sync() } else { shared_pages() };
}
