import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;
import knix_core.shim.linux_x86_64.terminal;
import knix_core.shim.linux_x86_64.workspace;

let AT_FDCWD: u64 = 0xffffff9c;
let AT_EMPTY_PATH: u64 = 0x1000;
let STAMPS: u64 = 0xe0;
let UTIME_NOW: u64 = 0x3fffffff;
let UTIME_OMIT: u64 = 0x3ffffffe;
let SAVED = "/work/timestamps-saved.bin\0";
let FILE = "/work/timestamps.bin\0";
let MODIFIED: u64 = 1712345678;
let MODIFIED_NS: u64 = 876543200;

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, 0);
}

fn open(path: const u8[:], flags: u64, mode: u64 = 0) -> i64 {
    return call(knix_abi::SYS_OPENAT, AT_FDCWD, address(path), flags, mode);
}

fn timestamps(fd: u64, path: u64, output: u64[32]&, flags: u64 = 0) -> bool {
    return call(knix_abi::SYS_STATX, fd, path, flags, STAMPS, address(bytes_of(output))) == 0 &&
           (output[0] & STAMPS) == STAMPS;
}

fn clock_seconds() -> u64 {
    var now: u64[2] = [0; 2];
    if call(knix_abi::SYS_CLOCK_GETTIME, 0, address(bytes_of(now))) != 0 { return 0; }
    return now[0];
}

fn check_timestamps() -> i32 {
    let flags = 2 | knix_workspace_abi::O_CREAT | knix_workspace_abi::O_EXCL |
                knix_workspace_abi::O_NONBLOCK | knix_tty_abi::O_NOCTTY;
    let opened = open(FILE, flags, 0x100);
    if opened < 0 { return 51; }
    let fd = opened as u64;
    if call(knix_abi::SYS_FCNTL, fd, 3) != (2 | knix_workspace_abi::O_NONBLOCK) as i64 ||
       call(knix_abi::SYS_WRITE, fd, address("clock"), 5) != 5 || call(knix_abi::SYS_CLOSE, fd) != 0 { return 51; }
    let reader = open(FILE, 0);
    if reader < 0 { return 52; }
    defer call(knix_abi::SYS_CLOSE, reader as u64);

    var original: u64[32] = [0; 32];
    var observed: u64[32] = [0; 32];
    if !timestamps(AT_FDCWD, address(FILE), original) || !timestamps(AT_FDCWD, address(FILE), observed) ||
       observed[8] != original[8] || observed[9] != original[9] ||
       observed[12] != original[12] || observed[13] != original[13] { return 53; }
    let exact: u64[4] = [0xffffffffffffffff, 123456789, 1700000000, 456789123];
    if call(knix_abi::SYS_UTIMENSAT, AT_FDCWD, address(FILE), address(bytes_of(exact))) != 0 ||
       !timestamps(reader as u64, address("\0"), observed, AT_EMPTY_PATH) ||
       observed[8] != 0xffffffffffffffff || observed[9] != 123456700 ||
       observed[14] != 1700000000 || observed[15] != 456789100 ||
       observed[10] != original[10] || observed[11] != original[11] ||
       observed[12] < original[12] { return 54; }

    let invalid: u64[4] = [30000, 0, 1700000001, 1000000000];
    if call(knix_abi::SYS_UTIMENSAT, AT_FDCWD, address(FILE), address(bytes_of(invalid))) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_UTIMENSAT, AT_FDCWD, address(FILE), 1) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_UTIMENSAT, reader as u64, 0, 0, AT_EMPTY_PATH) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_UTIMENSAT, AT_FDCWD, address(FILE), 0, 0x800) != knix_abi::ERR_INVAL ||
       !timestamps(AT_FDCWD, address(FILE), observed) ||
       observed[8] != exact[0] || observed[14] != exact[2] { return 55; }

    let omitted: u64[4] = [0x7fffffffffffffff, UTIME_OMIT, 0x8000000000000000, UTIME_OMIT];
    if call(knix_abi::SYS_UTIMENSAT, 900, 1, address(bytes_of(omitted)), 0xffffffff) != 0 ||
       call(knix_abi::SYS_UTIMENSAT, AT_FDCWD, address("/dev/null\0"), 0) != knix_abi::ERR_ROFS { return 56; }

    let before = clock_seconds();
    if before == 0 || call(knix_abi::SYS_UTIMENSAT, reader as u64, 0) != 0 ||
       !timestamps(AT_FDCWD, address(FILE), observed) ||
       observed[8] < before || observed[8] > clock_seconds() ||
       observed[8] != observed[14] || observed[9] != observed[15] { return 57; }

    if call(knix_abi::SYS_RENAME, address(FILE), address(SAVED)) != 0 { return 58; }
    let seconds: u64[2] = [1700000002, 1700000003];
    if call(knix_abi::SYS_UTIME, address(SAVED), address(bytes_of(seconds))) != 0 ||
       !timestamps(reader as u64, address("\0"), observed, AT_EMPTY_PATH) ||
       observed[8] != seconds[0] || observed[14] != seconds[1] || observed[9] != 0 || observed[15] != 0 { return 59; }
    let micros: u64[4] = [1700000004, 150000, 1700000005, 250000];
    if call(knix_abi::SYS_FUTIMESAT, reader as u64, 0, address(bytes_of(micros))) != 0 ||
       !timestamps(AT_FDCWD, address(SAVED), observed) || observed[9] != 150000000 || observed[15] != 250000000 ||
       call(knix_abi::SYS_UTIMES, address(SAVED), address(bytes_of(micros))) != 0 { return 60; }

    let modified: u64[4] = [0, UTIME_OMIT, MODIFIED, MODIFIED_NS + 99];
    if call(knix_abi::SYS_UTIMENSAT, reader as u64, address("\0"), address(bytes_of(modified)), AT_EMPTY_PATH) != 0 ||
       !timestamps(AT_FDCWD, address(SAVED), observed) || observed[8] != micros[0] || observed[9] != 150000000 ||
       observed[14] != MODIFIED || observed[15] != MODIFIED_NS { return 61; }

    let copied = "/work/timestamps-copied.bin\0";
    let copy = open(copied, flags, 0x180);
    if copy < 0 { return 64; }
    if call(knix_abi::SYS_WRITE, copy as u64, address("clock"), 5) != 5 ||
       call(knix_abi::SYS_UTIMENSAT, copy as u64, 0, address(bytes_of(exact))) != 0 ||
       call(knix_abi::SYS_CLOSE, copy as u64) != 0 ||
       !timestamps(AT_FDCWD, address(copied), observed) ||
       observed[8] != exact[0] || observed[9] != 123456700 ||
       observed[14] != exact[2] || observed[15] != 456789100 ||
       call(knix_abi::SYS_UNLINK, address(copied)) != 0 { return 64; }

    let unlinked = "/work/timestamps-unlinked.bin\0";
    let unlinked_fd = open(unlinked, 0xc2, 0x180);
    if unlinked_fd < 0 { return 62; }
    defer call(knix_abi::SYS_CLOSE, unlinked_fd as u64);
    if call(knix_abi::SYS_UNLINK, address(unlinked)) != 0 ||
       call(knix_abi::SYS_UTIMENSAT, unlinked_fd as u64, 0, address(bytes_of(exact))) != 0 ||
       !timestamps(unlinked_fd as u64, address("\0"), observed, AT_EMPTY_PATH) ||
       observed[14] != 1700000000 || observed[15] != 456789100 { return 62; }
    return 0;
}

export fn knix_fixture_main(argc: i32) -> i32 {
    if argc == 1 { return check_timestamps(); }
    let alias = "/work/timestamps-alias.bin\0";
    if call(knix_abi::SYS_LINK, address(SAVED), address(alias)) != 0 { return 65; }
    defer call(knix_abi::SYS_UNLINK, address(alias));
    var observed: u64[32] = [0; 32];
    if !timestamps(AT_FDCWD, address(alias), observed) ||
       observed[8] != 1700000004 || observed[9] != 150000000 ||
       observed[14] != MODIFIED || observed[15] != MODIFIED_NS { return 63; }
    let changed = observed[12];
    let changed_ns = observed[13];
    let opened = open(alias, 0);
    if opened < 0 { return 65; }
    let fd = opened as u64;
    defer call(knix_abi::SYS_CLOSE, fd);
    var bytes: u8[5] = [0; 5];
    let start = clock_seconds();
    if call(knix_abi::SYS_PREAD64, fd, address(bytes[..]), 5, 0) != 5 || bytes[..] != "clock" ||
       !timestamps(fd, address("\0"), observed, AT_EMPTY_PATH) ||
       observed[8] < start || observed[8] > clock_seconds() ||
       observed[12] != changed || observed[13] != changed_ns ||
       observed[14] != MODIFIED || observed[15] != MODIFIED_NS { return 66; }
    let accessed = observed[8];
    let accessed_ns = observed[9];
    if call(knix_abi::SYS_PREAD64, fd, address(bytes[..]), 5, 0) != 5 ||
       !timestamps(AT_FDCWD, address(SAVED), observed) ||
       observed[8] != accessed || observed[9] != accessed_ns { return 67; }
    return 0;
}
