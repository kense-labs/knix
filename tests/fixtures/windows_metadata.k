import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;

let AT_FDCWD: u64 = 0xffffff9c;
let EMPTY_PATH: u64 = 0x1000;
let ALL: u64 = 0xfff;
let O_DIRECTORY: u64 = 0x10000;
let WORK = "/work/metadata.bin\0";
let SAVED = "/work/metadata-saved.bin\0";
let DIR = "/work/mode-dir\0";
let SUB = "/work/mode-dir/sub\0";

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, 0);
}

fn open(name: const u8[:], flags: u64, mode: u64 = 0, dir: u64 = AT_FDCWD) -> i64 {
    return call(knix_abi::SYS_OPENAT, dir, address(name), flags, mode);
}

fn access(name: const u8[:], mode: u64) -> i64 { return call(knix_abi::SYS_ACCESS, address(name), mode); }

fn mode_at(name: const u8[:]) -> i64 {
    var words: u64[18] = [0; 18];
    let status = call(knix_abi::SYS_STAT, address(name), address(bytes_of(words)));
    return if status < 0 { status } else { (words[3] & 0xffff) as i64 };
}

fn check_virtual() -> i32 {
    if call(knix_abi::SYS_GETUID) != 1000 || call(knix_abi::SYS_GETEUID) != 1000 ||
       call(knix_abi::SYS_GETGID) != 1000 || call(knix_abi::SYS_GETEGID) != 1000 ||
       call(knix_abi::SYS_GETGROUPS, 0, 0) != 0 { return 50; }
    let null_name = address("/dev/null\0");
    var words: u64[32] = [0; 32];
    let output = address(bytes_of(words));
    if call(knix_abi::SYS_STATX, AT_FDCWD, null_name, 0, ALL, output) != 0 ||
       (words[0] & 0xffffffff) != 0x71f || (words[3] >> 32) != 0x21b6 ||
       (words[16] & 0xffffffff) != 1 || (words[16] >> 32) != 3 { return 51; }
    if call(knix_abi::SYS_STATX, AT_FDCWD, null_name, 0x6000, ALL, output) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_STATX, AT_FDCWD, null_name, 0, 0x80000000, output) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_STATX, AT_FDCWD, null_name, 0, ALL, 0) != knix_abi::ERR_FAULT { return 52; }
    if access("/dev/null\0", 6) != 0 || access("/dev/null\0", 1) != knix_abi::ERR_ACCES ||
       access("/tools/probe\0", 5) != 0 || access("/tools/probe\0", 2) != knix_abi::ERR_ROFS ||
       access("/missing\0", 0) != knix_abi::ERR_NOENT ||
       call(knix_abi::SYS_FACCESSAT, AT_FDCWD, address("tools/probe\0"), 4) != 0 ||
       call(knix_abi::SYS_CHMOD, address("/tools/probe\0"), 0x1ff) != knix_abi::ERR_ROFS { return 53; }
    return 0;
}

fn check_metadata(fd: u64) -> bool {
    var old: u64[18] = [0; 18];
    var extended: u64[32] = [0; 32];
    if call(knix_abi::SYS_FSTAT, fd, address(bytes_of(old))) != 0 ||
       call(knix_abi::SYS_STATX, fd, 0, EMPTY_PATH, ALL, address(bytes_of(extended))) != 0 { return false; }
    return (old[3] & 0xffff) == 0x8180 && (old[3] >> 32) == 1000 && (old[4] & 0xffffffff) == 1000 &&
           old[6] == 4 && old[9] > 1600000000 && old[11] > 1600000000 && old[13] > 1600000000 &&
           (extended[0] & ALL) == ALL && extended[4] == old[1] && extended[5] == old[6] &&
           extended[8] == old[9] && extended[10] > 1600000000 && extended[12] == old[13] &&
           extended[14] == old[11] && extended[15] == old[12];
}

fn check_umask() -> bool {
    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        let original = call(knix_abi::SYS_UMASK, 0);
        call(knix_abi::SYS_EXIT_GROUP, if original == 0x3f { 0 } else { 1 });
    }
    var status: u32[1] = [0];
    return child > 0 && call(knix_abi::SYS_WAIT4, child as u64, address(bytes_of(status))) == child &&
           status[0] == 0 && call(knix_abi::SYS_UMASK, 0x12) == 0x3f;
}

fn check_workspace() -> i32 {
    if call(knix_abi::SYS_UMASK, 0x3f) != 0x12 { return 54; }
    let opened = open(WORK, 0xc2, 0x1b6);
    if opened < 0 { return 54; }
    let fd = opened as u64;
    if call(knix_abi::SYS_WRITE, fd, address("data"), 4) != 4 || !check_metadata(fd) { return 55; }
    if call(knix_abi::SYS_FCHMOD, fd, 0x100) != 0 || mode_at(WORK) != 0x8100 { return 56; }
    if open(WORK, 0x202) != knix_abi::ERR_ACCES || access(WORK, 2) != knix_abi::ERR_ACCES ||
       call(knix_abi::SYS_FACCESSAT2, fd, address("\0"), 4, EMPTY_PATH | 0x200) != 0 ||
       call(knix_abi::SYS_PWRITE64, fd, address("D"), 1, 0) != 1 { return 57; }
    if call(knix_abi::SYS_FCHMODAT2, fd, address("\0"), 0x1e8, EMPTY_PATH) != 0 ||
       mode_at(WORK) != 0x81e8 || access(WORK, 1) != 0 ||
       call(knix_abi::SYS_RENAME, address(WORK), address(SAVED)) != 0 || mode_at(SAVED) != 0x81e8 ||
       call(knix_abi::SYS_FCHMOD, fd, 0x120) != 0 || mode_at(SAVED) != 0x8120 ||
       call(knix_abi::SYS_CLOSE, fd) != 0 { return 58; }
    if call(knix_abi::SYS_MKDIRAT, AT_FDCWD, address(DIR), 0x1ff) != 0 || mode_at(DIR) != 0x41c0 { return 59; }
    if !check_umask() { return 60; }
    let dir = open(DIR, O_DIRECTORY);
    if dir < 0 || call(knix_abi::SYS_FCHMODAT, AT_FDCWD, address(DIR), 0x5f8) != 0 ||
       call(knix_abi::SYS_MKDIR, address(SUB), 0x1ff) != 0 || mode_at(SUB) != 0x45ed { return 61; }
    if call(knix_abi::SYS_CHDIR, address(DIR)) != 0 || call(knix_abi::SYS_FCHMOD, dir as u64, 0x80) != 0 ||
       call(knix_abi::SYS_FCHDIR, dir as u64) != knix_abi::ERR_ACCES ||
       access(SUB, 0) != knix_abi::ERR_ACCES || access(".\0", 0) != knix_abi::ERR_ACCES ||
       access("..\0", 0) != knix_abi::ERR_ACCES || open("denied\0", 0xc2, 0x1b6, dir as u64) != knix_abi::ERR_ACCES { return 62; }
    if call(knix_abi::SYS_FCHMOD, dir as u64, 0x140) != 0 ||
       open("denied\0", 0xc2, 0x1b6, dir as u64) != knix_abi::ERR_ACCES ||
       call(knix_abi::SYS_RMDIR, address(SUB)) != knix_abi::ERR_ACCES { return 63; }
    if call(knix_abi::SYS_CHDIR, address("/\0")) != 0 || call(knix_abi::SYS_FCHMOD, dir as u64, 0x1c0) != 0 ||
       call(knix_abi::SYS_CLOSE, dir as u64) != 0 ||
       call(knix_abi::SYS_RMDIR, address(SUB)) != 0 || call(knix_abi::SYS_RMDIR, address(DIR)) != 0 { return 64; }
    let ephemeral = "/work/mode-unlinked.bin\0";
    let retained = open(ephemeral, 0xc2, 0);
    if retained < 0 || mode_at(ephemeral) != 0x8000 || open(ephemeral, 0) != knix_abi::ERR_ACCES ||
       call(knix_abi::SYS_UNLINK, address(ephemeral)) != 0 ||
       call(knix_abi::SYS_FCHMOD, retained as u64, 0x180) != 0 { return 67; }
    var removed: u64[18] = [0; 18];
    if call(knix_abi::SYS_FSTAT, retained as u64, address(bytes_of(removed))) != 0 ||
       (removed[3] & 0xffff) != 0x8180 || access(ephemeral, 0) != knix_abi::ERR_NOENT { return 68; }
    return 0;
}

fn check_persistence() -> i32 {
    if mode_at(SAVED) != 0x8120 || access(SAVED, 4) != 0 || access(SAVED, 2) != knix_abi::ERR_ACCES { return 65; }
    let fd = open(SAVED, 0);
    var bytes: u8[4] = [0; 4];
    if fd < 0 || call(knix_abi::SYS_READ, fd as u64, address(bytes[..]), 4) != 4 || bytes[..] != "Data" { return 66; }
    return 0;
}

export fn knix_fixture_main(argc: i32) -> i32 {
    if argc == 1 { return check_virtual(); }
    if argc == 2 { return check_workspace(); }
    return check_persistence();
}
