import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;

let AT_FDCWD: u64 = 0xffffff9c;
let DIRECTORY: u64 = 0x10000;
let PAGE: u64 = 4096;

extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, 0);
}

fn open(name: const u8[:], flags: u64, base: u64 = AT_FDCWD) -> i64 {
    return call(knix_abi::SYS_OPENAT, base, address(name), flags, 0x1a4);
}

fn chdir(name: const u8[:]) -> i64 { return call(knix_abi::SYS_CHDIR, address(name)); }

fn cwd_is(expected: const u8[:]) -> bool {
    var bytes: u8[64] = [255; 64];
    let count = call(knix_abi::SYS_GETCWD, address(bytes[..]), bytes.len as u64);
    return count == expected.len && bytes[..expected.len] == expected;
}

fn device_listing(fd: u64, inode: u64) -> bool {
    var bytes: u8[80] = [0; 80];
    while true {
        let count = call(knix_abi::SYS_GETDENTS64, fd, address(bytes[..]), 32);
        if count <= 0 { return false; }
        if bytes[18] == 2 && bytes[19..24] == "null\0" {
            var row_inode: u64[1] = [0];
            knix_fixture_copy_memory(address(bytes_of(row_inode)), address(bytes[..]), 8);
            return row_inode[0] == inode;
        }
    }
    return false;
}

fn check_devices() -> i32 {
    if !cwd_is("/\0") || chdir("//dev/pts/..\0") != 0 || !cwd_is("/dev\0") ||
       call(knix_abi::SYS_GETCWD, 0, 28) != knix_abi::ERR_FAULT { return 51; }
    let directory = open(".\0", DIRECTORY);
    if directory < 0 || chdir("null/..\0") != knix_abi::ERR_NOTDIR ||
       open("null/\0", 0) != knix_abi::ERR_NOTDIR { return 52; }
    let null_fd = open("null\0", 2, directory as u64);
    let zero = open("zero\0", 2);
    let full = open("full\0", 2);
    let random = open("random\0", 0);
    let urandom = open("urandom\0", 0);
    if null_fd < 0 || zero < 0 || full < 0 || random < 0 || urandom < 0 { return 53; }
    var stat: u64[18] = [0; 18];
    if call(knix_abi::SYS_FSTAT, null_fd as u64, address(bytes_of(stat))) != 0 ||
       (stat[3] & 0xffff) != 0x21b6 || stat[4] != 0x103 ||
       !device_listing(directory as u64, stat[1]) { return 54; }
    var first: u8[16] = [255; 16];
    var second: u8[16] = [255; 16];
    let zeros: u8[16] = [0; 16];
    let vectors: u64[4] = [address(first[..]), 16, address(second[..]), 16];
    if call(knix_abi::SYS_READ, null_fd as u64, address(first[..]), 16) != 0 || first[0] != 255 ||
       call(knix_abi::SYS_WRITEV, null_fd as u64, address(bytes_of(vectors)), 2) != 32 ||
       call(knix_abi::SYS_WRITE, full as u64, address(first[..]), 16) != knix_abi::ERR_NOSPC ||
       call(knix_abi::SYS_READV, zero as u64, address(bytes_of(vectors)), 2) != 32 ||
       first[..] != zeros[..] || second[..] != zeros[..] ||
       call(knix_abi::SYS_READ, full as u64, address(second[..]), 16) != 16 || second[..] != zeros[..] { return 55; }
    if call(knix_abi::SYS_READ, random as u64, address(first[..]), 16) != 16 ||
       call(knix_abi::SYS_READ, urandom as u64, address(second[..]), 16) != 16 ||
       first[..] == zeros[..] || second[..] == zeros[..] || first[..] == second[..] { return 56; }
    var ready: u32[2] = [random as u32, 5];
    if call(knix_abi::SYS_POLL, address(bytes_of(ready)), 1, 0) != 1 || ready[1] != 0x10005 { return 60; }
    if call(knix_abi::SYS_DUP2, null_fd as u64, 0) != 0 ||
       call(knix_abi::SYS_READ, 0, address(first[..]), 1) != 0 ||
       call(knix_abi::SYS_LSEEK, null_fd as u64, 42, 0) != 0 { return 57; }
    let read_only = open("zero\0", 0);
    let private_map = call(knix_abi::SYS_MMAP, 0, PAGE, 3, 2, read_only as u64);
    let shared_map = call(knix_abi::SYS_MMAP, 0, PAGE, 1, 1, read_only as u64);
    if private_map < 0 || shared_map < 0 ||
       call(knix_abi::SYS_MPROTECT, shared_map as u64, PAGE, 3) != knix_abi::ERR_ACCES ||
       call(knix_abi::SYS_MMAP, 0, PAGE, 3, 1, read_only as u64) != knix_abi::ERR_ACCES { return 58; }
    knix_fixture_copy_memory(address(first[..]), shared_map as u64, 16);
    knix_fixture_copy_memory(address(second[..]), private_map as u64, 16);
    if first[..] != zeros[..] || second[..] != zeros[..] { return 59; }
    return 0;
}

fn check_workspace() -> i32 {
    if call(knix_abi::SYS_MKDIR, address("/work/anchored\0"), 0x1c0) != 0 ||
       call(knix_abi::SYS_MKDIR, address("/work/anchored/child\0"), 0x1c0) != 0 { return 61; }
    let fd = open("/work/anchored/child\0", DIRECTORY);
    if fd < 0 || call(knix_abi::SYS_FCHDIR, fd as u64) != 0 ||
       call(knix_abi::SYS_CLOSE, fd as u64) != 0 || !cwd_is("/work/anchored/child\0") { return 62; }
    if call(knix_abi::SYS_RENAME, address("/work/anchored\0"), address("/work/renamed\0")) != 0 { return 63; }
    if !cwd_is("/work/renamed/child\0") { return 71; }
    let file = open("../relative\0", 0x41);
    if file < 0 || call(knix_abi::SYS_CLOSE, file as u64) != 0 ||
       call(knix_abi::SYS_UNLINK, address("../relative\0")) != 0 { return 64; }
    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        if !cwd_is("/work/renamed/child\0") || chdir("..\0") != 0 || !cwd_is("/work/renamed\0") {
            call(knix_abi::SYS_EXIT_GROUP, 65);
        }
        let path = address("../../tools/probe\0");
        let args: u64[4] = [path, address("exec\0"), address("cwd\0"), 0];
        call(knix_abi::SYS_EXECVE, path, address(bytes_of(args)), 0);
        call(knix_abi::SYS_EXIT_GROUP, 66);
    }
    var status: u32[1] = [0];
    if child < 0 || call(knix_abi::SYS_WAIT4, child as u64, address(bytes_of(status))) != child { return 67; }
    if status[0] != 0 { return (status[0] >> 8) as i32; }
    if !cwd_is("/work/renamed/child\0") || call(knix_abi::SYS_RMDIR, address("/work/renamed/child\0")) != 0 { return 68; }
    var bytes: u8[64] = [0; 64];
    if call(knix_abi::SYS_GETCWD, address(bytes[..]), bytes.len as u64) != knix_abi::ERR_NOENT ||
       chdir("/tools\0") != 0 || !cwd_is("/tools\0") || chdir("..\0") != 0 || !cwd_is("/\0") ||
       call(knix_abi::SYS_RMDIR, address("/work/renamed\0")) != 0 { return 69; }
    return 0;
}

export fn knix_fixture_main(argc: i32) -> i32 {
    if argc == 1 { return check_devices(); }
    if argc == 2 { return check_workspace(); }
    return if cwd_is("/work/renamed\0") { 0 } else { 70 };
}
