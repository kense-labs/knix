import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;

let AT_FDCWD: u64 = 0xffffff9c;
let O_DIRECTORY: u64 = 0x10000;

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, 0);
}

fn open(base: u64, name: const u8[:], flags: u64) -> i64 {
    return call(knix_abi::SYS_OPENAT, base, address(name), flags, 0x1a4);
}

struct FileMetadata {
    pad 8,
    inode: u64 = 0,
    pad 32,
    size: u64 = 0,
    pad 88,
}

struct DirectoryRecord {
    inode: u64 = 0,
    cookie: u64 = 0,
    length: u16 = 0,
    kind: u8 = 0,
    name: u8[13] = [0; 13],
}

extern fn knix_fixture_compare(left: u64, right: u64) -> i32;

fn contains_entry(directory: u64, name: const u8[:], expected_inode: u64) -> bool {
    var rows: DirectoryRecord[1] = [DirectoryRecord {}];
    let buffer = address(bytes_of(rows));
    while true {
        let length = call(knix_abi::SYS_GETDENTS64, directory, buffer, 32);
        if length <= 0 { return false; }
        if knix_fixture_compare(buffer + 19, address(name)) == 0 { return rows[0].inode == expected_inode; }
    }
    return false;
}

fn check(links: bool) -> i32 {
    let root = open(AT_FDCWD, "/work\0", O_DIRECTORY);
    if root < 0 { return 51; }
    let base = root as u64;
    if links {
        if open(base, "junction/outside.txt\0", 0) != knix_abi::ERR_LOOP ||
           open(base, "junction/new.txt\0", 0x41) != knix_abi::ERR_LOOP ||
           open(base, "hardlink.txt\0", 0x201) != knix_abi::ERR_ACCES ||
           open(base, "result.txt:stream\0", 0x41) != knix_abi::ERR_INVAL { return 68; }
    }
    if call(knix_abi::SYS_MKDIRAT, base, address("sub\0"), 0x1c0) != 0 { return 52; }
    let dir = open(base, "sub\0", O_DIRECTORY);
    if dir < 0 { return 53; }
    let sub = dir as u64;
    let original = open(sub, "original\0", 0xc2);
    if original < 0 || open(sub, "original\0", 0xc2) != knix_abi::ERR_EXIST { return 54; }
    let file = original as u64;
    let dup = call(knix_abi::SYS_DUP, file);
    if dup < 0 { return 55; }
    let alias = dup as u64;
    if call(knix_abi::SYS_WRITE, file, address("abc"), 3) != 3 ||
       call(knix_abi::SYS_WRITE, alias, address("def"), 3) != 3 ||
       call(knix_abi::SYS_LSEEK, file, 0, 1) != 6 ||
       call(knix_abi::SYS_PWRITE64, alias, address("X"), 1, 1) != 1 ||
       call(knix_abi::SYS_LSEEK, alias, 0, 1) != 6 { return 56; }

    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        let written = call(knix_abi::SYS_WRITE, alias, address("g"), 1);
        call(knix_abi::SYS_EXIT_GROUP, if written == 1 { 7 } else { 70 });
    }
    var child_status: u32[1] = [0];
    if child <= 0 || call(knix_abi::SYS_WAIT4, child as u64, address(bytes_of(child_status))) != child ||
       child_status[0] != 0x700 || call(knix_abi::SYS_LSEEK, file, 0, 1) != 7 { return 70; }

    var before: FileMetadata[1] = [FileMetadata {}];
    var after: FileMetadata[1] = [FileMetadata {}];
    if call(knix_abi::SYS_FSTAT, file, address(bytes_of(before))) != 0 ||
       before[0].size != 7 || open(sub, "original/.\0", 0) != knix_abi::ERR_NOTDIR ||
       call(knix_abi::SYS_UNLINKAT, sub, address("original/\0"), 0) != knix_abi::ERR_NOTDIR ||
       call(knix_abi::SYS_GETDENTS64, sub, address(bytes_of(after)), 1) != knix_abi::ERR_INVAL ||
       !contains_entry(sub, "original\0", before[0].inode) ||
       call(knix_abi::SYS_LSEEK, sub, 0, 0) != 0 ||
       !contains_entry(sub, "original\0", before[0].inode) { return 57; }
    if call(knix_abi::SYS_RENAMEAT, sub, address("original\0"), base, address("moved\0")) != 0 ||
       open(sub, "original\0", 0) != knix_abi::ERR_NOENT { return 58; }
    if call(knix_abi::SYS_NEWFSTATAT, base, address("moved\0"), address(bytes_of(after)), 0) != 0 ||
       before[0].inode != after[0].inode { return 59; }
    if call(knix_abi::SYS_UNLINKAT, base, address("moved\0"), 0) != 0 ||
       open(base, "moved\0", 0) != knix_abi::ERR_NOENT { return 60; }
    var bytes: u8[7] = [0; 7];
    if call(knix_abi::SYS_LSEEK, file, 0, 0) != 0 ||
       call(knix_abi::SYS_READ, alias, address(bytes[..]), 7) != 7 ||
       bytes[..] != "aXcdefg" || call(knix_abi::SYS_LSEEK, file, 0, 1) != 7 { return 61; }
    if call(knix_abi::SYS_CLOSE, alias) != 0 || call(knix_abi::SYS_CLOSE, file) != 0 ||
       call(knix_abi::SYS_CLOSE, sub) != 0 ||
       call(knix_abi::SYS_UNLINKAT, base, address("sub\0"), 0x200) != 0 { return 62; }

    let result = open(base, "result.txt\0", 0x242);
    if result < 0 { return 63; }
    let output = result as u64;
    let vectors: u64[4] = [address("workspace "), 10, address("passed"), 6];
    if call(knix_abi::SYS_WRITEV, output, address(bytes_of(vectors)), 2) != 16 ||
       call(knix_abi::SYS_FTRUNCATE, output, 9) != 0 ||
       call(knix_abi::SYS_FCNTL, output, 4, 0x400) != 0 ||
       call(knix_abi::SYS_WRITE, output, address(" passed\n"), 8) != 8 ||
       call(knix_abi::SYS_LSEEK, output, 0, 1) != 17 ||
       call(knix_abi::SYS_FSYNC, output) != 0 || call(knix_abi::SYS_CLOSE, output) != 0 { return 64; }
    if open(AT_FDCWD, "/protected\0", 0x41) != knix_abi::ERR_ROFS ||
       call(knix_abi::SYS_RENAMEAT, base, address("result.txt\0"), AT_FDCWD, address("/protected\0")) != knix_abi::ERR_XDEV {
        return 65;
    }
    if open(base, "../outside.txt\0", 0) != knix_abi::ERR_ACCES { return 66; }
    let top = open(AT_FDCWD, "/\0", O_DIRECTORY);
    if top < 0 || call(knix_abi::SYS_FSTAT, base, address(bytes_of(after))) != 0 ||
       !contains_entry(top as u64, "work\0", after[0].inode) ||
       call(knix_abi::SYS_CLOSE, top as u64) != 0 { return 69; }
    return if call(knix_abi::SYS_CLOSE, base) == 0 { 0 } else { 67 };
}

export fn knix_fixture_main(argc: i32) -> i32 { return check(argc > 1); }
