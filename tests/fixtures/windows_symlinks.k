import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.elf64;
import knix_core.shim.linux_x86_64.syscall;

let AT_FDCWD: u64 = 0xffffff9c;
let NOFOLLOW: u64 = 0x100;
let FILE_NAME = "/work/payload\0";
let LINK = "/work/shortcut\0";
let SAVED = "/work/saved-link\0";
let SUBDIR = "/work/link-dir\0";
let THROUGH = "/work/link-dir/relative\0";
let DIR_LINK = "/work/dir-link\0";
let ABSOLUTE = "/work/snapshot-link\0";
let ROOT_LINK = "/work/root-link\0";
let CYCLE = "/work/cycle\0";
let DANGLING = "/work/dangling\0";
let NEW_FILE = "/work/created-through-link\0";

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, 0);
}

fn open(path: const u8[:], flags: u64 = 0) -> i64 {
    return call(knix_abi::SYS_OPENAT, AT_FDCWD, address(path), flags, 0x180);
}

fn link(target: const u8[:], name: const u8[:], dir: u64 = AT_FDCWD) -> i64 {
    return call(knix_abi::SYS_SYMLINKAT, address(target), dir, address(name));
}

fn unlink(path: const u8[:]) -> i64 { return call(knix_abi::SYS_UNLINK, address(path)); }

fn stat_matches(path: const u8[:], mode: u64, size: u64, nofollow: bool = false) -> bool {
    var words: u64[18] = [0; 18];
    let operation = if nofollow { knix_abi::SYS_LSTAT } else { knix_abi::SYS_STAT };
    return call(operation, address(path), address(bytes_of(words))) == 0 &&
           (words[3] & 0xffff) == mode && words[6] == size;
}

fn reads(path: const u8[:], expected: const u8[:]) -> bool {
    let fd = open(path);
    if fd < 0 { return false; }
    defer call(knix_abi::SYS_CLOSE, fd as u64);
    var bytes: u8[32] = [0; 32];
    return call(knix_abi::SYS_READ, fd as u64, address(bytes[..]), bytes.len as u64) == expected.len &&
           bytes[..expected.len] == expected;
}

fn readlinks(path: const u8[:], expected: const u8[:]) -> bool {
    var bytes: u8[64] = [255; 64];
    let out = address(bytes[..]);
    if call(knix_abi::SYS_READLINK, address(path), out, 2) != 2 || bytes[..2] != expected[..2] || bytes[2] != 255 {
        return false;
    }
    return call(knix_abi::SYS_READLINKAT, AT_FDCWD, address(path), out, bytes.len as u64) == expected.len &&
           bytes[..expected.len] == expected && bytes[expected.len] == 255;
}

fn dirent_link() -> bool {
    let opened = open("/work\0", 0x10000);
    if opened < 0 { return false; }
    let fd = opened as u64;
    defer call(knix_abi::SYS_CLOSE, fd);
    var bytes: u8[1024] = [0; 1024];
    let count = call(knix_abi::SYS_GETDENTS64, fd, address(bytes[..]), bytes.len as u64);
    var offset: i64 = 0;
    while offset + 20 <= count {
        let length = knix_elf::le16(bytes[..], offset + 16) as i64;
        if length < 20 || length > count - offset { return false; }
        if length >= 28 && bytes[offset + 19..offset + 28] == "shortcut\0" {
            return bytes[offset + 18] == 10;
        }
        offset += length;
    }
    return false;
}

fn check_link_descriptor(fd: u64) -> bool {
    var buffer: u8[8] = [0; 8];
    let out = address(buffer[..]);
    var words: u64[18] = [0; 18];
    var poll: u32[2] = [fd as u32, 1];
    return call(knix_abi::SYS_READLINKAT, fd, address("\0"), out, 8) == 7 && buffer[..7] == "payload" &&
           call(knix_abi::SYS_FSTAT, fd, address(bytes_of(words))) == 0 && (words[3] & 0xffff) == 0xa1ff &&
           call(knix_abi::SYS_READ, fd, out, 1) == knix_abi::ERR_BADF &&
           call(knix_abi::SYS_WRITE, fd, out, 1) == knix_abi::ERR_BADF &&
           call(knix_abi::SYS_IOCTL, fd, 0, 0) == knix_abi::ERR_BADF &&
           call(knix_abi::SYS_FCHMOD, fd, 0x180) == knix_abi::ERR_BADF &&
           call(knix_abi::SYS_LSEEK, fd, 0, 0) == knix_abi::ERR_BADF &&
           call(knix_abi::SYS_FCNTL, fd, 3) == 0x220000 && call(knix_abi::SYS_FCNTL, fd, 1) == 1 &&
           call(knix_abi::SYS_POLL, address(bytes_of(poll)), 1, 0) == 1 && poll[1] == 0x00200001;
}

fn metadata() -> i32 {
    let fd = open(FILE_NAME, 0xc2);
    if fd < 0 || call(knix_abi::SYS_WRITE, fd as u64, address("hello"), 5) != 5 ||
       call(knix_abi::SYS_SYMLINK, address("payload\0"), address(LINK)) != 0 { return 90; }
    if !stat_matches(LINK, 0xa1ff, 7, true) || !stat_matches(LINK, 0x8180, 5) ||
       !reads(LINK, "hello") || !readlinks(LINK, "payload") || !dirent_link() { return 91; }
    var words: u64[32] = [0; 32];
    if call(knix_abi::SYS_STATX, AT_FDCWD, address(LINK), NOFOLLOW, 0xfff, address(bytes_of(words))) != 0 ||
       (words[3] >> 32) != 0xa1ff || words[5] != 7 ||
       open(LINK, 0x20000) != knix_abi::ERR_LOOP || open(LINK, 0xc2) != knix_abi::ERR_EXIST ||
       call(knix_abi::SYS_LCHOWN, address(LINK), 1000, 1000) != 0 || !readlinks(LINK, "payload") {
        return 92;
    }
    if call(knix_abi::SYS_READLINK, address(LINK), 0, 16) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_READLINK, address(LINK), 0, 0) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_READLINK, address(FILE_NAME), 0, 16) != knix_abi::ERR_INVAL ||
       link("\0", LINK) != knix_abi::ERR_NOENT ||
       link("payload\0", "/readonly-link\0") != knix_abi::ERR_ROFS { return 93; }
    let held = open(LINK, 0x2a0000);
    if held < 0 || call(knix_abi::SYS_RENAME, address(LINK), address(SAVED)) != 0 ||
       !check_link_descriptor(held as u64) || call(knix_abi::SYS_CLOSE, held as u64) != 0 ||
       call(knix_abi::SYS_CLOSE, fd as u64) != 0 { return 93; }
    return 0;
}

fn paths() -> i32 {
    if call(knix_abi::SYS_MKDIR, address(SUBDIR), 0x1ff) != 0 { return 94; }
    let dir = open(SUBDIR, 0x10000);
    if dir < 0 || link("../payload\0", "relative\0", dir as u64) != 0 ||
       link("link-dir\0", DIR_LINK) != 0 || !reads("/work/dir-link/relative\0", "hello") ||
       !readlinks(THROUGH, "../payload") || link("/\0", ROOT_LINK) != 0 ||
       !reads("/work/root-link/work/payload\0", "hello") ||
       call(knix_abi::SYS_RMDIR, address(DIR_LINK)) != knix_abi::ERR_NOTDIR { return 95; }
    var cwd: u8[32] = [0; 32];
    if call(knix_abi::SYS_CHDIR, address(DIR_LINK)) != 0 ||
       call(knix_abi::SYS_GETCWD, address(cwd[..]), cwd.len as u64) != 15 ||
       cwd[..14] != "/work/link-dir" || !reads("relative\0", "hello") ||
       call(knix_abi::SYS_CHDIR, address("/\0")) != 0 { return 96; }
    if link("/granted.txt\0", ABSOLUTE) != 0 || !reads(ABSOLUTE, "guest snapshot") ||
       link("cycle\0", CYCLE) != 0 || open(CYCLE) != knix_abi::ERR_LOOP || !readlinks(CYCLE, "cycle") ||
       !stat_matches(CYCLE, 0xa1ff, 5, true) ||
       link("created-through-link\0", DANGLING) != 0 || open(DANGLING) != knix_abi::ERR_NOENT ||
       open(DANGLING, 0xc2) != knix_abi::ERR_EXIST { return 97; }
    let file = open(DANGLING, 0x42);
    if file < 0 || !stat_matches(NEW_FILE, 0x8180, 0) ||
       call(knix_abi::SYS_CLOSE, file as u64) != 0 || unlink(DANGLING) != 0 ||
       !stat_matches(NEW_FILE, 0x8180, 0) { return 98; }
    if unlink(NEW_FILE) != 0 || unlink(THROUGH) != 0 || unlink(DIR_LINK) != 0 || unlink(ROOT_LINK) != 0 ||
       unlink(ABSOLUTE) != 0 || unlink(CYCLE) != 0 ||
       call(knix_abi::SYS_CLOSE, dir as u64) != 0 || call(knix_abi::SYS_RMDIR, address(SUBDIR)) != 0 { return 99; }
    return 0;
}

fn outside_grant() -> i32 {
    let direct = "/work/native-entry/sentinel.txt\0";
    let alias = "/work/virtual-outside\0";
    if open(direct) != knix_abi::ERR_LOOP || link("native-entry/sentinel.txt\0", alias) != 0 ||
       !readlinks(alias, "native-entry/sentinel.txt") || open(alias) != knix_abi::ERR_LOOP {
        return 102;
    }
    return if unlink(alias) == 0 { 0 } else { 103 };
}

export fn knix_fixture_main(argc: i32) -> i32 {
    if argc == 1 { return metadata(); }
    if argc == 2 { return paths(); }
    if argc == 4 { return outside_grant(); }
    let held = open(SAVED, 0x2a0000);
    if held < 0 || !stat_matches(SAVED, 0xa1ff, 7, true) || !readlinks(SAVED, "payload") ||
       !reads(SAVED, "hello") || unlink(SAVED) != 0 || !check_link_descriptor(held as u64) ||
       call(knix_abi::SYS_CLOSE, held as u64) != 0 || !reads(FILE_NAME, "hello") { return 100; }
    return if unlink(FILE_NAME) == 0 { 0 } else { 101 };
}
