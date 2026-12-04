import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;

let AT_FDCWD: u64 = 0xffffff9c;
let AT_EMPTY_PATH: u64 = 0x1000;
let AT_SYMLINK_FOLLOW: u64 = 0x400;
let SOURCE = "/work/hard-source\0";
let SIBLING = "/work/h\0";
let DIRECTORY = "/work/hard-dir\0";
let ALIAS = "/work/hard-dir/alias\0";
let SAVED = "/work/hard-saved\0";
let SYMBOLIC = "/work/hard-symbolic\0";
let SYMBOLIC_ALIAS = "/work/hard-symbolic-alias\0";
let PRIVATE = "/work/hard-private\0";
let PUBLIC = "/work/hard-public\0";

extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);

struct Info {
    inode: u64 = 0,
    links: u64 = 0,
    mode: u64 = 0,
}

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, 0);
}

fn open(path: const u8[:], flags: u64 = 0) -> i64 {
    return call(knix_abi::SYS_OPENAT, AT_FDCWD, address(path), flags, 0x180);
}

fn info(operation: u64, object: u64) -> Info {
    var words: u64[18] = [0; 18];
    if call(operation, object, address(bytes_of(words))) != 0 { return Info {}; }
    return Info { words[1], words[2], words[3] & 0xffff };
}

fn link(source: const u8[:], target: const u8[:]) -> i64 {
    return call(knix_abi::SYS_LINK, address(source), address(target));
}

fn unlink(path: const u8[:]) -> i64 { return call(knix_abi::SYS_UNLINK, address(path)); }

fn matches(path: const u8[:], inode: u64, links: u64) -> bool {
    let file = info(knix_abi::SYS_LSTAT, address(path));
    return inode != 0 && file.inode == inode && file.links == links;
}

fn data_equals(fd: u64, expected: const u8[:]) -> bool {
    var data: u8[8] = [0; 8];
    return call(knix_abi::SYS_PREAD64, fd, address(data[..]), 5, 0) == 5 && data[..5] == expected;
}

fn shared_aliases(source: u64, alias: u64) -> bool {
    let mapped = call(knix_abi::SYS_MMAP, 0, 4096, 3, 1, source);
    if mapped < 0 { return false; }
    let first = mapped as u64;
    defer call(knix_abi::SYS_MUNMAP, first, 4096);
    let second = call(knix_abi::SYS_MMAP, 0, 4096, 1, 1, alias);
    if second < 0 { return false; }
    defer call(knix_abi::SYS_MUNMAP, second as u64, 4096);
    knix_fixture_copy_memory(first, address("World"), 5);
    var bytes: u8[5] = [0; 5];
    knix_fixture_copy_memory(address(bytes[..]), second as u64, 5);
    if bytes[..] != "World" { return false; }
    knix_fixture_copy_memory(first, address("Hello"), 5);
    return call(knix_abi::SYS_MSYNC, first, 4096, 4) == 0;
}

fn check_aliases() -> i32 {
    let source = open(SOURCE, 0xc2);
    if source < 0 || call(knix_abi::SYS_WRITE, source as u64, address("hello"), 5) != 5 ||
       call(knix_abi::SYS_MKDIR, address(DIRECTORY), 0x1ff) != 0 { return 90; }
    let dir = open(DIRECTORY, 0x210000);
    if dir < 0 || link(SOURCE, SIBLING) != 0 ||
       call(knix_abi::SYS_LINKAT, AT_FDCWD, address(SIBLING), dir as u64, address("alias\0"), 0) != 0 { return 91; }
    let fd = source as u64;
    let inode = info(knix_abi::SYS_FSTAT, fd).inode;
    let alias = open(ALIAS, 2);
    if alias < 0 || !matches(SOURCE, inode, 3) || !matches(SIBLING, inode, 3) || !matches(ALIAS, inode, 3) ||
       call(knix_abi::SYS_PWRITE64, alias as u64, address("Hello"), 5, 0) != 5 ||
       !data_equals(fd, "Hello") || call(knix_abi::SYS_FCHMOD, alias as u64, 0x1a0) != 0 ||
       info(knix_abi::SYS_STAT, address(SOURCE)).mode != 0x81a0 { return 92; }
    if !shared_aliases(fd, alias as u64) { return 110; }
    if call(knix_abi::SYS_RENAME, address(SOURCE), address(SIBLING)) != 0 ||
       !matches(SOURCE, inode, 3) || !matches(SIBLING, inode, 3) { return 111; }
    if link(SOURCE, SIBLING) != knix_abi::ERR_EXIST ||
       link(DIRECTORY, "/work/no-directory-link\0") != knix_abi::ERR_PERM ||
       link(SOURCE, "/work/missing-link/\0") != knix_abi::ERR_NOENT ||
       link("/granted.txt\0", "/work/no-cross-mount\0") != knix_abi::ERR_XDEV ||
       call(knix_abi::SYS_LINKAT, fd, address("\0"), dir as u64, address("empty\0"), AT_EMPTY_PATH) != knix_abi::ERR_NOENT ||
       call(knix_abi::SYS_LINKAT, AT_FDCWD, address(SOURCE), dir as u64, address("flags\0"), 0x8000) != knix_abi::ERR_INVAL {
        return 93;
    }
    if call(knix_abi::SYS_RENAME, address(SOURCE), address(SAVED)) != 0 ||
       unlink(SIBLING) != 0 || !matches(SAVED, inode, 2) ||
       info(knix_abi::SYS_FSTAT, alias as u64).links != 2 {
        return 94;
    }
    return 0;
}

fn check_persistence() -> i32 {
    let base = open(SAVED);
    let alias = open(ALIAS);
    if base < 0 || alias < 0 { return 95; }
    let fd = base as u64;
    let other = alias as u64;
    let inode = info(knix_abi::SYS_FSTAT, fd).inode;
    if !data_equals(other, "Hello") || !matches(ALIAS, inode, 2) ||
       call(knix_abi::SYS_SYMLINK, address(SAVED), address(SYMBOLIC)) != 0 ||
       link(SYMBOLIC, SYMBOLIC_ALIAS) != 0 { return 96; }
    let symlink = info(knix_abi::SYS_LSTAT, address(SYMBOLIC));
    var target: u8[16] = [0; 16];
    let followed = "/work/hard-followed\0";
    if symlink.mode != 0xa1ff || !matches(SYMBOLIC_ALIAS, symlink.inode, 2) ||
       call(knix_abi::SYS_READLINK, address(SYMBOLIC_ALIAS), address(target[..]), target.len as u64) != SAVED.len - 1 ||
       target[..] != "/work/hard-saved" ||
       call(knix_abi::SYS_LINKAT, AT_FDCWD, address(SYMBOLIC), AT_FDCWD, address(followed), AT_SYMLINK_FOLLOW) != 0 ||
       !matches(followed, inode, 3) { return 97; }
    if unlink(SAVED) != 0 { return 103; }
    if unlink(followed) != 0 { return 104; }
    if unlink(ALIAS) != 0 { return 105; }
    let removed = info(knix_abi::SYS_FSTAT, fd);
    if removed.inode != inode { return 106; }
    if removed.links != 0 { return 107; }
    if !data_equals(other, "Hello") { return 108; }
    if call(knix_abi::SYS_CLOSE, fd) != 0 || call(knix_abi::SYS_CLOSE, other) != 0 ||
       unlink(SYMBOLIC_ALIAS) != 0 || unlink(SYMBOLIC) != 0 ||
       call(knix_abi::SYS_RMDIR, address(DIRECTORY)) != 0 { return 109; }
    return 0;
}

fn check_root() -> i32 {
    if open(PRIVATE, 0xc2) < 0 || open(PUBLIC, 0xc2) < 0 ||
       call(knix_abi::SYS_CHOWN, address(PRIVATE), 4200, 700) != 0 ||
       call(knix_abi::SYS_CHOWN, address(PUBLIC), 4200, 700) != 0 ||
       call(knix_abi::SYS_CHMOD, address(PUBLIC), 0x1b6) != 0 { return 99; }
    let path = open(PUBLIC, 0x200000);
    if path < 0 || call(knix_abi::SYS_LINKAT, path as u64, address("\0"), AT_FDCWD,
                         address(SIBLING), AT_EMPTY_PATH) != 0 ||
       !matches(SIBLING, info(knix_abi::SYS_STAT, address(PUBLIC)).inode, 2) ||
       unlink(SIBLING) != 0 { return 100; }
    return 0;
}

fn check_nonowner() -> i32 {
    if link(PRIVATE, SIBLING) != knix_abi::ERR_PERM || link(PUBLIC, SIBLING) != 0 ||
       !matches(SIBLING, info(knix_abi::SYS_STAT, address(PUBLIC)).inode, 2) ||
       unlink(SIBLING) != 0 || unlink(PUBLIC) != 0 || unlink(PRIVATE) != 0 { return 101; }
    return 0;
}

fn check_outside() -> i32 {
    let path = "/work/external\0";
    var words: u64[18] = [0; 18];
    if open(path) != knix_abi::ERR_ACCES || open(path, 0x202) != knix_abi::ERR_ACCES ||
       call(knix_abi::SYS_STAT, address(path), address(bytes_of(words))) != knix_abi::ERR_ACCES ||
       link(path, SIBLING) != knix_abi::ERR_ACCES || unlink(path) != knix_abi::ERR_ACCES { return 102; }
    return 0;
}

export fn knix_fixture_main(argc: i32) -> i32 {
    if argc == 1 { return check_aliases(); }
    if argc == 2 { return check_persistence(); }
    if argc == 3 { return check_root(); }
    if argc == 4 { return check_nonowner(); }
    return check_outside();
}
