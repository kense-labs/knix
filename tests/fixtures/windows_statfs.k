import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_statfs;
import knix_core.shim.linux_x86_64.syscall;

let CWD: u64 = 0xffffff9c;
let FILE = "/work/fs-volume.bin\0";
let LINK = "/work/fs-volume-link\0";
let SNAPSHOT = "/snapshot/probe\0";
let MOUNTINFO = "/proc/self/mountinfo\0";

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, 0, 0);
}

fn open(path: const u8[:], flags: u64 = 0) -> i64 {
    return call(knix_abi::SYS_OPENAT, CWD, address(path), flags, 0x180);
}

fn stat(path: const u8[:], words: u64[16]&) -> i64 {
    return call(knix_abi::SYS_STATFS, address(path), address(bytes_of(words)));
}

fn fstat(fd: u64, words: u64[16]&) -> i64 {
    return call(knix_abi::SYS_FSTATFS, fd, address(bytes_of(words)));
}

fn same_mount(a: const u64[16]&, b: const u64[16]&) -> bool {
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[7] == b[7] &&
           a[8] == b[8] && a[9] == b[9] && a[10] == b[10];
}

fn contains(data: const u8[:], needle: const u8[:]) -> bool {
    if needle.len > data.len { return false; }
    for i in data.len - needle.len + 1 { if data[i..i + needle.len] == needle { return true; } }
    return false;
}

fn read_table(path: const u8[:], out: u8[:]) -> i64 {
    let fd = open(path);
    if fd < 0 { return fd; }
    defer call(knix_abi::SYS_CLOSE, fd as u64);
    let size = call(knix_abi::SYS_READ, fd as u64, address(out), out.len as u64);
    if size > 0 && call(knix_abi::SYS_READ, fd as u64, address(out), 1) != 0 { return -1; }
    return size;
}

fn mount_tables(mounted: bool) -> bool {
    var info: u8[768] = [0; 768];
    let size = read_table(MOUNTINFO, info[..]);
    if size <= 0 { return false; }
    let table = info[..size];
    if !contains(table, "1 1 0:0 / / ro,nosuid,nodev - ramfs snapshot ro\n") ||
       !contains(table, "3 2 0:2 / /dev/pts") || !contains(table, "4 1 0:3 / /proc") ||
       contains(table, " / /work ") != mounted || open(MOUNTINFO, 1) != knix_abi::ERR_ROFS { return false; }
    var alias: u8[768] = [0; 768];
    let one = read_table("/proc/self/mounts\0", info[..]);
    let two = read_table("/proc/mounts\0", alias[..]);
    if one <= 0 || one != two || info[..one] != alias[..two] || contains(info[..one], "workspace /work ntfs rw") != mounted {
        return false;
    }
    var stats: u64[16] = [0; 16];
    if stat(MOUNTINFO, stats) != 0 || stats[0] != knix_statfs::PROC { return false; }
    var statx: u64[32] = [0; 32];
    let path = if mounted { "/work\0" } else { MOUNTINFO };
    return knix_linux_kernel::knix_linux_syscall(knix_abi::SYS_STATX as u32, CWD, address(path),
                                                0, 0x1000, address(bytes_of(statx)), 0) == 0 &&
           (statx[0] & 0x1000) != 0 && statx[18] == (if mounted { 5 } else { 4 });
}

fn virtual_checks() -> i32 {
    var root: u64[16] = [255; 16];
    var other: u64[16] = [0; 16];
    if stat("/\0", root) != 0 || root[0] != knix_statfs::RAMFS || root[1] != 4096 ||
       root[2] == 0 || root[3] != 0 || root[4] != 0 || root[9] != 4096 ||
       (root[10] & (knix_statfs::VALID | knix_statfs::READ_ONLY)) != 0x21 ||
       root[11] != 0 || root[12] != 0 || root[13] != 0 || root[14] != 0 || root[15] != 255 ||
       stat(SNAPSHOT, other) != 0 || !same_mount(root, other) { return 120; }
    let fd = open(SNAPSHOT, 0x200000);
    if fd < 0 { return 121; }
    defer call(knix_abi::SYS_CLOSE, fd as u64);
    if fstat(fd as u64, other) != 0 || !same_mount(root, other) ||
       call(knix_abi::SYS_FSTATFS, fd as u64, 0) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_FSTATFS, 0xffffffff, 0) != knix_abi::ERR_BADF ||
       call(knix_abi::SYS_STATFS, 0, address(bytes_of(other))) != knix_abi::ERR_FAULT ||
       stat("\0", other) != knix_abi::ERR_NOENT || stat("/missing\0", other) != knix_abi::ERR_NOENT ||
       stat("/snapshot/probe/child\0", other) != knix_abi::ERR_NOTDIR { return 122; }
    if stat("/dev/null\0", other) != 0 || other[0] != knix_statfs::TMPFS ||
       stat("/dev/pts\0", other) != 0 || other[0] != knix_statfs::DEVPTS ||
       stat("/dev/pts/9\0", other) != knix_abi::ERR_NOENT { return 123; }
    var pipe: u32[2] = [0; 2];
    if call(knix_abi::SYS_PIPE, address(bytes_of(pipe))) != 0 { return 124; }
    defer call(knix_abi::SYS_CLOSE, pipe[0]);
    defer call(knix_abi::SYS_CLOSE, pipe[1]);
    if fstat(pipe[0], other) != 0 || other[0] != knix_statfs::PIPEFS { return 125; }
    let poll = call(knix_abi::SYS_EPOLL_CREATE1);
    if poll < 0 { return 126; }
    defer call(knix_abi::SYS_CLOSE, poll as u64);
    if fstat(poll as u64, other) != 0 || other[0] != knix_statfs::ANON_INODE_FS { return 127; }
    return 0;
}

fn workspace_checks() -> i32 {
    var volume: u64[16] = [0; 16];
    var other: u64[16] = [0; 16];
    if stat("/work\0", volume) != 0 || volume[0] != knix_statfs::NTFS || volume[1] == 0 ||
       volume[2] == 0 || volume[4] > volume[3] || volume[3] > volume[2] ||
       volume[8] != 255 || volume[9] != volume[1] ||
       (volume[10] & (knix_statfs::READ_ONLY | knix_statfs::NO_EXEC)) != knix_statfs::NO_EXEC { return 128; }
    let created = open(FILE, 0xc2);
    if created < 0 { return 129; }
    defer call(knix_abi::SYS_CLOSE, created as u64);
    defer call(knix_abi::SYS_UNLINK, address(FILE));
    let fd = open(FILE, 0x200000);
    if fd < 0 { return 130; }
    defer call(knix_abi::SYS_CLOSE, fd as u64);
    if fstat((fd as u64) | 0x100000000, other) != 0 || !same_mount(volume, other) ||
       stat(FILE, other) != 0 || !same_mount(volume, other) ||
       stat("/work/fs-volume.bin/\0", other) != knix_abi::ERR_NOTDIR ||
       call(knix_abi::SYS_CHDIR, address("/work\0")) != 0 || stat("fs-volume.bin\0", other) != 0 ||
       !same_mount(volume, other) { return 131; }
    if call(knix_abi::SYS_SYMLINK, address(SNAPSHOT), address(LINK)) != 0 { return 132; }
    defer call(knix_abi::SYS_UNLINK, address(LINK));
    let link = open(LINK, 0x220000);
    if link < 0 { return 133; }
    defer call(knix_abi::SYS_CLOSE, link as u64);
    if stat(LINK, other) != 0 || other[0] != knix_statfs::RAMFS ||
       fstat(link as u64, other) != 0 || !same_mount(volume, other) { return 134; }
    if call(knix_abi::SYS_UNLINK, address(FILE)) != 0 || stat(FILE, other) != knix_abi::ERR_NOENT ||
       fstat(fd as u64, other) != 0 || !same_mount(volume, other) { return 135; }
    return 0;
}

export fn knix_fixture_main(argc: i32) -> i32 {
    let mounted = argc != 1;
    if !mount_tables(mounted) { return 137; }
    if !mounted { return virtual_checks(); }
    return workspace_checks();
}
