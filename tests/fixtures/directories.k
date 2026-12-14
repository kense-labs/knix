import knix_core from "../../src";
import knix_core.platform.host_file;
import knix_core.platform.linux_file;
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_statfs;

let AT_FDCWD: i32 = -100;
let AT_EMPTY_PATH: u64 = 0x1000;
let DIRECTORY: u32 = 0x4000;
let REGULAR_FILE: u32 = 0x8000;
let DT_DIRECTORY: u8 = 4;
let DT_REGULAR: u8 = 8;
let PAGE_BYTES: u64 = 4096;
let RECORD_BYTES: u64 = 24;

struct FileIdentity {
    pad 8,
    inode: u64 = 0,
    arm_mode: u32 = 0,
    pad 4,
    x64_mode: u32 = 0,
    pad 116,
}

struct DirectoryRecord {
    inode: u64 = 0,
    cookie: i64 = 0,
    length: u16 = 0,
    kind: u8 = 0,
    name: u8[5] = [0; 5],
}

extern fn opendir(path: u64) -> u64;
extern fn readdir(stream: u64) -> u64;
extern fn closedir(stream: u64) -> i32;
extern fn knix_fixture_errno() -> i32;
extern fn knix_fixture_errno_address() -> u64;
extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);

fn is_aarch64() -> bool { return knix_linux_kernel::machine() == knix_linux_kernel::AARCH64; }
fn directory_flag() -> u64 { return if is_aarch64() { 0x4000 } else { 0x10000 }; }

fn open_at(fd: i32, path: u64, flags: u64 = 0) -> i32 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(257, 56), fd as! u64, path, flags) as i32;
}

fn open_path(fd: i32, path: const u8[:], flags: u64 = 0) -> i32 {
    return open_at(fd, knix_linux_kernel::buffer_address(path), flags);
}

fn identity(fd: i32, path: const u8[:] = "", flags: u64 = 0) -> i64, u64, u32 {
    var info: FileIdentity[1] = [FileIdentity {}];
    let address = knix_linux_kernel::buffer_address(bytes_of(info));
    let result = if path.len == 0 {
        knix_linux_kernel::invoke(knix_linux_kernel::number(5, 80), fd as! u64, address)
    } else {
        knix_linux_kernel::invoke(knix_linux_kernel::number(262, 79), fd as! u64,
                                  knix_linux_kernel::buffer_address(path), address, flags)
    };
    let mode = if is_aarch64() { info[0].arm_mode } else { info[0].x64_mode };
    return result, info[0].inode, mode & 0xf000;
}

fn seek(fd: i32, origin: u64) -> i64 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(8, 62), fd as! u64, 0, origin);
}

fn read(fd: i32, out: u8[:]) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(knix_linux_kernel::number(0, 63), fd as! u64,
                                                knix_linux_kernel::buffer_address(out), out.len as u64, 0, 0, 0);
}

fn getdents(fd: i32, address: u64, count: u64 = RECORD_BYTES) -> i64 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(217, 61), fd as! u64, address, count);
}

fn matches(name: const u8[:], expected: const u8[:]) -> bool {
    for i in expected.len {
        if name[i] != expected[i] { return false; }
    }
    return true;
}

fn same_name(first: const u8[:], second: const u8[:]) -> bool {
    for i in first.len {
        if first[i] != second[i] { return false; }
        if first[i] == 0 { return true; }
    }
    return true;
}

fn check_listing(path: u64, directory: u64, file: u64, child: u64) -> bool {
    let stream = opendir(path);
    if stream == 0 { return false; }
    var seen: u32 = 0;
    var zero: i32[1] = [0];
    knix_fixture_copy_memory(knix_fixture_errno_address(), knix_linux_kernel::buffer_address(bytes_of(zero)), 4);
    var record: DirectoryRecord[1] = [DirectoryRecord {}];
    let address = knix_linux_kernel::buffer_address(bytes_of(record));
    var entry = readdir(stream);
    while entry != 0 {
        knix_fixture_copy_memory(address, entry, RECORD_BYTES);
        let name = record[0].name[..];
        let kind = record[0].kind;
        let inode = record[0].inode;
        let bit: u32 = if matches(name, ".\0") && kind == DT_DIRECTORY && inode == directory { 1 }
                       else if matches(name, "..\0") && kind == DT_DIRECTORY { 2 }
                       else if matches(name, "top\0") && kind == DT_REGULAR && inode == file { 4 }
                       else if matches(name, "sub\0") && kind == DT_DIRECTORY && inode == child { 8 }
                       else { 0 };
        if bit == 0 || (seen & bit) != 0 { break; }
        seen |= bit;
        entry = readdir(stream);
    }
    let complete = entry == 0 && knix_fixture_errno() == 0;
    return closedir(stream) == 0 && complete && seen == 15;
}

fn check_filesystem(path: u64, file: i32, guest: bool) -> bool {
    var by_path: u64[16] = [255; 16];
    var by_fd: u64[16] = [255; 16];
    let path_out = knix_linux_kernel::buffer_address(bytes_of(by_path));
    let fd_out = knix_linux_kernel::buffer_address(bytes_of(by_fd));
    let statfs = knix_linux_kernel::number(137, 43);
    let fstatfs = knix_linux_kernel::number(138, 44);
    if knix_linux_kernel::invoke(statfs, path, path_out) != 0 ||
       knix_linux_kernel::invoke(fstatfs, file as u64, fd_out) != 0 ||
       knix_linux_kernel::invoke(fstatfs, file as u64, 0) != -14 ||
       by_path[0] != by_fd[0] || by_path[1] == 0 || by_path[1] != by_fd[1] ||
       by_path[2] != by_fd[2] || by_path[7] != by_fd[7] || by_fd[15] != 255 { return false; }
    return !guest || (by_path[0] == knix_statfs::RAMFS && by_path[2] > 0 && by_path[3] == 0 &&
                       by_fd[4] == 0 && (by_fd[10] & knix_statfs::READ_ONLY) != 0);
}

fn check_cursor(fd: i32, guest: bool) -> bool {
    // Each filesystem chooses its own record order. Open a separate cursor for comparison.
    let baseline = open_path(fd, ".\0", directory_flag() | knix_linux_kernel::CLOSE_ON_EXEC);
    if baseline < 0 { return false; }
    var expected: DirectoryRecord[2] = [DirectoryRecord {}; 2];
    let expected_address = knix_linux_kernel::buffer_address(bytes_of(expected));
    let initial = getdents(baseline, expected_address);
    let following = getdents(baseline, expected_address + RECORD_BYTES);
    let record_size = RECORD_BYTES as i64;
    if knix_host_file::close(baseline) != 0 || initial != record_size || following != record_size { return false; }
    if guest && (!matches(expected[0].name[..], ".\0") || !matches(expected[1].name[..], "..\0")) { return false; }

    var record: DirectoryRecord[1] = [DirectoryRecord {}];
    let address = knix_linux_kernel::buffer_address(bytes_of(record));
    if getdents(fd, address, 1) != -22 || getdents(fd, 0) != -14 { return false; }
    let length = 2 * PAGE_BYTES;
    let mapped = knix_linux_kernel::invoke(knix_linux_kernel::number(9, 222), 0, length, 3, 0x22, 0xffffffffffffffff);
    if mapped < 0 { return false; }
    let pages = mapped as u64;
    if knix_linux_kernel::invoke(knix_linux_kernel::number(10, 226), pages + PAGE_BYTES, PAGE_BYTES, 0) != 0 {
        return false;
    }
    let edge = pages + PAGE_BYTES - RECORD_BYTES;
    let first = getdents(fd, edge, 2 * RECORD_BYTES);
    knix_fixture_copy_memory(address, edge, RECORD_BYTES);
    if knix_linux_kernel::invoke(knix_linux_kernel::number(11, 215), pages, length) != 0 || first != record_size ||
       !same_name(record[0].name[..], expected[0].name[..]) { return false; }

    let copy = knix_linux_kernel::invoke(knix_linux_kernel::number(32, 23), fd as! u64) as i32;
    if copy < 0 || seek(copy, 1) != record[0].cookie { return false; }
    if getdents(copy, address) != record_size || !same_name(record[0].name[..], expected[1].name[..]) { return false; }
    return seek(fd, 1) == record[0].cookie && seek(copy, 0) == 0 && seek(fd, 1) == 0 && knix_host_file::close(copy) == 0;
}

export fn knix_fixture_main(argc: i32, argv: const u64[3]&) -> i32 {
    if argc < 2 { return 90; }
    let path = argv[1];
    let guest = argc > 2;
    let dir = open_at(AT_FDCWD, path, directory_flag() | knix_linux_kernel::CLOSE_ON_EXEC);
    let root_status, root_inode, root_type = identity(dir);
    if dir < 0 || root_status != 0 || root_type != DIRECTORY { return 91; }
    let top_status, top_inode, top_type = identity(dir, "top\0");
    let sub_status, sub_inode, sub_type = identity(dir, "sub/\0");
    if top_status != 0 || top_type != REGULAR_FILE || sub_status != 0 || sub_type != DIRECTORY { return 92; }

    let child = open_path(dir, "./sub//\0", directory_flag());
    let parent_status, parent_inode, _ = identity(child, "..\0");
    let empty_status, empty_inode, _ = identity(child, "\0", AT_EMPTY_PATH);
    if child < 0 || parent_status != 0 || parent_inode != root_inode || empty_status != 0 || empty_inode != sub_inode {
        return 93;
    }
    let file = open_path(child, "../top\0");
    var first: u8[1] = [0];
    let file_status, file_inode, _ = identity(file);
    if file < 0 || read(file, first[..]) != 1 || first[0] != 'a' || file_status != 0 || file_inode != top_inode { return 94; }
    let item = open_path(child, "two\0");
    if item < 0 || read(item, first[..]) != 1 || first[0] != 'a' || knix_host_file::close(item) != 0 { return 95; }

    if open_path(file, "one\0") != -20 || open_path(dir, "top\0", directory_flag()) != -20 ||
       open_path(dir, "top/\0") != -20 || open_path(dir, "missing/../top\0") != -2 || read(dir, first[..]) != -21 ||
       getdents(file, knix_linux_kernel::buffer_address(first[..]), 1) != -20 { return 96; }
    if !check_cursor(dir, guest) { return 97; }
    if !check_listing(path, root_inode, top_inode, sub_inode) { return 98; }
    if !check_filesystem(path, file, guest) { return 102; }
    if guest {
        // The guest has a synthetic status file, but no access to the host's proc tree.
        let status = open_path(child, "../../proc/self/status\0");
        var prefix: u8[14] = [0; 14];
        if status < 0 || read(status, prefix[..]) != prefix.len ||
           !matches(prefix[..], "Name:\tkrun-job") || knix_host_file::close(status) != 0 { return 103; }
        if open_path(child, "../../proc/self/auxv\0") != -2 || open_path(dir, "top\0", 1) != -30 { return 99; }
    }
    if knix_host_file::close(child) != 0 || knix_host_file::close(file) != 0 || knix_host_file::close(dir) != 0 { return 100; }
    let message = "guest directory snapshots passed\n";
    return if knix_linux_file::write(1, message) == message.len { 42 } else { 101 };
}
