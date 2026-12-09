import platform.host_file;
import platform.linux_file;
import platform.linux_kernel;

namespace knix_linux_ro_mounts;

let S_IFMT: u32 = 0xf000;
let S_IFDIR: u32 = 0x4000;
let S_IFREG: u32 = 0x8000;
let S_IFLNK: u32 = 0xa000;
let F_DUPFD_CLOEXEC: u64 = 1030;
let ERR_NOENT: i32 = -2;
let ERR_NOTDIR: i32 = -20;
let ERR_INVAL: i32 = -22;
let ERR_NAMETOOLONG: i32 = -36;
let ERR_LOOP: i32 = -40;

struct HostStat {
    inode: u64 = 0,
    mode: u32 = 0,
    size: i64 = 0,
    is_dir: bool = false,
    is_reg: bool = false,
    is_link: bool = false,
}

// Linux stat buffer covering both x86-64 and aarch64 through st_size.
struct LinuxStatFull {
    dev: u64 = 0,
    ino: u64 = 0,
    mode_aarch64: u32 = 0,
    nlink_aarch64: u32 = 0,
    mode_x86_64: u32 = 0,
    uid: u32 = 0,
    gid: u32 = 0,
    pad 12,
    size: i64 = 0,
    pad 88,
}

fn dir_flag() -> u64 {
    return if knix_linux_kernel::machine() == knix_linux_kernel::AARCH64 { 0x4000 } else { 0x10000 };
}

fn nofollow_flag() -> u64 {
    return if knix_linux_kernel::machine() == knix_linux_kernel::AARCH64 { 0x8000 } else { 0x20000 };
}

fn open_root(host_path: const u8[:]) -> i32 {
    if host_path.len == 0 || host_path.len >= knix_host_file::HOST_PATH_BYTES { return ERR_INVAL; }
    var terminated: u8[knix_host_file::HOST_PATH_BYTES] = [0; knix_host_file::HOST_PATH_BYTES];
    for i in host_path.len {
        if host_path[i] == 0 { return ERR_INVAL; }
        terminated[i] = host_path[i];
    }
    let flags = knix_linux_kernel::CLOSE_ON_EXEC | knix_linux_file::NONBLOCK |
                knix_linux_file::NO_CONTROLLING_TTY | dir_flag();
    let address = knix_linux_kernel::buffer_address(terminated[..host_path.len + 1]);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(257, 56),
                                     knix_linux_file::AT_FDCWD as! u64, address, flags) as i32;
}

fn open_component(dirfd: i32, name: const u8[:], directory_only: bool) -> i32 {
    if name.len == 0 || name.len >= 256 || name == "." || name == ".." { return ERR_INVAL; }
    var terminated: u8[256] = [0; 256];
    for i in name.len {
        if name[i] == 0 || name[i] == 47 { return ERR_INVAL; }
        terminated[i] = name[i];
    }
    let flags = knix_linux_kernel::CLOSE_ON_EXEC | knix_linux_file::NONBLOCK |
                knix_linux_file::NO_CONTROLLING_TTY | nofollow_flag() |
                (if directory_only { dir_flag() } else { 0 });
    let address = knix_linux_kernel::buffer_address(terminated[..name.len + 1]);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(257, 56),
                                     dirfd as! u64, address, flags) as i32;
}

fn readlink_component(dirfd: i32, name: const u8[:], out: u8[:]) -> i64 {
    if name.len == 0 || name.len >= 256 || out.len == 0 { return ERR_INVAL; }
    var terminated: u8[256] = [0; 256];
    for i in name.len {
        if name[i] == 0 || name[i] == 47 { return ERR_INVAL; }
        terminated[i] = name[i];
    }
    let name_addr = knix_linux_kernel::buffer_address(terminated[..name.len + 1]);
    let out_addr = knix_linux_kernel::buffer_address(out);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(267, 78),
                                     dirfd as! u64, name_addr, out_addr, out.len as u64);
}

fn reopen_dir(dirfd: i32) -> i32 {
    let dot: u8[2] = [46, 0];
    let flags = knix_linux_kernel::CLOSE_ON_EXEC | knix_linux_file::NONBLOCK |
                knix_linux_file::NO_CONTROLLING_TTY | dir_flag();
    let address = knix_linux_kernel::buffer_address(dot[..]);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(257, 56),
                                     dirfd as! u64, address, flags) as i32;
}

fn fstat_fd(fd: i32, out: HostStat&) -> i32 {
    let host = knix_linux_kernel::machine();
    if host == 0 { return knix_linux_kernel::ERR_NOSYS as i32; }
    let x86_64 = host == knix_linux_kernel::X86_64;
    let number: u32 = if x86_64 { 5 } else { 80 };
    var record: LinuxStatFull[1] = [LinuxStatFull {}];
    let address = knix_linux_kernel::buffer_address(bytes_of(record));
    let status = knix_linux_kernel::invoke(number, fd as! u64, address);
    if status < 0 { return status as i32; }
    let mode = if x86_64 { record[0].mode_x86_64 } else { record[0].mode_aarch64 };
    let kind = mode & S_IFMT;
    out = HostStat {
        inode: record[0].ino,
        mode: mode,
        size: record[0].size,
        is_dir: kind == S_IFDIR,
        is_reg: kind == S_IFREG,
        is_link: kind == S_IFLNK,
    };
    return 0;
}

fn fstatat_component(dirfd: i32, name: const u8[:], out: HostStat&) -> i32 {
    let host = knix_linux_kernel::machine();
    if host == 0 { return knix_linux_kernel::ERR_NOSYS as i32; }
    if name.len == 0 || name.len >= 256 || name == "." || name == ".." { return ERR_INVAL; }
    var terminated: u8[256] = [0; 256];
    for i in name.len {
        if name[i] == 0 || name[i] == 47 { return ERR_INVAL; }
        terminated[i] = name[i];
    }
    let x86_64 = host == knix_linux_kernel::X86_64;
    let number: u32 = if x86_64 { 262 } else { 79 };
    var record: LinuxStatFull[1] = [LinuxStatFull {}];
    let name_addr = knix_linux_kernel::buffer_address(terminated[..name.len + 1]);
    let stat_addr = knix_linux_kernel::buffer_address(bytes_of(record));
    let status = knix_linux_kernel::invoke(number, dirfd as! u64, name_addr, stat_addr, 0x100);
    if status < 0 { return status as i32; }
    let mode = if x86_64 { record[0].mode_x86_64 } else { record[0].mode_aarch64 };
    let kind = mode & S_IFMT;
    out = HostStat {
        inode: record[0].ino,
        mode: mode,
        size: record[0].size,
        is_dir: kind == S_IFDIR,
        is_reg: kind == S_IFREG,
        is_link: kind == S_IFLNK,
    };
    return 0;
}

fn read_at(fd: i32, data: u8[:], offset: i64) -> i64 {
    return knix_linux_file::read_at(fd, data, offset);
}

fn seek(fd: i32, offset: i64, whence: u64) -> i64 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(8, 62),
                                     fd as! u64, offset as! u64, whence);
}

fn getdents64(fd: i32, buffer: u8[:]) -> i64 {
    if buffer.len == 0 { return 0; }
    let address = knix_linux_kernel::buffer_address(buffer);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(217, 61),
                                     fd as! u64, address, buffer.len as u64);
}

fn close_fd(fd: i32) {
    if fd >= 0 { knix_host_file::close(fd); }
}
