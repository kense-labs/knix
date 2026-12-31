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
    nlink: u32 = 1,
    size: i64 = 0,
    atime_sec: i64 = 0,
    atime_nsec: u32 = 0,
    mtime_sec: i64 = 0,
    mtime_nsec: u32 = 0,
    ctime_sec: i64 = 0,
    ctime_nsec: u32 = 0,
    is_dir: bool = false,
    is_reg: bool = false,
    is_link: bool = false,
}

// Linux stat buffer covering both x86-64 (144 bytes) and aarch64 (128 bytes).
struct LinuxStatFull {
    dev: u64 = 0,
    ino: u64 = 0,
    word16_lo: u32 = 0,
    word16_hi: u32 = 0,
    mode_x86_64: u32 = 0,
    uid: u32 = 0,
    gid: u32 = 0,
    pad 12,
    size: i64 = 0,
    pad 16,
    atime_sec: i64 = 0,
    atime_nsec: i64 = 0,
    mtime_sec: i64 = 0,
    mtime_nsec: i64 = 0,
    ctime_sec: i64 = 0,
    ctime_nsec: i64 = 0,
    pad 24,
}

fn dir_flag() -> u64 {
    return if knix_linux_kernel::machine() == knix_linux_kernel::AARCH64 { 0x4000 } else { 0x10000 };
}

fn nofollow_flag() -> u64 {
    return if knix_linux_kernel::machine() == knix_linux_kernel::AARCH64 { 0x8000 } else { 0x20000 };
}

fn clear_host_umask() {
    knix_linux_kernel::invoke(knix_linux_kernel::number(95, 166), 0);
}

fn copy_component(name: const u8[:], out: u8[256]&) -> bool {
    if name.len == 0 || name.len >= 256 || name == "." || name == ".." { return false; }
    for i in name.len {
        if name[i] == 0 || name[i] == 47 { return false; }
        out[i] = name[i];
    }
    out[name.len] = 0;
    return true;
}

fn decode_stat(record: const LinuxStatFull&, x86_64: bool) -> HostStat {
    let mode = if x86_64 { record.mode_x86_64 } else { record.word16_lo };
    let nlink = if x86_64 { record.word16_lo } else { record.word16_hi };
    let kind = mode & S_IFMT;
    return HostStat {
        inode: record.ino,
        mode: mode,
        nlink: if nlink > 0 { nlink } else { 1 },
        size: record.size,
        atime_sec: record.atime_sec,
        atime_nsec: record.atime_nsec as u32,
        mtime_sec: record.mtime_sec,
        mtime_nsec: record.mtime_nsec as u32,
        ctime_sec: record.ctime_sec,
        ctime_nsec: record.ctime_nsec as u32,
        is_dir: kind == S_IFDIR,
        is_reg: kind == S_IFREG,
        is_link: kind == S_IFLNK,
    };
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

// Keep the advisory lock on the same open directory description as the
// mount. Closing the last reference releases it, including on process exit.
fn lock_workspace(fd: i32, exclusive: bool) -> bool {
    let shared: u64 = 1;
    let unique: u64 = 2;
    let nonblocking: u64 = 4;
    let operation = if exclusive { unique } else { shared };
    return knix_linux_kernel::invoke(knix_linux_kernel::number(73, 32), fd as u64, operation | nonblocking) == 0;
}

fn open_component(dirfd: i32, name: const u8[:], directory_only: bool) -> i32 {
    return open_component_rw(dirfd, name, 0, false, false, false, directory_only, 0);
}

fn open_component_rw(dirfd: i32, name: const u8[:], accmode: u64, create: bool, excl: bool,
                     trunc: bool, directory_only: bool, mode: u32) -> i32 {
    var terminated: u8[256] = [0; 256];
    if !copy_component(name, terminated) { return ERR_INVAL; }
    var flags = (accmode & 3) | knix_linux_kernel::CLOSE_ON_EXEC | knix_linux_file::NONBLOCK |
                knix_linux_file::NO_CONTROLLING_TTY | nofollow_flag();
    if create { flags |= 0x40; }
    if excl { flags |= 0x80; }
    if trunc { flags |= 0x200; }
    if directory_only { flags |= dir_flag(); }
    let address = knix_linux_kernel::buffer_address(terminated[..name.len + 1]);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(257, 56),
                                     dirfd as! u64, address, flags, mode & 0x1ff) as i32;
}

fn readlink_component(dirfd: i32, name: const u8[:], out: u8[:]) -> i64 {
    if out.len == 0 { return ERR_INVAL; }
    var terminated: u8[256] = [0; 256];
    if !copy_component(name, terminated) { return ERR_INVAL; }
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

// Linux x86-64 and AArch64 have the same leading 64-bit statfs fields.
// Only copy capacity counters. Filesystem identity and host flags stay private.
fn filesystem_capacity(fd: i32, record: u64[16]&) -> bool {
    if fd < 0 || knix_linux_kernel::machine() == 0 { return false; }
    let address = knix_linux_kernel::buffer_address(bytes_of(record));
    return knix_linux_kernel::invoke(knix_linux_kernel::number(138, 44), fd as! u64, address) == 0;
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
    out = decode_stat(record[0], x86_64);
    return 0;
}

fn fstatat_component(dirfd: i32, name: const u8[:], out: HostStat&) -> i32 {
    let host = knix_linux_kernel::machine();
    if host == 0 { return knix_linux_kernel::ERR_NOSYS as i32; }
    var terminated: u8[256] = [0; 256];
    if !copy_component(name, terminated) { return ERR_INVAL; }
    let x86_64 = host == knix_linux_kernel::X86_64;
    let number: u32 = if x86_64 { 262 } else { 79 };
    var record: LinuxStatFull[1] = [LinuxStatFull {}];
    let name_addr = knix_linux_kernel::buffer_address(terminated[..name.len + 1]);
    let stat_addr = knix_linux_kernel::buffer_address(bytes_of(record));
    let status = knix_linux_kernel::invoke(number, dirfd as! u64, name_addr, stat_addr, 0x100);
    if status < 0 { return status as i32; }
    out = decode_stat(record[0], x86_64);
    return 0;
}

fn read_at(fd: i32, data: u8[:], offset: i64) -> i64 {
    return knix_linux_file::read_at(fd, data, offset);
}

fn write_at(fd: i32, data: const u8[:], offset: i64) -> i64 {
    let address = knix_linux_kernel::buffer_address(data);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(18, 68), fd as! u64, address,
                                     data.len as u64, offset as! u64);
}

fn ftruncate_fd(fd: i32, length: i64) -> i32 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(77, 46), fd as! u64, length as! u64) as i32;
}

fn fsync_fd(fd: i32, datasync: bool) -> i32 {
    let call = if datasync { knix_linux_kernel::number(75, 83) } else { knix_linux_kernel::number(74, 82) };
    return knix_linux_kernel::invoke(call, fd as! u64) as i32;
}

fn mkdirat_component(dirfd: i32, name: const u8[:], mode: u32) -> i32 {
    var terminated: u8[256] = [0; 256];
    if !copy_component(name, terminated) { return ERR_INVAL; }
    let addr = knix_linux_kernel::buffer_address(terminated[..name.len + 1]);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(258, 34),
                                     dirfd as! u64, addr, mode & 0x1ff) as i32;
}

fn unlinkat_component(dirfd: i32, name: const u8[:], flags: u64) -> i32 {
    var terminated: u8[256] = [0; 256];
    if !copy_component(name, terminated) { return ERR_INVAL; }
    let addr = knix_linux_kernel::buffer_address(terminated[..name.len + 1]);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(263, 35),
                                     dirfd as! u64, addr, flags) as i32;
}

fn renameat2_component(old_dirfd: i32, old_name: const u8[:],
                       new_dirfd: i32, new_name: const u8[:], flags: u64) -> i32 {
    var old_buf: u8[256] = [0; 256];
    var new_buf: u8[256] = [0; 256];
    if !copy_component(old_name, old_buf) || !copy_component(new_name, new_buf) { return ERR_INVAL; }
    let old_addr = knix_linux_kernel::buffer_address(old_buf[..old_name.len + 1]);
    let new_addr = knix_linux_kernel::buffer_address(new_buf[..new_name.len + 1]);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(316, 276),
                                     old_dirfd as! u64, old_addr, new_dirfd as! u64, new_addr, flags) as i32;
}

fn symlinkat_component(target: const u8[:], dirfd: i32, name: const u8[:]) -> i32 {
    if target.len == 0 || target.len >= knix_host_file::HOST_PATH_BYTES { return ERR_INVAL; }
    var target_buf: u8[knix_host_file::HOST_PATH_BYTES] = [0; knix_host_file::HOST_PATH_BYTES];
    for i in target.len {
        if target[i] == 0 { return ERR_INVAL; }
        target_buf[i] = target[i];
    }
    var name_buf: u8[256] = [0; 256];
    if !copy_component(name, name_buf) { return ERR_INVAL; }
    let target_addr = knix_linux_kernel::buffer_address(target_buf[..target.len + 1]);
    let name_addr = knix_linux_kernel::buffer_address(name_buf[..name.len + 1]);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(266, 36),
                                     target_addr, dirfd as! u64, name_addr) as i32;
}

fn linkat_component(old_dirfd: i32, old_name: const u8[:], new_dirfd: i32, new_name: const u8[:]) -> i32 {
    var old_buf: u8[256] = [0; 256];
    var new_buf: u8[256] = [0; 256];
    if !copy_component(old_name, old_buf) || !copy_component(new_name, new_buf) { return ERR_INVAL; }
    let old_addr = knix_linux_kernel::buffer_address(old_buf[..old_name.len + 1]);
    let new_addr = knix_linux_kernel::buffer_address(new_buf[..new_name.len + 1]);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(265, 37),
                                     old_dirfd as! u64, old_addr, new_dirfd as! u64, new_addr, 0) as i32;
}

fn fchmod_fd(fd: i32, mode: u32) -> i32 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(91, 52),
                                     fd as! u64, mode & 0x1ff) as i32;
}

fn fchmodat_component(dirfd: i32, name: const u8[:], mode: u32) -> i32 {
    var terminated: u8[256] = [0; 256];
    if !copy_component(name, terminated) { return ERR_INVAL; }
    let addr = knix_linux_kernel::buffer_address(terminated[..name.len + 1]);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(268, 53),
                                     dirfd as! u64, addr, mode & 0x1ff) as i32;
}

fn utimensat_fd(fd: i32, has_times: bool, times: const u8[:]) -> i32 {
    let times_addr = if has_times { knix_linux_kernel::buffer_address(times) } else { 0 };
    return knix_linux_kernel::invoke(knix_linux_kernel::number(280, 88),
                                     fd as! u64, 0, times_addr, 0) as i32;
}

fn utimensat_component(dirfd: i32, name: const u8[:], has_times: bool, times: const u8[:], nofollow: bool) -> i32 {
    var terminated: u8[256] = [0; 256];
    if !copy_component(name, terminated) { return ERR_INVAL; }
    let addr = knix_linux_kernel::buffer_address(terminated[..name.len + 1]);
    let times_addr = if has_times { knix_linux_kernel::buffer_address(times) } else { 0 };
    return knix_linux_kernel::invoke(knix_linux_kernel::number(280, 88),
                                     dirfd as! u64, addr, times_addr, if nofollow { 0x100 } else { 0 }) as i32;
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

fn memfd_create(allow_sealing: bool, noexec_seal: bool) -> i32 {
    let name: u8[11] = [107, 110, 105, 120, 45, 109, 101, 109, 102, 100, 0];
    let name_addr = knix_linux_kernel::buffer_address(name[..]);
    var flags: u64 = 1;
    if allow_sealing { flags |= 2; }
    if noexec_seal { flags |= 8; }
    let fd = knix_linux_kernel::invoke(knix_linux_kernel::number(319, 279), name_addr, flags) as i32;
    if fd == ERR_INVAL && noexec_seal {
        return knix_linux_kernel::invoke(knix_linux_kernel::number(319, 279), name_addr, flags & ~8) as i32;
    }
    return fd;
}

fn fcntl_cmd(fd: i32, cmd: u64, arg: u64) -> i64 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(72, 25), fd as! u64, cmd, arg);
}

fn fsetxattr_fd(fd: i32, name: const u8[:], value: const u8[:], flags: u64) -> i32 {
    let name_addr = knix_linux_kernel::buffer_address(name);
    let val_addr = if value.len > 0 { knix_linux_kernel::buffer_address(value) } else { 0 };
    return knix_linux_kernel::invoke(knix_linux_kernel::number(190, 7), fd as! u64, name_addr,
                                     val_addr, value.len as u64, flags) as i32;
}

fn fgetxattr_fd(fd: i32, name: const u8[:], out: u8[:]) -> i64 {
    let name_addr = knix_linux_kernel::buffer_address(name);
    let out_addr = if out.len > 0 { knix_linux_kernel::buffer_address(out) } else { 0 };
    return knix_linux_kernel::invoke(knix_linux_kernel::number(193, 10), fd as! u64, name_addr,
                                     out_addr, out.len as u64);
}

fn fremovexattr_fd(fd: i32, name: const u8[:]) -> i32 {
    let name_addr = knix_linux_kernel::buffer_address(name);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(199, 16), fd as! u64, name_addr) as i32;
}

fn close_fd(fd: i32) {
    if fd >= 0 { knix_host_file::close(fd); }
}
