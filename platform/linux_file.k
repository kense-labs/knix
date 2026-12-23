import platform.host_file;
import platform.linux_kernel;

namespace knix_linux_file;

// Linux F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_GROW, and F_SEAL_WRITE.
let SNAPSHOT_SEALS: i32 = 0xf;
let ERR_INTR: i64 = -4;
let ERR_IO: i32 = -5;

let AT_FDCWD: i32 = -100;
let O_RDWR: u64 = 2;
let O_CREAT: u64 = 0x40;
let O_EXCL: u64 = 0x80;
let NO_CONTROLLING_TTY: u64 = 0x100;
let NONBLOCK: u64 = 0x800;
let MFD_CLOEXEC: u64 = 1;
let MFD_ALLOW_SEALING: u64 = 2;
let F_ADD_SEALS: u64 = 1033;
let F_GET_SEALS: u64 = 1034;

fn o_directory() -> u64 {
    return if knix_linux_kernel::machine() == knix_linux_kernel::AARCH64 { 0x4000 } else { 0x10000 };
}

fn o_nofollow() -> u64 {
    return if knix_linux_kernel::machine() == knix_linux_kernel::AARCH64 { 0x8000 } else { 0x20000 };
}

fn open(path: const u8[:], flags: u64) -> i32 {
    let address = knix_linux_kernel::buffer_address(path);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(257, 56), AT_FDCWD as! u64, address, flags) as i32;
}

fn open_at(dirfd: i32, path: const u8[:], flags: u64) -> i32 {
    let address = knix_linux_kernel::buffer_address(path);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(257, 56), dirfd as! u64, address, flags) as i32;
}

fn open_mode(path: const u8[:], flags: u64, mode: u64) -> i32 {
    let address = knix_linux_kernel::buffer_address(path);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(257, 56), AT_FDCWD as! u64, address, flags, mode) as i32;
}

fn mkdir_at(path: const u8[:], mode: u64) -> i32 {
    let address = knix_linux_kernel::buffer_address(path);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(258, 34), AT_FDCWD as! u64, address, mode) as i32;
}

fn fchmod(fd: i32, mode: u64) -> i32 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(91, 52), fd as! u64, mode) as i32;
}

fn rename_at(old_path: const u8[:], new_path: const u8[:]) -> i32 {
    let old_addr = knix_linux_kernel::buffer_address(old_path);
    let new_addr = knix_linux_kernel::buffer_address(new_path);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(264, 38), AT_FDCWD as! u64, old_addr, AT_FDCWD as! u64, new_addr) as i32;
}

fn unlink_at(path: const u8[:]) -> i32 {
    let address = knix_linux_kernel::buffer_address(path);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(263, 35), AT_FDCWD as! u64, address, 0) as i32;
}

fn geteuid() -> u32 {
    let r = knix_linux_kernel::invoke(knix_linux_kernel::number(107, 175), 0);
    return if r < 0 { 0xffffffff } else { r as u32 };
}

fn open_image(path: const u8[:]) -> i32 {
    return open(path, knix_linux_kernel::CLOSE_ON_EXEC | NONBLOCK | NO_CONTROLLING_TTY);
}

fn read_at(fd: i32, data: u8[:], offset: i64) -> i64 {
    let address = knix_linux_kernel::buffer_address(data);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(17, 67), fd as! u64, address,
                                     data.len as u64, offset as! u64);
}

fn read_image(name: const u8[:], limit: i64, image: u8[>..]&) -> bool {
    let fd = open_image(name);
    if fd < 0 { return false; }
    defer knix_host_file::close(fd);
    var mode: u32 = 0;
    var length: i64 = 0;
    if knix_host_file::fstat(fd, mode, length) < 0 ||
       knix_host_file::file_type(mode) != knix_host_file::REGULAR || length < 0 || length > limit { return false; }
    image.resize(length, 0);
    let read = fn[fd: i32, output: u8[:] = image[..]](offset: u64, size: u64) -> i64 {
        let start = offset as i64;
        let end = (offset + size) as i64;
        return read_at(fd, output[start..end], start);
    };
    return knix_host_file::transfer_all(length as u64, read);
}

fn read_image_path(path: const u8[:], limit: i64, image: u8[>..]&) -> bool {
    let read = fn(name: const u8[:], size: i64, result: u8[>..]&) -> bool {
        return read_image(name, size, result);
    };
    return knix_host_file::read_image_path(path, limit, image, read);
}

fn ioctl(fd: i32, request: u64, argument: u8[:]) -> i32 {
    let address = knix_linux_kernel::buffer_address(argument);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(16, 29), fd as! u64, request, address) as i32;
}

fn memfd(name: const u8[:]) -> i32 {
    let address = knix_linux_kernel::buffer_address(name);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(319, 279), address, MFD_CLOEXEC | MFD_ALLOW_SEALING) as i32;
}

fn add_seals(fd: i32, seals: i32) -> i32 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(72, 25), fd as! u64, F_ADD_SEALS, seals as! u64) as i32;
}

fn get_seals(fd: i32) -> i32 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(72, 25), fd as! u64, F_GET_SEALS) as i32;
}

fn write(fd: i32, data: const u8[:]) -> i64 {
    let address = knix_linux_kernel::buffer_address(data);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(1, 64), fd as! u64, address, data.len as u64);
}

fn write_all(fd: i32, data: const u8[:]) -> i32 {
    var offset: i64 = 0;
    while offset < data.len {
        let count = write(fd, data[offset..]);
        if count == ERR_INTR { continue; }
        if count < 0 { return count as i32; }
        if count == 0 { return ERR_IO; }
        offset += count;
    }
    return 0;
}
