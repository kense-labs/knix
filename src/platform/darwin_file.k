import platform.host_file;

namespace knix_darwin_file;

// O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK.
let OPEN_READ: i32 = 0x01020004;

// The inode64 layout is shared by arm64 and x86-64 macOS.
struct FileStat {
    pad 4,
    mode: u16 = 0,
    pad 90,
    size: i64 = 0,
    pad 40,
}

extern fn knix_darwin_open(path: const u8&, flags: i32) -> i32;
extern fn knix_darwin_fstat(fd: i32, record: FileStat&) -> i32;
extern fn knix_darwin_pread(fd: i32, bytes: u8&, count: u64, offset: i64) -> i64;
extern fn knix_darwin_errno() -> i32;
extern fn close_file(fd: i32) -> i32 = "close";

fn read_snapshot(name: const u8[:], limit: i64, image: u8[>..]&) -> bool {
    let fd = knix_darwin_open(name[0], OPEN_READ);
    if fd < 0 { return false; }
    defer close_file(fd);

    var stat: FileStat = FileStat {};
    if knix_darwin_fstat(fd, stat) < 0 || knix_host_file::file_type(stat.mode) != knix_host_file::REGULAR ||
       stat.size < 0 || stat.size > limit { return false; }
    image.resize(stat.size, 0);
    let read = fn[fd: i32, output: u8[:] = image[..]](offset: u64, count: u64) -> i64 {
        let start = offset as i64;
        let result = knix_darwin_pread(fd, output[start], count, start);
        return if result < 0 { -(knix_darwin_errno() as i64) } else { result };
    };
    return knix_host_file::transfer_all(stat.size as u64, read);
}

fn read_image(path: const u8[:], limit: i64, image: u8[>..]&) -> bool {
    let read = fn(name: const u8[:], size: i64, result: u8[>..]&) -> bool {
        return read_snapshot(name, size, result);
    };
    return knix_host_file::read_image_path(path, limit, image, read);
}
