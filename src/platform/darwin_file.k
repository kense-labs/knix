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

fn open_regular(name: const u8[:], limit: i64, size: i64&) -> i32 {
    let fd = knix_darwin_open(name[0], OPEN_READ);
    if fd < 0 { return -1; }
    var stat: FileStat = FileStat {};
    if knix_darwin_fstat(fd, stat) < 0 || knix_host_file::file_type(stat.mode) != knix_host_file::REGULAR ||
       stat.size < 0 || stat.size > limit {
        close_file(fd);
        return -1;
    }
    size = stat.size;
    return fd;
}

fn open_image(path: const u8[:], limit: i64, size: i64&) -> i32 {
    var name: u8[knix_host_file::HOST_PATH_BYTES] = [0; knix_host_file::HOST_PATH_BYTES];
    if !knix_host_file::terminate_path(path, name) { return -1; }
    return open_regular(name[..], limit, size);
}

fn read_range(fd: i32, size: i64, base: i64, image: u8[:]) -> bool {
    if base < 0 || base > size || image.len > size - base { return false; }
    let read = fn[fd: i32, base: i64, output: u8[:] = image](offset: u64, count: u64) -> i64 {
        let start = offset as i64;
        let result = knix_darwin_pread(fd, output[start], count, base + start);
        return if result < 0 { -(knix_darwin_errno() as i64) } else { result };
    };
    return knix_host_file::transfer_all(image.len as u64, read);
}

fn read_image(path: const u8[:], limit: i64, image: u8[>..]&) -> bool {
    var size: i64 = 0;
    let fd = open_image(path, limit, size);
    if fd < 0 { return false; }
    defer close_file(fd);
    image.resize(size, 0);
    return read_range(fd, size, 0, image[..]);
}
