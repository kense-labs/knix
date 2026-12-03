import platform.host_file;

namespace knix_portable_file;

let DARWIN: i32 = 1;
let WINDOWS: i32 = 2;
let INVALID_FILE: u64 = 0xffffffffffffffff;
let DARWIN_READ_FLAGS: u32 = 0x01000000 | 0x00020000 | 4; // O_CLOEXEC | O_NOCTTY | O_NONBLOCK.
let LINUX_READ_FLAGS: u32 = 0x80000 | 0x100 | 0x800;
let WINDOWS_READ_ACCESS: u32 = 0x80000000;
let WINDOWS_SHARE: u32 = 1 | 4; // FILE_SHARE_READ | FILE_SHARE_DELETE.
let WINDOWS_DISK: u32 = 1;
let WINDOWS_READ_CHUNK: u64 = 65536;

extern fn knix_portable_host() -> i32;
extern fn knix_portable_open(path: const u8&, access: u32, share: u32) -> u64;
extern fn knix_portable_metadata(file: u64, kind: u32&, size: i64&) -> i32;
extern fn knix_portable_disk_size(file: u64, size: i64&) -> i32;
extern fn knix_portable_read(file: u64, data: u8[:], offset: i64) -> i64;
extern fn knix_portable_close(file: u64);

fn read_image(name: const u8[:], limit: i64, image: u8[>..]&) -> bool {
    let platform = knix_portable_host();
    let windows = platform == WINDOWS;
    let access = if windows { WINDOWS_READ_ACCESS }
                 else if platform == DARWIN { DARWIN_READ_FLAGS }
                 else { LINUX_READ_FLAGS };
    let share = if windows { WINDOWS_SHARE } else { 0 };
    let file = knix_portable_open(name[0], access, share);
    if file == INVALID_FILE { return false; }
    defer knix_portable_close(file);

    var kind: u32 = 0;
    var size: i64 = 0;
    if knix_portable_metadata(file, kind, size) < 0 { return false; }
    if windows {
        if kind != WINDOWS_DISK || knix_portable_disk_size(file, size) < 0 { return false; }
    } else if knix_host_file::file_type(kind) != knix_host_file::REGULAR { return false; }
    if size < 0 || size > limit { return false; }

    image.resize(size, 0);
    let read = fn[file: u64, windows: bool, output: u8[:] = image[..]](offset: u64, remaining: u64) -> i64 {
        let count = if windows && remaining > WINDOWS_READ_CHUNK { WINDOWS_READ_CHUNK } else { remaining };
        let start = offset as i64;
        return knix_portable_read(file, output[start..((offset + count) as i64)], start);
    };
    return knix_host_file::transfer_all(size as u64, read);
}
