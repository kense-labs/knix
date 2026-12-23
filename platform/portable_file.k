import platform.host_file;

namespace knix_portable_file;

let DARWIN: i32 = 1;
let LINUX_ARM: i32 = 2;
let DARWIN_READ_FLAGS: i32 = 0x01000000 | 0x00020000 | 4;
let LINUX_READ_FLAGS: i32 = 0x80000 | 0x100 | 0x800;

// The three 64-bit POSIX stat ABIs used by the host tools fit in this record.
struct Metadata {
    pad 4,
    darwin_mode: u16 = 0,
    pad 10,
    arm_mode: u32 = 0,
    pad 4,
    x86_mode: u32 = 0,
    pad 20,
    linux_size: i64 = 0,
    pad 40,
    darwin_size: i64 = 0,
    pad 40,
}

extern fn knix_portable_host() -> i32;
extern fn knix_portable_open(path: const u8&, flags: i32) -> i32;
extern fn knix_portable_metadata(file: i32, stat: Metadata&) -> i32;
extern fn knix_portable_read(file: i32, data: u8&, count: u64, offset: i64) -> i64;
extern fn knix_portable_errno() -> i32;
extern fn close_portable(file: i32) -> i32 = "close";

fn read_image(name: const u8[:], limit: i64, image: u8[>..]&) -> bool {
    let platform = knix_portable_host();
    let flags = if platform == DARWIN { DARWIN_READ_FLAGS } else { LINUX_READ_FLAGS };
    let file = knix_portable_open(name[0], flags);
    if file < 0 { return false; }
    defer close_portable(file);

    var record = Metadata {};
    if knix_portable_metadata(file, record) < 0 { return false; }
    let mode: u32 = if platform == DARWIN { record.darwin_mode } else if platform == LINUX_ARM { record.arm_mode }
                    else { record.x86_mode };
    let size = if platform == DARWIN { record.darwin_size } else { record.linux_size };
    if knix_host_file::file_type(mode) != knix_host_file::REGULAR { return false; }
    if size < 0 || size > limit { return false; }

    image.resize(size, 0);
    let read = fn[file: i32, output: u8[:] = image[..]](offset: u64, count: u64) -> i64 {
        let start = offset as i64;
        let result = knix_portable_read(file, output[start], count, start);
        return if result < 0 { -(knix_portable_errno() as i64) } else { result };
    };
    return knix_host_file::transfer_all(size as u64, read);
}
