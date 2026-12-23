import platform.linux_kernel;

namespace knix_host_file;

let TYPE_MASK: u32 = 0xf000;
let FIFO: i32 = 0x1000;
let CHARACTER_DEVICE: i32 = 0x2000;
let DIRECTORY: i32 = 0x4000;
let REGULAR: i32 = 0x8000;
let SOCKET: i32 = 0xc000;
let ERR_INTR: i64 = -4;
let HOST_PATH_BYTES: i64 = 4096;

// The two Linux fstat layouts share the size offset. The buffer fits the larger layout.
struct LinuxStat {
    pad 16,
    mode_aarch64: u32 = 0,
    pad 4,
    mode_x86_64: u32 = 0,
    uid_x86_64: u32 = 0,
    pad 16,
    size: i64 = 0,
    pad 88,
}

fn close(fd: i32) -> i32 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(3, 57), fd as! u64) as i32;
}

fn fstat_uid(fd: i32, mode: u32&, uid: u32&, size: i64&) -> i32 {
    let arch = knix_linux_kernel::machine();
    if arch == 0 { return knix_linux_kernel::ERR_NOSYS as i32; }

    let x86_64 = arch == knix_linux_kernel::X86_64;
    let number: u32 = if x86_64 { 5 } else { 80 };
    var record: LinuxStat[1] = [LinuxStat {}];
    let address = knix_linux_kernel::buffer_address(bytes_of(record));
    let status = knix_linux_kernel::invoke(number, fd as! u64, address);
    if status < 0 { return status as i32; }
    mode = if x86_64 { record[0].mode_x86_64 } else { record[0].mode_aarch64 };
    uid = if x86_64 { record[0].uid_x86_64 } else { record[0].mode_x86_64 };
    size = record[0].size;
    return 0;
}

fn fstat(fd: i32, mode: u32&, size: i64&) -> i32 {
    var uid: u32 = 0;
    return fstat_uid(fd, mode, uid, size);
}

fn file_type(mode: u32) -> i32 { return (mode & TYPE_MASK) as i32; }

fn descriptor_type(fd: i32) -> i32 {
    var mode: u32 = 0;
    var size: i64 = 0;
    let result = fstat(fd, mode, size);
    return if result < 0 { result } else { file_type(mode) };
}

fn terminate_path(path: const u8[:], terminated: u8[HOST_PATH_BYTES]&) -> bool {
    if path.len == 0 || path.len >= HOST_PATH_BYTES { return false; }
    for i in path.len {
        if path[i] == 0 { return false; }
        terminated[i] = path[i];
    }
    terminated[path.len] = 0;
    return true;
}

fn read_image_path<Read>(path: const u8[:], limit: i64, image: u8[>..]&, read: Read) -> bool {
    var terminated: u8[HOST_PATH_BYTES] = [0; HOST_PATH_BYTES];
    if !terminate_path(path, terminated) { return false; }
    return read(terminated[..path.len + 1], limit, image);
}

fn transfer_all<Transfer>(length: u64, transfer: Transfer) -> bool {
    var offset: u64 = 0;
    while offset < length {
        let count = transfer(offset, length - offset);
        if count == ERR_INTR { continue; }
        if count <= 0 || (count as u64) > length - offset { return false; }
        offset += count as u64;
    }
    return true;
}
