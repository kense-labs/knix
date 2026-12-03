import platform.linux_kernel;

namespace knix_host_file;

let TYPE_MASK: u32 = 0xf000;
let FIFO: i32 = 0x1000;
let CHARACTER_DEVICE: i32 = 0x2000;
let REGULAR: i32 = 0x8000;
let SOCKET: i32 = 0xc000;
let ERR_INTR: i64 = -4;

// The two Linux fstat layouts share the size offset. The buffer fits the larger layout.
struct LinuxStat {
    pad 16,
    mode_aarch64: u32 = 0,
    pad 4,
    mode_x86_64: u32 = 0,
    pad 20,
    size: i64 = 0,
    pad 88,
}

extern fn close_portable(fd: i32) -> i32 = "knix_host_close";
extern fn fstat_portable(fd: i32, mode: u32&, size: i64&) -> i32 = "knix_host_fstat";

fn close(fd: i32) -> i32 {
    let number = knix_linux_kernel::number(3, 57);
    return if number == 0 { close_portable(fd) }
           else { knix_linux_kernel::invoke(number, fd as! u64) as i32 };
}

fn fstat(fd: i32, mode: u32&, size: i64&) -> i32 {
    let host = knix_linux_kernel::machine();
    if host == 0 { return fstat_portable(fd, mode, size); }

    let x86_64 = host == knix_linux_kernel::X86_64;
    let number: u32 = if x86_64 { 5 } else { 80 };
    var record: LinuxStat[1] = [LinuxStat {}];
    let address = knix_linux_kernel::buffer_address(bytes_of(record));
    let status = knix_linux_kernel::invoke(number, fd as! u64, address);
    if status < 0 { return status as i32; }
    mode = if x86_64 { record[0].mode_x86_64 } else { record[0].mode_aarch64 };
    size = record[0].size;
    return 0;
}

fn file_type(mode: u32) -> i32 { return (mode & TYPE_MASK) as i32; }

fn descriptor_type(fd: i32) -> i32 {
    var mode: u32 = 0;
    var size: i64 = 0;
    let result = fstat(fd, mode, size);
    return if result < 0 { result } else { file_type(mode) };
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
