namespace knix_host_file;

let TYPE_MASK: u32 = 0xf000;
let FIFO: i32 = 0x1000;
let CHARACTER_DEVICE: i32 = 0x2000;
let REGULAR: i32 = 0x8000;
let SOCKET: i32 = 0xc000;
let ERR_INTR: i64 = -4;

extern fn knix_host_fstat(fd: i32, mode: u32&, size: i64&) -> i32;

// For synchronous native calls that embed a borrowed buffer address in an ABI record.
extern fn knix_host_buffer_address(buffer: const u8[:]) -> u64;

fn file_type(mode: u32) -> i32 { return (mode & TYPE_MASK) as i32; }

fn descriptor_type(fd: i32) -> i32 {
    var mode: u32 = 0;
    var size: i64 = 0;
    let result = knix_host_fstat(fd, mode, size);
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
