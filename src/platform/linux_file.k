namespace knix_linux_file;

// Linux F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_GROW, and F_SEAL_WRITE.
let SNAPSHOT_SEALS: i32 = 0xf;
let ERR_INTR: i64 = -4;
let ERR_IO: i32 = -5;

let X86_64: i32 = 62;
let AARCH64: i32 = 183;

extern fn knix_linux_machine() -> i32;
extern fn knix_linux_open(path: const u8&, flags: i32) -> i32;
extern fn knix_linux_ioctl(fd: i32, request: u64, argument: u8[:]) -> i32;
extern fn knix_linux_memfd(name: const u8[:]) -> i32;
extern fn knix_linux_add_seals(fd: i32, seals: i32) -> i32;
extern fn knix_linux_get_seals(fd: i32) -> i32;
extern fn knix_linux_write(fd: i32, data: const u8[:]) -> i64;

fn write_all(fd: i32, data: const u8[:]) -> i32 {
    var offset: i64 = 0;
    while offset < data.len {
        let count = knix_linux_write(fd, data[offset..]);
        if count == ERR_INTR { continue; }
        if count < 0 { return count as i32; }
        if count == 0 { return ERR_IO; }
        offset += count;
    }
    return 0;
}
