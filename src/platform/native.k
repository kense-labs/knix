namespace knix_platform;

extern fn knix_image_open(path: const u8[:]) -> i32;
extern fn knix_image_size(fd: i32) -> i64;
extern fn knix_image_read_at(fd: i32, bytes: u8[:], offset: i64) -> i64;
extern fn knix_host_close(fd: i32) -> i32;
extern fn knix_native_machine() -> i32;
extern fn knix_native_partition() -> i32;
extern fn knix_monotonic_ms() -> i64;
extern fn knix_partition_start(ram: const u8[:], ram_size: i64, registers: const u64[:], deadline: i64) -> i64;
extern fn knix_partition_memory(pid: i32, change_pages: i32) -> i64;
extern fn knix_partition_transfer(pid: i32, offset: i64, out: u8[:], input: const u8[:], writing: i32) -> i32;
extern fn knix_partition_get_context(pid: i32, regs: u64[:], float_state: u8[:]) -> i32;
extern fn knix_partition_enter_context(pid: i32, regs: const u64[:], float_state: const u8[:]) -> i32;
extern fn knix_native_next(group: i32, pid: i32, deadline: i64, frame: u64[:],
                           delivery: i32, quantum_ms: i32) -> i32;
extern fn knix_native_reply(pid: i32, value: i64) -> i32;
extern fn knix_native_set_fs(pid: i32, address: u64) -> i32;
extern fn knix_native_stop(pid: i32);
extern fn knix_native_get_mask(pid: i32, mask: u64&) -> i32;
extern fn knix_native_set_mask(pid: i32, mask: u64) -> i32;
extern fn knix_native_pending(thread: i32, shared: i32, pending: u64&) -> i32;
extern fn knix_native_signal(pid: i32, thread: i32, number: i32) -> i32;
extern fn knix_native_read(pid: i32, address: u64, bytes: u8[:]) -> i64;
extern fn knix_native_write(pid: i32, address: u64, bytes: const u8[:]) -> i64;
extern fn knix_native_stream(fd: i32, data: const u8[:], deadline: i64) -> i64;

let HOST_PATH_BYTES: i64 = 4096;
let ERR_INTR: i64 = -4;

fn read_image(path: const u8[:], limit: i64, image: u8[>..]&) -> bool {
    if path.len == 0 || path.len >= HOST_PATH_BYTES { return false; }
    var terminated: u8[HOST_PATH_BYTES] = [0; HOST_PATH_BYTES];
    for i in path.len {
        if path[i] == 0 { return false; }
        terminated[i] = path[i];
    }
    let fd = knix_image_open(terminated[..path.len + 1]);
    if fd < 0 { return false; }
    defer knix_host_close(fd);
    let length = knix_image_size(fd);
    if length < 0 || length > limit { return false; }
    image.resize(length, 0);
    var offset: i64 = 0;
    while offset < length {
        let count = knix_image_read_at(fd, image[offset..], offset);
        if count == ERR_INTR { continue; }
        if count <= 0 { return false; }
        offset += count;
    }
    return true;
}
