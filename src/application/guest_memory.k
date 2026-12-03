import shim.linux_x86_64.exception;
import shim.linux_x86_64.syscall;
import shim.x86_64.partition;
import platform.native;

namespace knix_memory;

fn physical(pid: i32) {
    return fn[pid: i32](offset: i64, out: u8[:], input: const u8[:], write: bool) -> bool {
        return knix_platform::knix_partition_transfer(pid, offset, out, input, if write { 1 } else { 0 }) == 0;
    };
}

fn read(pid: i32, address: u64, bytes: u8[:]) -> i64 {
    if knix_platform::knix_native_partition() == 0 { return knix_platform::knix_native_read(pid, address, bytes); }
    var empty: u8[0] = [];
    let length = knix_platform::knix_partition_memory(pid, 0);
    if length < 0 { return knix_abi::ERR_FAULT; }
    return knix_partition::copy_guest(length, physical(pid), address, bytes, empty[..], false);
}

fn write(pid: i32, address: u64, bytes: const u8[:]) -> i64 {
    if knix_platform::knix_native_partition() == 0 { return knix_platform::knix_native_write(pid, address, bytes); }
    var empty: u8[0] = [];
    let length = knix_platform::knix_partition_memory(pid, 0);
    if length < 0 { return knix_abi::ERR_FAULT; }
    return knix_partition::copy_guest(length, physical(pid), address, empty[..], bytes, true);
}

fn fault_status(pid: i32, frame: const u64[:]) -> i64 {
    let vector = frame[0];
    let error = frame[2];
    if vector == knix_x86_exception::PAGE_FAULT && frame[3] == 1 &&
       (error & knix_x86_exception::PAGE_PRESENT) == 0 {
        let length = knix_platform::knix_partition_memory(pid, 0);
        let writing = (error & knix_x86_exception::PAGE_WRITE) != 0;
        let executing = (error & knix_x86_exception::PAGE_FETCH) != 0;
        if length > 0 && knix_partition::file_hole(length, physical(pid), frame[1], writing, executing) {
            return 128 + knix_x86_exception::BUS_SIGNAL;
        }
    }
    return 128 + knix_x86_exception::signal(vector);
}
