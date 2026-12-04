import platform.linux_memory;

namespace knix_memory;

fn read(pid: i32, address: u64, bytes: u8[:]) -> i64 {
    return knix_linux_memory::read(pid, address, bytes);
}

fn write(pid: i32, address: u64, bytes: const u8[:]) -> i64 {
    return knix_linux_memory::write(pid, address, bytes);
}
