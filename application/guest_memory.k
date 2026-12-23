import platform.linux_memory;

namespace knix_memory;

fn read(pid: i32, address: u64, bytes: u8[:]) -> i64 {
    return knix_linux_memory::read(pid, address, bytes);
}

fn write(pid: i32, address: u64, bytes: const u8[:]) -> i64 {
    return knix_linux_memory::write(pid, address, bytes);
}

fn write_addr(pid: i32, address: u64, local_addr: u64, length: u64) -> i64 {
    return knix_linux_memory::write_addr(pid, address, local_addr, length);
}

fn release_pages(bytes: const u8[:]) {
    knix_linux_memory::release_pages(bytes);
}

fn reclaim_zero_pages() {
    knix_linux_memory::reclaim_zero_pages();
}
