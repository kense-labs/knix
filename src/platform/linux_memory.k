import platform.host_file;
import platform.linux_kernel;

namespace knix_linux_memory;

fn read(pid: i32, address: u64, bytes: u8[:]) -> i64 {
    return transfer(knix_linux_kernel::number(310, 270), pid, address, bytes);
}

fn write(pid: i32, address: u64, bytes: const u8[:]) -> i64 {
    return transfer(knix_linux_kernel::number(311, 271), pid, address, bytes);
}

fn transfer(number: u32, pid: i32, address: u64, bytes: const u8[:]) -> i64 {
    if number == 0 { return knix_linux_kernel::ERR_NOSYS; }
    if bytes.len == 0 { return 0; }

    let length = bytes.len as u64;
    let local: u64[2] = [knix_host_file::knix_host_buffer_address(bytes), length];
    let remote: u64[2] = [address, length];
    let local_address = knix_host_file::knix_host_buffer_address(bytes_of(local));
    let remote_address = knix_host_file::knix_host_buffer_address(bytes_of(remote));
    return knix_linux_kernel::invoke(number, pid as! u64, local_address, 1, remote_address, 1);
}
