import platform.host_file;
import platform.linux_file;

namespace knix_linux_kernel;

let ERR_NOSYS: i64 = -38;
let CLOSE_ON_EXEC: u64 = 0x80000;

extern fn knix_linux_syscall(number: u32, first: u64, second: u64, third: u64,
                            fourth: u64, fifth: u64, sixth: u64) -> i64;

fn number(x86_64: u32, aarch64: u32) -> u32 {
    let machine = knix_linux_file::knix_linux_machine();
    if machine == knix_linux_file::X86_64 { return x86_64; }
    return if machine == knix_linux_file::AARCH64 { aarch64 } else { 0 };
}

fn invoke(number: u32, first: u64, second: u64 = 0, third: u64 = 0,
          fourth: u64 = 0, fifth: u64 = 0, sixth: u64 = 0) -> i64 {
    if number == 0 { return ERR_NOSYS; }
    return knix_linux_syscall(number, first, second, third, fourth, fifth, sixth);
}

fn duplicate(source: i32, target: i32, flags: u64) -> i32 {
    return invoke(number(292, 24), source as u64, target as u64, flags) as i32;
}

fn set_limit(call: u32, resource: u64, limit: u64) -> bool {
    let limits: u64[2] = [limit, limit];
    let address = knix_host_file::knix_host_buffer_address(bytes_of(limits));
    return invoke(call, 0, resource, address) == 0;
}
