import platform.linux_file;

namespace knix_linux_kernel;

let ERR_NOSYS: i64 = -38;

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
