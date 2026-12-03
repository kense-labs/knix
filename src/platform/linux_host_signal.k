import platform.host_file;
import platform.linux_kernel;

namespace knix_linux_host_signal;

let MASK_BYTES: u64 = 8;
let SET_MASK: u64 = 2;

// Linux x86-64 and AArch64 rt_sigaction, including the kernel's 64-bit mask.
struct Action {
    handler: u64 = 0,
    flags: u64 = 0,
    restorer: u64 = 0,
    mask: u64 = 0,
}

fn action(signal: i32, next: u64, previous: u64 = 0) -> i32 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(13, 134), signal as u64,
                                     next, previous, MASK_BYTES) as i32;
}

fn reset(signal: i32) -> i32 {
    let defaults: Action[1] = [Action {}];
    return action(signal, knix_host_file::knix_host_buffer_address(bytes_of(defaults)));
}

fn clear_mask() -> i32 {
    let empty: u64[1] = [0];
    let address = knix_host_file::knix_host_buffer_address(bytes_of(empty));
    return knix_linux_kernel::invoke(knix_linux_kernel::number(14, 135), SET_MASK, address, 0, MASK_BYTES) as i32;
}
