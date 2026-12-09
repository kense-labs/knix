import os;
import platform.host_file;
import platform.linux_kernel;
import platform.portable_file;

namespace knix_platform;

fn knix_monotonic_ms() -> i64 {
    if knix_linux_kernel::number(228, 113) == knix_linux_kernel::INVALID_SYSCALL { return knix_linux_kernel::ERR_NOSYS; }
    return clock_ns() / 1000000;
}

fn read_image(path: const u8[:], limit: i64, image: u8[>..]&) -> bool {
    let read = fn(name: const u8[:], size: i64, result: u8[>..]&) -> bool {
        return knix_portable_file::read_image(name, size, result);
    };
    return knix_host_file::read_image_path(path, limit, image, read);
}
