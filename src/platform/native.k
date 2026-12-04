import platform.host_file;
import platform.linux_kernel;
import platform.portable_file;

namespace knix_platform;

fn knix_monotonic_ms() -> i64 {
    let call = knix_linux_kernel::number(228, 113);
    if call == 0 { return knix_linux_kernel::ERR_NOSYS; }
    var timespec: i64[2] = [0; 2];
    let address = knix_linux_kernel::buffer_address(bytes_of(timespec));
    let status = knix_linux_kernel::invoke(call, 1, address); // CLOCK_MONOTONIC
    if status < 0 { return status; }
    return timespec[0] * 1000 + timespec[1] / 1000000;
}

fn read_image(path: const u8[:], limit: i64, image: u8[>..]&) -> bool {
    let read = fn(name: const u8[:], size: i64, result: u8[>..]&) -> bool {
        return knix_portable_file::read_image(name, size, result);
    };
    return knix_host_file::read_image_path(path, limit, image, read);
}
