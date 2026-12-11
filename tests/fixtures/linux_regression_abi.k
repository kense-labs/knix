import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_aarch64.syscall;
import knix_core.shim.linux_x86_64.syscall;

namespace knix_regression_abi;

let CWD: u64 = 0xffffff9c;

fn arm64() -> bool { return knix_linux_kernel::machine() == knix_linux_kernel::AARCH64; }

fn directory_flag() -> u64 { return if arm64() { 0x4000 } else { 0x10000 }; }

fn address(data: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(data); }

// The scenario names use Knix's logical operation IDs. Emit the actual guest ABI;
// the same ELF also runs directly on Linux as an independent comparison.
fn call(operation: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0, f: u64 = 0) -> i64 {
    if !arm64() { return knix_linux_kernel::invoke(operation as u32, a, b, c, d, e, f); }
    return knix_linux_kernel::invoke(knix_arm64::number(operation) as u32, a, b, c, d, e, f);
}

fn fork_process() -> i64 {
    // AArch64 has no fork syscall. clone(SIGCHLD, NULL, ...) copies the address space.
    return if arm64() { call(knix_abi::SYS_CLONE, 17) } else { call(knix_abi::SYS_FORK) };
}

fn creat(path: u64, mode: u64) -> i64 {
    return if arm64() { call(knix_abi::SYS_OPENAT, CWD, path, 0x241, mode) } else { call(knix_abi::SYS_CREAT, path, mode) };
}

fn poll_read(fd: i32, timeout_ms: u64) -> i64 {
    var entry: u32[2] = [fd as u32, 1]; // struct pollfd, POLLIN
    let ts: u64[2] = [timeout_ms / 1000, (timeout_ms % 1000) * 1_000_000];
    let result = if arm64() { call(knix_abi::SYS_PPOLL, address(bytes_of(entry)), 1, address(bytes_of(ts))) }
                 else { call(knix_abi::SYS_POLL, address(bytes_of(entry)), 1, timeout_ms) };
    if result <= 0 { return result; }
    // POLLHUP without readable data is a failure, not a successful notification.
    return if (entry[1] & 0x10000) != 0 { 1 } else { knix_abi::ERR_IO };
}
