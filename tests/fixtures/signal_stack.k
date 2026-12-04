import knix_core from "../../src";
import knix_core.platform.linux_file;
import knix_core.platform.linux_kernel;

let SIGUSR1: i32 = 10;
let SIGNAL_BIT: u64 = 1 << (SIGUSR1 - 1);
let ALTERNATE_BYTES: i64 = 64 * 1024;

struct SignalStack {
    address: u64 = 0,
    flags: i32 = 0,
    pad 4,
    size: u64 = 0,
}

// AArch64 glibc and musl expose the same public sigaction layout.
struct SignalAction {
    handler: u64 = 0,
    mask: u64[16] = [0; 16],
    flags: i32 = 0,
    pad 4,
    restorer: u64 = 0,
}

extern fn sigaction(signal: i32, action: const SignalAction&, previous: u64) -> i32;
extern fn knix_fixture_signal_base() -> u64;
extern fn knix_fixture_signal_handler(pid: i32, base: u64, end: u64) -> u64;
extern fn knix_fixture_signal_delivered() -> i32;

export fn knix_fixture_main() -> i32 {
    let sigaltstack = knix_linux_kernel::number(131, 132);
    var initial: SignalStack[1] = [SignalStack {}];
    let initial_address = knix_linux_kernel::buffer_address(bytes_of(initial));
    if knix_linux_kernel::invoke(sigaltstack, 0, initial_address) < 0 || initial[0].flags != 2 { return 90; }
    let base = knix_fixture_signal_base();
    let stack: SignalStack[1] = [SignalStack { address: base, size: ALTERNATE_BYTES as u64 }];
    let stack_address = knix_linux_kernel::buffer_address(bytes_of(stack));
    if knix_linux_kernel::invoke(sigaltstack, stack_address, 0) < 0 { return 91; }

    let pid = knix_linux_kernel::invoke(knix_linux_kernel::number(39, 172), 0) as i32;
    let handler = knix_fixture_signal_handler(pid, base, base + (ALTERNATE_BYTES as u64));
    let action = SignalAction { handler: handler, flags: 0x08000004 }; // SA_ONSTACK | SA_SIGINFO.
    if sigaction(SIGUSR1, action, 0) < 0 { return 92; }
    let mask: u64[1] = [SIGNAL_BIT];
    let mask_address = knix_linux_kernel::buffer_address(bytes_of(mask));
    let sigprocmask = knix_linux_kernel::number(14, 135);
    if knix_linux_kernel::invoke(sigprocmask, 0, mask_address, 0, 8) < 0 { return 93; }
    if knix_linux_kernel::invoke(knix_linux_kernel::number(62, 129), pid as u64, SIGUSR1 as u64) < 0 ||
       knix_fixture_signal_delivered() != 0 { return 94; }
    var pending: u64[1] = [0];
    let pending_address = knix_linux_kernel::buffer_address(bytes_of(pending));
    if knix_linux_kernel::invoke(knix_linux_kernel::number(127, 136), pending_address, 8) < 0 ||
       (pending[0] & SIGNAL_BIT) == 0 { return 95; }
    if knix_linux_kernel::invoke(sigprocmask, 1, mask_address, 0, 8) < 0 || knix_fixture_signal_delivered() != 1 {
        return 96;
    }
    let message = "guest caught and returned from its signal\n";
    return if knix_linux_file::write(1, message) == message.len { 42 } else { 97 };
}
