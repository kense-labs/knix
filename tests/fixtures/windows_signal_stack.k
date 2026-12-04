import knix_core from "../../src";
import knix_core.domain.execution.signal_mask;
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.signal_frame;
import knix_core.shim.linux_x86_64.syscall;

let STACK_BYTES: u64 = 64 * 1024;
let FIRST: u64 = 10;
let SECOND: u64 = 12;
let HANDLER_FLAGS: u64 = knix_x64_signal_frame::SA_RESTORER | knix_x64_signal_frame::SA_ONSTACK | 4;

extern fn knix_fixture_stack_first(pid: u64, observed: u64) -> u64;
extern fn knix_fixture_stack_second() -> u64;
extern fn knix_fixture_stack_overflow(pid: u64, near_base: u64) -> u64;
extern fn knix_fixture_stack_restorer() -> u64;
extern fn knix_fixture_stack_clone(sp: u64, clear: u64, observed: u64) -> i64;

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, 0);
}

fn map_stack() -> i64 { return call(knix_abi::SYS_MMAP, 0, STACK_BYTES, 3, 0x22, 0xffffffffffffffff); }

fn has_stack(base: u64, flags: u64, length: u64) -> bool {
    var state: u64[3] = [0xffffffffffffffff; 3];
    return call(knix_abi::SYS_SIGALTSTACK, 0, address(bytes_of(state))) == 0 &&
           state[0] == base && state[1] == flags && state[2] == length;
}

fn set_stack(base: u64, flags: u64, length: u64, previous: u64 = 0) -> i64 {
    let state: u64[3] = [base, flags, length];
    return call(knix_abi::SYS_SIGALTSTACK, address(bytes_of(state)), previous);
}

fn install(number: u64, handler: u64) -> bool {
    let action: u64[4] = [handler, HANDLER_FLAGS, knix_fixture_stack_restorer(), 0];
    return call(knix_abi::SYS_RT_SIGACTION, number, address(bytes_of(action)), 0, 8) == 0;
}

fn configuration() -> i32 {
    let disabled = knix_execution::SS_DISABLE as u64;
    if !has_stack(0, disabled, 0) || call(knix_abi::SYS_SIGALTSTACK, 1, 0) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_SIGALTSTACK, 0, 1) != knix_abi::ERR_FAULT { return 101; }
    let mapping = map_stack();
    if mapping < 0 { return 102; }
    let base = mapping as u64;
    if set_stack(base, 0, 1) != knix_abi::ERR_NOMEM || set_stack(base, 8, STACK_BYTES) != knix_abi::ERR_INVAL ||
       !has_stack(0, disabled, 0) { return 103; }
    var exchange: u64[3] = [base, knix_execution::SS_ONSTACK, STACK_BYTES];
    let pointer = address(bytes_of(exchange));
    if call(knix_abi::SYS_SIGALTSTACK, pointer, pointer) != 0 || exchange[0] != 0 || exchange[1] != disabled ||
       exchange[2] != 0 || !has_stack(base, 0, STACK_BYTES) { return 104; }
    if set_stack(1, 0, STACK_BYTES, 1) != knix_abi::ERR_FAULT || !has_stack(1, 0, STACK_BYTES) ||
       set_stack(base, disabled, STACK_BYTES) != 0 || !has_stack(0, disabled, 0) { return 105; }
    return 0;
}

fn nested(flags: u64) -> i32 {
    let mapping = map_stack();
    if mapping < 0 { return 106; }
    let base = mapping as u64;
    if set_stack(base, flags, STACK_BYTES) != 0 || !has_stack(base, flags, STACK_BYTES) { return 107; }
    var observed: u64[8] = [0xffffffffffffffff; 8];
    let pid = call(knix_abi::SYS_GETPID) as u64;
    let first = knix_fixture_stack_first(pid, address(bytes_of(observed)));
    if !install(FIRST, first) || !install(SECOND, knix_fixture_stack_second()) ||
       call(knix_abi::SYS_KILL, pid, FIRST) != 0 { return 108; }
    if observed[0] <= base || observed[0] >= base + STACK_BYTES || observed[1] <= base || observed[1] >= observed[0] { return 109; }
    let status = if flags == 0 { knix_execution::SS_ONSTACK } else { knix_execution::SS_DISABLE };
    let change = if flags == 0 { knix_abi::ERR_PERM } else { 0 };
    let inner_flags = if flags == 0 { 0 } else { knix_execution::SS_DISABLE };
    if observed[2] != status || observed[3] != status || (observed[4] as! i64) != change || observed[5] != flags ||
       observed[6] != inner_flags || observed[7] != base { return 110; }
    return if has_stack(base, flags, STACK_BYTES) { 0 } else { 111 };
}

fn fork_and_thread() -> i32 {
    let mapping = map_stack();
    if mapping < 0 { return 112; }
    let base = mapping as u64;
    if set_stack(base, 0, STACK_BYTES) != 0 { return 113; }
    let pid = call(knix_abi::SYS_FORK);
    if pid == 0 { return if has_stack(base, 0, STACK_BYTES) { 0 } else { 114 }; }
    var status: u32[1] = [0xffffffff];
    if pid < 0 || call(knix_abi::SYS_WAIT4, pid as u64, address(bytes_of(status))) != pid || status[0] != 0 { return 115; }
    let thread_stack = map_stack();
    if thread_stack < 0 { return 116; }
    var clear: u32[1] = [1];
    var observed: u64[4] = [0xffffffffffffffff; 4];
    let address_clear = address(bytes_of(clear));
    let tid = knix_fixture_stack_clone((thread_stack as u64) + STACK_BYTES, address_clear, address(bytes_of(observed)));
    if tid <= 0 { return 117; }
    let bound: u64[2] = [0, 400_000_000];
    if clear[0] != 0 { call(knix_abi::SYS_FUTEX, address_clear, 0, 1, address(bytes_of(bound))); }
    if clear[0] != 0 || observed[0] != 0 || observed[1] != 0 || observed[2] != knix_execution::SS_DISABLE ||
       observed[3] != 0 || !has_stack(base, 0, STACK_BYTES) { return 118; }
    return 0;
}

fn exec_reset(path: u64) -> i32 {
    let mapping = map_stack();
    if mapping < 0 || set_stack(mapping as u64, 0, STACK_BYTES) != 0 { return 119; }
    let arguments: u64[7] = [path, path, path, path, path, path, 0];
    call(knix_abi::SYS_EXECVE, path, address(bytes_of(arguments)));
    return 120;
}

fn stack_fault(overflow: bool) -> i32 {
    let mapping = map_stack();
    if mapping < 0 { return 122; }
    let region = mapping as u64;
    let base = region + 4096;
    let length = STACK_BYTES - 4096;
    if set_stack(base, 0, length) != 0 { return 123; }
    let pid = call(knix_abi::SYS_GETPID) as u64;
    if !install(FIRST, knix_fixture_stack_overflow(pid, base + 512)) ||
       !install(SECOND, knix_fixture_stack_second()) { return 124; }
    if !overflow && call(knix_abi::SYS_MPROTECT, base, length, 0) != 0 { return 125; }
    call(knix_abi::SYS_KILL, pid, FIRST);
    return 126;
}

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    if argc == 1 { return configuration(); }
    if argc == 2 { return nested(0); }
    if argc == 3 { return nested(knix_execution::SS_AUTODISARM); }
    if argc == 4 { return fork_and_thread(); }
    if argc == 5 { return exec_reset(argv[1]); }
    if argc == 6 { return if has_stack(0, knix_execution::SS_DISABLE, 0) { 0 } else { 121 }; }
    return stack_fault(argc == 7);
}
