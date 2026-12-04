import knix_core from "../../src";
import knix_core.domain.execution.signal_mask;
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;

let PAGE: u64 = 4096;
let STACK_SIZE: u64 = 64 * 1024;
let SIG_FPE: u64 = 8;
let SIG_SEGV: u64 = 11;

let DIVIDE: u64 = 0;
let OVERFLOW: u64 = 1;
let FLOAT_DIVIDE: u64 = 2;
let READ: u64 = 3;
let INCREMENT: u64 = 4;
let UNDEFINED: u64 = 5;
let BREAKPOINT: u64 = 6;
let HALT: u64 = 7;
let UNSUPPORTED: u64 = 8;

struct Expected {
    number: u64,
    code: u64,
    vector: u64,
    error: u64 = 0,
    address: u64 = 0,
    flags: u64 = 0,
}

extern fn knix_fault_handler(observed: u64) -> u64;
extern fn knix_fault_restorer() -> u64;
extern fn knix_fault_trigger(instruction: u64, operand: u64) -> i64;
extern fn knix_fault_read(pointer: u64) -> u64;

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0, f: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, f);
}

fn install(number: u64, handler: u64) -> bool {
    let action: u64[4] = [handler, 0x0c000004, knix_fault_restorer(), 0];
    return call(knix_abi::SYS_RT_SIGACTION, number, address(bytes_of(action)), 0, 8) == 0;
}

fn alternate_stack() -> u64 {
    let mapped = call(knix_abi::SYS_MMAP, 0, STACK_SIZE, 3, 0x22, 0xffffffffffffffff);
    if mapped < 0 { return 0; }
    let base = mapped as u64;
    let stack: u64[3] = [base, 0, STACK_SIZE];
    return if call(knix_abi::SYS_SIGALTSTACK, address(bytes_of(stack))) == 0 { base } else { 0 };
}

fn caught(base: u64, instruction: u64, expected: Expected, operand: u64 = 0) -> bool {
    var observed: u64[11] = [0; 11];
    if !install(expected.number, knix_fault_handler(address(bytes_of(observed)))) ||
       knix_fault_trigger(instruction, operand) != 42 { return false; }
    let fault_address = if expected.number == SIG_FPE || expected.number == 4 { observed[9] } else { expected.address };
    return observed[0] == expected.number && observed[1] == expected.code && observed[2] == fault_address &&
           observed[3] == observed[9] && observed[4] > base && observed[4] < base + STACK_SIZE &&
           observed[5] == expected.vector && observed[6] == expected.error &&
           (expected.vector != 14 || observed[7] == expected.address) && (observed[8] & expected.flags) == expected.flags;
}

fn pages(base: u64) -> i32 {
    let mapped = call(knix_abi::SYS_MMAP, 0, PAGE * 2, 3, 0x22, 0xffffffffffffffff);
    if mapped < 0 { return 81; }
    let data = mapped as u64;
    if call(knix_abi::SYS_MPROTECT, data + PAGE, PAGE, 0) != 0 { return 82; }
    let protected = data + PAGE;
    if !caught(base, READ, Expected { SIG_SEGV, 2, 14, 4, protected }, data + PAGE - 4) { return 83; }
    if call(knix_abi::SYS_MUNMAP, protected, PAGE) != 0 ||
       !caught(base, READ, Expected { SIG_SEGV, 1, 14, 4, protected }, protected) { return 84; }
    if knix_fault_read(data) != 0 || call(knix_abi::SYS_MPROTECT, data, PAGE, 1) != 0 ||
       !caught(base, INCREMENT, Expected { SIG_SEGV, 2, 14, 7, data, 64 }, data) || knix_fault_read(data) != 0 { return 85; }
    return 0;
}

fn file_pages(base: u64, path: u64) -> i32 {
    let descriptor = call(knix_abi::SYS_OPEN, path, 0);
    if descriptor < 0 { return 86; }
    let mapped = call(knix_abi::SYS_MMAP, 0, PAGE * 2, 1, 2, descriptor as u64);
    if mapped < 0 { return 87; }
    let missing = (mapped as u64) + PAGE;
    return if caught(base, READ, Expected { 7, 2, 14, 4, missing }, missing) { 0 } else { 88 };
}

fn unhandled(ignored: bool) -> i32 {
    var observed: u64[11] = [0; 11];
    let callback = knix_fault_handler(address(bytes_of(observed)));
    let handler = if ignored { 1 } else { callback };
    if !install(SIG_FPE, handler) { return 89; }
    if !ignored {
        let set: u64[1] = [knix_execution::signal_bit(SIG_FPE as i32)];
        if call(knix_abi::SYS_RT_SIGPROCMASK, 0, address(bytes_of(set)), 0, 8) != 0 { return 90; }
    }
    knix_fault_trigger(DIVIDE, 0);
    return 91;
}

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    let stack = alternate_stack();
    if stack == 0 { return 92; }
    if argc == 1 {
        let expected = Expected { SIG_FPE, 1, 0 };
        return if caught(stack, DIVIDE, expected) && caught(stack, OVERFLOW, expected) { 0 } else { 93 };
    }
    if argc == 2 {
        let expected = Expected { SIG_FPE, 3, 19 };
        if !caught(stack, FLOAT_DIVIDE, expected) { return 94; }
        return if caught(stack, FLOAT_DIVIDE, expected, 1) { 0 } else { 100 };
    }
    if argc == 3 { return pages(stack); }
    if argc == 4 {
        if !caught(stack, UNDEFINED, Expected { 4, 2, 6 }) { return 95; }
        if !caught(stack, BREAKPOINT, Expected { 5, 128, 3 }) { return 96; }
        return if caught(stack, HALT, Expected { SIG_SEGV, 128, 13 }) { 0 } else { 97 };
    }
    if argc == 5 { return file_pages(stack, argv[1]); }
    if argc == 6 || argc == 7 { return unhandled(argc == 7); }
    var observed: u64[11] = [0; 11];
    if !install(4, knix_fault_handler(address(bytes_of(observed)))) { return 98; }
    knix_fault_trigger(UNSUPPORTED, 0);
    return 99;
}
