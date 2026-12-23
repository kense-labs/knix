import domain.execution.signal_mask;
import shim.elf64;
import shim.linux_stat;

namespace knix_x64_signal_frame;

let SA_RESTORER: u64 = 0x04000000;
let SA_ONSTACK: u64 = 0x08000000;
let SA_NODEFER: u64 = 0x40000000;
let ACTION_FLAGS: u64 = 0xdc000807;
let STACK_SIZE: i64 = 24;
let MIN_STACK_SIZE: u64 = 2048;
let SIGNAL_INFO: i64 = 312;
let INFO_SIZE: i64 = 128;
let INFO_PREFIX_SIZE: i64 = 48;
let USER_CONTEXT: i64 = 8;
let USER_STACK: i64 = USER_CONTEXT + 16;
let GENERAL_REGISTERS: i64 = 48;
let EFLAGS: i64 = 184;
let SELECTORS: i64 = 192;
let EXCEPTION_ERROR: i64 = 200;
let EXCEPTION_VECTOR: i64 = 208;
let OLD_MASK: i64 = 216;
let PAGE_FAULT_ADDRESS: i64 = 224;
let FP_STATE: i64 = 232;
let SIGNAL_MASK: i64 = 304;
let SIZE: i64 = SIGNAL_INFO + INFO_SIZE;
let RED_ZONE: u64 = 128;

let ARITHMETIC_FLAGS: u64 = 0x8d5;
let DIRECTION_FLAG: u64 = 0x400;
let FIXED_FLAGS: u64 = 0x202;

fn write_fault(frame: u8[:], fault: knix_execution::SynchronousFault) {
    knix_stat::put_field(frame, EXCEPTION_ERROR, fault.error, 8);
    knix_stat::put_field(frame, EXCEPTION_VECTOR, fault.vector, 8);
    if fault.vector == 14 { knix_stat::put_field(frame, PAGE_FAULT_ADDRESS, fault.address, 8); }
    knix_stat::put_field(frame, SIGNAL_INFO, fault.number, 4);
    knix_stat::put_field(frame, SIGNAL_INFO + 8, fault.code, 4);
    knix_stat::put_field(frame, SIGNAL_INFO + 16, fault.address, 8);
}

fn read_stack(bytes: const u8[:]) -> knix_execution::AlternateStack {
    return knix_execution::AlternateStack { knix_elf::le64(bytes, 0), knix_elf::le64(bytes, 16), knix_elf::le32(bytes, 8) };
}

fn write_stack(bytes: u8[:], stack: knix_execution::AlternateStack) {
    knix_stat::put_field(bytes, 0, stack.base, 8);
    knix_stat::put_field(bytes, 8, stack.flags, 4);
    knix_stat::put_field(bytes, 16, stack.length, 8);
}

fn known_info(number: u64, code: i32) -> bool {
    if code <= 0 { return code >= -7 || code == -60; }
    if code == 128 { return true; }
    if number == 4 { return code <= 11; } // SIGILL.
    if number == 7 { return code <= 5; } // SIGBUS.
    if number == 8 { return code <= 15; } // SIGFPE.
    if number == 11 { return code <= 10; } // SIGSEGV.
    if number == 31 { return code <= 2; } // SIGSYS.
    return code <= 6; // SIGTRAP, SIGCHLD, and poll-related codes.
}

fn read_info(bytes: const u8[:], number: u64) -> knix_execution::PendingSignal {
    return knix_execution::PendingSignal {
        number: number as! i32, code: knix_elf::le32(bytes, 8), sender: knix_elf::le32(bytes, 16) as! i32,
        value: knix_elf::le64(bytes, 24), uid: knix_elf::le32(bytes, 20), errno: knix_elf::le32(bytes, 4),
        padding: knix_elf::le32(bytes, 12), extra: [knix_elf::le64(bytes, 32), knix_elf::le64(bytes, 40)],
    };
}

fn write_info(bytes: u8[:], signal: knix_execution::PendingSignal) {
    knix_stat::put_field(bytes, 0, signal.number as u64, 4);
    knix_stat::put_field(bytes, 4, signal.errno, 4);
    knix_stat::put_field(bytes, 8, signal.code, 4);
    knix_stat::put_field(bytes, 12, signal.padding, 4);
    knix_stat::put_field(bytes, 16, signal.sender as u64, 4);
    knix_stat::put_field(bytes, 20, if signal.posix_timer { signal.status } else { signal.uid }, 4);
    knix_stat::put_field(bytes, 24, signal.value, 8);
    knix_stat::put_field(bytes, 32, signal.extra[0], 8);
    knix_stat::put_field(bytes, 40, signal.extra[1], 8);
}
