import domain.execution.signal_mask;
import shim.elf64;
import shim.linux_x86_64.exception;

namespace knix_x86_signal;

let SIGNAL_REG_WORDS: i64 = 18;
let CONTEXT_WORDS: i64 = 20;
let FS_BASE: i64 = 18;
let RDI: i64 = 8;
let RSI: i64 = 9;
let RDX: i64 = 12;
let RAX: i64 = 13;
let RSP: i64 = 15;
let RIP: i64 = 16;
let RFLAGS: i64 = 17;
let RED_ZONE: u64 = 128;
let STACK_BYTES: i64 = 24;
let ACTION_BYTES: i64 = 32;
let CONTEXT_OFFSET: i64 = 48;
let FLOAT_POINTER: i64 = CONTEXT_OFFSET + 184;
let MASK_OFFSET: i64 = 304;
let INFO_OFFSET: i64 = 312;
let FRAME_BYTES: i64 = INFO_OFFSET + 128;
let FLOAT_BYTES: i64 = 512;
let USER_FLAGS: u64 = 0x240fd5;
let HANDLER_CLEARED_FLAGS: u64 = 0x10500; // RF, DF and TF
let SS_DISABLE: u32 = 2;
let SS_ONSTACK: u32 = 1;

fn put_word(bytes: u8[:], offset: i64, value: u64) {
    for i in 8 { bytes[offset + i] = ((value >> (8 * i)) & 255) as u8; }
}

fn put_stack(out: u8[:], state: knix_execution::AlternateStack, rsp: u64) {
    put_word(out, 0, state.base);
    let flags = if state.length == 0 { SS_DISABLE }
                else if knix_execution::on_signal_stack(state, rsp) { SS_ONSTACK } else { 0 };
    put_word(out, 8, flags);
    put_word(out, 16, state.length);
}

fn put_frame(out: u8[:], regs: const u64[:], state: const knix_execution::SignalState&,
             delivered: knix_execution::PendingSignal, trap: knix_x86_exception::SignalTrap,
             restorer: u64, float_address: u64) {
    put_word(out, 0, restorer);
    put_word(out, 8, 6); // UC_SIGCONTEXT_SS | UC_STRICT_RESTORE_SS, legacy FP state
    put_stack(out[24..48], state.stack, regs[RSP]);
    for i in SIGNAL_REG_WORDS { put_word(out, CONTEXT_OFFSET + i * 8, regs[i]); }
    put_word(out, CONTEXT_OFFSET + 144, 0x001b000000000023); // CS, GS, FS, SS
    put_word(out, CONTEXT_OFFSET + 168, state.blocked);
    put_word(out, FLOAT_POINTER, float_address);
    put_word(out, MASK_OFFSET, state.blocked);
    put_word(out, INFO_OFFSET, delivered.number as u64);
    if trap.active {
        put_word(out, CONTEXT_OFFSET + 152, trap.error);
        put_word(out, CONTEXT_OFFSET + 160, trap.vector);
        if trap.vector == knix_x86_exception::PAGE_FAULT { put_word(out, CONTEXT_OFFSET + 176, trap.address); }
        put_word(out, INFO_OFFSET + 8, trap.code);
        put_word(out, INFO_OFFSET + 16, trap.address);
    } else {
        put_word(out, INFO_OFFSET + 8, delivered.code);
        put_word(out, INFO_OFFSET + 16, (1000 as u64) << 32 | 1); // uid and pid inside the guest
    }
}

fn read_registers(frame: const u8[:], regs: u64[:]) {
    for i in SIGNAL_REG_WORDS { regs[i] = knix_elf::le64(frame, CONTEXT_OFFSET + i * 8); }
    regs[RFLAGS] = (regs[RFLAGS] & USER_FLAGS) | 2;
}

fn reset_float(out: u8[:]) {
    for i in out.len { out[i] = 0; }
    put_word(out, 0, 0x037f);
    put_word(out, 24, 0x1f80);
}
