import std;
import application.windows_code;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.signal_mask;
import platform.windows_api;
import platform.windows_gate;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;
import shim.x86_64.user_mode;

namespace knix_windows_instructions;

let MAX_TRAP_BATCH: i64 = 256;
let FX_AREA: i64 = 512;
let FX_SOFTWARE_OFFSET: i64 = 464;
let FX_XMM_OFFSET: i64 = 160;
let FX_XMM_BYTES: i64 = 256;
let FX_MXCSR_OFFSET: i64 = 24;
let FX_MXCSR_MASK: u64 = 0xffbf;
let MXCSR_EXCEPTIONS: u64 = 0x3f;
let MXCSR_MASK_ALL: u64 = 0x1f80;
let SCALAR_COMPARE_FLAGS: u64 = 0x8d5;

struct State {
    stack_pointer: u64 = 0,
    fs_base: u64 = 0,
    fault: knix_execution::SynchronousFault = knix_execution::SynchronousFault {},
    backward: bool = false,
    legacy_fx: u8[FX_XMM_OFFSET] = [0; FX_XMM_OFFSET],
}

fn initial_state(sp: u64) -> State {
    var state = State { stack_pointer: sp };
    state.legacy_fx[0] = 0x7f;
    state.legacy_fx[1] = 0x03;
    state.legacy_fx[FX_MXCSR_OFFSET] = 0x80;
    state.legacy_fx[FX_MXCSR_OFFSET + 1] = 0x1f;
    return state;
}

fn check_access(memory: const knix_execution::GuestMemory&, state: State&, address: u64, size: u64, permission: u32) -> bool {
    let available = knix_execution::accessible(memory, knix_execution::GuestAddress { address }, permission);
    if available >= size { return true; }
    let missing = address + available;
    let page = knix_execution::GuestAddress { missing };
    let error: u32 = if permission == knix_execution::CAN_WRITE { 6 } else { 4 }; // User-mode access.
    if missing >= 0x0000800000000000 && missing < 0xffff800000000000 {
        state.fault = knix_execution::SynchronousFault { number: 11, code: 128, vector: 13 };
    } else if knix_execution::file_page_missing(memory, missing, permission) {
        state.fault = knix_execution::SynchronousFault { 7, 2, missing, 14, error };
    } else {
        let mapped = knix_execution::accessible(memory, page, 0) != 0;
        let present = knix_execution::accessible(memory, page, knix_execution::CAN_READ) != 0 ||
                      knix_execution::accessible(memory, page, knix_execution::CAN_WRITE) != 0 ||
                      knix_execution::accessible(memory, page, knix_execution::CAN_EXEC) != 0;
        state.fault = knix_execution::SynchronousFault { 11, if mapped { 2 } else { 1 }, missing, 14,
                                                        error | (if present { 1 } else { 0 }) };
    }
    return false;
}

fn arch_prctl(memory: const knix_execution::GuestMemory&, state: State&, operation: u64, address: u64) -> i64 {
    if operation == knix_abi::ARCH_SET_FS {
        if address >= knix_execution::USER_END { return knix_abi::ERR_PERM; }
        state.fs_base = address;
        return 0;
    }
    if operation == knix_abi::ARCH_GET_FS {
        if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < 8 { return knix_abi::ERR_FAULT; }
        knix_win::copy_native_words(address, state.fs_base, 8);
        return 0;
    }
    return knix_abi::ERR_INVAL;
}

fn read(memory: const knix_execution::GuestMemory&, state: State&, code: const knix_x64_code::CodeMap&, operand: knix_x64_user::Operand,
        regs: const u64[:], next_ip: u64) -> u64, bool {
    if operand.location == .Immediate { return operand.value, true; }
    if operand.location == .Register { return regs[operand.reg] & knix_x64_user::mask(operand.width), true; }
    if operand.location == .HighByte { return (regs[operand.reg] >> 8) & 255, true; }
    if operand.location != .Memory { return 0, false; }
    let address = knix_x64_user::effective_address(operand, regs, next_ip, state.fs_base);
    if !check_access(memory, state, address, operand.width, knix_execution::CAN_READ) { return 0, false; }
    var bytes: u8[8] = [0; 8];
    knix_windows_code::read(code, address, bytes[..(operand.width as i64)]);
    return knix_x64_user::unsigned_imm(bytes[..], operand.width), true;
}

fn move_to(memory: const knix_execution::GuestMemory&, state: State&, operand: knix_x64_user::Operand,
           regs: u64[:], next_ip: u64, value: u64) -> bool {
    let mask = knix_x64_user::mask(operand.width);
    if operand.location == .Register {
        let merged = if operand.width == 4 { value & mask } else { (regs[operand.reg] & ~mask) | (value & mask) };
        if operand.reg == knix_windows_gate::RSP && merged >= knix_execution::USER_END { return false; }
        regs[operand.reg] = merged;
        return true;
    }
    if operand.location == .HighByte {
        regs[operand.reg] = (regs[operand.reg] & ~0xff00) | ((value & 255) << 8);
        return true;
    }
    if operand.location != .Memory { return false; }
    let address = knix_x64_user::effective_address(operand, regs, next_ip, state.fs_base);
    if !check_access(memory, state, address, operand.width, knix_execution::CAN_WRITE) { return false; }
    knix_win::copy_native_words(address, value, operand.width);
    return true;
}

fn stack_push(memory: const knix_execution::GuestMemory&, state: State&, regs: u64[:], value: u64) -> bool {
    let pointer = regs[knix_windows_gate::RSP];
    let main_stack = pointer >= memory.stack_base + 8 && pointer <= knix_execution::STACK_TOP;
    if pointer < 8 || (!main_stack && !check_access(memory, state, pointer - 8, 8, knix_execution::CAN_WRITE)) { return false; }
    knix_win::copy_native_words(pointer - 8, value, 8);
    regs[knix_windows_gate::RSP] = pointer - 8;
    return true;
}

fn stack_pop(memory: const knix_execution::GuestMemory&, state: State&, code: const knix_x64_code::CodeMap&,
             regs: u64[:]) -> u64, bool {
    let pointer = regs[knix_windows_gate::RSP];
    var value: u64 = 0;
    if pointer >= memory.stack_base && pointer <= knix_execution::STACK_TOP - 8 {
        knix_win::read_native_words(value, pointer, 8);
    } else {
        if !check_access(memory, state, pointer, 8, knix_execution::CAN_READ) { return 0, false; }
        var bytes: u8[8] = [0; 8];
        knix_windows_code::read(code, pointer, bytes[..]);
        value = knix_x64_user::unsigned_imm(bytes[..], 8);
    }
    regs[knix_windows_gate::RSP] = pointer + 8;
    return value, true;
}

fn transfer(memory: const knix_execution::GuestMemory&, state: State&, insn: knix_x64_user::Instruction,
            regs: u64[:], next_ip: u64, flags: u64, code: const knix_x64_code::CodeMap&) -> bool {
    var target = next_ip + (insn.displacement as! u64);
    if insn.flow == .Return {
        let pointer, ok = stack_pop(memory, state, code, regs);
        if !ok { return false; }
        target = pointer;
    } else if insn.flow == .Branch {
        if !knix_x64_user::condition(insn.condition, flags) { target = next_ip; }
    } else if insn.flow == .IndirectCall || insn.flow == .IndirectJump {
        let pointer, ok = read(memory, state, code, insn.src, regs, next_ip);
        if !ok { return false; }
        target = pointer;
    }
    if !knix_x64_code::permits_entry(code, target) ||
       knix_execution::accessible(memory, knix_execution::GuestAddress { target }, knix_execution::CAN_EXEC) == 0 { return false; }
    if (insn.flow == .Call || insn.flow == .IndirectCall) && !stack_push(memory, state, regs, next_ip) { return false; }
    if insn.flow == .Return { regs[knix_windows_gate::RSP] += insn.immediate; }
    regs[knix_windows_gate::RIP] = target;
    return true;
}

fn vector_memory(memory: const knix_execution::GuestMemory&, state: State&, code: const knix_x64_code::CodeMap&, insn: knix_x64_user::Instruction,
                 regs: const u64[:], next_ip: u64, context: u64) -> bool {
    let store = insn.dst.location == .Memory;
    let mem = if store { insn.dst } else { insn.src };
    let reg = if store { insn.src.reg } else { insn.dst.reg };
    let address = knix_x64_user::effective_address(mem, regs, next_ip, 0);
    let permission = if store { knix_execution::CAN_WRITE } else { knix_execution::CAN_READ };
    if insn.aligned && (address & 15) != 0 {
        state.fault = knix_execution::SynchronousFault { number: 11, code: 128, vector: 13 };
        return false;
    }
    if !check_access(memory, state, address, mem.width, permission) { return false; }
    let xmm = context + knix_windows_gate::CONTEXT_XMM_OFFSET + (reg as u64) * 16 + insn.lane;
    if store {
        knix_win::copy_native_range(address, xmm, mem.width);
    } else if insn.op != .VectorMove {
        var source: u8[16] = [0; 16];
        var destination: u8[16] = [0; 16];
        knix_windows_code::read(code, address, source[..]);
        knix_win::read_native_bytes(destination[0], xmm, 16);
        if insn.op == .VectorFloatMath {
            // Use the existing scalar SSE adapter on each lane. Commit no
            // destination lanes when an unmasked exception occurs.
            var control: u64 = 0;
            knix_win::read_native_words(control, context + knix_windows_gate::CONTEXT_MXCSR_OFFSET, 4);
            let width: u64 = if insn.immediate >> 8 == 0xf2 { 8 } else { 4 };
            var raised: u64 = 0;
            for lane in (16 / width) as i64 {
                let start = lane * (width as i64);
                let left = knix_x64_user::unsigned_imm(destination[start..], width);
                let right = knix_x64_user::unsigned_imm(source[start..], width);
                var operands: u64[3] = [left, right, (control & (FX_MXCSR_MASK & ~MXCSR_EXCEPTIONS)) | MXCSR_MASK_ALL];
                if knix_windows_gate::knix_windows_sse_scalar(insn.immediate as u32, operands) == 0 {
                    state.fault = knix_execution::SynchronousFault { number: 4 };
                    return false;
                }
                raised |= operands[2] & MXCSR_EXCEPTIONS;
                for i in width as i64 { destination[start + i] = (operands[0] >> (8 * i)) as! u8; }
            }
            let updated = control | raised;
            knix_win::copy_native_words(context + knix_windows_gate::CONTEXT_MXCSR_OFFSET, updated, 4);
            knix_win::copy_native_words(context + knix_windows_gate::CONTEXT_SAVED_MXCSR_OFFSET, updated, 4);
            if (raised & ~(control >> 7)) != 0 {
                state.fault = knix_execution::SynchronousFault { 8, floating_code(raised & ~(control >> 7)),
                                                               next_ip - (insn.length as u64), 19 };
                return false;
            }
        } else if insn.op == .VectorUnpack {
            let opcode = insn.immediate;
            let width: i64 = if opcode >= 0x6c { 8 } else { 1 << (opcode & 3) };
            let start: i64 = if (opcode >= 0x68 && opcode <= 0x6a) || opcode == 0x6d { 8 } else { 0 };
            let previous = destination;
            for i in 8 {
                let offset = (i / width) * 2 * width + i % width;
                destination[offset] = previous[start + i];
                destination[offset + width] = source[start + i];
            }
        } else if insn.op == .VectorAddQwords || insn.op == .VectorSubtractQwords {
            var lanes: u64[2] = [0; 2];
            for i in 2 {
                let offset = i * 8;
                let left = knix_x64_user::unsigned_imm(destination[offset..], 8);
                let right = knix_x64_user::unsigned_imm(source[offset..], 8);
                lanes[i] = if insn.op == .VectorAddQwords { left + right } else { left - right };
            }
            knix_win::copy_native_word_slice(xmm, lanes[..], 16);
            return true;
        } else if insn.op == .VectorAddDwords || insn.op == .VectorAddWords ||
                  insn.op == .VectorCompareDwords || insn.op == .VectorCompareWords {
            let width: u64 = if insn.op == .VectorAddWords || insn.op == .VectorCompareWords { 2 } else { 4 };
            let compare = insn.op == .VectorCompareWords || insn.op == .VectorCompareDwords;
            for i in (16 / width) as i64 {
                let offset = i * (width as i64);
                let left = knix_x64_user::unsigned_imm(destination[offset..], width);
                let right = knix_x64_user::unsigned_imm(source[offset..], width);
                let subtract = insn.immediate == 0xf9 || insn.immediate == 0xfa;
                let result: u64 = if subtract { left - right } else if !compare { left + right }
                                  else if left == right { 0xffffffff } else { 0 };
                for j in width as i64 { destination[offset + j] = (result >> (8 * j)) as! u8; }
            }
        } else if insn.op == .VectorMaxBytes {
            for i in 16 { destination[i] = max(destination[i], source[i]); }
        } else if insn.op == .VectorMinBytes {
            for i in 16 { destination[i] = min(destination[i], source[i]); }
        } else if insn.op == .VectorAnd {
            for i in 16 { destination[i] &= source[i]; }
        } else if insn.op == .VectorAndNot {
            for i in 16 { destination[i] = ~destination[i] & source[i]; }
        } else if insn.op == .VectorOr {
            for i in 16 { destination[i] |= source[i]; }
        } else if insn.op == .VectorXor {
            for i in 16 { destination[i] ^= source[i]; }
        } else {
            for i in 16 { destination[i] = if destination[i] == source[i] { 255 } else { 0 }; }
        }
        knix_win::copy_native_bytes(xmm, destination[0], 16);
    } else {
        knix_windows_code::copy_to_native(code, address, xmm, mem.width);
    }
    return true;
}

fn vector_scalar(memory: const knix_execution::GuestMemory&, state: State&, code: const knix_x64_code::CodeMap&,
                 insn: knix_x64_user::Instruction, regs: u64[:], next_ip: u64, context: u64) -> bool {
    let reg = if insn.store { insn.src.reg } else { insn.dst.reg };
    let xmm = context + knix_windows_gate::CONTEXT_XMM_OFFSET + (reg as u64) * 16;
    if insn.store {
        var value: u64 = 0;
        knix_win::read_native_words(value, xmm, insn.dst.width);
        return move_to(memory, state, insn.dst, regs, next_ip, value);
    }
    let value, ok = read(memory, state, code, insn.src, regs, next_ip);
    if !ok { return false; }
    if insn.op == .VectorInsertWord {
        knix_win::copy_native_words(xmm + insn.lane, value, 2);
        return true;
    }
    let packed: u64[2] = [value, 0];
    knix_win::copy_native_word_slice(xmm, packed[..], 16);
    return true;
}

fn floating_code(exceptions: u64) -> u32 {
    if (exceptions & 0x01) != 0 { return 7; } // FPE_FLTINV.
    if (exceptions & 0x04) != 0 { return 3; } // FPE_FLTDIV.
    if (exceptions & 0x08) != 0 { return 4; } // FPE_FLTOVF.
    if (exceptions & 0x12) != 0 { return 5; } // FPE_FLTUND.
    return if (exceptions & 0x20) != 0 { 6 } else { 0 };
}

fn native_arithmetic_fault(exception: u64, ip: u64, context: u64) -> knix_execution::SynchronousFault {
    if exception == 0xc0000094 || exception == 0xc0000095 {
        return knix_execution::SynchronousFault { 8, 1, ip, 0 };
    }
    if exception >= 0xc000008d && exception <= 0xc0000093 {
        let codes: u32[7] = [5, 3, 6, 7, 4, 7, 5];
        return knix_execution::SynchronousFault { 8, codes[(exception - 0xc000008d) as i64], ip, 19 };
    }
    if exception == 0xc00002b4 || exception == 0xc00002b5 {
        var mxcsr: u64 = 0;
        knix_win::read_native_words(mxcsr, context + knix_windows_gate::CONTEXT_MXCSR_OFFSET, 4);
        return knix_execution::SynchronousFault { 8, floating_code(mxcsr & ~(mxcsr >> 7)), ip, 19 };
    }
    return knix_execution::SynchronousFault {};
}

fn scalar_float(memory: const knix_execution::GuestMemory&, state: State&, code: const knix_x64_code::CodeMap&,
                insn: knix_x64_user::Instruction, regs: u64[:], next_ip: u64, context: u64, flags: u64&) -> bool {
    let vectors = context + knix_windows_gate::CONTEXT_XMM_OFFSET;
    if insn.op == .ScalarFloatMove && insn.store {
        var value: u64 = 0;
        knix_win::read_native_words(value, vectors + (insn.src.reg as u64) * 16, insn.src.width);
        return move_to(memory, state, insn.dst, regs, next_ip, value);
    }
    var source: u64 = 0;
    if insn.op == .ScalarToInteger && insn.src.location == .Register {
        knix_win::read_native_words(source, vectors + (insn.src.reg as u64) * 16, insn.src.width);
    } else {
        let value, ok = read(memory, state, code, insn.src, regs, next_ip);
        if !ok { return false; }
        source = value;
    }
    let destination = vectors + (insn.dst.reg as u64) * 16;
    if insn.op == .ScalarFloatMove {
        let packed: u64[2] = [source, 0];
        knix_win::copy_native_word_slice(destination, packed[..], 16);
        return true;
    }
    var left: u64 = 0;
    if insn.op == .ScalarFloatCompare || insn.op == .ScalarFloatMath { knix_win::read_native_words(left, destination, 8); }
    var control: u64 = 0;
    knix_win::read_native_words(control, context + knix_windows_gate::CONTEXT_MXCSR_OFFSET, 4);
    // Mask native exceptions while computing from copies, then apply the guest's mask.
    var operands: u64[3] = [left, source, (control & (FX_MXCSR_MASK & ~MXCSR_EXCEPTIONS)) | MXCSR_MASK_ALL];
    if knix_windows_gate::knix_windows_sse_scalar(insn.immediate as u32, operands) == 0 {
        state.fault = knix_execution::SynchronousFault { number: 4 };
        return false;
    }
    let raised = operands[2] & MXCSR_EXCEPTIONS;
    let updated = control | raised;
    knix_win::copy_native_words(context + knix_windows_gate::CONTEXT_MXCSR_OFFSET, updated, 4);
    knix_win::copy_native_words(context + knix_windows_gate::CONTEXT_SAVED_MXCSR_OFFSET, updated, 4);
    if (raised & ~(control >> 7)) != 0 {
        state.fault = knix_execution::SynchronousFault { 8, floating_code(updated & ~(control >> 7)),
                                                        next_ip - (insn.length as u64), 19 };
        return false;
    }
    if insn.op == .ScalarFloatCompare { flags = (flags & ~SCALAR_COMPARE_FLAGS) | (operands[0] & SCALAR_COMPARE_FLAGS); }
    else if insn.op == .ScalarToInteger { return move_to(memory, state, insn.dst, regs, next_ip, operands[0]); }
    else { knix_win::copy_native_word_slice(destination, operands[..], insn.dst.width); }
    return true;
}

fn cpu_id(regs: u64[:]) {
    let leaf = regs[knix_windows_gate::RAX] & 0xffffffff;
    regs[knix_windows_gate::RAX] = 0;
    regs[knix_windows_gate::RBX] = 0;
    regs[knix_windows_gate::RCX] = 0;
    regs[knix_windows_gate::RDX] = 0;
    // Advertise the x86-64 baseline without host-specific vector or OS extensions.
    if leaf == 0 {
        regs[knix_windows_gate::RAX] = 1;
        regs[knix_windows_gate::RBX] = 0x756e6547; // GenuineIntel
        regs[knix_windows_gate::RDX] = 0x49656e69;
        regs[knix_windows_gate::RCX] = 0x6c65746e;
    } else if leaf == 1 {
        regs[knix_windows_gate::RAX] = 0x600;
        // Advertise CMPXCHG16B (13), MOVBE (22), POPCNT (23) alongside baseline FPU/TSC/CX8/CMOV/MMX/FXSR/SSE/SSE2.
        regs[knix_windows_gate::RCX] = (1 << 13) | (1 << 22) | (1 << 23);
        regs[knix_windows_gate::RDX] = 0x07808111;
    } else if leaf == 0x80000000 {
        regs[knix_windows_gate::RAX] = 0x80000001;
    } else if leaf == 0x80000001 {
        regs[knix_windows_gate::RDX] = 0x20000800; // Long mode and SYSCALL.
    }
}

fn string_step(memory: const knix_execution::GuestMemory&, state: State&, code: const knix_x64_code::CodeMap&,
               insn: knix_x64_user::Instruction, regs: u64[:], ip: u64, next_ip: u64) -> bool {
    let width = insn.src.width;
    let count = if insn.repeated { min(regs[knix_windows_gate::RCX], 256) } else { 1 };
    let delta = if state.backward { 0 - width } else { width };
    for i in count as i64 {
        let value, ok = read(memory, state, code, insn.src, regs, next_ip);
        if !ok || !move_to(memory, state, insn.dst, regs, next_ip, value) { return false; }
        if insn.op != .StoreString { regs[knix_windows_gate::RSI] += delta; }
        if insn.op != .LoadString { regs[knix_windows_gate::RDI] += delta; }
        if insn.repeated { regs[knix_windows_gate::RCX] -= 1; }
    }
    regs[knix_windows_gate::RIP] = if insn.repeated && regs[knix_windows_gate::RCX] != 0 { ip } else { next_ip };
    return true;
}

fn exchange(memory: const knix_execution::GuestMemory&, state: State&, code: const knix_x64_code::CodeMap&,
            insn: knix_x64_user::Instruction, regs: u64[:], next_ip: u64, flags: u64&) -> bool {
    // The sole guest thread is parked. Private guest pages cannot change during the operation.
    let width = insn.dst.width;
    let address = knix_x64_user::effective_address(insn.dst, regs, next_ip, state.fs_base);
    if !check_access(memory, state, address, width, knix_execution::CAN_WRITE) { return false; }
    let old, ok = read(memory, state, code, insn.dst, regs, next_ip);
    if !ok { return false; }
    let value, found = read(memory, state, code, insn.src, regs, next_ip);
    if !found { return false; }
    if insn.op == .CompareExchange {
        let accumulator = knix_x64_user::register(0, width, true);
        let expected = regs[knix_windows_gate::RAX] & knix_x64_user::mask(width);
        knix_x64_user::evaluate(.Compare, width, expected, old, flags);
        if expected != old { return move_to(memory, state, accumulator, regs, next_ip, old); }
        return move_to(memory, state, insn.dst, regs, next_ip, value);
    }
    let result = if insn.op == .ExchangeAdd { knix_x64_user::evaluate(.Add, width, old, value, flags) } else { value };
    return move_to(memory, state, insn.dst, regs, next_ip, result) &&
           move_to(memory, state, insn.src, regs, next_ip, old);
}

fn fx_state(memory: const knix_execution::GuestMemory&, state: State&, code: const knix_x64_code::CodeMap&,
            insn: knix_x64_user::Instruction, regs: const u64[:], next_ip: u64, context: u64) -> bool {
    let address = knix_x64_user::effective_address(insn.dst, regs, next_ip, state.fs_base);
    let permission = if insn.store { knix_execution::CAN_WRITE } else { knix_execution::CAN_READ };
    if (address & 15) != 0 {
        state.fault = knix_execution::SynchronousFault { number: 11, code: 128, vector: 13 };
        return false;
    }
    if !check_access(memory, state, address, FX_AREA as u64, permission) { return false; }
    var bytes: u8[FX_SOFTWARE_OFFSET] = [0; FX_SOFTWARE_OFFSET];
    if insn.store {
        capture_fx(state, context, bytes[..]);
        knix_win::copy_native_bytes(address, bytes[0], bytes.len);
        return true;
    }
    knix_windows_code::read(code, address, bytes[..FX_XMM_OFFSET + FX_XMM_BYTES]);
    if restore_fx(state, context, bytes[..]) { return true; }
    state.fault = knix_execution::SynchronousFault { number: 11, code: 128, vector: 13 };
    return false;
}

fn capture_fx(state: const State&, context: u64, bytes: u8[:]) {
    for i in FX_XMM_OFFSET { bytes[i] = state.legacy_fx[i]; }
    knix_win::read_native_bytes(bytes[FX_MXCSR_OFFSET], context + knix_windows_gate::CONTEXT_MXCSR_OFFSET, 4);
    for i in 4 { bytes[FX_MXCSR_OFFSET + 4 + i] = ((FX_MXCSR_MASK >> (8 * i)) & 255) as u8; }
    knix_win::read_native_bytes(bytes[FX_XMM_OFFSET], context + knix_windows_gate::CONTEXT_XMM_OFFSET, FX_XMM_BYTES as u64);
}

fn restore_fx(state: State&, context: u64, bytes: const u8[:]) -> bool {
    let mxcsr = knix_x64_user::unsigned_imm(bytes[FX_MXCSR_OFFSET..], 4);
    if (mxcsr & ~FX_MXCSR_MASK) != 0 { return false; }
    // x87 state and its pointer fields belong to the guest. Only XMM and checked MXCSR enter CONTEXT.
    for i in FX_XMM_OFFSET { state.legacy_fx[i] = bytes[i]; }
    knix_win::copy_native_bytes(context + knix_windows_gate::CONTEXT_MXCSR_OFFSET, bytes[FX_MXCSR_OFFSET], 4);
    knix_win::copy_native_bytes(context + knix_windows_gate::CONTEXT_SAVED_MXCSR_OFFSET, bytes[FX_MXCSR_OFFSET], 4);
    knix_win::copy_native_bytes(context + knix_windows_gate::CONTEXT_XMM_OFFSET, bytes[FX_XMM_OFFSET], FX_XMM_BYTES as u64);
    return true;
}

fn reset_fx(state: State&, context: u64) {
    let initial = initial_state(state.stack_pointer);
    var bytes: u8[FX_XMM_OFFSET + FX_XMM_BYTES] = [0; FX_XMM_OFFSET + FX_XMM_BYTES];
    for i in FX_XMM_OFFSET { bytes[i] = initial.legacy_fx[i]; }
    restore_fx(state, context, bytes[..]);
}

fn wide_multiply(memory: const knix_execution::GuestMemory&, state: State&, insn: knix_x64_user::Instruction,
                 regs: u64[:], next_ip: u64, factor: u64, flags: u64&) -> bool {
    let width = insn.src.width;
    let low = knix_windows_gate::RAX;
    let high = knix_windows_gate::RDX;
    let lo, hi, ovf = knix_x64_user::wide_multiply(width, regs[low], factor, insn.op == .SignedWideMultiply);
    flags &= ~0x801;
    if ovf { flags |= 0x801; }
    if width == 1 {
        let ax = knix_x64_user::Operand { location: .Register, width: 2, reg: low };
        return move_to(memory, state, ax, regs, next_ip, lo | (hi << 8));
    }
    let lo_reg = knix_x64_user::Operand { location: .Register, width: width, reg: low };
    let hi_reg = knix_x64_user::Operand { location: .Register, width: width, reg: high };
    return move_to(memory, state, lo_reg, regs, next_ip, lo) &&
           move_to(memory, state, hi_reg, regs, next_ip, hi);
}

fn compare_exchange16(memory: const knix_execution::GuestMemory&, state: State&, code: const knix_x64_code::CodeMap&,
                      insn: knix_x64_user::Instruction, regs: u64[:], next_ip: u64, flags: u64&) -> bool {
    let address = knix_x64_user::effective_address(insn.dst, regs, next_ip, state.fs_base);
    if (address & 15) != 0 {
        state.fault = knix_execution::SynchronousFault { number: 11, code: 128, vector: 13 };
        return false;
    }
    if !check_access(memory, state, address, 16, knix_execution::CAN_WRITE) { return false; }
    var raw: u8[16] = [0; 16];
    knix_windows_code::read(code, address, raw[..]);
    let lo = knix_x64_user::unsigned_imm(raw[..8], 8);
    let hi = knix_x64_user::unsigned_imm(raw[8..], 8);
    if lo == regs[knix_windows_gate::RAX] && hi == regs[knix_windows_gate::RDX] {
        let replacement: u64[2] = [regs[knix_windows_gate::RBX], regs[knix_windows_gate::RCX]];
        knix_win::copy_native_word_slice(address, replacement[..], 16);
        flags |= 0x40;
    } else {
        regs[knix_windows_gate::RAX] = lo;
        regs[knix_windows_gate::RDX] = hi;
        flags &= ~0x40;
    }
    return true;
}

fn divide(memory: const knix_execution::GuestMemory&, state: State&, insn: knix_x64_user::Instruction,
           regs: u64[:], next_ip: u64, divisor: u64) -> bool {
    let width = insn.src.width;
    let low = knix_windows_gate::RAX;
    let high = knix_windows_gate::RDX;
    let upper = if width == 1 { regs[low] >> 8 } else { regs[high] };
    let quotient, remainder, ok = knix_x64_user::divide(width, upper, regs[low], divisor, insn.op == .SignedDivide);
    if !ok {
        state.fault = knix_execution::SynchronousFault { 8, 1, next_ip - (insn.length as u64), 0 };
        return false;
    }
    if width == 1 {
        let ax = knix_x64_user::Operand { location: .Register, width: 2, reg: low };
        return move_to(memory, state, ax, regs, next_ip, quotient | (remainder << 8));
    }
    let quotient_register = knix_x64_user::Operand { location: .Register, width: width, reg: low };
    let remainder_register = knix_x64_user::Operand { location: .Register, width: width, reg: high };
    return move_to(memory, state, quotient_register, regs, next_ip, quotient) &&
           move_to(memory, state, remainder_register, regs, next_ip, remainder);
}

fn operation(memory: const knix_execution::GuestMemory&, state: State&, code: const knix_x64_code::CodeMap&, insn: knix_x64_user::Instruction,
             regs: u64[:], next_ip: u64, context: u64, flags: u64&) -> bool {
    if insn.op == .CpuId { cpu_id(regs); return true; }
    // Guest shadow stacks are disabled, so RDSSP leaves the guest registers and flags intact.
    if insn.op == .ReadShadowStack || insn.op == .Prefetch { return true; }
    if insn.op == .StringDirection { state.backward = insn.store; return true; }
    if insn.op == .Exchange || insn.op == .ExchangeAdd || insn.op == .CompareExchange {
        return exchange(memory, state, code, insn, regs, next_ip, flags);
    }
    if insn.op == .CompareExchange16 {
        return compare_exchange16(memory, state, code, insn, regs, next_ip, flags);
    }
    if insn.op == .VectorExtractWord {
        let xmm = context + knix_windows_gate::CONTEXT_XMM_OFFSET + (insn.src.reg as u64) * 16;
        var value: u64 = 0;
        knix_win::read_native_words(value, xmm + insn.lane, 2);
        return move_to(memory, state, insn.dst, regs, next_ip, value);
    }
    if insn.op == .Shift {
        let operand, ok = read(memory, state, code, insn.dst, regs, next_ip);
        if !ok { return false; }
        let amount = if insn.src.location == .Immediate { insn.src.value } else { regs[knix_windows_gate::RCX] };
        var updated = flags;
        let result = knix_x64_user::shift(insn.condition, insn.dst.width, operand, amount, updated);
        if !move_to(memory, state, insn.dst, regs, next_ip, result) { return false; }
        flags = updated;
        return true;
    }
    if insn.op == .FxState { return fx_state(memory, state, code, insn, regs, next_ip, context); }
    if insn.op == .FpuControl && insn.store {
        let word = knix_x64_user::unsigned_imm(state.legacy_fx[..], 2);
        return move_to(memory, state, insn.dst, regs, next_ip, word);
    }
    if insn.op == .ReadClock {
        let cycle = knix_win::tick_count() * 1000000;
        regs[knix_windows_gate::RAX] = cycle & 0xffffffff;
        regs[knix_windows_gate::RDX] = cycle >> 32;
        return true;
    }
    if insn.op == .Push {
        let value, ok = read(memory, state, code, insn.src, regs, next_ip);
        return ok && stack_push(memory, state, regs, value);
    }
    if insn.op == .Leave {
        regs[knix_windows_gate::RSP] = regs[knix_windows_gate::RBP];
        let value, ok = stack_pop(memory, state, code, regs);
        if !ok { return false; }
        regs[knix_windows_gate::RBP] = value;
        return true;
    }
    if insn.op == .Pop {
        let value, ok = stack_pop(memory, state, code, regs);
        return ok && move_to(memory, state, insn.dst, regs, next_ip, value);
    }
    if insn.op == .VectorMove || insn.op == .VectorUnpack || insn.op == .VectorFloatMath || insn.op == .VectorCompareBytes || insn.op == .VectorCompareWords ||
       insn.op == .VectorCompareDwords || insn.op == .VectorAddWords || insn.op == .VectorMaxBytes ||
       insn.op == .VectorMinBytes || insn.op == .VectorAnd ||
       insn.op == .VectorAndNot || insn.op == .VectorOr || insn.op == .VectorXor ||
       insn.op == .VectorAddDwords || insn.op == .VectorAddQwords || insn.op == .VectorSubtractQwords {
        return vector_memory(memory, state, code, insn, regs, next_ip, context);
    }
    if insn.op == .VectorScalar || insn.op == .VectorInsertWord { return vector_scalar(memory, state, code, insn, regs, next_ip, context); }
    if insn.op == .ScalarFloatMove || insn.op == .ScalarFloatMath || insn.op == .ScalarFloatCompare ||
       insn.op == .ScalarFromInteger || insn.op == .ScalarToInteger { return scalar_float(memory, state, code, insn, regs, next_ip, context, flags); }
    if insn.op == .Address {
        let address = knix_x64_user::effective_address(insn.src, regs, next_ip, 0);
        return move_to(memory, state, insn.dst, regs, next_ip, address);
    }
    if insn.op == .SetCondition {
        let value: u64 = if knix_x64_user::condition(insn.condition, flags) { 1 } else { 0 };
        return move_to(memory, state, insn.dst, regs, next_ip, value);
    }
    let source, source_ok = read(memory, state, code, insn.src, regs, next_ip);
    if !source_ok { return false; }
    if insn.op == .FpuControl {
        state.legacy_fx[0] = ((source & 0x3f) | 0x40) as u8;
        state.legacy_fx[1] = ((source >> 8) & 0x1f) as u8;
        return true;
    }
    if insn.op == .BitScan || insn.op == .CountZeros || insn.op == .PopCount {
        let value, store = knix_x64_user::scan_bits(insn, source, flags);
        return !store || move_to(memory, state, insn.dst, regs, next_ip, value);
    }
    if insn.op == .MoveBigEndian {
        let swapped = knix_x64_user::byte_swap(source, insn.src.width);
        return move_to(memory, state, insn.dst, regs, next_ip, swapped);
    }
    if insn.op == .Crc32 {
        let acc = (regs[insn.dst.reg] & 0xffffffff) as u32;
        let next_crc = knix_x64_user::crc32_step(acc, source, insn.src.width) as u64;
        let dst_op = knix_x64_user::Operand { location: .Register, width: 8, reg: insn.dst.reg };
        return move_to(memory, state, dst_op, regs, next_ip, next_crc);
    }
    if insn.op == .Move { return move_to(memory, state, insn.dst, regs, next_ip, source); }
    if insn.op == .WideMultiply || insn.op == .SignedWideMultiply {
        return wide_multiply(memory, state, insn, regs, next_ip, source, flags);
    }
    if insn.op == .Divide || insn.op == .SignedDivide { return divide(memory, state, insn, regs, next_ip, source); }
    if insn.op == .MultiplyImmediate {
        let result = knix_x64_user::evaluate(.Multiply, insn.dst.width, source, insn.immediate, flags);
        return move_to(memory, state, insn.dst, regs, next_ip, result);
    }
    if insn.op == .Not { return move_to(memory, state, insn.dst, regs, next_ip, ~source); }
    if insn.op == .Negate {
        let result = knix_x64_user::evaluate(.Subtract, insn.dst.width, 0, source, flags);
        return move_to(memory, state, insn.dst, regs, next_ip, result);
    }
    if insn.op == .Increment || insn.op == .Decrement {
        let carry = flags & 1;
        let op = if insn.op == .Increment { knix_x64_user::Op.Add } else { knix_x64_user::Op.Subtract };
        let result = knix_x64_user::evaluate(op, insn.dst.width, source, 1, flags);
        flags = (flags & ~1) | carry;
        return move_to(memory, state, insn.dst, regs, next_ip, result);
    }
    if insn.op == .Extend {
        return move_to(memory, state, insn.dst, regs, next_ip, knix_x64_user::sign_extend(source, insn.src.width));
    }
    if insn.op == .ConditionalMove {
        if knix_x64_user::condition(insn.condition, flags) {
            return move_to(memory, state, insn.dst, regs, next_ip, source);
        }
        return insn.dst.width != 4 || move_to(memory, state, insn.dst, regs, next_ip, regs[insn.dst.reg]);
    }
    let target, target_ok = read(memory, state, code, insn.dst, regs, next_ip);
    if !target_ok { return false; }
    if insn.op == .BitTest || insn.op == .BitSet || insn.op == .BitReset || insn.op == .BitComplement {
        let bit = (1 as u64) << (source % (insn.dst.width * 8));
        let value = if insn.op == .BitSet { target | bit } else if insn.op == .BitReset { target & ~bit } else { target ^ bit };
        // All guest tasks are parked while the dispatcher performs the memory update.
        if insn.op != .BitTest && !move_to(memory, state, insn.dst, regs, next_ip, value) { return false; }
        flags = (flags & ~1) | (if (target & bit) == 0 { 0 } else { 1 });
        return true;
    }
    let result = knix_x64_user::evaluate(insn.op, insn.dst.width, target, source, flags);
    if insn.op == .Compare || insn.op == .Test { return true; }
    return move_to(memory, state, insn.dst, regs, next_ip, result);
}

fn step(memory: const knix_execution::GuestMemory&, state: State&, insn: knix_x64_user::Instruction,
        regs: u64[:], ip: u64, context: u64, flags: u64&, code: const knix_x64_code::CodeMap&) -> bool {
    let next_ip = ip + (insn.length as u64);
    if insn.flow == .Fault {
        if insn.op == .Breakpoint {
            regs[knix_windows_gate::RIP] = next_ip;
            state.fault = knix_execution::SynchronousFault { number: 5, code: 128, vector: 3 };
        } else if insn.op == .Undefined { state.fault = knix_execution::SynchronousFault { 4, 2, ip, 6 }; }
        else { state.fault = knix_execution::SynchronousFault { number: 11, code: 128, vector: 13 }; }
        return false;
    }
    if insn.op == .LoadString || insn.op == .MoveString || insn.op == .StoreString {
        return string_step(memory, state, code, insn, regs, ip, next_ip);
    }
    if insn.flow == .Call || insn.flow == .Return || insn.flow == .IndirectCall || insn.flow == .IndirectJump ||
       insn.flow == .Branch || insn.flow == .Jump {
        return transfer(memory, state, insn, regs, next_ip, flags, code);
    }
    if !operation(memory, state, code, insn, regs, next_ip, context, flags) { return false; }
    regs[knix_windows_gate::RIP] = next_ip;
    return true;
}

fn batch(memory: const knix_execution::GuestMemory&, state: State&, first: knix_x64_user::Instruction,
         regs: u64[:], ip: u64, context: u64, flags: u64&, code: const knix_x64_code::CodeMap&) -> bool {
    var instruction = first;
    var address = ip;
    state.fault = knix_execution::SynchronousFault {};
    for i in MAX_TRAP_BATCH {
        regs[knix_windows_gate::RIP] = address;
        let saved_flags = flags;
        let saved_sp = regs[knix_windows_gate::RSP];
        if !step(memory, state, instruction, regs, address, context, flags, code) {
            flags = saved_flags;
            regs[knix_windows_gate::RSP] = saved_sp;
            return false;
        }
        address = regs[knix_windows_gate::RIP];
        instruction = knix_x64_code::instruction_at(code, address);
        if !instruction.intercept || instruction.flow == .Syscall { break; }
    }
    return true;
}
