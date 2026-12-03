import domain.execution.address_space;
import platform.windows_api;
import platform.windows_gate;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;
import shim.x86_64.user_mode;

namespace knix_windows_instructions;

struct State {
    stack_pointer: u64,
    fs_base: u64 = 0,
}

fn accessible(plan: const knix_execution::LoadPlan&, address: u64, size: u64, permission: u32) -> bool {
    return knix_execution::permits(plan, knix_execution::GuestAddress { address }, size, permission);
}

fn arch_prctl(plan: const knix_execution::LoadPlan&, state: State&, operation: u64, address: u64) -> i64 {
    if operation == knix_abi::ARCH_SET_FS {
        if address >= knix_execution::USER_END { return knix_abi::ERR_PERM; }
        state.fs_base = address;
        return 0;
    }
    if operation == knix_abi::ARCH_GET_FS {
        if !accessible(plan, address, 8, knix_execution::CAN_WRITE) { return knix_abi::ERR_FAULT; }
        knix_win::copy_native_words(address, state.fs_base, 8);
        return 0;
    }
    return knix_abi::ERR_INVAL;
}

fn read(plan: const knix_execution::LoadPlan&, state: const State&, operand: knix_x64_user::Operand,
        regs: const u64[:], next_ip: u64) -> u64, bool {
    if operand.location == .Immediate { return operand.value, true; }
    if operand.location == .Register { return regs[operand.reg] & knix_x64_user::mask(operand.width), true; }
    if operand.location == .HighByte { return (regs[operand.reg] >> 8) & 255, true; }
    if operand.location != .Memory { return 0, false; }
    let address = knix_x64_user::effective_address(operand, regs, next_ip, state.fs_base);
    if !accessible(plan, address, operand.width, knix_execution::CAN_READ) { return 0, false; }
    var value: u64 = 0;
    knix_win::read_native_words(value, address, operand.width);
    return value, true;
}

fn move_to(plan: const knix_execution::LoadPlan&, state: const State&, operand: knix_x64_user::Operand,
           regs: u64[:], next_ip: u64, value: u64) -> bool {
    let mask = knix_x64_user::mask(operand.width);
    if operand.location == .Register {
        let merged = if operand.width == 4 { value & mask } else { (regs[operand.reg] & ~mask) | (value & mask) };
        if operand.reg == knix_windows_gate::RSP &&
           (merged < knix_execution::STACK_BASE || merged > knix_execution::STACK_TOP) { return false; }
        regs[operand.reg] = merged;
        return true;
    }
    if operand.location == .HighByte {
        regs[operand.reg] = (regs[operand.reg] & ~0xff00) | ((value & 255) << 8);
        return true;
    }
    if operand.location != .Memory { return false; }
    let address = knix_x64_user::effective_address(operand, regs, next_ip, state.fs_base);
    if !accessible(plan, address, operand.width, knix_execution::CAN_WRITE) { return false; }
    knix_win::copy_native_words(address, value, operand.width);
    return true;
}

fn stack_push(regs: u64[:], value: u64) -> bool {
    let pointer = regs[knix_windows_gate::RSP];
    if pointer < knix_execution::STACK_BASE + 8 || pointer > knix_execution::STACK_TOP { return false; }
    knix_win::copy_native_words(pointer - 8, value, 8);
    regs[knix_windows_gate::RSP] = pointer - 8;
    return true;
}

fn stack_pop(regs: u64[:]) -> u64, bool {
    let pointer = regs[knix_windows_gate::RSP];
    if pointer < knix_execution::STACK_BASE || pointer > knix_execution::STACK_TOP - 8 { return 0, false; }
    var value: u64 = 0;
    knix_win::read_native_words(value, pointer, 8);
    regs[knix_windows_gate::RSP] = pointer + 8;
    return value, true;
}

fn transfer(plan: const knix_execution::LoadPlan&, state: const State&, insn: knix_x64_user::Instruction,
            regs: u64[:], next_ip: u64, code: const knix_x64_code::CodeMap&) -> i64 {
    var target = next_ip + (insn.displacement as u64);
    if insn.flow == .Return {
        let pointer, ok = stack_pop(regs);
        if !ok { return 139; }
        target = pointer;
    } else if insn.flow != .Call {
        let pointer, ok = read(plan, state, insn.src, regs, next_ip);
        if !ok { return 139; }
        target = pointer;
    }
    if knix_x64_code::mark_at(code, target) == 0 { return 139; }
    if (insn.flow == .Call || insn.flow == .IndirectCall) && !stack_push(regs, next_ip) { return 139; }
    regs[knix_windows_gate::RIP] = target;
    return 0;
}

fn vector_move(plan: const knix_execution::LoadPlan&, insn: knix_x64_user::Instruction,
               regs: const u64[:], next_ip: u64, context: u64) -> bool {
    let store = insn.dst.location == .Memory;
    let mem = if store { insn.dst } else { insn.src };
    let reg = if store { insn.src.reg } else { insn.dst.reg };
    let address = knix_x64_user::effective_address(mem, regs, next_ip, 0);
    let permission = if store { knix_execution::CAN_WRITE } else { knix_execution::CAN_READ };
    if !accessible(plan, address, 16, permission) || (insn.aligned && (address & 15) != 0) { return false; }
    let xmm = context + knix_windows_gate::CONTEXT_XMM_OFFSET + (reg as u64) * 16;
    if store { knix_win::copy_native_range(address, xmm, 16); }
    else { knix_win::copy_native_range(xmm, address, 16); }
    return true;
}

fn operation(plan: const knix_execution::LoadPlan&, state: const State&, insn: knix_x64_user::Instruction,
             regs: u64[:], next_ip: u64, context: u64, flags: u64&) -> bool {
    if insn.op == .Push { return stack_push(regs, regs[insn.dst.reg]); }
    if insn.op == .Pop {
        let value, ok = stack_pop(regs);
        return ok && move_to(plan, state, insn.dst, regs, next_ip, value);
    }
    if insn.op == .VectorMove { return vector_move(plan, insn, regs, next_ip, context); }
    if insn.op == .Address {
        let address = knix_x64_user::effective_address(insn.src, regs, next_ip, 0);
        return move_to(plan, state, insn.dst, regs, next_ip, address);
    }
    let source, source_ok = read(plan, state, insn.src, regs, next_ip);
    if !source_ok { return false; }
    if insn.op == .LoadString {
        let width = insn.src.width;
        if (flags & 0x400) != 0 { regs[insn.src.reg] -= width; }
        else { regs[insn.src.reg] += width; }
        return move_to(plan, state, insn.dst, regs, next_ip, source);
    }
    if insn.op == .Move { return move_to(plan, state, insn.dst, regs, next_ip, source); }
    if insn.op == .Extend {
        return move_to(plan, state, insn.dst, regs, next_ip, knix_x64_user::sign_extend(source, insn.src.width));
    }
    if insn.op == .ConditionalMove {
        if knix_x64_user::condition(insn.condition, flags) {
            return move_to(plan, state, insn.dst, regs, next_ip, source);
        }
        return insn.dst.width != 4 || move_to(plan, state, insn.dst, regs, next_ip, regs[insn.dst.reg]);
    }
    let target, target_ok = read(plan, state, insn.dst, regs, next_ip);
    if !target_ok { return false; }
    let result = knix_x64_user::evaluate(insn.op, insn.dst.width, target, source, flags);
    if insn.op == .Compare || insn.op == .Test { return true; }
    return move_to(plan, state, insn.dst, regs, next_ip, result);
}

fn step(plan: const knix_execution::LoadPlan&, state: const State&, insn: knix_x64_user::Instruction,
        regs: u64[:], ip: u64, context: u64, flags: u64&, code: const knix_x64_code::CodeMap&) -> i64 {
    let next_ip = ip + (insn.length as u64);
    if insn.flow == .Call || insn.flow == .Return || insn.flow == .IndirectCall || insn.flow == .IndirectJump {
        return transfer(plan, state, insn, regs, next_ip, code);
    }
    if !operation(plan, state, insn, regs, next_ip, context, flags) { return 139; }
    regs[knix_windows_gate::RIP] = next_ip;
    return 0;
}
