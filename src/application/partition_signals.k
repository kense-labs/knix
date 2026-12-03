import application.guest_memory;
import application.signal_calls;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import platform.native;
import shim.elf64;
import shim.linux_x86_64.exception;
import shim.linux_x86_64.signal_frame;
import shim.linux_x86_64.syscall;

namespace knix_partition_signals;

let SA_ONSTACK: u64 = 0x08000000;
let SA_NODEFER: u64 = 0x40000000;
let ACTION_FLAGS: u64 = 0xdc000007;
let MIN_SIGNAL_STACK: u64 = 2048;
let SEGV_STATUS: i64 = 139;

fn dispatch(pid: i32, state: knix_execution::SignalState&, actions: knix_execution::SignalActions&,
            threads: const knix_execution::ThreadGroup&, memory: const knix_execution::GuestMemory&,
            frame: const u64[:]) -> i64 {
    let call = frame[0];
    if call == knix_abi::SYS_RT_SIGACTION { return change_action(pid, state, actions, memory, frame); }
    if call == knix_abi::SYS_RT_SIGPROCMASK { return change_mask(pid, state, memory, frame); }
    if call == knix_abi::SYS_SIGALTSTACK { return change_stack(pid, state, memory, frame[1], frame[2]); }
    if call == knix_abi::SYS_RT_SIGPENDING {
        if frame[2] != 8 { return knix_abi::ERR_INVAL; }
        var out: u8[8] = [0; 8];
        knix_x86_signal::put_word(out[..], 0, knix_execution::pending_mask(state) & state.blocked);
        if frame[1] == 0 || !write_user(pid, memory, frame[1], out[..]) { return knix_abi::ERR_FAULT; }
        return 0;
    }
    let status, _, number = knix_signals::signal_target(threads, frame);
    if status < 0 || number == 0 { return status; }
    if number >= 20 && number <= 22 { return knix_abi::ERR_INVAL; } // Job-control stops are outside this profile.
    let code: u32 = if call == knix_abi::SYS_KILL { 0 } else { 0xfffffffa }; // SI_USER or SI_TKILL
    if !knix_execution::enqueue_signal(state, actions, knix_execution::PendingSignal { number, code }) {
        return knix_abi::ERR_AGAIN;
    }
    return 0;
}

fn read_user(pid: i32, memory: const knix_execution::GuestMemory&, address: u64, bytes: u8[:]) -> bool {
    return address != 0 && knix_signals::window(memory, address, bytes.len as u64, knix_execution::CAN_READ) &&
           knix_memory::read(pid, address, bytes) == bytes.len;
}

fn write_user(pid: i32, memory: const knix_execution::GuestMemory&, address: u64, bytes: const u8[:]) -> bool {
    return address != 0 && knix_signals::window(memory, address, bytes.len as u64, knix_execution::CAN_WRITE) &&
           knix_memory::write(pid, address, bytes) == bytes.len;
}

fn change_action(pid: i32, state: knix_execution::SignalState&, actions: knix_execution::SignalActions&,
                 memory: const knix_execution::GuestMemory&, frame: const u64[:]) -> i64 {
    let number = (frame[1] & 0xffffffff) as i64;
    let input = frame[2];
    let output = frame[3];
    if frame[4] != 8 || number == 0 || number > 64 ||
       (input != 0 && !knix_execution::can_catch(number as u64)) { return knix_abi::ERR_INVAL; }
    var next: u8[knix_x86_signal::ACTION_BYTES] = [0; knix_x86_signal::ACTION_BYTES];
    if input != 0 && !read_user(pid, memory, input, next[..]) { return knix_abi::ERR_FAULT; }
    let handler = knix_elf::le64(next[..], 0);
    let flags = knix_elf::le64(next[..], 8) & ACTION_FLAGS;
    let restorer = knix_elf::le64(next[..], 16);
    if handler > 1 {
        if (flags & knix_signals::SA_RESTORER) == 0 || restorer == 0 { return knix_abi::ERR_INVAL; }
        if !knix_signals::window(memory, handler, 1, knix_execution::CAN_EXEC) ||
           !knix_signals::window(memory, restorer, 1, knix_execution::CAN_EXEC) { return knix_abi::ERR_FAULT; }
    }
    if output != 0 {
        var old: u8[knix_x86_signal::ACTION_BYTES] = [0; knix_x86_signal::ACTION_BYTES];
        knix_x86_signal::put_word(old[..], 0, actions.handlers[number]);
        knix_x86_signal::put_word(old[..], 8, actions.flags[number]);
        knix_x86_signal::put_word(old[..], 16, actions.restorers[number]);
        knix_x86_signal::put_word(old[..], 24, actions.masks[number]);
        if !write_user(pid, memory, output, old[..]) { return knix_abi::ERR_FAULT; }
    }
    if input != 0 {
        knix_execution::set_signal_action(actions, number as u64, handler, flags);
        actions.restorers[number] = restorer;
        actions.masks[number] = knix_execution::signal_mask_after(0, knix_elf::le64(next[..], 24), knix_execution::SET_MASK);
        if knix_execution::discard_signal(actions, number) { knix_execution::clear_pending(state, number as i32); }
    }
    return 0;
}

fn change_mask(pid: i32, state: knix_execution::SignalState&, memory: const knix_execution::GuestMemory&,
               frame: const u64[:]) -> i64 {
    let operation = frame[1] & 0xffffffff;
    let input = frame[2];
    let output = frame[3];
    if frame[4] != 8 || (input != 0 && operation > knix_execution::SET_MASK) { return knix_abi::ERR_INVAL; }
    var bytes: u8[8] = [0; 8];
    if input != 0 && !read_user(pid, memory, input, bytes[..]) { return knix_abi::ERR_FAULT; }
    let requested = knix_elf::le64(bytes[..], 0);
    knix_x86_signal::put_word(bytes[..], 0, state.blocked);
    if output != 0 && !write_user(pid, memory, output, bytes[..]) { return knix_abi::ERR_FAULT; }
    if input != 0 { state.blocked = knix_execution::signal_mask_after(state.blocked, requested, operation); }
    return 0;
}

fn decode_stack(memory: const knix_execution::GuestMemory&, bytes: const u8[:],
                restore: bool) -> knix_execution::AlternateStack, i64 {
    let flags = knix_elf::le32(bytes, 8);
    if flags == knix_x86_signal::SS_DISABLE { return knix_execution::AlternateStack {}, 0; }
    let stack = knix_execution::AlternateStack { knix_elf::le64(bytes, 0), knix_elf::le64(bytes, 16) };
    if flags != 0 && (!restore || flags != knix_x86_signal::SS_ONSTACK) { return stack, knix_abi::ERR_INVAL; }
    if stack.length < MIN_SIGNAL_STACK { return stack, knix_abi::ERR_NOMEM; }
    if stack.base == 0 || !knix_signals::window(memory, stack.base, stack.length, knix_execution::CAN_WRITE) {
        return stack, knix_abi::ERR_FAULT;
    }
    return stack, 0;
}

fn change_stack(pid: i32, state: knix_execution::SignalState&, memory: const knix_execution::GuestMemory&,
                input: u64, output: u64) -> i64 {
    if input == 0 && output == 0 { return 0; }
    var regs: u64[knix_x86_signal::CONTEXT_WORDS] = [0; knix_x86_signal::CONTEXT_WORDS];
    var float_state: u8[knix_x86_signal::FLOAT_BYTES] = [0; knix_x86_signal::FLOAT_BYTES];
    if knix_platform::knix_partition_get_context(pid, regs[..], float_state[..]) < 0 { return knix_abi::ERR_FAULT; }
    let rsp = regs[knix_x86_signal::RSP];
    var bytes: u8[knix_x86_signal::STACK_BYTES] = [0; knix_x86_signal::STACK_BYTES];
    var next = state.stack;
    if input != 0 {
        if knix_execution::on_signal_stack(state.stack, rsp) { return -1; }
        if !read_user(pid, memory, input, bytes[..]) { return knix_abi::ERR_FAULT; }
        let proposed, status = decode_stack(memory, bytes[..], false);
        if status < 0 { return status; }
        next = proposed;
    }
    if output != 0 {
        knix_x86_signal::put_stack(bytes[..], state.stack, rsp);
        if !write_user(pid, memory, output, bytes[..]) { return knix_abi::ERR_FAULT; }
    }
    state.stack = next;
    return 0;
}

fn setup_handler(pid: i32, state: knix_execution::SignalState&, actions: knix_execution::SignalActions&,
                 memory: const knix_execution::GuestMemory&, signal: knix_execution::PendingSignal,
                 trap: knix_x86_exception::SignalTrap, regs: u64[:], float_state: u8[:]) -> bool {
    let flags = actions.flags[signal.number];
    let handler = actions.handlers[signal.number];
    let restorer = actions.restorers[signal.number];
    if !knix_signals::window(memory, handler, 1, knix_execution::CAN_EXEC) ||
       !knix_signals::window(memory, restorer, 1, knix_execution::CAN_EXEC) { return false; }
    let rsp = regs[knix_x86_signal::RSP];
    let on_stack = knix_execution::on_signal_stack(state.stack, rsp);
    let switch_stack = (flags & SA_ONSTACK) != 0 && state.stack.length != 0 && !on_stack;
    let top = if switch_stack { state.stack.base + state.stack.length } else { rsp };
    let float_bytes = knix_x86_signal::FLOAT_BYTES as u64;
    let frame_bytes = knix_x86_signal::FRAME_BYTES as u64;
    if top < knix_x86_signal::RED_ZONE + float_bytes + frame_bytes + 72 { return false; }
    let end = if switch_stack { top } else { top - knix_x86_signal::RED_ZONE };
    let float_address = (end - float_bytes) & ~63;
    let frame_address = ((float_address - frame_bytes) & ~15) - 8;
    if (switch_stack || on_stack) && !knix_execution::on_signal_stack(state.stack, frame_address) { return false; }
    var frame: u8[knix_x86_signal::FRAME_BYTES] = [0; knix_x86_signal::FRAME_BYTES];
    knix_x86_signal::put_frame(frame[..], regs, state, signal, trap, restorer, float_address);
    if !write_user(pid, memory, frame_address, frame[..]) || !write_user(pid, memory, float_address, float_state) {
        return false;
    }
    let bit = if (flags & SA_NODEFER) == 0 { knix_execution::signal_bit(signal.number) } else { 0 };
    state.blocked |= actions.masks[signal.number] | bit;
    knix_execution::deliver_signal(actions, signal.number);
    regs[knix_x86_signal::RIP] = handler;
    regs[knix_x86_signal::RSP] = frame_address;
    regs[knix_x86_signal::RFLAGS] &= ~knix_x86_signal::HANDLER_CLEARED_FLAGS;
    regs[knix_x86_signal::RDI] = signal.number as u64;
    regs[knix_x86_signal::RSI] = frame_address + (knix_x86_signal::INFO_OFFSET as u64);
    regs[knix_x86_signal::RDX] = frame_address + 8;
    regs[knix_x86_signal::RAX] = 0;
    knix_x86_signal::reset_float(float_state);
    return true;
}

fn restore_frame(pid: i32, state: knix_execution::SignalState&, memory: const knix_execution::GuestMemory&,
                 regs: u64[:], float_state: u8[:]) -> bool {
    let rsp = regs[knix_x86_signal::RSP];
    var frame: u8[knix_x86_signal::FRAME_BYTES] = [0; knix_x86_signal::FRAME_BYTES];
    if rsp < 8 || !read_user(pid, memory, rsp - 8, frame[..]) { return false; }
    let float_pointer = knix_elf::le64(frame[..], knix_x86_signal::FLOAT_POINTER);
    let hardware_mask = knix_elf::le32(float_state, 28) & 0xffff;
    let float_mask = if hardware_mask == 0 { 0xffbf } else { hardware_mask };
    if float_pointer == 0 {
        knix_x86_signal::reset_float(float_state);
    } else if (float_pointer & 15) != 0 || !read_user(pid, memory, float_pointer, float_state) ||
              (knix_elf::le32(float_state, 24) & ~float_mask) != 0 {
        return false;
    }
    knix_x86_signal::read_registers(frame[..], regs);
    let rip = regs[knix_x86_signal::RIP];
    if rip == 0 || regs[knix_x86_signal::RSP] >= knix_execution::USER_END ||
       !knix_signals::window(memory, rip, 1, knix_execution::CAN_EXEC) { return false; }
    let stack, status = decode_stack(memory, frame[24..48], true);
    if status < 0 { return false; }
    state.stack = stack;
    state.blocked = knix_execution::signal_mask_after(0, knix_elf::le64(frame[..], knix_x86_signal::MASK_OFFSET),
                                                     knix_execution::SET_MASK);
    return true;
}

fn reply(pid: i32, state: knix_execution::SignalState&, actions: knix_execution::SignalActions&,
         memory: const knix_execution::GuestMemory&, result: i64, returning: bool) -> i64, i32 {
    if !returning && (knix_execution::pending_mask(state) & ~state.blocked) == 0 {
        return 0, knix_platform::knix_native_reply(pid, result);
    }
    var regs: u64[knix_x86_signal::CONTEXT_WORDS] = [0; knix_x86_signal::CONTEXT_WORDS];
    var float_state: u8[knix_x86_signal::FLOAT_BYTES] = [0; knix_x86_signal::FLOAT_BYTES];
    let status = knix_platform::knix_partition_get_context(pid, regs[..], float_state[..]);
    if status < 0 { return 0, status; }
    regs[knix_x86_signal::RFLAGS] = (regs[knix_x86_signal::RFLAGS] & knix_x86_signal::USER_FLAGS) | 2;
    if returning {
        if !restore_frame(pid, state, memory, regs[..], float_state[..]) { return SEGV_STATUS, 0; }
    } else {
        regs[knix_x86_signal::RAX] = result as u64;
    }
    let signal = knix_execution::take_signal(state, actions);
    if signal.number != 0 {
        if actions.handlers[signal.number] == 0 { return 128 + (signal.number as i64), 0; }
        if !setup_handler(pid, state, actions, memory, signal, knix_x86_exception::SignalTrap {}, regs[..], float_state[..]) {
            return SEGV_STATUS, 0;
        }
    } else if !returning {
        return 0, knix_platform::knix_native_reply(pid, result);
    }
    return 0, knix_platform::knix_partition_enter_context(pid, regs[..], float_state[..]);
}

fn deliver_fault(pid: i32, state: knix_execution::SignalState&, actions: knix_execution::SignalActions&,
                 memory: const knix_execution::GuestMemory&, frame: const u64[:]) -> i64, i32 {
    let fault = knix_x86_exception::decode(frame);
    let number = knix_memory::fault_signal(pid, fault);
    let bit = knix_execution::signal_bit(number as i32);
    if !knix_x86_exception::deliverable(fault) || actions.handlers[number] <= 1 || (state.blocked & bit) != 0 {
        return 128 + number, 0;
    }
    var regs: u64[knix_x86_signal::CONTEXT_WORDS] = [0; knix_x86_signal::CONTEXT_WORDS];
    var float_state: u8[knix_x86_signal::FLOAT_BYTES] = [0; knix_x86_signal::FLOAT_BYTES];
    let status = knix_platform::knix_partition_get_context(pid, regs[..], float_state[..]);
    if status < 0 { return 0, status; }
    regs[knix_x86_signal::RFLAGS] = (regs[knix_x86_signal::RFLAGS] & knix_x86_signal::USER_FLAGS) | 2;
    let mapped = fault.vector == knix_x86_exception::PAGE_FAULT &&
                 knix_execution::accessible(memory, knix_execution::GuestAddress { fault.address }, 0) != 0;
    let trap = knix_x86_exception::trap_signal(fault, number, regs[knix_x86_signal::RIP], mapped);
    let signal = knix_execution::PendingSignal { number: number as i32 };
    if !setup_handler(pid, state, actions, memory, signal, trap, regs[..], float_state[..]) {
        return SEGV_STATUS, 0;
    }
    return 0, knix_platform::knix_partition_enter_context(pid, regs[..], float_state[..]);
}
