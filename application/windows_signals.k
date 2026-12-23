import application.windows_code;
import application.windows_instructions;
import application.windows_time;
import domain.execution.address_space;
import domain.execution.clock_wait;
import domain.execution.page_arena;
import domain.execution.signal_mask;
import domain.execution.timers;
import platform.windows_api;
import platform.windows_gate;
import shim.elf64;
import shim.linux_clock;
import shim.linux_stat;
import shim.linux_x86_64.signal_frame;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;

namespace knix_windows_signals;

// Map the Linux sigcontext GPR order to Win64 CONTEXT register slots.
let SIGNAL_REGISTERS: i64[17] = [8, 9, 10, 11, 12, 13, 14, 15, 7, 6, 5, 3, 2, 0, 1, 4, 16];

fn window(memory: const knix_execution::GuestMemory&, address: u64, length: u64, access: u32) -> bool {
    return address == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { address }, access) >= length;
}

fn executable(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, address: u64) -> bool {
    return knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_EXEC) != 0 &&
           knix_x64_code::permits_entry(code, address);
}

fn change_stack(stack: knix_execution::AlternateStack&, requested: knix_execution::AlternateStack, pointer: u64) -> i64 {
    if knix_execution::on_signal_stack(stack, pointer) { return knix_abi::ERR_PERM; }
    let mode = requested.flags & ~knix_execution::SS_AUTODISARM;
    if mode == knix_execution::SS_DISABLE {
        stack = knix_execution::AlternateStack { flags: requested.flags };
        return 0;
    }
    if mode != 0 && mode != knix_execution::SS_ONSTACK { return knix_abi::ERR_INVAL; }
    if requested.length < knix_x64_signal_frame::MIN_STACK_SIZE { return knix_abi::ERR_NOMEM; }
    stack = requested;
    return 0;
}

fn alternate_stack(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                   stack: knix_execution::AlternateStack&, pointer: u64, input: u64, output: u64) -> i64 {
    let size = knix_x64_signal_frame::STACK_SIZE as u64;
    var previous = stack;
    let status = if stack.length == 0 { knix_execution::SS_DISABLE }
                 else if knix_execution::on_signal_stack(stack, pointer) { knix_execution::SS_ONSTACK } else { 0 };
    previous.flags = status | (stack.flags & knix_execution::SS_AUTODISARM);
    var bytes: u8[knix_x64_signal_frame::STACK_SIZE] = [0; knix_x64_signal_frame::STACK_SIZE];
    if input != 0 {
        if !window(memory, input, size, knix_execution::CAN_READ) { return knix_abi::ERR_FAULT; }
        knix_windows_code::read(code, input, bytes[..]);
        let result = change_stack(stack, knix_x64_signal_frame::read_stack(bytes[..]), pointer);
        if result != 0 { return result; }
    }
    if output != 0 {
        if !window(memory, output, size, knix_execution::CAN_WRITE) { return knix_abi::ERR_FAULT; }
        // The output descriptor can alias the input.
        bytes = [0; knix_x64_signal_frame::STACK_SIZE];
        knix_x64_signal_frame::write_stack(bytes[..], previous);
        knix_win::copy_native_bytes(output, bytes[0], size);
    }
    return 0;
}

fn action(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
          signals: knix_execution::SignalState&, actions: knix_execution::SignalActions&,
          number: u64, input: u64, output: u64, size: u64) -> i64 {
    if size != 8 || number == 0 || number > knix_execution::SIGNAL_COUNT ||
       (input != 0 && !knix_execution::can_catch(number)) { return knix_abi::ERR_INVAL; }
    if !window(memory, input, 32, knix_execution::CAN_READ) ||
       !window(memory, output, 32, knix_execution::CAN_WRITE) { return knix_abi::ERR_FAULT; }
    var requested: u8[32] = [0; 32];
    if input != 0 { knix_windows_code::read(code, input, requested[..]); }
    let slot = number as i64;
    if output != 0 {
        let previous: u64[4] = [actions.handlers[slot], actions.flags[slot], actions.restorers[slot], actions.masks[slot]];
        knix_win::copy_native_word_slice(output, previous[..], 32);
    }
    if input != 0 {
        let handler = knix_elf::le64(requested[..], 0);
        let flags = knix_elf::le64(requested[..], 8) & knix_x64_signal_frame::ACTION_FLAGS;
        let restorer = knix_elf::le64(requested[..], 16);
        let mask = knix_execution::signal_mask_after(0, knix_elf::le64(requested[..], 24), knix_execution::SET_MASK);
        knix_execution::set_signal_action(actions, number, handler, flags, restorer, mask);
        if knix_execution::discard_signal(actions, slot) { knix_execution::clear_pending(signals, number as i32); }
    }
    return 0;
}

fn mask(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
        signals: knix_execution::SignalState&, how: u64, input: u64, output: u64, size: u64) -> i64 {
    if size != 8 || (input != 0 && how > knix_execution::SET_MASK) { return knix_abi::ERR_INVAL; }
    if !window(memory, input, 8, knix_execution::CAN_READ) ||
       !window(memory, output, 8, knix_execution::CAN_WRITE) { return knix_abi::ERR_FAULT; }
    let previous = signals.blocked;
    if input != 0 {
        var requested: u8[8] = [0; 8];
        knix_windows_code::read(code, input, requested[..]);
        signals.blocked = knix_execution::signal_mask_after(previous, knix_elf::le64(requested[..], 0), how);
    }
    if output != 0 { knix_win::copy_native_words(output, previous, 8); }
    return 0;
}

fn pending(memory: const knix_execution::GuestMemory&, signals: const knix_execution::SignalState&,
           shared: const knix_execution::SignalState&, output: u64, size: u64) -> i64 {
    if size != 8 { return knix_abi::ERR_INVAL; }
    if output == 0 || !window(memory, output, 8, knix_execution::CAN_WRITE) { return knix_abi::ERR_FAULT; }
    let pending_signals = (knix_execution::pending_mask(signals) | knix_execution::pending_mask(shared)) & signals.blocked;
    knix_win::copy_native_words(output, pending_signals, 8);
    return 0;
}

fn suspend(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
           signals: knix_execution::SignalState&, address: u64, size: u64) -> i64 {
    if size != 8 { return knix_abi::ERR_INVAL; }
    if address == 0 || !window(memory, address, 8, knix_execution::CAN_READ) { return knix_abi::ERR_FAULT; }
    var requested: u8[8] = [0; 8];
    knix_windows_code::read(code, address, requested[..]);
    signals.saved_mask = signals.blocked;
    signals.blocked = knix_execution::signal_mask_after(signals.blocked, knix_elf::le64(requested[..], 0), knix_execution::SET_MASK);
    signals.suspended = true;
    return 0;
}

fn start_wait(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
              wait: knix_execution::SignalWait&, set: u64, info: u64, timeout: u64, size: u64) -> i64 {
    if size != 8 { return knix_abi::ERR_INVAL; }
    if set == 0 || !window(memory, set, 8, knix_execution::CAN_READ) { return knix_abi::ERR_FAULT; }
    var requested: u8[8] = [0; 8];
    knix_windows_code::read(code, set, requested[..]);
    let signals = knix_execution::signal_mask_after(0, knix_elf::le64(requested[..], 0), knix_execution::SET_MASK);
    var deadline: i64 = -1;
    if timeout != 0 {
        var timer = knix_execution::ClockWait {};
        let status = knix_windows_time::start_wait(memory, code, knix_linux_clock::MONOTONIC, 0, timeout, 0, timer);
        if status != 0 && status != knix_windows_time::WAIT { return status; }
        deadline = if status == 0 { 0 } else { timer.deadline_ns };
    }
    wait = knix_execution::SignalWait { true, signals, info, deadline };
    return 0;
}

fn queue(signals: knix_execution::SignalState&, actions: const knix_execution::SignalActions&,
         number: u64, directed: bool, sender: i32, uid: u32, arrivals: u64&) -> i64 {
    if number > knix_execution::SIGNAL_COUNT { return knix_abi::ERR_INVAL; }
    if number == 0 { return 0; }
    let source: u32 = if directed { knix_execution::SI_TKILL } else { 0 };
    return post(signals, actions, knix_execution::PendingSignal { number: number as i32, code: source, sender: sender, uid: uid }, arrivals);
}

fn read_queued_info(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                    address: u64, number: u64, match_number: bool = false) -> knix_execution::PendingSignal, i64 {
    let prefix = knix_x64_signal_frame::INFO_PREFIX_SIZE;
    if address == 0 || !window(memory, address, prefix as u64, knix_execution::CAN_READ) {
        return knix_execution::PendingSignal {}, knix_abi::ERR_FAULT;
    }
    var bytes: u8[knix_x64_signal_frame::INFO_PREFIX_SIZE] = [0; knix_x64_signal_frame::INFO_PREFIX_SIZE];
    knix_windows_code::read(code, address, bytes[..]);
    let signo: u64 = if match_number { knix_elf::le32(bytes[..], 0) } else { number };
    let info = knix_x64_signal_frame::read_info(bytes[..], signo);
    if !knix_x64_signal_frame::known_info(signo, info.code as! i32) {
        let size = knix_x64_signal_frame::INFO_SIZE;
        if !window(memory, address, size as u64, knix_execution::CAN_READ) { return info, knix_abi::ERR_FAULT; }
        var extra: u8[knix_x64_signal_frame::INFO_SIZE - knix_x64_signal_frame::INFO_PREFIX_SIZE] =
            [0; knix_x64_signal_frame::INFO_SIZE - knix_x64_signal_frame::INFO_PREFIX_SIZE];
        knix_windows_code::read(code, address + (prefix as u64), extra[..]);
        for byte in extra { if byte != 0 { return info, knix_abi::ERR_2BIG; } }
    }
    return info, if signo == number { 0 } else { knix_abi::ERR_INVAL };
}

fn post(signals: knix_execution::SignalState&, actions: const knix_execution::SignalActions&,
        info: knix_execution::PendingSignal, arrivals: u64&, blocked_by_all: bool = false) -> i64 {
    let before = signals.pending.len;
    let queued = knix_execution::enqueue_signal(signals, actions, info, blocked_by_all);
    if signals.pending.len != before { arrivals += 1; }
    return if queued { 0 } else { knix_abi::ERR_AGAIN };
}

fn take_matching(signals: knix_execution::SignalState&, shared: knix_execution::SignalState&,
                 actions: const knix_execution::SignalActions&, timers: knix_timers::Timers&,
                 mask: u64) -> knix_execution::PendingSignal {
    var signal = knix_execution::take_pending(signals, actions, ~mask, true);
    if signal.number == 0 { signal = knix_execution::take_pending(shared, actions, ~mask, true); }
    if signal.number != 0 { consumed(signal, timers); }
    return signal;
}

fn next_signal(signals: knix_execution::SignalState&, shared: knix_execution::SignalState&,
               actions: const knix_execution::SignalActions&) -> knix_execution::PendingSignal {
    let directed = knix_execution::take_signal(signals, actions);
    if directed.number != 0 { return directed; }
    return knix_execution::take_pending(shared, actions, signals.blocked);
}

fn interrupting(signals: const knix_execution::SignalState&, shared: const knix_execution::SignalState&,
                actions: const knix_execution::SignalActions&) -> i64 {
    if signals.pending.len == 0 && shared.pending.len == 0 { return 0; }
    var mask = ~signals.blocked;
    for number in 20..23 {
        // An unhandled job-control stop suspends the process without interrupting its wait.
        if actions.handlers[number] == 0 { mask &= ~knix_execution::signal_bit(number as i32); }
    }
    let directed = knix_execution::interrupting_signal(actions, knix_execution::pending_mask(signals) & mask);
    if directed != 0 { return directed; }
    return knix_execution::interrupting_signal(actions, knix_execution::pending_mask(shared) & mask);
}

fn wait_ready(wait: knix_execution::SignalWait, signals: const knix_execution::SignalState&,
              shared: const knix_execution::SignalState&, actions: const knix_execution::SignalActions&,
              now: i64, wake: i64&) -> bool {
    if ((knix_execution::pending_mask(signals) | knix_execution::pending_mask(shared)) & wait.mask) != 0 ||
       interrupting(signals, shared, actions) != 0 { return true; }
    return wait.deadline_ns >= 0 && knix_windows_time::ready(knix_execution::ClockWait { wait.deadline_ns }, now, wake);
}

fn consumed(signal: knix_execution::PendingSignal, timers: knix_timers::Timers&) {
    if signal.posix_timer {
        let timer = knix_timers::timer_slot(timers, signal.sender);
        if timer >= 0 { timers.entries[timer].overrun = signal.status; }
    }
    if signal.number == (knix_execution::SIG_ALARM as i32) && signal.process_directed && timers.real_waiting {
        // Keep the original period when advancing beyond missed deadlines.
        timers.real_waiting = false;
        knix_timers::expire(timers.real, knix_windows_time::now(.Monotonic));
    }
}

fn finish_wait(memory: const knix_execution::GuestMemory&, wait: knix_execution::SignalWait,
               signals: knix_execution::SignalState&, shared: knix_execution::SignalState&,
               actions: const knix_execution::SignalActions&, timers: knix_timers::Timers&) -> i64 {
    let signal = take_matching(signals, shared, actions, timers, wait.mask);
    if signal.number == 0 {
        if wait.deadline_ns >= 0 && knix_windows_time::now(.Monotonic) >= wait.deadline_ns { return knix_abi::ERR_AGAIN; }
        if interrupting(signals, shared, actions) != 0 { return knix_abi::ERR_INTR; }
        return knix_windows_time::WAIT;
    }
    if wait.info != 0 {
        let size = knix_x64_signal_frame::INFO_SIZE as u64;
        if !window(memory, wait.info, size, knix_execution::CAN_WRITE) { return knix_abi::ERR_FAULT; }
        var info: u8[knix_x64_signal_frame::INFO_SIZE] = [0; knix_x64_signal_frame::INFO_SIZE];
        knix_x64_signal_frame::write_info(info[..], signal);
        knix_win::copy_native_bytes(wait.info, info[0], size);
    }
    return signal.number;
}

fn deliver(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
           state: knix_windows_instructions::State&, signals: knix_execution::SignalState&,
           shared: knix_execution::SignalState&,
           actions: knix_execution::SignalActions&, regs: u64[:], context: u64, flags: u64,
           orphaned: bool, timers: knix_timers::Timers&) -> u32 {
    var pending_signal = next_signal(signals, shared, actions);
    while orphaned && actions.handlers[pending_signal.number] == 0 &&
          knix_execution::terminal_stop(pending_signal.number as u64) {
        pending_signal = next_signal(signals, shared, actions);
    }
    let saved_mask = if signals.restore_saved_mask { signals.saved_mask } else { signals.blocked };
    signals.restore_saved_mask = false;
    let number = pending_signal.number;
    if number == 0 {
        signals.blocked = saved_mask;
        return 0;
    }
    consumed(pending_signal, timers);
    return enter_handler(memory, code, state, signals, actions, regs, context, flags, pending_signal, saved_mask);
}

fn deliver_fault(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                 state: knix_windows_instructions::State&, signals: knix_execution::SignalState&,
                 actions: knix_execution::SignalActions&, regs: u64[:], context: u64, flags: u64,
                 fault: knix_execution::SynchronousFault) -> u32 {
    let number = fault.number as i32;
    if fault.code == 0 || actions.handlers[number] <= 1 || (signals.blocked & knix_execution::signal_bit(number)) != 0 {
        return 128 + fault.number;
    }
    return enter_handler(memory, code, state, signals, actions, regs, context, flags,
                         knix_execution::PendingSignal { number: number }, signals.blocked, fault);
}

fn enter_handler(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                 state: knix_windows_instructions::State&, signals: knix_execution::SignalState&,
                 actions: knix_execution::SignalActions&, regs: u64[:], context: u64, flags: u64,
                 signal: knix_execution::PendingSignal, saved_mask: u64,
                 fault: knix_execution::SynchronousFault = knix_execution::SynchronousFault {}) -> u32 {
    let number = signal.number;
    let handler = actions.handlers[number];
    if handler == 0 {
        signals.blocked = saved_mask;
        return (128 + number) as u32;
    }
    let restorer = actions.restorers[number];
    let action_flags = actions.flags[number];
    if (action_flags & knix_x64_signal_frame::SA_RESTORER) == 0 || !executable(memory, code, handler) ||
       !executable(memory, code, restorer) { return 139; }

    let stack = signals.stack;
    let red_zone = knix_x64_signal_frame::RED_ZONE;
    let nested = knix_execution::on_signal_stack(stack, state.stack_pointer);
    var top = state.stack_pointer - min(state.stack_pointer, red_zone);
    let switch_stack = (action_flags & knix_x64_signal_frame::SA_ONSTACK) != 0 && stack.length != 0 &&
                       !knix_execution::on_signal_stack(stack, top);
    if switch_stack {
        if stack.base >= knix_execution::USER_END || stack.length > knix_execution::USER_END - stack.base { return 139; }
        top = stack.base + stack.length;
    }
    let fx_size = knix_windows_instructions::FX_AREA as u64;
    let frame_size = knix_x64_signal_frame::SIZE as u64;
    if top < fx_size + frame_size + 16 { return 139; }
    let fx = (top - fx_size) & ~15;
    let frame_address = ((fx - frame_size - 8) & ~15) + 8;
    let length = fx + fx_size - frame_address;
    if (switch_stack || nested) && !knix_execution::within_signal_stack(stack, frame_address) { return 139; }
    if !window(memory, frame_address, length, knix_execution::CAN_WRITE) { return 139; }

    var frame: u8[knix_x64_signal_frame::SIZE] = [0; knix_x64_signal_frame::SIZE];
    knix_stat::put_field(frame[..], 0, restorer, 8);
    knix_stat::put_field(frame[..], knix_x64_signal_frame::USER_CONTEXT, 6, 8); // UC_SIGCONTEXT_SS | UC_STRICT_RESTORE_SS.
    knix_x64_signal_frame::write_stack(frame[knix_x64_signal_frame::USER_STACK..], stack);
    for i in SIGNAL_REGISTERS.len {
        let slot = SIGNAL_REGISTERS[i];
        let value = if slot == knix_windows_gate::RSP { state.stack_pointer } else { regs[slot] };
        knix_stat::put_field(frame[..], knix_x64_signal_frame::GENERAL_REGISTERS + i * 8, value, 8);
    }
    let guest_flags = flags | (if state.backward { knix_x64_signal_frame::DIRECTION_FLAG } else { 0 });
    knix_stat::put_field(frame[..], knix_x64_signal_frame::EFLAGS, guest_flags, 8);
    knix_stat::put_field(frame[..], knix_x64_signal_frame::SELECTORS, 0x002b000000000033, 8);
    knix_stat::put_field(frame[..], knix_x64_signal_frame::OLD_MASK, saved_mask, 8);
    knix_stat::put_field(frame[..], knix_x64_signal_frame::FP_STATE, fx, 8);
    knix_stat::put_field(frame[..], knix_x64_signal_frame::SIGNAL_MASK, saved_mask, 8);
    if fault.code != 0 { knix_x64_signal_frame::write_fault(frame[..], fault); }
    else { knix_x64_signal_frame::write_info(frame[knix_x64_signal_frame::SIGNAL_INFO..], signal); }

    var saved_fx: u8[knix_windows_instructions::FX_AREA] = [0; knix_windows_instructions::FX_AREA];
    knix_windows_instructions::capture_fx(state, context, saved_fx[..]);
    knix_win::copy_native_bytes(frame_address, frame[0], frame_size);
    knix_win::copy_native_bytes(fx, saved_fx[0], fx_size);
    if (stack.flags & knix_execution::SS_AUTODISARM) != 0 { signals.stack = knix_execution::AlternateStack {}; }
    knix_windows_instructions::reset_fx(state, context);
    state.stack_pointer = frame_address;
    state.backward = false;
    regs[knix_windows_gate::RAX] = 0;
    regs[knix_windows_gate::RDI] = number as u64;
    regs[knix_windows_gate::RSI] = frame_address + (knix_x64_signal_frame::SIGNAL_INFO as u64);
    regs[knix_windows_gate::RDX] = frame_address + (knix_x64_signal_frame::USER_CONTEXT as u64);
    regs[knix_windows_gate::RIP] = handler;
    let deferred = if (action_flags & knix_x64_signal_frame::SA_NODEFER) == 0 { knix_execution::signal_bit(number) } else { 0 };
    signals.blocked |= actions.masks[number] | deferred;
    knix_execution::deliver_signal(actions, number);
    return 0;
}

fn restore(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
           state: knix_windows_instructions::State&, signals: knix_execution::SignalState&,
           regs: u64[:], context: u64, flags: u64&) -> bool {
    if state.stack_pointer <= 8 { return false; }
    let frame_address = state.stack_pointer - 8; // The handler's RET consumed the restorer word.
    let size = knix_x64_signal_frame::SIZE;
    if !window(memory, frame_address, size as u64, knix_execution::CAN_READ) { return false; }
    var frame: u8[knix_x64_signal_frame::SIZE] = [0; knix_x64_signal_frame::SIZE];
    knix_windows_code::read(code, frame_address, frame[..]);
    let sp = knix_elf::le64(frame[..], knix_x64_signal_frame::GENERAL_REGISTERS + 15 * 8);
    let ip = knix_elf::le64(frame[..], knix_x64_signal_frame::GENERAL_REGISTERS + 16 * 8);
    if sp >= knix_execution::USER_END || !executable(memory, code, ip) { return false; }
    let fx = knix_elf::le64(frame[..], knix_x64_signal_frame::FP_STATE);
    if fx == 0 {
        knix_windows_instructions::reset_fx(state, context);
    } else {
        let length = knix_windows_instructions::FX_AREA;
        if (fx & 15) != 0 || !window(memory, fx, length as u64, knix_execution::CAN_READ) { return false; }
        var saved: u8[knix_windows_instructions::FX_AREA] = [0; knix_windows_instructions::FX_AREA];
        knix_windows_code::read(code, fx, saved[..]);
        if !knix_windows_instructions::restore_fx(state, context, saved[..]) { return false; }
    }
    for i in SIGNAL_REGISTERS.len {
        let slot = SIGNAL_REGISTERS[i];
        if slot != knix_windows_gate::RSP {
            regs[slot] = knix_elf::le64(frame[..], knix_x64_signal_frame::GENERAL_REGISTERS + i * 8);
        }
    }
    let saved_flags = knix_elf::le64(frame[..], knix_x64_signal_frame::EFLAGS);
    flags = (saved_flags & knix_x64_signal_frame::ARITHMETIC_FLAGS) | knix_x64_signal_frame::FIXED_FLAGS;
    let stack = knix_x64_signal_frame::read_stack(frame[knix_x64_signal_frame::USER_STACK..]);
    // rt_sigreturn ignores alternate-stack validation errors after reading its frame.
    change_stack(signals.stack, stack, state.stack_pointer);
    state.stack_pointer = sp;
    state.backward = (saved_flags & knix_x64_signal_frame::DIRECTION_FLAG) != 0;
    let saved_mask = knix_elf::le64(frame[..], knix_x64_signal_frame::SIGNAL_MASK);
    signals.blocked = knix_execution::signal_mask_after(0, saved_mask, knix_execution::SET_MASK);
    return true;
}
