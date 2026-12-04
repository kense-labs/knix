import os;
import application.robust_futex;
import application.thread_calls;
import application.windows_code;
import application.windows_instructions;
import application.windows_signals;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import platform.windows_api;
import platform.windows_gate;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;

namespace knix_windows_threads;

let QUANTUM_MS: i64 = 10;

struct SavedThread {
    registers: u64[knix_windows_gate::REGISTER_WORDS] = [0; knix_windows_gate::REGISTER_WORDS],
    flags: u64 = 0,
    state: knix_windows_instructions::State = knix_windows_instructions::State {},
    signals: knix_execution::SignalState = knix_execution::SignalState {},
    fx: u8[knix_windows_instructions::FX_AREA] = [0; knix_windows_instructions::FX_AREA],
}

struct Threads {
    group: knix_execution::ThreadGroup = knix_execution::ThreadGroup {},
    saved: SavedThread[knix_execution::THREAD_LIMIT] = [SavedThread {}; knix_execution::THREAD_LIMIT],
}

fn monotonic_ms() -> i64 { return clock_ns() / 1000000; }

fn save(thread: SavedThread&, regs: const u64[:], flags: u64, context: u64,
        state: const knix_windows_instructions::State&, signals: const knix_execution::SignalState&) {
    for i in thread.registers.len { thread.registers[i] = regs[i]; }
    thread.registers[knix_windows_gate::RSP] = 0;
    thread.flags = flags;
    thread.state = state;
    thread.signals = signals;
    knix_windows_instructions::capture_fx(state, context, thread.fx[..]);
}

fn restore(thread: const SavedThread&, regs: u64[:], flags: u64&, context: u64,
           state: knix_windows_instructions::State&, signals: knix_execution::SignalState&) -> bool {
    let native_rsp = regs[knix_windows_gate::RSP];
    for i in thread.registers.len { regs[i] = thread.registers[i]; }
    regs[knix_windows_gate::RSP] = native_rsp;
    flags = thread.flags;
    state = thread.state;
    signals = thread.signals;
    return knix_windows_instructions::restore_fx(state, context, thread.fx[..]);
}

fn create(threads: Threads&, slot: i64, request: knix_threads::CloneRequest,
          regs: const u64[:], flags: u64, next_ip: u64, context: u64,
          state: const knix_windows_instructions::State&, signal_mask: u64) -> i64 {
    let clear = if (request.flags & knix_threads::CHILD_CLEAR) != 0 { request.child_tid } else { 0 };
    let id = knix_execution::add_thread(threads.group, slot, 0, clear);
    let tid = id as u64;
    if (request.flags & knix_threads::PARENT_SET) != 0 { knix_win::copy_native_words(request.parent_tid, tid, 4); }
    if (request.flags & knix_threads::CHILD_SET) != 0 { knix_win::copy_native_words(request.child_tid, tid, 4); }

    let signals = knix_execution::SignalState { blocked: signal_mask };
    save(threads.saved[slot], regs, flags, context, state, signals);
    threads.saved[slot].state.stack_pointer = request.stack_pointer;
    if (request.flags & knix_threads::SET_TLS) != 0 { threads.saved[slot].state.fs_base = request.tls; }
    threads.saved[slot].registers[knix_windows_gate::RAX] = 0;
    threads.saved[slot].registers[knix_windows_gate::RIP] = next_ip;
    threads.saved[slot].registers[knix_windows_gate::RCX] = next_ip;
    threads.saved[slot].registers[knix_windows_gate::R11] = flags;
    return id;
}

fn exit_thread(threads: Threads&, slot: i64, memory: const knix_execution::GuestMemory&,
               code: const knix_x64_code::CodeMap&, status: i64) {
    let thread = threads.group.entries[slot];
    if threads.group.active > 1 && thread.robust_head != 0 {
        let read = fn[code: const knix_x64_code::CodeMap&](address: u64, bytes: u8[:]) -> i64 {
            knix_windows_code::read(code, address, bytes);
            return bytes.len;
        };
        let write = fn(address: u64, value: u32) -> bool {
            let word = value as u64;
            knix_win::copy_native_words(address, word, 4);
            return true;
        };
        knix_robust::cleanup_with_access(threads.group, thread, memory, read, write);
    }
    let clear = thread.clear_tid;
    if clear != 0 && knix_threads::writable(memory, clear, 4) {
        let zero: u64 = 0;
        knix_win::copy_native_words(clear, zero, 4);
        knix_execution::wake_futex(threads.group, knix_execution::FutexKey { clear, false }, 0xffffffff, 1);
    }
    knix_execution::remove_thread(threads.group, slot, status);
}

fn interrupt_futex(threads: Threads&, target: i64, number: i64, actions: const knix_execution::SignalActions&) {
    if threads.group.entries[target].wait.key.address == 0 { return; }
    let restart = (actions.flags[number] & knix_execution::RESTART) != 0 &&
                  threads.saved[target].registers[knix_windows_gate::R10] == 0;
    let result = if restart { knix_abi::RESTART_SYSCALL } else { knix_abi::ERR_INTR };
    knix_execution::ready_futex(threads.group, target, result);
}

fn signal(threads: Threads&, slot: i64, current: knix_execution::SignalState&, shared: knix_execution::SignalState&,
          actions: const knix_execution::SignalActions&, frame: const u64[:]) -> i64 {
    let operation = frame[0];
    let process = frame[1] & 0xffffffff;
    let second = frame[2] & 0xffffffff;
    let number = if operation == knix_abi::SYS_TGKILL { frame[3] & 0xffffffff } else { second };
    if operation == knix_abi::SYS_KILL {
        if process != 1 { return knix_abi::ERR_SRCH; }
        if number == 0 || number > knix_execution::SIGNAL_COUNT || number == knix_execution::SIG_STOP {
            return knix_windows_signals::queue(shared, actions, number, false);
        }
        let bit = knix_execution::signal_bit(number as i32);
        if (current.blocked & bit) == 0 { return knix_windows_signals::queue(current, actions, number, false); }
        for target in knix_execution::THREAD_LIMIT {
            if target == slot || threads.group.entries[target].id == 0 ||
               (threads.saved[target].signals.blocked & bit) != 0 { continue; }
            let result = knix_windows_signals::queue(threads.saved[target].signals, actions, number, false);
            if result == 0 && !knix_execution::discard_signal(actions, number as i64) {
                interrupt_futex(threads, target, number as i64, actions);
            }
            return result;
        }
        return knix_windows_signals::queue(shared, actions, number, false);
    }

    if operation == knix_abi::SYS_TGKILL && process != 1 { return knix_abi::ERR_SRCH; }
    let tid = if operation == knix_abi::SYS_TGKILL { second } else { process };
    let target = knix_execution::thread_slot(threads.group, tid);
    if target < 0 { return knix_abi::ERR_SRCH; }
    if target == slot { return knix_windows_signals::queue(current, actions, number, true); }
    let result = knix_windows_signals::queue(threads.saved[target].signals, actions, number, true);
    if result == 0 && number != 0 && !knix_execution::discard_signal(actions, number as i64) &&
       (threads.saved[target].signals.blocked & knix_execution::signal_bit(number as i32)) == 0 {
        interrupt_futex(threads, target, number as i64, actions);
    }
    return result;
}

fn reply(group: knix_execution::ThreadGroup&, slot: i64, regs: u64[:]) {
    if !group.entries[slot].reply_pending { return; }
    let result = group.entries[slot].reply;
    group.entries[slot].reply_pending = false;
    if result == knix_abi::RESTART_SYSCALL {
        regs[knix_windows_gate::RIP] -= 2;
        regs[knix_windows_gate::RAX] = knix_abi::SYS_FUTEX;
    } else {
        regs[knix_windows_gate::RAX] = result as! u64;
    }
}

// The native thread is stopped in the exception handler, including while all
// live guest tasks are waiting for futex or pipe readiness.
fn select(group: knix_execution::ThreadGroup&, carrier: u64, deadline: i64, eligible: const bool[:]) -> i64, i64 {
    let ready = fn[eligible: const bool[:]](slot: i64) -> bool { return eligible.len == 0 || eligible[slot]; };
    while true {
        let now = monotonic_ms();
        if now >= deadline { return -1, 124; }
        knix_execution::expire_futex(group, now, knix_abi::ERR_TIMEDOUT);
        let next = knix_execution::next_ready_thread(group, ready);
        if next >= 0 { return next, 0; }
        var wake = deadline;
        for thread in group.entries {
            if thread.wait.key.address != 0 && thread.wait.expires >= 0 && thread.wait.expires < wake {
                wake = thread.wait.expires;
            }
        }
        if knix_win::wait(carrier, (wake - now) as u32) != 258 { return -1, -1; }
    }
    return -1, -1;
}
