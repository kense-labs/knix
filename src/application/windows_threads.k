import application.robust_futex;
import application.thread_calls;
import application.windows_code;
import application.windows_instructions;
import application.windows_signals;
import application.windows_time;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import platform.windows_api;
import platform.windows_gate;
import shim.linux_clock;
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

fn monotonic_ms() -> i64 {
    return knix_windows_time::now(.Monotonic) / knix_linux_clock::NANOS_PER_MILLISECOND;
}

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

fn cleanup_thread<Wake>(group: knix_execution::ThreadGroup&, thread: knix_execution::GuestThread,
                        memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                        wake: Wake, clear_tid: bool = true) {
    if thread.robust_head != 0 {
        let read = fn[code: const knix_x64_code::CodeMap&](address: u64, bytes: u8[:]) -> i64 {
            knix_windows_code::read(code, address, bytes);
            return bytes.len;
        };
        let write = fn(address: u64, value: u32) -> bool {
            let word = value as u64;
            knix_win::copy_native_words(address, word, 4);
            return true;
        };
        knix_robust::cleanup_with_waker(group, thread, memory, read, write, wake);
    }
    let clear = thread.clear_tid;
    if clear_tid && clear != 0 && knix_threads::writable(memory, clear, 4) {
        let zero: u64 = 0;
        knix_win::copy_native_words(clear, zero, 4);
        wake(group, clear);
    }
}

fn exit_thread<Wake>(threads: Threads&, slot: i64, memory: const knix_execution::GuestMemory&,
                    code: const knix_x64_code::CodeMap&, status: i64, wake: Wake) {
    cleanup_thread(threads.group, threads.group.entries[slot], memory, code, wake);
    knix_execution::remove_thread(threads.group, slot, status);
}

fn interrupt_futex(threads: Threads&, target: i64, number: i64, actions: const knix_execution::SignalActions&) {
    if threads.group.entries[target].wait.order == 0 { return; }
    let restart = (actions.flags[number] & knix_execution::RESTART) != 0 &&
                  (threads.group.entries[target].wait.vector.len != 0 || threads.saved[target].registers[knix_windows_gate::R10] == 0);
    let result = if restart { knix_abi::RESTART_SYSCALL } else { knix_abi::ERR_INTR };
    knix_execution::ready_futex(threads.group, target, result);
}

fn unblocked_thread(threads: const Threads&, slot: i64, current: const knix_execution::SignalState&, number: i32) -> i64 {
    let bit = knix_execution::signal_bit(number);
    if threads.group.entries[slot].id != 0 && (current.blocked & bit) == 0 { return slot; }
    for target in knix_execution::THREAD_LIMIT {
        if target != slot && threads.group.entries[target].id != 0 &&
           (threads.saved[target].signals.blocked & bit) == 0 { return target; }
    }
    return -1;
}

fn signal_thread(threads: Threads&, slot: i64, current: knix_execution::SignalState&, target: i64,
                 actions: const knix_execution::SignalActions&, signal: knix_execution::PendingSignal, arrivals: u64&) -> i64 {
    let destination: knix_execution::SignalState& = if target == slot { current } else { threads.saved[target].signals };
    let result = knix_windows_signals::post(destination, actions, signal, arrivals);
    let number = signal.number;
    let default_stop = knix_execution::terminal_stop(number as u64) && actions.handlers[number] == 0;
    if result == 0 && !default_stop && !knix_execution::discard_signal(actions, number) &&
       (destination.blocked & knix_execution::signal_bit(number)) == 0 {
        interrupt_futex(threads, target, number, actions);
    }
    return result;
}

fn signal_process(threads: Threads&, slot: i64, current: knix_execution::SignalState&, shared: knix_execution::SignalState&,
                  actions: const knix_execution::SignalActions&, signal: knix_execution::PendingSignal, arrivals: u64&) -> i64 {
    let target = unblocked_thread(threads, slot, current, signal.number);
    var info = signal;
    info.process_directed = true;
    if target < 0 { return knix_windows_signals::post(shared, actions, info, arrivals, true); }
    return signal_thread(threads, slot, current, target, actions, info, arrivals);
}

fn reply(group: knix_execution::ThreadGroup&, slot: i64, regs: u64[:]) {
    if !group.entries[slot].reply_pending { return; }
    let result = group.entries[slot].reply;
    group.entries[slot].reply_pending = false;
    if result == knix_abi::RESTART_SYSCALL {
        regs[knix_windows_gate::RIP] -= 2;
        regs[knix_windows_gate::RAX] = if group.entries[slot].reply_waitv { knix_abi::SYS_FUTEX_WAITV } else { knix_abi::SYS_FUTEX };
    } else {
        regs[knix_windows_gate::RAX] = result as! u64;
    }
}
