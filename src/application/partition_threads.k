import application.partition_signals;
import application.signal_calls;
import application.thread_calls;
import domain.execution.page_arena;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import platform.native;
import shim.linux_x86_64.signal_frame;
import shim.linux_x86_64.syscall;

namespace knix_partition_threads;

struct ThreadContext {
    saved: bool = false,
    regs: u64[knix_x86_signal::CONTEXT_WORDS] = [0; knix_x86_signal::CONTEXT_WORDS],
    floats: u8[knix_x86_signal::FLOAT_BYTES] = [0; knix_x86_signal::FLOAT_BYTES],
    signals: knix_execution::SignalState = knix_execution::SignalState {},
}

struct PartitionThreads {
    entries: ThreadContext[knix_execution::THREAD_LIMIT] = [ThreadContext {}; knix_execution::THREAD_LIMIT],
    process_signals: knix_execution::SignalState = knix_execution::SignalState { blocked: 0xffffffffffffffff },
}

fn capture(pid: i32, thread: ThreadContext&) -> i32 {
    let status = knix_platform::knix_partition_get_context(pid, thread.regs[..], thread.floats[..]);
    if status < 0 { return status; }
    thread.regs[knix_x86_signal::RFLAGS] = (thread.regs[knix_x86_signal::RFLAGS] & knix_x86_signal::USER_FLAGS) | 2;
    thread.saved = true;
    return 0;
}

fn clone(pid: i32, contexts: PartitionThreads&, threads: knix_execution::ThreadGroup&, slot: i64,
          memory: const knix_execution::GuestMemory&, frame: const u64[:]) -> i64, i32 {
    let validated = knix_threads::validate_clone(memory, frame);
    if validated < 0 { return validated, 0; }
    let location = knix_execution::free_thread(threads);
    if location < 0 { return knix_abi::ERR_AGAIN, 0; }

    var child = ThreadContext {};
    let status = capture(pid, child);
    if status < 0 { return 0, status; }
    child.regs[knix_x86_signal::RAX] = 0;
    child.regs[knix_x86_signal::RSP] = frame[2];
    if (frame[1] & knix_threads::SET_TLS) != 0 { child.regs[knix_x86_signal::FS_BASE] = frame[5]; }
    child.signals.blocked = contexts.entries[slot].signals.blocked;
    let id, published = knix_threads::publish_clone(threads, location, pid, pid, frame[1], frame[3], frame[4]);
    if published < 0 { return 0, published; }
    contexts.entries[location] = child;
    return id, 0;
}

fn syscall_result(pid: i32, contexts: PartitionThreads&, slot: i64, memory: const knix_execution::GuestMemory&,
                  result: i64, returning: bool, switch_thread: bool) -> i64, i32 {
    let own = knix_execution::pending_mask(contexts.entries[slot].signals);
    let shared = knix_execution::pending_mask(contexts.process_signals);
    if !returning && !switch_thread && ((own | shared) & ~contexts.entries[slot].signals.blocked) == 0 {
        return 0, knix_platform::knix_native_reply(pid, result);
    }
    let status = capture(pid, contexts.entries[slot]);
    if status < 0 { return 0, status; }
    if returning {
        if !knix_partition_signals::restore_frame(pid, contexts.entries[slot].signals, memory,
                                                  contexts.entries[slot].regs[..], contexts.entries[slot].floats[..]) {
            return knix_partition_signals::SEGV_STATUS, 0;
        }
    } else {
        contexts.entries[slot].regs[knix_x86_signal::RAX] = result as u64;
    }
    return 0, 0;
}

fn fault(pid: i32, thread: ThreadContext&, actions: knix_execution::SignalActions&,
         memory: const knix_execution::GuestMemory&, frame: const u64[:]) -> i64, i32 {
    let result, status = knix_partition_signals::deliver_fault(pid, thread.signals, actions, memory, frame,
                                                               thread.regs[..], thread.floats[..]);
    thread.saved = result == 0 && status == 0;
    return result, status;
}

fn resume(pid: i32, contexts: PartitionThreads&, threads: knix_execution::ThreadGroup&, slot: i64,
          actions: knix_execution::SignalActions&, memory: const knix_execution::GuestMemory&) -> i64, i32 {
    if !contexts.entries[slot].saved { return 0, 0; } // The initial thread starts at the ELF entry.
    if threads.entries[slot].reply_pending {
        let result = threads.entries[slot].reply;
        if result == knix_abi::RESTART_SYSCALL {
            contexts.entries[slot].regs[knix_x86_signal::RIP] -= 2; // Retry the x86-64 SYSCALL instruction.
            contexts.entries[slot].regs[knix_x86_signal::RAX] = knix_abi::SYS_FUTEX;
        } else {
            contexts.entries[slot].regs[knix_x86_signal::RAX] = result as u64;
        }
        threads.entries[slot].reply_pending = false;
    }
    var signal = knix_execution::take_signal(contexts.entries[slot].signals, actions);
    if signal.number == 0 {
        signal = knix_execution::take_pending(contexts.process_signals, actions, contexts.entries[slot].signals.blocked);
    }
    let result = knix_partition_signals::deliver_pending(pid, contexts.entries[slot].signals, actions, memory,
                                                         signal, contexts.entries[slot].regs[..], contexts.entries[slot].floats[..]);
    if result != 0 { return result, 0; }
    let status = knix_platform::knix_partition_enter_context(pid, contexts.entries[slot].regs[..], contexts.entries[slot].floats[..]);
    if status == 0 { contexts.entries[slot].saved = false; }
    return 0, status;
}

fn signal_call(pid: i32, contexts: PartitionThreads&, threads: const knix_execution::ThreadGroup&,
               slot: i64, actions: knix_execution::SignalActions&, memory: const knix_execution::GuestMemory&,
               frame: const u64[:]) -> i64 {
    let call = frame[0];
    if call == knix_abi::SYS_KILL || call == knix_abi::SYS_TKILL || call == knix_abi::SYS_TGKILL {
        let status, target, number = knix_signals::signal_target(threads, frame);
        if status < 0 || number == 0 { return status; }
        if number >= 20 && number <= 22 { return knix_abi::ERR_INVAL; }
        let code: u32 = if call == knix_abi::SYS_KILL { 0 } else { 0xfffffffa }; // SI_USER or SI_TKILL
        let item = knix_execution::PendingSignal { number, code };
        let queued = if target < 0 { knix_execution::enqueue_signal(contexts.process_signals, actions, item) }
                     else { knix_execution::enqueue_signal(contexts.entries[target].signals, actions, item) };
        return if queued { 0 } else { knix_abi::ERR_AGAIN };
    }
    let shared = knix_execution::pending_mask(contexts.process_signals);
    let status = knix_partition_signals::dispatch(pid, contexts.entries[slot].signals, actions, memory, frame, shared);
    if call == knix_abi::SYS_RT_SIGACTION && status == 0 && frame[2] != 0 {
        let number = (frame[1] & 0xffffffff) as i32;
        if knix_execution::discard_signal(actions, number) {
            for i in knix_execution::THREAD_LIMIT { knix_execution::clear_pending(contexts.entries[i].signals, number); }
            knix_execution::clear_pending(contexts.process_signals, number);
        }
    }
    return status;
}

fn wake_interrupted_waiters(contexts: const PartitionThreads&, threads: knix_execution::ThreadGroup&,
                           actions: const knix_execution::SignalActions&) {
    let shared = knix_execution::pending_mask(contexts.process_signals);
    var shared_slot: i64 = -1;
    var shared_number: i64 = 0;
    for slot in knix_execution::THREAD_LIMIT {
        if threads.entries[slot].wait.key.address == 0 { continue; }
        let signals = contexts.entries[slot].signals;
        let pending = knix_execution::pending_mask(signals) & ~signals.blocked;
        let number = knix_execution::interrupting_signal(actions, pending);
        if number != 0 {
            knix_signals::interrupt_wait(threads, actions, slot, number);
        } else if shared_slot < 0 {
            let process_signal = knix_execution::interrupting_signal(actions, shared & ~signals.blocked);
            if process_signal != 0 {
                shared_slot = slot;
                shared_number = process_signal;
            }
        }
    }
    if shared_slot >= 0 {
        knix_signals::interrupt_wait(threads, actions, shared_slot, shared_number);
        threads.cursor = shared_slot;
    }
}
