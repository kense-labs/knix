import application.guest_memory;
import application.linux_calls;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import platform.linux_ptrace;
import platform.linux_signal;
import shim.elf64;
import shim.linux_x86_64.syscall;

namespace knix_signals;

let SA_RESTORER: u64 = 0x04000000;
let SS_DISABLE: u32 = 2;

fn dispatch(group_pid: i32, pid: i32, threads: const knix_execution::ThreadGroup&,
            actions: knix_execution::SignalActions&, memory: const knix_execution::GuestMemory&,
            frame: const u64[:], deadline: i64, machine: u16) -> i64, i32 {
    let call = frame[0];
    if call == knix_abi::SYS_RT_SIGACTION { return action(pid, actions, memory, frame, deadline, machine); }
    if call == knix_abi::SYS_RT_SIGPROCMASK { return mask(pid, memory, frame); }
    if call == knix_abi::SYS_RT_SIGPENDING {
        if frame[2] != 8 { return knix_abi::ERR_INVAL, 0; }
        if frame[1] == 0 || !window(memory, frame[1], 8, knix_execution::CAN_WRITE) {
            return knix_abi::ERR_FAULT, 0;
        }
        return worker_op(pid, machine, frame, deadline);
    }
    if call == knix_abi::SYS_SIGALTSTACK { return alternate_stack(pid, memory, frame, deadline, machine); }
    return send(group_pid, threads, frame), 0;
}

fn is_signal_call(number: u64) -> bool {
    return number == knix_abi::SYS_RT_SIGACTION || number == knix_abi::SYS_RT_SIGPROCMASK ||
           number == knix_abi::SYS_RT_SIGPENDING || number == knix_abi::SYS_SIGALTSTACK ||
           number == knix_abi::SYS_KILL || number == knix_abi::SYS_TKILL || number == knix_abi::SYS_TGKILL;
}

fn worker_op(pid: i32, machine: u16, frame: const u64[:], deadline: i64) -> i64, i32 {
    var result: i64 = 0;
    let status = knix_linux_calls::run(pid, machine, frame[0], frame[1..7], deadline, result);
    return result, status;
}

fn sigreturn(pid: i32, deadline: i64, machine: u16) -> i32 {
    let args: u64[6] = [0; 6];
    var ignored: i64 = 0;
    return knix_linux_calls::run(pid, machine, knix_abi::SYS_RT_SIGRETURN, args[..], deadline, ignored);
}

fn window(memory: const knix_execution::GuestMemory&, address: u64, length: u64, access: u32) -> bool {
    return address == 0 || knix_execution::accessible(
        memory, knix_execution::GuestAddress { address }, access) >= length;
}

fn action(pid: i32, actions: knix_execution::SignalActions&,
          memory: const knix_execution::GuestMemory&, frame: const u64[:],
          deadline: i64, machine: u16) -> i64, i32 {
    let number = frame[1] & 0xffffffff;
    let input = frame[2];
    let output = frame[3];
    if frame[4] != 8 || number == 0 || number > knix_execution::SIGNAL_COUNT ||
       (input != 0 && !knix_execution::can_catch(number)) { return knix_abi::ERR_INVAL, 0; }
    if !window(memory, input, 32, knix_execution::CAN_READ) ||
       !window(memory, output, 32, knix_execution::CAN_WRITE) { return knix_abi::ERR_FAULT, 0; }
    var handler: u64 = 0;
    var flags: u64 = 0;
    if input != 0 {
        var data: u8[32] = [0; 32];
        if knix_memory::read(pid, input, data[..]) != 32 { return knix_abi::ERR_FAULT, 0; }
        handler = knix_elf::le64(data[..], 0);
        flags = knix_elf::le64(data[..], 8);
        if handler > 1 {
            let restorer = knix_elf::le64(data[..], 16);
            if !window(memory, handler, 1, knix_execution::CAN_EXEC) { return knix_abi::ERR_FAULT, 0; }
            if (flags & SA_RESTORER) != 0 {
                if restorer == 0 { return knix_abi::ERR_INVAL, 0; }
                if !window(memory, restorer, 1, knix_execution::CAN_EXEC) { return knix_abi::ERR_FAULT, 0; }
            } else if machine != knix_elf::AARCH64 {
                return knix_abi::ERR_INVAL, 0;
            }
        }
    }
    let response, status = worker_op(pid, machine, frame, deadline);
    if status == 0 && response == 0 && input != 0 {
        knix_execution::set_signal_action(actions, number, handler, flags);
    }
    return response, status;
}

fn wake_interrupted_waiters(threads: knix_execution::ThreadGroup&,
                           actions: const knix_execution::SignalActions&) -> i32 {
    var first_shared = -1;
    var shared_signal = 0;
    for slot in knix_execution::THREAD_LIMIT {
        let thread = threads.entries[slot];
        if thread.wait.order == 0 { continue; }
        var pending: u64 = 0;
        let status = knix_linux_signal::pending(thread.kernel_id, 0, pending);
        if status < 0 { return status; }
        let number = knix_execution::interrupting_signal(actions, pending);
        if number != 0 {
            interrupt_wait(threads, actions, slot, number);
        } else if first_shared < 0 {
            let shared = knix_linux_signal::pending(thread.kernel_id, 1, pending);
            if shared < 0 { return shared; }
            shared_signal = knix_execution::interrupting_signal(actions, pending);
            if shared_signal != 0 { first_shared = slot; }
        }
    }
    if first_shared >= 0 {
        interrupt_wait(threads, actions, first_shared, shared_signal);
        threads.cursor = first_shared;
    }
    return 0;
}

fn interrupt_wait(threads: knix_execution::ThreadGroup&, actions: const knix_execution::SignalActions&,
                  slot: i64, number: i64) {
    var result = knix_abi::ERR_INTR;
    let wait = threads.entries[slot].wait;
    if wait.kind == .PriorityLock { result = knix_abi::RESTART_UNCONDITIONALLY; }
    else if (actions.flags[number] & knix_execution::RESTART) != 0 && wait.kind != .TimedLegacy {
        result = knix_abi::RESTART_SYSCALL;
    }
    knix_execution::ready_futex(threads, slot, result);
}

fn mask(pid: i32, memory: const knix_execution::GuestMemory&, frame: const u64[:]) -> i64, i32 {
    let operation = frame[1] & 0xffffffff;
    let input = frame[2];
    let output = frame[3];
    if frame[4] != 8 || (input != 0 && operation > knix_execution::SET_MASK) {
        return knix_abi::ERR_INVAL, 0;
    }
    if !window(memory, input, 8, knix_execution::CAN_READ) ||
       !window(memory, output, 8, knix_execution::CAN_WRITE) { return knix_abi::ERR_FAULT, 0; }
    var current: u64 = 0;
    let queried = knix_ptrace::get_mask(pid, current);
    if queried < 0 { return 0, queried; }
    var value: u8[8] = [0; 8];
    if input != 0 {
        if knix_memory::read(pid, input, value[..]) != 8 { return knix_abi::ERR_FAULT, 0; }
        let requested = knix_elf::le64(value[..], 0);
        let selected = knix_execution::signal_mask_after(current, requested, operation);
        let changed = knix_ptrace::set_mask(pid, selected);
        if changed < 0 { return 0, changed; }
    }
    if output != 0 {
        for i in 8 { value[i] = ((current >> (i * 8)) & 255) as u8; }
        if knix_memory::write(pid, output, value[..]) != 8 { return knix_abi::ERR_FAULT, 0; }
    }
    return 0, 0;
}

fn alternate_stack(pid: i32, memory: const knix_execution::GuestMemory&, frame: const u64[:],
                   deadline: i64, machine: u16) -> i64, i32 {
    let input = frame[1];
    let output = frame[2];
    if !window(memory, input, 24, knix_execution::CAN_READ) ||
       !window(memory, output, 24, knix_execution::CAN_WRITE) { return knix_abi::ERR_FAULT, 0; }
    if input != 0 {
        var data: u8[24] = [0; 24];
        if knix_memory::read(pid, input, data[..]) != 24 { return knix_abi::ERR_FAULT, 0; }
        let flags = knix_elf::le32(data[..], 8);
        if (flags & SS_DISABLE) == 0 {
            let base = knix_elf::le64(data[..], 0);
            let length = knix_elf::le64(data[..], 16);
            if base == 0 || !window(memory, base, length, knix_execution::CAN_WRITE) {
                return knix_abi::ERR_FAULT, 0;
            }
        }
    }
    return worker_op(pid, machine, frame, deadline);
}

fn send(pid: i32, threads: const knix_execution::ThreadGroup&, frame: const u64[:]) -> i64 {
    let status, slot, number = signal_target(threads, frame);
    if status < 0 { return status; }
    let thread = if slot < 0 { 0 } else { threads.entries[slot].kernel_id };
    return knix_linux_signal::send(pid, thread, number);
}

fn signal_target(threads: const knix_execution::ThreadGroup&, frame: const u64[:]) -> i64, i64, i32 {
    let target = frame[1] & 0xffffffff;
    var number = frame[2] & 0xffffffff;
    var thread: i64 = -1;
    if frame[0] == knix_abi::SYS_TGKILL {
        if target != 1 { return knix_abi::ERR_SRCH, 0, 0; }
        thread = knix_execution::thread_slot(threads, frame[2] & 0xffffffff);
        if thread < 0 { return knix_abi::ERR_SRCH, 0, 0; }
        number = frame[3] & 0xffffffff;
    } else if frame[0] == knix_abi::SYS_TKILL {
        thread = knix_execution::thread_slot(threads, target);
        if thread < 0 { return knix_abi::ERR_SRCH, 0, 0; }
    } else if target != 1 {
        return knix_abi::ERR_SRCH, 0, 0;
    }
    if number > knix_execution::SIGNAL_COUNT || number == knix_execution::SIG_STOP {
        return knix_abi::ERR_INVAL, 0, 0;
    }
    return 0, thread, number as i32;
}
