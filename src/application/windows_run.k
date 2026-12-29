import std;
import os;
import slice_pool;
import application.credential_store;
import application.file_calls;
import application.futex;
import application.identity_calls;
import application.scheduling_calls;
import application.page_requests;
import application.random_calls;
import application.robust_futex;
import application.resource_limit_calls;
import application.thread_calls;
import application.windows_address_spaces;
import application.windows_child_waits;
import application.windows_code;
import application.windows_cpu_time;
import application.windows_exec;
import application.windows_devices;
import application.windows_event_fds;
import application.windows_event_polls;
import application.windows_files;
import application.windows_instructions;
import application.windows_limits;
import application.windows_mounts;
import application.windows_net;
import application.windows_pages;
import application.windows_parity;
import application.windows_pidfds;
import application.windows_io;
import application.windows_processes;
import application.windows_readiness;
import application.windows_sfi;
import application.windows_signals;
import application.windows_signal_fds;
import application.windows_sockets;
import application.windows_terminal_bridge;
import application.windows_terminals;
import application.windows_space;
import application.windows_threads;
import application.windows_time;
import application.windows_timer_fds;
import application.windows_timers;
import application.windows_workspace_files;
import application.windows_shared_memory;
import domain.execution.address_space;
import domain.execution.deadline_scheduling;
import domain.execution.fair_scheduling;
import domain.execution.futex_priority;
import domain.execution.page_arena;
import domain.execution.process_group;
import domain.execution.resource_limits;
import domain.execution.scheduling;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import domain.execution.timers;
import domain.policy.credentials;
import domain.policy.grants;
import domain.policy.identity;
import domain.resources.descriptor_table;
import domain.resources.file_locks;
import domain.resources.pipes;
import domain.resources.terminals;
import domain.resources.unix_sockets;
import domain.resources.virtual_files;
import platform.windows_admission;
import platform.windows_api;
import platform.windows_gate;
import platform.windows_terminal_transport;
import platform.windows_workspace_transport;
import shim.linux_clock;
import shim.linux_x86_64.process;
import shim.linux_x86_64.syscall;
import shim.linux_cpu_time;
import shim.linux_resource_limits;
import shim.linux_x86_64.workspace;
import shim.x86_64.code_map;
import shim.x86_64.user_mode;

namespace knix_windows_run;
namespace guest = knix_windows_processes;
namespace shared = knix_windows_shared_memory;

let FAILED_IMAGE_MAPPING: u64 = 1;
let FAILED_STREAM_MAPPING: u64 = 2;
let FAILED_GATE_RESOURCES: u64 = 3;
let FAILED_GUEST_THREAD: u64 = 4;
let FAILED_GUEST_STACK: u64 = 6;
let FAILED_INITIAL_STACK: u64 = 7;
let FAILED_GUEST_START: u64 = 8;
let FAILED_GUEST_DISPATCH: u64 = 9;
let FAILED_GUEST_ARENA: u64 = 10;

enum DispatchResult { Continue, Exit, Timeout, Failure }

var g_fast_memory_dirty: bool = true;
var g_code_mutated: bool = false;

fn failure_reason(code: u64) -> const u8[:] {
    if code == FAILED_IMAGE_MAPPING { return "mapping guest image"; }
    if code == FAILED_STREAM_MAPPING { return "mapping guest streams"; }
    if code == FAILED_GATE_RESOURCES { return "creating native thread resources"; }
    if code == FAILED_GUEST_THREAD { return "creating native guest thread"; }
    if code == FAILED_GUEST_STACK { return "mapping guest stack"; }
    if code == FAILED_INITIAL_STACK { return "building Linux initial stack"; }
    if code == FAILED_GUEST_START { return "entering native guest"; }
    if code == FAILED_GUEST_ARENA { return "reserving guest page arena"; }
    return "dispatching native guest";
}

fn exit_guest(gate: const knix_windows_gate::Gate&, context: u64, status: u32) -> i64 {
    let result = status as u64;
    let flags: u64 = 0x202;
    let registers = context + knix_windows_gate::CONTEXT_REGISTER_OFFSET;
    knix_win::copy_native_words(registers, result, 8);
    knix_win::copy_native_words(registers + (knix_windows_gate::RIP as u64) * 8, gate.finish, 8);
    knix_win::copy_native_words(context + knix_windows_gate::CONTEXT_EFLAGS_OFFSET, flags, 4);
    if knix_win::signal_event(gate.resume) == 0 || knix_win::wait(gate.thread, 1000) != 0 { return -1; }
    var actual: u32 = 0;
    if knix_win::thread_exit_code(gate.thread, actual) == 0 || actual != status { return -1; }
    return status;
}

fn write_guest_stream(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, output: u64, used: u64&,
                      fd: u64, address: u64, length: u64, output_limit: u64) -> i64 {
    if fd != 1 && fd != 2 { return knix_abi::ERR_BADF; }
    if length == 0 { return 0; }
    let room = output_limit - used;
    let overhead = knix_windows_admission::OUTPUT_HEADER_SIZE;
    if room <= overhead { return knix_abi::ERR_FBIG; }
    let size = min(length, room - overhead);
    let readable = knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ);
    let copied = min(size, readable);
    if copied == 0 { return knix_abi::ERR_FAULT; }
    let destination = knix_windows_admission::worker_output_record(output, used, fd, copied);
    knix_windows_code::copy_to_native(code, address, destination, copied);
    return copied as i64;
}

fn write_guest_vectors(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, output: u64, used: u64&,
                       fd: u64, address: u64, count: u64, output_limit: u64) -> i64 {
    var spans: knix_windows_io::WriteSpan[>..] = [];
    let status = knix_windows_io::load_vectors(memory, code, address, count, spans);
    if status < 0 { return status; }
    var total: i64 = 0;
    for span in spans {
        let result = write_guest_stream(memory, code, output, used, fd, span.address, span.size, output_limit);
        if result < 0 { return if total == 0 { result } else { total }; }
        total += result;
        if (result as u64) != span.size { break; }
    }
    return total;
}

fn report_instruction(output: u64, used: u64&, ip: u64, output_limit: u64) {
    let message = str("knix: unsupported instruction at guest address ", ip, "\n");
    let length = message.len as u64;
    let room = output_limit - used;
    if room < knix_windows_admission::OUTPUT_HEADER_SIZE + length { return; }
    let target = knix_windows_admission::worker_output_record(output, used, 2, length);
    knix_win::copy_native_bytes(target, message[0], length);
}

fn terminate(trap: guest::Trap&, value: u32, signaled: bool = false) -> DispatchResult {
    trap.status = knix_execution::ProcessExit { value, signaled };
    return .Exit;
}

fn fault_guest(trap: guest::Trap&, process: guest::Process&, memory: const knix_execution::GuestMemory&,
               code: const knix_x64_code::CodeMap&, fault: knix_execution::SynchronousFault) -> DispatchResult {
    let status = knix_windows_signals::deliver_fault(memory, code, process.state, process.signals,
                                                    process.actions, trap.registers[..], trap.context, trap.flags, fault);
    return if status == 0 { DispatchResult.Continue } else { terminate(trap, status - 128, true) };
}

fn read_trap(gate: const knix_windows_gate::Gate&, trap: guest::Trap&) -> bool {
    var packet: u64[3] = [0; 3];
    knix_win::read_native_word_slice(packet[..], gate.mailbox, 24);
    trap.context = packet[0];
    if trap.context == 0 { return false; }
    trap.error = packet[1];
    trap.address = packet[2];
    knix_win::read_native_word_slice(trap.registers[..], trap.context + knix_windows_gate::CONTEXT_REGISTER_OFFSET,
                                trap.registers.len * 8);
    knix_win::read_native_words(trap.flags, trap.context + knix_windows_gate::CONTEXT_EFLAGS_OFFSET, 4);
    return true;
}

fn resume_guest(gate: const knix_windows_gate::Gate&, trap: const guest::Trap&, timeout: u32) -> u32 {
    knix_win::copy_native_words(trap.context + knix_windows_gate::CONTEXT_EFLAGS_OFFSET, trap.flags, 4);
    knix_win::copy_native_word_slice(trap.context + knix_windows_gate::CONTEXT_REGISTER_OFFSET, trap.registers[..],
                                trap.registers.len * 8);
    return knix_win::signal_and_wait(gate.resume, gate.ready, timeout, 0);
}

fn charge_cpu(gate: const knix_windows_gate::Gate&, session: guest::Session&,
              group: knix_execution::ThreadGroup&, slot: i64) -> bool {
    return knix_windows_cpu::charge(session.cpu_meter, gate.thread, session.processes.entries[session.active], group.entries[slot]);
}

fn thread_exit_waker(session: const guest::Session&, memory: const knix_execution::GuestMemory&,
                     banks: guest::ParkedProcess[:]) {
    let registry: const knix_execution::ProcessRegistry& = session.processes;
    let backings: const shared::Backings& = session.backings;
    let active = session.active;
    let scope = registry.entries[active].exec_state_id;
    return fn[registry: const knix_execution::ProcessRegistry&, backings: const shared::Backings&,
              memory: const knix_execution::GuestMemory&, active: i64, scope: u64, banks: guest::ParkedProcess[:]]
              (group: knix_execution::ThreadGroup&, address: u64) {
        let location = shared::futex_location(backings, memory, address, false, scope);
        guest::wake_futex(registry, active, group, banks, location.key, 0xffffffff, 1);
    };
}

fn cleanup_priority_locks(session: const guest::Session&, memory: const knix_execution::GuestMemory&,
                          group: knix_execution::ThreadGroup&, banks: guest::ParkedProcess[:], owner: i32) {
    if !session.priority_locks { return; }
    let registry: const knix_execution::ProcessRegistry& = session.processes;
    let backings: const shared::Backings& = session.backings;
    let active = session.active;
    var tasks: knix_execution::PriorityThread[guest::FUTEX_THREAD_SLOTS] =
        [knix_execution::PriorityThread {}; guest::FUTEX_THREAD_SLOTS];
    guest::snapshot_priorities(registry, active, group, banks, tasks[..], knix_windows_time::now(.Monotonic));
    let address_of = fn[backings: const shared::Backings&, memory: const knix_execution::GuestMemory&]
                       (task: knix_execution::PriorityThread) -> u64 {
        if task.wait_key.backing == 0 {
            return if knix_threads::writable(memory, task.address, 4) { task.address } else { 0 };
        }
        let index = shared::lease_index(backings, task.lease);
        if index < 0 { return 0; }
        let lease = backings.leases[index];
        let word = task.wait_key.address - 1;
        if !lease.writable || word < lease.offset { return 0; }
        let relative = word - lease.offset;
        if relative >= lease.pages * shared::PAGE { return 0; }
        return shared::view_byte(backings, lease, relative / shared::PAGE, relative % shared::PAGE);
    };
    let word = fn(address: u64) -> u32, i64 {
        var bytes: u8[4] = [0; 4];
        knix_win::read_native_bytes(bytes[0], address, 4);
        return knix_elf::le32(bytes[..], 0), 0;
    };
    let replace = fn(address: u64, expected: u32, desired: u32) -> bool {
        return knix_win::knix_windows_compare_exchange_word(address, expected, desired) == expected;
    };
    let finish = fn[registry: const knix_execution::ProcessRegistry&, active: i64, banks: guest::ParkedProcess[:]]
                   (threads: knix_execution::ThreadGroup&, key: knix_execution::FutexKey, successor: i32, status: i64) {
        guest::handoff_priority(registry, active, threads, banks, key, successor, status);
    };
    knix_futex::release_priority_owner(group, owner, tasks[..], address_of, word, replace, finish);
}

fn sync_workspace_credentials(session: guest::Session&, credentials: knix_policy::Credentials) -> bool {
    let members = knix_credential_store::group_members(session.groups, credentials.supplementary);
    let generation = knix_credential_store::group_generation(session.groups, credentials.supplementary);
    return knix_workspace_files::sync_credentials(session.workspace, credentials, members, generation) == 0;
}

fn sysv_memory(session: guest::Session&, code_map: knix_x64_code::CodeMap&,
               files: const knix_resources::VirtualFiles&, uid: u32, gid: u32,
               op: u64, a: u64, b: u64, c: u64) -> i64, bool {
    let memory: knix_execution::GuestMemory& = session.spaces.entries[session.spaces.active].memory;
    let caller = session.processes.entries[session.active];
    let now = max(knix_windows_time::now(.Realtime), 0) / 1000000000;
    let limit = caller.limits.address_space.soft;
    if op == knix_abi::SYS_SHMGET {
        let budget = min(memory.arena_limit, limit);
        return shared::shmget(session.backings, a & 0xffffffff, b, c & 0xffffffff, uid, gid, caller.pid, now, budget), true;
    }
    var idx = shared::segment_index(session.backings, a & 0xffffffff);
    if op == knix_abi::SYS_SHMDT {
        idx = -1;
        for binding in memory.shared_ranges.entries {
            if binding.pages.start != a || binding.first != 0 { continue; }
            let found = shared::lease_index(session.backings, binding.lease);
            if found >= 0 && session.backings.leases[found].ipc.size != 0 &&
               binding.pages.limit - a == session.backings.leases[found].pages * shared::PAGE { idx = found; }
            break;
        }
    }
    if idx < 0 { return knix_abi::ERR_INVAL, true; }
    let lease = session.backings.leases[idx];
    let seg = lease.ipc;
    if op == knix_abi::SYS_SHMCTL {
        let cmd = b & 0xffffffff;
        if cmd == 0 {
            if uid != seg.uid { return knix_abi::ERR_PERM, true; }
            session.backings.leases[idx].ipc.removed = true;
            return 0, true;
        }
        if cmd != 2 { return knix_abi::ERR_INVAL, true; }
        if !shared::permits(seg, uid, gid, 4) { return knix_abi::ERR_ACCES, true; }
        if !knix_threads::writable(memory, c, 112) { return knix_abi::ERR_FAULT, true; }
        var count: u64 = 0;
        for space in session.spaces.entries.len {
            if knix_execution::address_space_users(session.processes, space) == 0 { continue; }
            for binding in session.spaces.entries[space].memory.shared_ranges.entries {
                if binding.lease == lease.token && binding.first == 0 { count += 1; }
            }
        }
        var data: u8[112] = [0; 112];
        shared::encode_segment(seg, count, data[..]);
        knix_win::copy_native_bytes(c, data[0], 112);
        return 0, true;
    }
    let bytes = lease.pages * shared::PAGE;
    let detach = op == knix_abi::SYS_SHMDT;
    var frame: u64[7] = [knix_abi::SYS_MUNMAP, a, bytes, 0, 0, 0, 0];
    if !detach {
        let flags = c & 0xffffffff;
        if (flags & ~0x3000) != 0 { return knix_abi::ERR_INVAL, true; }
        let ro = (flags & 0x1000) != 0;
        if !shared::permits(seg, uid, gid, if ro { 4 } else { 6 }) { return knix_abi::ERR_ACCES, true; }
        if bytes > limit || knix_execution::total_mapped_bytes(memory) > limit - bytes {
            return knix_abi::ERR_NOMEM, true;
        }
        let at = if (flags & 0x2000) != 0 { b & ~(shared::PAGE - 1) } else { b };
        if b != 0 && (at == 0 || at % shared::PAGE != 0) { return knix_abi::ERR_INVAL, true; }
        frame[0] = knix_abi::SYS_MMAP;
        frame[1] = at;
        frame[3] = if ro { 1 } else { 3 };
        frame[4] = if at == 0 { 0x21 } else { 0x100021 };
    }
    let result, consistent = knix_windows_pages::apply(memory, code_map, session.table, files, frame[..],
        session.workspace, session.backings, session.memfds, if detach { 0 } else { lease.token });
    if consistent && result >= 0 {
        session.backings.leases[idx].ipc.last = caller.pid;
        if detach { session.backings.leases[idx].ipc.detached = now; }
        else { session.backings.leases[idx].ipc.attached = now; }
        knix_windows_sfi::g_flush_pending = true;
    }
    return if result == knix_abi::ERR_EXIST { knix_abi::ERR_INVAL } else { result }, consistent;
}

fn handle_trap(gate: const knix_windows_gate::Gate&, mappings: knix_windows_space::Mappings&,
               trap: guest::Trap&, process: guest::Process&, session: guest::Session&, code_map: knix_x64_code::CodeMap&,
               files: const knix_resources::VirtualFiles&, input: const u8[:], output: u64, pipes: knix_pipes::Pipes&, terminals: knix_terminals::Terminals&,
               sockets: knix_unix_sockets::UnixSockets&, sock_rt: knix_windows_sockets::SocketRuntime&,
               io_requests: knix_windows_io::IoRequests&, banks: guest::ParkedProcess[>..]&, codes: slice_pool<u8>&,
               group_storage: slice_pool<u32>&, next: knix_windows_exec::Executable&, next_code: knix_x64_code::CodeMap&) -> DispatchResult {
    let ip = trap.address;
    let context = trap.context;
    let regs = trap.registers[..];
    let flags: u64& = trap.flags;
    let deadline = session.deadline;
    let quantum_end: i64& = process.quantum_end;
    let state: knix_windows_instructions::State& = process.state;
    let memory: knix_execution::GuestMemory& = session.spaces.entries[session.spaces.active].memory;
    let table: knix_resources::DescriptorTable& = session.table;
    let signals: knix_execution::SignalState& = process.signals;
    let shared_signals: knix_execution::SignalState& = process.shared_signals;
    let actions: knix_execution::SignalActions& = process.actions;
    let used: u64& = session.used;
    let threads: knix_windows_threads::Threads& = process.threads;
    let slot: i64& = process.slot;
    let code = trap.error;
    if code == 0x80000003 && knix_x64_code::pending_at(code_map, ip) {
        g_code_mutated = true;
        let length = knix_x64_code::prepare_block(code_map, ip);
        if length == 0 {
            report_instruction(output, used, ip, session.output_limit);
            return terminate(trap, 4, true);
        }
        if !knix_windows_code::publish(code_map, ip, length) { return .Failure; }
        regs[knix_windows_gate::RIP] = ip;
        return .Continue;
    }
    let insn = knix_x64_code::instruction_at(code_map, ip);
    if (code != 0xc000001d && code != 0x80000003) || !insn.intercept {
        if knix_x64_code::mark_at(code_map, ip) == knix_x64_user::INSTRUCTION &&
           knix_execution::accessible(memory, knix_execution::GuestAddress { ip }, knix_execution::CAN_EXEC) != 0 {
            let fault = knix_windows_instructions::native_arithmetic_fault(code, ip, context);
            if fault.code != 0 {
                regs[knix_windows_gate::RIP] = ip;
                return fault_guest(trap, process, memory, code_map, fault);
            }
        }
        let signal: u32 = if code == 0xc0000005 || code == 0xc0000096 { 11 }
                          else if (code >= 0xc000008d && code <= 0xc0000095) || code == 0xc00002b4 || code == 0xc00002b5 { 8 }
                          else if code == 0x80000003 { 5 } else { 4 };
        return terminate(trap, signal, true);
    }
    if (insn.length == 1) != (code == 0x80000003) { return .Failure; }
    trap.syscall = insn.flow == .Syscall;
    if insn.flow == .Syscall && (regs[knix_windows_gate::RAX] & 0xffffffff) == knix_abi::SYS_RT_SIGRETURN {
        if !knix_windows_signals::restore(memory, code_map, state, signals, regs, context, flags) {
            return terminate(trap, 11, true);
        }
    } else if insn.flow == .Syscall {
        let operation = regs[knix_windows_gate::RAX] & 0xffffffff;
        let futex_call = knix_futex::is_futex_call(operation);
        if threads.group.active > 1 && !futex_call {
            let wall = knix_windows_time::now(.Realtime) / knix_linux_clock::NANOS_PER_MILLISECOND;
            knix_execution::expire_futex(threads.group, knix_windows_threads::monotonic_ms(), knix_abi::ERR_TIMEDOUT, wall);
        }
        let arg0 = regs[knix_windows_gate::RDI];
        let arg1 = regs[knix_windows_gate::RSI];
        let arg2 = regs[knix_windows_gate::RDX];
        let caller = session.processes.entries[session.active];
        let pid = caller.pid;
        if operation == knix_abi::SYS_EXIT_GROUP {
            return terminate(trap, knix_abi::exit_status(arg0) as u32);
        }
        var result = knix_abi::ERR_NOSYS;
        let endpoint = knix_windows_io::endpoint(table, operation, arg0);
        var changed_socket: i64 = -1;
        var old_flags: u64 = 0;
        if (operation == knix_abi::SYS_FCNTL && (arg1 & 0xffffffff) == 4) ||
           (operation == knix_abi::SYS_IOCTL && (arg1 & 0xffffffff) == knix_windows_io::FIONBIO) {
            let index = knix_resources::slot(table, knix_resources::GuestFd { (arg0 & 0xffffffff) as i64 });
            if index >= 0 && table.descriptions[index].kind == .NetSocket {
                changed_socket = index;
                old_flags = table.descriptions[index].status_flags;
            }
        }
        let net_endpoint = knix_windows_net::net_io_endpoint(table, operation, arg0);
        let sock_endpoint = if net_endpoint < 0 { knix_windows_sockets::socket_io_endpoint(table, operation, arg0) } else { -1 };
        let signal_fd = knix_windows_signal_fds::description(table, operation, arg0);
        let event_fd = knix_windows_event_fds::description(table, operation, arg0);
        let timer_fd = knix_windows_timer_fds::description(table, operation, arg0);
        var restart_job = false;
        if operation == knix_abi::SYS_EXIT {
            let status = knix_abi::exit_status(arg0);
            if threads.group.active == 1 && knix_execution::address_space_users(session.processes, session.spaces.active) > 1 {
                return terminate(trap, status as u32);
            }
            let wake = thread_exit_waker(session, memory, banks[..]);
            charge_cpu(gate, session, threads.group, slot);
            let thread = threads.group.entries[slot];
            let tid = thread.id;
            knix_windows_threads::cleanup_thread(threads.group, thread, memory, code_map, wake);
            cleanup_priority_locks(session, memory, threads.group, banks[..], tid);
            knix_credential_store::release_groups(session.groups, group_storage, process.credentials[slot].supplementary);
            process.credentials[slot] = knix_policy::Credentials {};
            knix_execution::remove_thread(threads.group, slot, status);
            guest::thread_departed(session, threads.group, pid, tid);
            trap.departed = true;
            if threads.group.active == 0 { return terminate(trap, status as u32); }
            result = 0;
        } else if operation == knix_abi::SYS_EXECVE || operation == knix_abi::SYS_EXECVEAT {
            defer knix_windows_exec::discard_staging(next, next_code);
            let is_at = operation == knix_abi::SYS_EXECVEAT;
            result = knix_windows_exec::replace(memory, code_map, files, session.workspace, table, process.cwd,
                                                 if is_at { arg1 } else { arg0 },
                                                 if is_at { arg2 } else { arg1 },
                                                 if is_at { regs[knix_windows_gate::R10] } else { arg2 },
                                                 next, next_code, caller.limits.stack.soft, process.credentials[slot],
                                                 pid, process.exe[..process.exe_len],
                                                 is_at, if is_at { arg0 } else { knix_io::AT_FDCWD },
                                                 if is_at { regs[knix_windows_gate::R8] & 0xffffffff } else { 0 });
            let old_space = session.spaces.active;
            var next_space = old_space;
            if result == 0 {
                if knix_execution::address_space_users(session.processes, next_space) > 1 {
                    next_space = knix_execution::unused_address_space(session.processes);
                }
                if next_space < 0 { result = knix_abi::ERR_NOMEM; }
                else {
                    let replacement = knix_windows_address_spaces::replace_space(session.spaces, next_space, mappings,
                                                                                  next, next_code, code_map, codes, session.backings);
                    if replacement == .Inconsistent { return .Failure; }
                    if replacement == .Unavailable { result = knix_abi::ERR_NOMEM; }
                }
            }
            if result == 0 {
                g_code_mutated = true;
                if old_space != next_space && !guest::clear_shared_tids(session, process, banks[..], old_space) { return .Failure; }
                for i in knix_execution::THREAD_LIMIT {
                    if io_requests.entries[i].description >= 0 { knix_windows_io::finish(io_requests, i, table); }
                    if process.socket_waits[i] >= 0 {
                        knix_windows_sockets::cancel_wait(sock_rt, process.socket_waits[i], table, sockets);
                        process.socket_waits[i] = -1;
                    }
                    guest::abandon_readiness(process.readiness[i], table);
                    process.lock_waits[i] = knix_file_locks::LockWait {};
                }
                for fd_i in knix_resources::FD_LIMIT {
                    if table.close_on_exec[fd_i] {
                        let cdesc, cok = knix_resources::describe(table, knix_resources::GuestFd { fd_i });
                        if cok { knix_windows_parity::release_posix_on_close(session.locks, session.workspace, session.memfds, cdesc, pid); }
                    }
                }
                knix_resources::close_exec_descriptors(table);
                knix_windows_sockets::reap(sockets, table);
                knix_workspace_files::reap(session.workspace, table);
                knix_windows_parity::reap_memfds(session.memfds, table);
                knix_windows_parity::reap_locks(session.locks, table);
                guest::reap_terminals(terminals, session, process, banks[..]);
                guest::refresh_event_polls(session, process, banks[..], pipes, terminals, sockets);
                knix_execution::reset_for_exec(actions);
                guest::clear_timer_signals(process);
                process.timers.entries = [knix_timers::Timer {}; knix_timers::LIMIT];
                session.timer_wake = 0;
                if next.resolved_len > 0 {
                    guest::set_exe(process, next.resolved_path[..next.resolved_len]);
                }
                if knix_execution::exec_process(session.processes, session.active, next_space) { session.switch_at = 0; }
                guest::reap_shared(session, process.threads.group, banks[..]);
                signals.stack = knix_execution::AlternateStack {};
                state = knix_windows_instructions::initial_state(next.stack_pointer);
                knix_windows_instructions::reset_fx(state, context);
                if (session.terminal.master >= 0 || process.timers.real.deadline >= 0 || session.deadline_enabled ||
                    knix_execution::has_other_process(session.processes, session.active)) &&
                   !knix_windows_code::enable_time_slicing(code_map) { return .Failure; }
                charge_cpu(gate, session, threads.group, slot);
                let executing_cpu = threads.group.entries[slot].cpu;
                let executing_policy = threads.group.entries[slot].scheduling;
                let executing_position = threads.group.entries[slot].run_position;
                let executing_fair_position = threads.group.entries[slot].fair_position;
                let executing_deadline_position = threads.group.entries[slot].deadline_position;
                let executing_inherited_deadline = threads.group.entries[slot].inherited_deadline;
                let executing_credentials = process.credentials[slot];
                for index in knix_execution::THREAD_LIMIT {
                    if index != slot && threads.group.entries[index].id != 0 {
                        knix_credential_store::release_groups(session.groups, group_storage, process.credentials[index].supplementary);
                    }
                }
                guest::reap_thread_pidfds(table, threads.group, pid);
                knix_execution::reassign_child_threads(session.processes, pid, 0, pid);
                guest::refresh_event_polls(session, process, banks[..], pipes, terminals, sockets);
                threads.group = knix_execution::ThreadGroup {};
                threads.group.next_id = pid;
                process.credentials = [knix_policy::Credentials {}; knix_execution::THREAD_LIMIT];
                slot = 0;
                knix_execution::add_thread(threads.group, slot, 0, 0);
                process.credentials[slot] = executing_credentials;
                threads.group.entries[slot].cpu = executing_cpu;
                threads.group.entries[slot].scheduling = executing_policy;
                threads.group.entries[slot].run_position = executing_position;
                threads.group.entries[slot].fair_position = executing_fair_position;
                threads.group.entries[slot].deadline_position = executing_deadline_position;
                threads.group.entries[slot].inherited_deadline = executing_inherited_deadline;
                if session.deadline_enabled { session.deadline_check_ns = 0; }
                threads.group.cursor = 1;
                process.waits = [knix_windows_child_waits::Request {}; knix_execution::THREAD_LIMIT];
                quantum_end = knix_windows_threads::monotonic_ms() + knix_windows_threads::QUANTUM_MS;
                for register in regs.len {
                    if register != knix_windows_gate::RSP { regs[register] = 0; }
                }
                regs[knix_windows_gate::RIP] = next.program.transfer.value;
                flags = 0x202;
                trap.syscall = false;
                g_fast_memory_dirty = true;
                knix_windows_sfi::g_flush_pending = true;
                return .Continue;
            }
        } else if operation == knix_abi::SYS_WAIT4 || operation == knix_abi::SYS_WAITID {
            let tid = threads.group.entries[slot].id;
            var request = knix_windows_child_waits::Request {};
            if operation == knix_abi::SYS_WAITID {
                let prepared, status = knix_windows_child_waits::prepare_waitid(table, caller, tid, arg0 & 0xffffffff,
                    arg1 as! i32, arg2, regs[knix_windows_gate::R10] & 0xffffffff, regs[knix_windows_gate::R8]);
                request = prepared;
                result = if status < 0 { knix_windows_child_waits::reply_id(memory, arg2, status) } else { status };
            } else {
                let prepared, status = knix_windows_child_waits::prepare_wait4(caller, tid, arg0 as! i32, arg1,
                                                                             arg2 & 0xffffffff, regs[knix_windows_gate::R10]);
                request = prepared;
                result = status;
            }
            if result == 0 {
                result = guest::wait_child(session, memory, request);
                if result == knix_windows_child_waits::WAIT {
                    process.waits[slot] = request;
                    trap.parked = true;
                    result = 0;
                }
            }
        } else if operation == knix_abi::SYS_PIDFD_OPEN {
            result = knix_windows_pidfds::open(session, process, banks[..], arg0 as! i32, arg1 & 0xffffffff);
        } else if operation == knix_abi::SYS_PIDFD_GETFD {
            result = knix_windows_pidfds::getfd(session, process, banks[..], arg0 as! i32, arg1 as! i32, arg2 & 0xffffffff);
        } else if operation == knix_abi::SYS_PIDFD_SEND_SIGNAL {
            result = knix_windows_pidfds::send(session, process, banks[..], memory, code_map,
                                                arg0 as! i32, arg1 & 0xffffffff, arg2, regs[knix_windows_gate::R10] & 0xffffffff);
        } else if operation == knix_abi::SYS_EPOLL_CREATE || operation == knix_abi::SYS_EPOLL_CREATE1 {
            result = knix_windows_event_polls::create(table, operation, arg0);
        } else if operation == knix_abi::SYS_EPOLL_CTL {
            let pending = knix_execution::pending_mask(process.signals) | knix_execution::pending_mask(process.shared_signals);
            let signals = knix_windows_event_polls::SignalPoll { pid, process.signal_arrivals };
            result = knix_windows_event_polls::control(session.event_polls, table, memory, code_map, arg0, arg1 & 0xffffffff,
                                                        arg2, regs[knix_windows_gate::R10], signals, pending);
        } else if operation == knix_abi::SYS_SIGNALFD || operation == knix_abi::SYS_SIGNALFD4 {
            let flags = if operation == knix_abi::SYS_SIGNALFD4 { regs[knix_windows_gate::R10] & 0xffffffff } else { 0 };
            result = knix_windows_signal_fds::configure(table, memory, code_map, arg0 as! i32, arg1, arg2,
                                                        flags, process.signal_arrivals);
        } else if signal_fd >= 0 {
            result = knix_windows_signal_fds::start(io_requests, slot, table, memory, code_map,
                                                    signal_fd, operation, arg1, arg2);
            if result == knix_windows_io::WAIT { result = guest::resume_signal_read(process, session, io_requests, memory, true); }
            if result == knix_windows_io::WAIT { trap.parked = true; result = 0; }
        } else if operation == knix_abi::SYS_EVENTFD || operation == knix_abi::SYS_EVENTFD2 {
            let flags = if operation == knix_abi::SYS_EVENTFD2 { arg1 & 0xffffffff } else { 0 };
            result = knix_windows_event_fds::create(table, arg0, flags);
        } else if event_fd >= 0 && operation == knix_abi::SYS_IOCTL {
            let fd = knix_resources::GuestFd { (arg0 & 0xffffffff) as i64 };
            result = knix_windows_io::flags_ioctl(table, memory, code_map, fd, arg1 & 0xffffffff, arg2);
        } else if event_fd >= 0 {
            let response = knix_windows_event_fds::submit(io_requests, slot, table, memory, code_map, event_fd, operation, arg1, arg2);
            trap.parked = response == knix_windows_io::WAIT;
            result = if trap.parked { 0 } else { response };
        } else if operation == knix_abi::SYS_TIMERFD_CREATE {
            result = knix_windows_timer_fds::create(table, session.timer_descriptors, arg0 & 0xffffffff, arg1 & 0xffffffff);
        } else if operation == knix_abi::SYS_TIMERFD_SETTIME || operation == knix_abi::SYS_TIMERFD_GETTIME {
            result = knix_windows_timer_fds::control(table, session.timer_descriptors, memory, code_map, operation, arg0, arg1, arg2,
                                                     regs[knix_windows_gate::R10], session.timer_wake);
        } else if timer_fd >= 0 && operation == knix_abi::SYS_IOCTL {
            let fd = knix_resources::GuestFd { (arg0 & 0xffffffff) as i64 };
            result = knix_windows_timer_fds::ioctl(table, session.timer_descriptors, memory, code_map, fd, arg1 & 0xffffffff, arg2);
        } else if timer_fd >= 0 {
            let response = knix_windows_timer_fds::submit(io_requests, slot, table, session.timer_descriptors, memory, code_map,
                                                          timer_fd, operation, arg1, arg2, session.timer_wake);
            trap.parked = response == knix_windows_io::WAIT;
            result = if trap.parked { 0 } else { response };
        } else if knix_windows_readiness::accepts(operation) {
            let arguments: u64[6] = [arg0, arg1, arg2, regs[knix_windows_gate::R10], regs[knix_windows_gate::R8], regs[knix_windows_gate::R9]];
            result = guest::start_readiness(process, memory, code_map, session, pipes, terminals, sockets, operation, arguments[..]);
            if result == knix_windows_readiness::WAIT {
                trap.parked = true;
                result = 0;
            }
        } else if knix_windows_sockets::is_socket_call(operation) {
            let frame: u64[7] = [operation, arg0, arg1, arg2, regs[knix_windows_gate::R10],
                                 regs[knix_windows_gate::R8], regs[knix_windows_gate::R9]];
            let net_handled, net_res = knix_windows_net::try_dispatch_worker(session.worker_net, session.workspace.link, sockets,
                                                                             memory, code_map, table, frame[..]);
            if net_handled {
                result = net_res;
            } else {
                let response, wslot, broken = knix_windows_sockets::dispatch(sock_rt, memory, code_map, files,
                                                                             session.workspace, table, process.cwd, sockets,
                                                                             process.credentials[slot], pid, frame[..]);
                if wslot >= 0 {
                    process.socket_waits[slot] = wslot;
                    trap.parked = true;
                    result = 0;
                } else { result = response; }
                if broken {
                    knix_windows_signals::queue(signals, actions, knix_windows_io::SIGPIPE as u64,
                                                false, pid, process.credentials[slot].user.real, process.signal_arrivals);
                }
            }
        } else if net_endpoint >= 0 {
            result = knix_windows_net::handle_worker_io(session.workspace.link, memory, code_map, table, net_endpoint,
                                                        operation, arg1, arg2);
        } else if sock_endpoint >= 0 {
            let response, wslot, broken = knix_windows_sockets::submit_io(sock_rt, memory, code_map, table, sockets,
                                                                          process.credentials[slot], pid, sock_endpoint,
                                                                          operation, arg1, arg2);
            if wslot >= 0 {
                process.socket_waits[slot] = wslot;
                trap.parked = true;
                result = 0;
            } else { result = response; }
            if broken {
                knix_windows_signals::queue(signals, actions, knix_windows_io::SIGPIPE as u64,
                                            false, pid, process.credentials[slot].user.real, process.signal_arrivals);
            }
        } else if endpoint >= 0 || operation == knix_abi::SYS_IOCTL {
            let fd = knix_resources::GuestFd { (arg0 & 0xffffffff) as i64 };
            let description, found_fd = knix_resources::describe(table, fd);
            let job = guest::terminal_job_number(session, terminals, pid, description, operation, arg1 & 0xffffffff);
            result = guest::terminal_job(session, process, banks[..], job);
            if operation == knix_abi::SYS_IOCTL && (description.status_flags & knix_workspace_abi::O_PATH) != 0 {
                result = knix_abi::ERR_BADF;
            }
            if result == knix_abi::ERR_INTR { restart_job = guest::restart_job(actions, job); }
            if result == 0 && operation == knix_abi::SYS_IOCTL {
                if found_fd && (description.kind == .UnixSocket || description.kind == .NetSocket) &&
                   ((arg1 & 0xffffffff) == 0x8910 || (arg1 & 0xffffffff) == 0x8933) {
                    result = knix_windows_sockets::interface_ioctl(sock_rt,session.workspace.link,memory,code_map,arg2,(arg1 & 0xffffffff)==0x8910);
                } else if found_fd && (description.kind == .PidFd || description.kind == .NetSocket) {
                    result = knix_windows_io::flags_ioctl(table, memory, code_map, fd, arg1 & 0xffffffff, arg2);
                } else if found_fd && description.kind == .UnixSocket {
                    if (arg1 & 0xffffffff) == knix_windows_sockets::FIONREAD {
                        result = knix_windows_sockets::fionread_ioctl(memory, table, sockets, arg0, arg2);
                    } else {
                        result = knix_windows_io::flags_ioctl(table, memory, code_map, fd, arg1 & 0xffffffff, arg2);
                    }
                } else {
                    let status, notice = knix_windows_terminals::ioctl(terminals, table, session.processes, session.active, memory,
                                                                      code_map, fd, arg1 & 0xffffffff, arg2);
                    result = status;
                    guest::terminal_event(session, process, banks[..], notice);
                }
            } else if result == 0 {
                let response, broken, notice = knix_windows_io::submit(io_requests, slot, memory, code_map, table, pipes,
                    terminals, endpoint, operation, arg1, arg2, knix_windows_threads::monotonic_ms());
                trap.parked = response == knix_windows_io::WAIT;
                result = if trap.parked { 0 } else { response };
                guest::terminal_event(session, process, banks[..], notice);
                if broken {
                    knix_windows_signals::queue(signals, actions, knix_windows_io::SIGPIPE as u64,
                                                false, pid, process.credentials[slot].user.real, process.signal_arrivals);
                }
            }
        } else if operation == knix_abi::SYS_WRITE || operation == knix_abi::SYS_WRITEV {
            let fd = knix_resources::GuestFd { (arg0 & 0xffffffff) as i64 };
            let description, found = knix_resources::describe(table, fd);
            if found && (description.status_flags & knix_workspace_abi::O_PATH) != 0 {
                result = knix_abi::ERR_BADF;
            } else if found && description.kind == .MemFd {
                result = knix_windows_parity::memfd_transfer(session.memfds, session.backings, memory, code_map, table, fd,
                                                             description, operation, arg1, arg2, 0, caller.limits.file_size.soft);
            } else if found && knix_workspace_files::mounted(description.kind) {
                result = knix_workspace_files::transfer(memory, code_map, session.workspace, table, fd, description,
                                                        operation, arg1, arg2, 0, caller.limits.file_size.soft);
            } else if found && description.kind == .Character {
                result = knix_windows_devices::transfer(memory, code_map, description, operation, arg1, arg2);
            } else if found && knix_resources::is_anonymous(description.kind) {
                result = knix_abi::ERR_INVAL;
            } else if !found || description.kind != .Stream {
                result = knix_abi::ERR_BADF;
            } else if operation == knix_abi::SYS_WRITEV {
                result = write_guest_vectors(memory, code_map, output, used, description.resource as u64, arg1, arg2, session.output_limit);
            } else {
                result = write_guest_stream(memory, code_map, output, used, description.resource as u64, arg1, arg2, session.output_limit);
            }
        } else if knix_limit_calls::accepts(operation) {
            let target = if operation == knix_abi::SYS_PRLIMIT64 {
                guest::process_slot(session, process, banks[..], (arg0 & 0xffffffff) as! i32)
            } else { session.active };
            result = knix_windows_limits::dispatch(session.processes, table, session.active, target, memory, code_map,
                                                   operation, arg0, arg1, arg2, regs[knix_windows_gate::R10]);
        } else if operation == knix_abi::SYS_RT_SIGACTION {
            let number = arg0 & 0xffffffff;
            result = knix_windows_signals::action(memory, code_map, signals, actions, number,
                                                  arg1, arg2, regs[knix_windows_gate::R10]);
            if result == 0 && arg1 != 0 && knix_execution::discard_signal(actions, number as i64) {
                knix_execution::clear_pending(shared_signals, number as i32);
                for target in knix_execution::THREAD_LIMIT {
                    if target != slot && threads.group.entries[target].id != 0 {
                        knix_execution::clear_pending(threads.saved[target].signals, number as i32);
                    }
                }
            }
        } else if operation == knix_abi::SYS_RT_SIGPROCMASK {
            result = knix_windows_signals::mask(memory, code_map, signals, arg0 & 0xffffffff, arg1, arg2, regs[knix_windows_gate::R10]);
        } else if operation == knix_abi::SYS_RT_SIGPENDING {
            result = knix_windows_signals::pending(memory, signals, shared_signals, arg0, arg1);
        } else if operation == knix_abi::SYS_SIGALTSTACK {
            result = knix_windows_signals::alternate_stack(memory, code_map, signals.stack, state.stack_pointer, arg0, arg1);
        } else if operation == knix_abi::SYS_RT_SIGTIMEDWAIT {
            result = knix_windows_signals::start_wait(memory, code_map, threads.group.entries[slot].signal_wait,
                                                       arg0, arg1, arg2, regs[knix_windows_gate::R10]);
            if result == 0 { result = guest::complete_signal_wait(process, session, memory); }
            trap.parked = result == knix_windows_time::WAIT;
            if trap.parked { result = 0; }
        } else if operation == knix_abi::SYS_RT_SIGSUSPEND {
            result = knix_windows_signals::suspend(memory, code_map, signals, arg0, arg1);
            trap.parked = result == 0;
        } else if operation == knix_abi::SYS_PAUSE {
            signals.saved_mask = signals.blocked;
            signals.suspended = true;
            trap.parked = true;
            result = 0;
        } else if operation == knix_abi::SYS_RT_SIGQUEUEINFO || operation == knix_abi::SYS_RT_TGSIGQUEUEINFO {
            let directed = operation == knix_abi::SYS_RT_TGSIGQUEUEINFO;
            let tgid = (arg0 & 0xffffffff) as! i32;
            let id = if directed { (arg1 & 0xffffffff) as! i32 } else { tgid };
            let number = (if directed { arg2 } else { arg1 }) & 0xffffffff;
            let address = if directed { regs[knix_windows_gate::R10] } else { arg2 };
            let info, status = knix_windows_signals::read_queued_info(memory, code_map, address, number);
            result = if status == 0 { guest::queue_signal(session, process, banks[..], directed, tgid, id, info) } else { status };
        } else if operation == knix_abi::SYS_KILL {
            result = guest::kill(session, process, banks[..], (arg0 & 0xffffffff) as! i32, arg1 & 0xffffffff);
        } else if operation == knix_abi::SYS_TKILL {
            result = guest::thread_kill(session, process, banks[..], 0, (arg0 & 0xffffffff) as! i32, arg1 & 0xffffffff);
        } else if operation == knix_abi::SYS_TGKILL {
            let tgid = (arg0 & 0xffffffff) as! i32;
            let tid = (arg1 & 0xffffffff) as! i32;
            result = if tgid <= 0 { knix_abi::ERR_INVAL } else { guest::thread_kill(session, process, banks[..], tgid, tid, arg2 & 0xffffffff) };
        } else if operation == knix_abi::SYS_PRCTL {
            let option = arg0 & 0xffffffff;
            if option == 1 {
                let sig = arg1 & 0xffffffff;
                if sig > knix_execution::SIGNAL_COUNT { result = knix_abi::ERR_INVAL; }
                else { session.processes.entries[session.active].pdeathsig = sig as i32; result = 0; }
            } else if option == 2 {
                if arg1 == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { arg1 }, knix_execution::CAN_WRITE) < 4 {
                    result = knix_abi::ERR_FAULT;
                } else {
                    var raw_sig: u8[4] = [0; 4];
                    knix_stat::put_field(raw_sig[..], 0, session.processes.entries[session.active].pdeathsig as! u64, 4);
                    knix_win::copy_native_bytes(arg1, raw_sig[0], 4);
                    result = 0;
                }
            } else if option == knix_process_abi::PR_GET_DUMPABLE { result = if caller.dumpable { 1 } else { 0 }; }
            else if option == knix_process_abi::PR_SET_DUMPABLE {
                if arg1 > 1 { result = knix_abi::ERR_INVAL; }
                else {
                    knix_execution::set_dumpable(session.processes, session.active, arg1 == 1);
                    result = 0;
                }
            } else if option == 15 {
                if arg1 == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { arg1 }, knix_execution::CAN_READ) == 0 {
                    result = knix_abi::ERR_FAULT;
                } else {
                    var raw_comm: u8[16] = [0; 16];
                    let avail = min(16, knix_execution::accessible(memory, knix_execution::GuestAddress { arg1 }, knix_execution::CAN_READ)) as i64;
                    knix_windows_code::read(code_map, arg1, raw_comm[..avail]);
                    for i in 16 { process.comm[i] = 0; }
                    for i in min(avail, 15) {
                        if raw_comm[i] == 0 { break; }
                        process.comm[i] = raw_comm[i];
                    }
                    result = 0;
                }
            } else if option == 16 {
                if arg1 == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { arg1 }, knix_execution::CAN_WRITE) < 16 {
                    result = knix_abi::ERR_FAULT;
                } else {
                    knix_win::copy_native_bytes(arg1, process.comm[0], 16);
                    result = 0;
                }
            } else if option == 23 { result = 0; }
            else if option == 38 { result = if arg1 == 1 { 0 } else { knix_abi::ERR_INVAL }; }
            else if option == 39 { result = 1; }
            else { result = knix_abi::ERR_INVAL; }
        } else if operation == knix_abi::SYS_ARCH_PRCTL {
            result = knix_windows_instructions::arch_prctl(memory, state, arg0 & 0xffffffff, arg1);
        } else if operation == knix_abi::SYS_UNAME {
            result = knix_windows_parity::write_uname(memory, arg0);
        } else if operation == knix_abi::SYS_SYSINFO {
            var active_procs: i64 = 0;
            for p_entry in session.processes.entries {
                if p_entry.pid != 0 && !p_entry.exited { active_procs += 1; }
            }
            let uptime = (knix_windows_time::now(.Monotonic) / 1000000000) as u64;
            result = knix_windows_parity::write_sysinfo(memory, arg0, memory.arena_limit, uptime, active_procs);
        } else if operation == knix_abi::SYS_MEMFD_CREATE {
            result = knix_windows_parity::create_memfd(session.memfds, memory, code_map, table, arg0, arg1 & 0xffffffff);
        } else if operation == knix_abi::SYS_FLOCK ||
                  (operation == knix_abi::SYS_FCNTL && knix_file_locks::is_record_cmd(arg1 & 0xffffffff)) {
            var lwait = knix_file_locks::LockWait {};
            let lrc = knix_windows_parity::handle_file_lock(session.locks, memory, code_map, files,
                                                            session.workspace, session.memfds, table, pid,
                                                            operation, arg0, arg1, arg2, lwait);
            if lrc == knix_file_locks::WAIT {
                var active_waits: knix_file_locks::LockWait[>..] = [];
                for p_i in knix_execution::PROCESS_LIMIT {
                    let pe = session.processes.entries[p_i];
                    if pe.pid == 0 || pe.exited { continue; }
                    let waits = if p_i == session.active { process.lock_waits[..] } else { banks[p_i].process.lock_waits[..] };
                    for tw in waits {
                        if tw.active { active_waits.push(tw); }
                    }
                }
                if knix_file_locks::detect_deadlock(session.locks, active_waits[..], lwait) {
                    result = knix_file_locks::ERR_DEADLK;
                } else {
                    process.lock_waits[slot] = lwait;
                    trap.parked = true;
                    result = 0;
                }
            } else {
                result = lrc;
                if result == 0 { session.switch_at = 0; }
            }
        } else if operation == knix_abi::SYS_FALLOCATE {
            result = knix_windows_parity::handle_fallocate(session.workspace, session.memfds, session.backings, table,
                                                           arg0, arg1, arg2, regs[knix_windows_gate::R10], caller.limits.file_size.soft);
        } else if operation == knix_abi::SYS_FADVISE64 {
            result = knix_windows_parity::handle_fadvise(table, arg0, arg1, arg2, regs[knix_windows_gate::R10]);
        } else if operation == knix_abi::SYS_PREADV || operation == knix_abi::SYS_PWRITEV ||
                  operation == knix_abi::SYS_PREADV2 || operation == knix_abi::SYS_PWRITEV2 {
            result = knix_windows_parity::handle_positional_vectors(memory, code_map, files, session.workspace, session.memfds,
                                                                    session.backings, table, output, used, operation, arg0, arg1, arg2,
                                                                    regs[knix_windows_gate::R10], regs[knix_windows_gate::R9],
                                                                    caller.limits.file_size.soft, session.output_limit);
        } else if operation == knix_abi::SYS_SPLICE {
            result = knix_windows_parity::handle_splice(memory, code_map, files, session.workspace, session.memfds,
                                                        session.backings, table, pipes, arg0, arg1, arg2,
                                                        regs[knix_windows_gate::R10], regs[knix_windows_gate::R8],
                                                        regs[knix_windows_gate::R9], caller.limits.file_size.soft);
            if result == knix_abi::ERR_PIPE {
                knix_windows_signals::queue(signals, actions, knix_windows_io::SIGPIPE as u64,
                                            false, pid, process.credentials[slot].user.real, process.signal_arrivals);
            }
        } else if operation == knix_abi::SYS_SENDFILE {
            result = knix_windows_parity::copy_between_fds(memory, code_map, files, session.workspace, session.memfds,
                                                           session.backings, table, pipes, sockets, output, used,
                                                           arg1, arg2, arg0, 0, regs[knix_windows_gate::R10],
                                                           true, caller.limits.file_size.soft, session.output_limit);
            if result == knix_abi::ERR_PIPE {
                knix_windows_signals::queue(signals, actions, knix_windows_io::SIGPIPE as u64,
                                            false, pid, process.credentials[slot].user.real, process.signal_arrivals);
            }
        } else if operation == knix_abi::SYS_COPY_FILE_RANGE {
            if (regs[knix_windows_gate::R9] & 0xffffffff) != 0 {
                result = knix_abi::ERR_INVAL;
            } else {
                result = knix_windows_parity::copy_between_fds(memory, code_map, files, session.workspace, session.memfds,
                                                               session.backings, table, pipes, sockets, output, used,
                                                               arg0, arg1, arg2, regs[knix_windows_gate::R10],
                                                               regs[knix_windows_gate::R8], false, caller.limits.file_size.soft,
                                                               session.output_limit);
            }
        } else if operation == knix_abi::SYS_FCNTL && ((arg1 & 0xffffffff) == 8 || (arg1 & 0xffffffff) == 9) {
            result = guest::socket_owner(session, process, banks[..], arg0, arg1 & 0xffffffff, arg2);
        } else if operation == knix_abi::SYS_FCNTL &&
                  ((arg1 & 0xffffffff) == knix_windows_parity::F_ADD_SEALS ||
                   (arg1 & 0xffffffff) == knix_windows_parity::F_GET_SEALS) {
            let f_fd = knix_resources::GuestFd { (arg0 & 0xffffffff) as i64 };
            let f_desc, f_ok = knix_resources::describe(table, f_fd);
            if !f_ok || (f_desc.status_flags & knix_workspace_abi::O_PATH) != 0 {
                result = knix_abi::ERR_BADF;
            } else if f_desc.kind != .MemFd {
                result = knix_abi::ERR_INVAL;
            } else {
                var has_wmap = false;
                let lease_tok = if f_desc.resource >= 0 && f_desc.resource < knix_windows_parity::MEMFD_LIMIT {
                    session.memfds.entries[f_desc.resource].shared_lease
                } else { 0 };
                if lease_tok != 0 {
                    for sp_i in session.spaces.entries.len {
                        if knix_execution::address_space_users(session.processes, sp_i) == 0 { continue; }
                        let sp_mem: const knix_execution::GuestMemory& = session.spaces.entries[sp_i].memory;
                        for sr in sp_mem.shared_ranges.entries {
                            if sr.lease != lease_tok { continue; }
                            if knix_execution::arena_access(sp_mem.arena, sr.pages.start, knix_execution::CAN_WRITE) > 0 {
                                has_wmap = true;
                                break;
                            }
                        }
                        if has_wmap { break; }
                    }
                }
                result = knix_windows_parity::memfd_seals_fcntl(session.memfds, session.backings, f_desc.resource,
                                                                arg1 & 0xffffffff, arg2, has_wmap);
            }
        } else if operation == knix_abi::SYS_GETPID {
            result = pid;
        } else if operation == knix_abi::SYS_GETPPID {
            result = session.processes.entries[session.active].parent;
        } else if operation == knix_abi::SYS_GETPGRP {
            result = session.processes.entries[session.active].pgid;
        } else if knix_identity_calls::accepts(operation) {
            let write = fn(address: u64, data: const u8[:]) -> i64 {
                knix_win::copy_native_bytes(address, data[0], data.len as u64);
                return data.len;
            };
            let supplemental = knix_credential_store::group_members(session.groups, process.credentials[slot].supplementary);
            result = knix_identity_calls::query(process.credentials[slot], supplemental, memory, operation, arg0, arg1, arg2, write);
        } else if knix_identity_calls::changes(operation) {
            let current: knix_policy::Credentials& = process.credentials[slot];
            let mount: knix_workspace_files::Mount& = session.workspace;
            if operation == knix_abi::SYS_SETGROUPS {
                let read = fn[code_map: const knix_x64_code::CodeMap&](address: u64, data: u8[:]) -> i64 {
                    knix_windows_code::read(code_map, address, data);
                    return data.len;
                };
                let publish = fn[mount: knix_workspace_files::Mount&](members: const u32[:]) -> i64 {
                    return knix_workspace_files::publish_groups(mount, members);
                };
                result = knix_identity_calls::set_groups(current, session.groups, group_storage, memory, arg0, arg1, read, publish);
                if result == 0 {
                    mount.synced_group_generation = knix_credential_store::group_generation(session.groups, current.supplementary);
                }
            } else {
                let request = knix_identity_calls::decode_change(operation, arg0, arg1, arg2);
                let baseline = current;
                let publish = fn[mount: knix_workspace_files::Mount&, baseline: knix_policy::Credentials](change: knix_policy::CredentialChange) -> i64 {
                    let next, _ = knix_policy::change_credentials(baseline, change);
                    return knix_workspace_files::publish_credentials(mount, next);
                };
                result = knix_identity_calls::set_ids(current, request, publish);
            }
        } else if operation == knix_abi::SYS_GETPGID || operation == knix_abi::SYS_GETSID {
            let target = guest::process_slot(session, process, banks[..], (arg0 & 0xffffffff) as! i32);
            if target < 0 { result = knix_abi::ERR_SRCH; }
            else if operation == knix_abi::SYS_GETPGID { result = session.processes.entries[target].pgid; }
            else { result = session.processes.entries[target].sid; }
        } else if operation == knix_abi::SYS_SETPGID {
            let target = (arg0 & 0xffffffff) as! i32;
            let pgid = (arg1 & 0xffffffff) as! i32;
            if target > 0 && knix_execution::process_slot(session.processes, target) < 0 &&
               guest::thread_owner(session, process, banks[..], target) >= 0 { result = knix_abi::ERR_INVAL; }
            else { result = guest::process_errno(knix_execution::set_process_group(session.processes, session.active, target, pgid)); }
        } else if operation == knix_abi::SYS_SETSID {
            let status = knix_execution::start_session(session.processes, session.active);
            result = if status == .None { pid } else { guest::process_errno(status) };
        } else if operation == knix_abi::SYS_GETTID {
            result = threads.group.entries[slot].id;
        } else if operation == knix_abi::SYS_SET_TID_ADDRESS {
            threads.group.entries[slot].clear_tid = arg0;
            result = threads.group.entries[slot].id;
        } else if operation == knix_abi::SYS_SET_ROBUST_LIST {
            result = knix_robust::set_list(threads.group.entries[slot], arg0, arg1);
        } else if operation == knix_abi::SYS_GET_ROBUST_LIST {
            let write = fn(address: u64, bytes: const u8[:]) -> i64 {
                knix_win::copy_native_bytes(address, bytes[0], bytes.len as u64);
                return bytes.len;
            };
            result = knix_robust::get_list_with_writer(threads.group, slot, memory, arg0, arg1, arg2, write);
        } else if operation == knix_abi::SYS_SCHED_YIELD {
            session.switch_at = 0;
            let thread: knix_execution::GuestThread& = threads.group.entries[slot];
            if knix_execution::has_deadline_job(thread) {
                knix_execution::yield_deadline(knix_execution::deadline_job(thread));
            }
            let position: knix_execution::RunPosition& = threads.group.entries[slot].run_position;
            if position.ticket != 0 { knix_execution::append_runnable(session.realtime_queue, position); }
            if session.fair_enabled && (threads.group.active > 1 || knix_execution::has_other_process(session.processes, session.active)) {
                knix_execution::yield_fair(threads.group.entries[slot].fair_position);
            }
            result = 0;
        } else if knix_scheduling::priority_call(operation) {
            let setting = operation == knix_abi::SYS_SETPRIORITY;
            let uid = process.credentials[slot].user.effective;
            let scope, target = knix_scheduling::priority_target(arg0, arg1, threads.group.entries[slot].id, caller.pgid, uid);
            var access = knix_scheduling::NiceAccess {};
            for index in knix_execution::PROCESS_LIMIT {
                let entry = session.processes.entries[index];
                if entry.pid == 0 || entry.exited || !knix_scheduling::matches_priority_group(scope, target, entry.pgid, uid) { continue; }
                let group: knix_execution::ThreadGroup& =
                    if index == session.active { threads.group } else { banks[index].process.threads.group };
                knix_scheduling::access_nice(group, scope, target, setting, arg2, uid == 0, entry.limits.nice.soft, access);
            }
            result = knix_scheduling::nice_result(scope, setting, access);
            session.fair_enabled = session.fair_enabled || access.changed;
        } else if knix_scheduling::accepts(operation) {
            let tid = (arg0 & 0xffffffff) as! i32;
            let needs_tid = knix_scheduling::takes_tid(operation);
            let owner = if tid > 0 && needs_tid {
                guest::thread_owner(session, process, banks[..], tid)
            } else { session.active };
            let target: knix_execution::ThreadGroup& =
                if owner < 0 || owner == session.active { threads.group } else { banks[owner].process.threads.group };
            let selected = if tid == 0 || !needs_tid { slot } else { knix_execution::thread_slot(target, arg0 & 0xffffffff) };
            let limits: const knix_limits::Limits& = session.processes.entries[if owner >= 0 { owner } else { session.active }].limits;
            let read = fn[code_map: const knix_x64_code::CodeMap&](address: u64, data: u8[:]) -> i64 {
                knix_windows_code::read(code_map, address, data);
                return data.len;
            };
            let write = fn(address: u64, data: const u8[:]) -> i64 {
                knix_win::copy_native_bytes(address, data[0], data.len as u64);
                return data.len;
            };
            let reserved = if session.deadline_enabled && operation == knix_abi::SYS_SCHED_SETATTR {
                guest::reserved_deadline_bandwidth(session, process, banks[..], owner, selected)
            } else { 0 };
            let access = knix_scheduling::SchedulerAccess { process.credentials[slot].user.effective == 0, session.deadline_granted, reserved,
                                                           knix_windows_time::now(.Monotonic) };
            result = knix_scheduling::dispatch(target, selected, memory, operation, arg0, arg1, arg2, regs[knix_windows_gate::R10],
                                               access, limits, read, write);
            if result == 0 && selected >= 0 {
                let parameters = target.entries[selected].scheduling;
                if parameters.policy == .Deadline && !session.deadline_enabled {
                    if !knix_windows_code::enable_time_slicing(code_map) { return .Failure; }
                    session.deadline_enabled = true;
                }
                if parameters.priority > 0 { session.realtime_scheduling = true; }
                if knix_execution::weighted_scheduling(parameters) { session.fair_enabled = true; }
            }
        } else if futex_call {
            let frame: u64[7] = [operation, arg0, arg1, arg2, regs[knix_windows_gate::R10],
                                 regs[knix_windows_gate::R8], regs[knix_windows_gate::R9]];
            let read = fn[code_map: const knix_x64_code::CodeMap&](address: u64, bytes: u8[:]) -> i64 {
                knix_windows_code::read(code_map, address, bytes);
                return bytes.len;
            };
            let backings: const shared::Backings& = session.backings;
            let registry: const knix_execution::ProcessRegistry& = session.processes;
            let active = session.active;
            let scope = caller.exec_state_id;
            let locate = fn[backings: const shared::Backings&, memory: const knix_execution::GuestMemory&, scope: u64]
                           (address: u64, private: bool) -> knix_execution::FutexLocation {
                return shared::futex_location(backings, memory, address, private, scope);
            };
            let bank_slice = banks[..];
            let wake = fn[registry: const knix_execution::ProcessRegistry&, active: i64,
                           bank_slice: guest::ParkedProcess[:]](group: knix_execution::ThreadGroup&, key: knix_execution::FutexKey,
                                                          bitset: u32, limit: i64) -> i64 {
                if limit > 0 && guest::priority_waiting(registry, active, group, bank_slice, key) { return knix_abi::ERR_INVAL; }
                return guest::wake_futex(registry, active, group, bank_slice, key, bitset, limit);
            };
            let requeue = fn[registry: const knix_execution::ProcessRegistry&, active: i64, bank_slice: guest::ParkedProcess[:]]
                            (group: knix_execution::ThreadGroup&, source: knix_execution::FutexKey,
                             destination: knix_execution::FutexLocation, limit: i64) -> i64 {
                if limit > 0 && guest::priority_waiting(registry, active, group, bank_slice, source) { return knix_abi::ERR_INVAL; }
                return guest::requeue_futex(registry, active, group, bank_slice, source, destination, limit);
            };
            let update = fn(address: u64, operation: knix_execution::FutexWordUpdate) -> u32, i64 {
                var expected: u32 = 0;
                while true {
                    let desired = knix_execution::updated_futex_word(operation, expected);
                    let observed = knix_win::knix_windows_compare_exchange_word(address, expected, desired);
                    if observed == expected { break; }
                    expected = observed;
                }
                return expected, 0;
            };
            guest::advance_futex_waits(session, threads.group, bank_slice);
            let read_word = fn[code_map: const knix_x64_code::CodeMap&](address: u64) -> u32, i64 {
                var bytes: u8[4] = [0; 4];
                knix_windows_code::read(code_map, address, bytes[..]);
                return knix_elf::le32(bytes[..], 0), 0;
            };
            let clock = fn(wall: bool) -> i64 {
                return if wall { knix_windows_time::now(.Realtime) } else { knix_windows_time::now(.Monotonic) };
            };
            if operation != knix_abi::SYS_FUTEX {
                let index = active * knix_execution::THREAD_LIMIT + slot;
                let response, waits = knix_futex::dispatch_futex2(threads.group, slot, session.futex_vectors, index,
                    guest::FUTEX_THREAD_SLOTS, memory, frame[..], read, locate, read_word, clock, wake, requeue);
                result = response;
                trap.parked = waits;
            } else if knix_futex::priority_command(arg1) {
                var ranks: knix_execution::PriorityThread[guest::FUTEX_THREAD_SLOTS] =
                    [knix_execution::PriorityThread {}; guest::FUTEX_THREAD_SLOTS];
                guest::snapshot_priorities(registry, active, threads.group, bank_slice, ranks[..], knix_windows_time::now(.Monotonic));
                let replace = fn(address: u64, expected: u32, desired: u32) -> bool {
                    return knix_win::knix_windows_compare_exchange_word(address, expected, desired) == expected;
                };
                let first = fn[registry: const knix_execution::ProcessRegistry&, active: i64, bank_slice: const guest::ParkedProcess[:]]
                              (group: const knix_execution::ThreadGroup&, key: knix_execution::FutexKey) -> knix_execution::FutexMatch {
                    let owner, found = guest::first_guest_futex(registry, active, group, bank_slice, key, 0xffffffff,
                                                               knix_execution::FutexMatch {}, true);
                    var result = found;
                    if result.thread >= 0 { result.thread += owner * knix_execution::THREAD_LIMIT; }
                    return result;
                };
                let handoff = fn[registry: const knix_execution::ProcessRegistry&, active: i64, bank_slice: guest::ParkedProcess[:]]
                                (group: knix_execution::ThreadGroup&, key: knix_execution::FutexKey, successor: i32) {
                    guest::handoff_priority(registry, active, group, bank_slice, key, successor);
                };
                let next_order: u64& = session.next_futex_order;
                let move = fn[active: i64, bank_slice: guest::ParkedProcess[:], next_order: u64&]
                             (group: knix_execution::ThreadGroup&, selected: i64, owner: i32) {
                    let process = selected / knix_execution::THREAD_LIMIT;
                    let slot = selected % knix_execution::THREAD_LIMIT;
                    let target: knix_execution::ThreadGroup& =
                        if process == active { group } else { bank_slice[process].process.threads.group };
                    knix_execution::requeue_priority_wait(target, slot, owner, next_order);
                    if owner != 0 { next_order += 1; }
                };
                let response, waits = knix_futex::dispatch_priority(threads.group, slot, memory, frame[..], ranks[..],
                    read, locate, read_word, replace, clock, first, handoff, move);
                if waits { session.priority_locks = true; }
                result = response;
                trap.parked = waits;
            } else {
                let response, waits = knix_futex::dispatch_with_keys(threads.group, slot, memory, frame[..], deadline, read,
                    fn() -> i64 { return knix_windows_threads::monotonic_ms(); }, locate, wake, requeue, update);
                result = response;
                trap.parked = waits;
            }
            if trap.parked {
                let wait: knix_execution::FutexWait& = threads.group.entries[slot].wait;
                wait.order = session.next_futex_order;
                session.next_futex_order += if wait.vector.len == 0 { 1 } else { wait.vector.len as u64 };
            } else if result > 0 || (operation == knix_abi::SYS_FUTEX && knix_futex::priority_requeue_command(arg1)) {
                if session.futex_vectors.entries.len != 0 { guest::advance_futex_waits(session, threads.group, bank_slice); }
                guest::reap_shared(session, threads.group, bank_slice);
            }
        } else if operation == knix_abi::SYS_FORK || operation == knix_abi::SYS_VFORK ||
                  operation == knix_abi::SYS_CLONE || operation == knix_abi::SYS_CLONE3 {
            let frame: u64[6] = [operation, arg0, arg1, arg2, regs[knix_windows_gate::R10], regs[knix_windows_gate::R8]];
            let request, status, new_process = guest::decode_clone(memory, code_map, frame[..]);
            result = status;
            if status == 0 && !knix_execution::scheduling_can_clone(threads.group.entries[slot].scheduling) {
                result = knix_abi::ERR_AGAIN;
            } else if status == 0 && new_process {
                var live_procs: u64 = 0;
                for pe in session.processes.entries {
                    if pe.pid != 0 && !pe.exited { live_procs += 1; }
                }
                let child = if live_procs >= caller.limits.processes.soft { -1 } else { knix_execution::free_process(session.processes) };
                result = knix_abi::ERR_AGAIN;
                if child >= 0 {
                    let need = max(child, session.active) + 1;
                    while banks.len < need { banks.push(guest::ParkedProcess {}); }
                    let response, consistent = guest::fork_process(trap, process, session, banks[child], child, mappings,
                                                                    code_map, codes, request);
                    if !consistent { return .Failure; }
                    result = response;
                    if result > 0 { session.switch_at = 0; }
                }
            } else if status == 0 {
                threads.group.next_id = session.processes.next_id;
                let child = knix_execution::free_thread(threads.group);
                result = knix_abi::ERR_AGAIN;
                if child >= 0 {
                    if !knix_windows_code::enable_time_slicing(code_map) { return .Failure; }
                    let make_pidfd = (request.flags & knix_process_abi::CLONE_PIDFD) != 0;
                    let pidfd = if make_pidfd {
                        guest::open_pidfd(session.table, threads.group.next_id, knix_process_abi::PIDFD_THREAD)
                    } else { 0 };
                    result = pidfd;
                    if pidfd >= 0 {
                        if make_pidfd {
                            let descriptor = pidfd as u64;
                            knix_win::copy_native_words(request.pidfd, descriptor, 4);
                        }
                        result = knix_windows_threads::create(threads, child, request, regs, flags, ip + 2,
                                                                context, state, signals.blocked);
                        threads.group.entries[child].scheduling = knix_execution::child_scheduling(threads.group.entries[slot].scheduling);
                        process.credentials[child] = process.credentials[slot];
                        knix_credential_store::retain_groups(session.groups, process.credentials[child].supplementary);
                        session.processes.next_id = threads.group.next_id;
                    }
                }
            }
        } else if operation == knix_abi::SYS_TIMES {
            result = knix_abi::ERR_IO;
            if arg0 == 0 || charge_cpu(gate, session, threads.group, slot) {
                result = knix_windows_cpu::times(memory, arg0, knix_windows_time::now(.Monotonic),
                                                 session.processes.entries[session.active]);
            }
        } else if operation == knix_abi::SYS_GETRUSAGE {
            let who = (arg0 & 0xffffffff) as! i32;
            let current = who == knix_cpu_abi::RUSAGE_SELF || who == knix_cpu_abi::RUSAGE_THREAD;
            result = knix_abi::ERR_IO;
            if !current || charge_cpu(gate, session, threads.group, slot) {
                result = knix_windows_cpu::rusage(memory, who, arg1, session.processes.entries[session.active], threads.group.entries[slot]);
            }
        } else if operation == knix_abi::SYS_TIME {
            result = knix_windows_time::time_seconds(memory, arg0);
        } else if operation == knix_abi::SYS_GETTIMEOFDAY {
            result = knix_windows_time::gettimeofday(memory, arg0, arg1);
        } else if operation == knix_abi::SYS_CLOCK_GETTIME {
            result = knix_windows_time::clock_gettime(memory, arg0, arg1);
        } else if operation == knix_abi::SYS_CLOCK_GETRES {
            result = knix_windows_time::clock_getres(memory, arg0, arg1);
        } else if operation == knix_abi::SYS_NANOSLEEP || operation == knix_abi::SYS_CLOCK_NANOSLEEP {
            let clock_wait = operation == knix_abi::SYS_CLOCK_NANOSLEEP;
            let timer: knix_execution::ClockWait& = threads.group.entries[slot].clock_wait;
            result = knix_windows_time::start_wait(memory, code_map,
                if clock_wait { arg0 } else { knix_linux_clock::MONOTONIC }, if clock_wait { arg1 } else { 0 },
                if clock_wait { arg2 } else { arg0 }, if clock_wait { regs[knix_windows_gate::R10] } else { arg1 }, timer);
            if result == knix_windows_time::WAIT {
                trap.parked = true;
                result = 0;
            }
        } else if knix_windows_timers::accepts(operation) {
            let status, cleared = knix_windows_timers::dispatch(process.timers, threads.group, memory, code_map,
                                                               operation, arg0, arg1, arg2, regs[knix_windows_gate::R10]);
            if cleared >= 0 { guest::clear_timer_signals(process, cleared); }
            if knix_windows_timers::asynchronous(process.timers) && !knix_windows_code::enable_time_slicing(code_map) {
                return .Failure;
            }
            session.timer_wake = 0;
            result = status;
        } else if operation == knix_abi::SYS_GETRANDOM {
            let write = fn[deadline: i64](address: u64, data: const u8[:]) -> i64 {
                if knix_windows_threads::monotonic_ms() >= deadline { return knix_abi::ERR_TIMEDOUT; }
                knix_win::copy_native_bytes(address, data[0], data.len as u64);
                return data.len;
            };
            result = knix_random_calls::getrandom(memory, arg0, arg1, arg2, write);
            if result == knix_abi::ERR_TIMEDOUT { return .Timeout; }
        } else if operation == knix_abi::SYS_MSYNC {
            result = knix_windows_pages::sync(memory, session.workspace, session.backings, arg0, arg1, arg2);
        } else if operation == knix_abi::SYS_BRK {
            let response, consistent = knix_windows_pages::apply_brk(memory, arg0, caller.limits.data.soft, caller.limits.address_space.soft);
            if !consistent { return .Failure; }
            result = response;
            knix_windows_sfi::g_flush_pending = true;
            g_fast_memory_dirty = true;
        } else if operation == knix_abi::SYS_MREMAP {
            let response, consistent = knix_windows_pages::apply_mremap(memory, code_map, arg0, arg1, arg2,
                                                                        regs[knix_windows_gate::R10], regs[knix_windows_gate::R8],
                                                                        caller.limits.address_space.soft);
            if !consistent { return .Failure; }
            if response >= 0 { knix_windows_sfi::g_flush_pending = true; g_fast_memory_dirty = true; g_code_mutated = true; }
            result = response;
        } else if operation == knix_abi::SYS_MADVISE {
            result = knix_windows_pages::apply_madvise(memory, arg0, arg1, arg2 & 0xffffffff);
        } else if operation == knix_abi::SYS_SHMGET || operation == knix_abi::SYS_SHMAT ||
                  operation == knix_abi::SYS_SHMCTL || operation == knix_abi::SYS_SHMDT {
            guest::reap_shared(session, threads.group, banks[..]);
            let response, consistent = sysv_memory(session, code_map, files, process.credentials[slot].user.effective,
                process.credentials[slot].group.effective, operation, arg0, arg1, arg2);
            if !consistent { return .Failure; }
            result = response;
            guest::reap_shared(session, threads.group, banks[..]);
        } else if knix_pages::is_page_call(operation) {
            let as_soft = caller.limits.address_space.soft;
            let over_as = operation == knix_abi::SYS_MMAP && arg1 > 0 &&
                (arg1 > as_soft || knix_execution::total_mapped_bytes(memory) > as_soft - arg1);
            if over_as {
                result = knix_abi::ERR_NOMEM;
            } else {
                let frame: u64[7] = [operation, arg0, arg1, arg2, regs[knix_windows_gate::R10],
                                     regs[knix_windows_gate::R8], regs[knix_windows_gate::R9]];
                if operation == knix_abi::SYS_MMAP { guest::reap_shared(session, threads.group, banks[..]); }
                let prev_regions = code_map.regions.len;
                let prev_orig = code_map.original.len;
                let response, consistent = knix_windows_pages::apply(memory, code_map, table, files, frame[..],
                                                                     session.workspace, session.backings, session.memfds);
                if !consistent { return .Failure; }
                // A data-only page operation leaves all translated blocks in
                // place. Also catch same-sized executable replacements, whose
                // region and byte counts do not change.
                let publishes = operation != knix_abi::SYS_MUNMAP && (arg2 & 4) != 0;
                if response >= 0 && (code_map.regions.len != prev_regions || code_map.original.len != prev_orig || publishes) {
                    g_code_mutated = true;
                    knix_windows_sfi::g_flush_pending = true;
                }
                // A syscall can remove or replace its own executable mapping.
                if !knix_x64_code::permits_entry(code_map, ip + 2) ||
                   knix_execution::accessible(memory, knix_execution::GuestAddress { ip + 2 }, knix_execution::CAN_EXEC) == 0 {
                    return terminate(trap, 11, true);
                }
                result = response;
                if operation != knix_abi::SYS_MPROTECT {
                    guest::reap_shared(session, process.threads.group, banks[..]);
                }
            }
        } else {
            let proc_res, proc_handled = knix_windows_parity::handle_proc_special(memory, code_map, files, session.workspace, table, pid,
                process.exe[..process.exe_len], operation, arg0, arg1, arg2, regs[knix_windows_gate::R10], regs[knix_windows_gate::R8]);
            if proc_handled {
                result = proc_res;
            } else {
                if operation == knix_abi::SYS_CLOSE || operation == knix_abi::SYS_CLOSE_RANGE ||
                   operation == knix_abi::SYS_DUP2 || operation == knix_abi::SYS_DUP3 {
                    knix_windows_parity::release_posix_for_close_op(session.locks, session.workspace, session.memfds,
                                                                    table, pid, operation, arg0, arg1, arg2);
                }
                result = knix_windows_files::dispatch(memory, code_map, files, input, table, pipes, terminals, sockets,
                                                      session.processes.entries[session.active], session.workspace,
                                                      session.memfds, session.backings, process.cwd, process.mask,
                                                      operation, arg0, arg1, arg2, regs[knix_windows_gate::R10],
                                                      regs[knix_windows_gate::R8], regs[knix_windows_gate::R9]);
            }
            if result >= 0 && (operation == knix_abi::SYS_CLOSE || operation == knix_abi::SYS_CLOSE_RANGE ||
                               operation == knix_abi::SYS_DUP2 || operation == knix_abi::SYS_DUP3) {
                knix_windows_sockets::reap(sockets, table);
                guest::reap_terminals(terminals, session, process, banks);
            }
        }
        // Mirror the description on the broker before any guest thread
        // resumes. Failed updates must not change flags seen through dup.
        if changed_socket >= 0 && result == 0 {
            let current = table.descriptions[changed_socket];
            if ((current.status_flags ^ old_flags) & knix_windows_net::SOCK_NONBLOCK) != 0 {
                result = knix_windows_net::update_nonblock(session.workspace.link, current.resource, current.status_flags);
                if result < 0 { table.descriptions[changed_socket].status_flags = old_flags; }
            }
        }
        if result == knix_workspace_files::FILE_LIMIT_HIT {
            knix_windows_signals::queue(signals, actions, knix_limit_abi::SIGXFSZ, false, pid, process.credentials[slot].user.real,
                                        process.signal_arrivals);
            result = knix_abi::ERR_FBIG;
        }
        if !knix_windows_pages::refresh_shared(memory, session.backings) { return .Failure; }
        knix_windows_sockets::reap(sockets, table);
        knix_windows_net::reap_worker(session.worker_net, session.workspace.link, table);
        knix_workspace_files::reap(session.workspace, table);
        knix_windows_parity::reap_memfds(session.memfds, table);
        knix_windows_parity::reap_locks(session.locks, table);
        if session.async_sockets { guest::notify_async_sockets(session, process, banks[..], pipes, terminals, sockets); }
        guest::refresh_event_polls(session, process, banks[..], pipes, terminals, sockets);
        regs[knix_windows_gate::RAX] = if restart_job { operation } else { result as! u64 };
        regs[knix_windows_gate::RIP] = if restart_job { ip } else { ip + 2 };
        regs[knix_windows_gate::RCX] = ip + 2;
        regs[knix_windows_gate::R11] = flags;
    } else if knix_x64_code::restore_direct_branch(code_map, ip, insn) {
        g_code_mutated = true;
        if !knix_windows_code::publish(code_map, ip, insn.length) { return .Failure; }
        regs[knix_windows_gate::RIP] = ip;
    } else {
        let native_sp = regs[knix_windows_gate::RSP];
        regs[knix_windows_gate::RSP] = state.stack_pointer;
        let completed = knix_windows_instructions::batch(memory, state, insn, regs, ip, context, flags, code_map);
        state.stack_pointer = regs[knix_windows_gate::RSP];
        regs[knix_windows_gate::RSP] = native_sp;
        if !completed { return fault_guest(trap, process, memory, code_map, state.fault); }
    }
    return .Continue;
}

fn dispatch(gate: const knix_windows_gate::Gate&, mappings: knix_windows_space::Mappings&,
             plan: const knix_execution::LoadPlan&, sp: u64, stack_base: u64, arena_limit: u64, code_map: knix_x64_code::CodeMap&,
             files: const knix_resources::VirtualFiles&, input: const u8[:], output: u64, session: guest::Session&,
             group_storage: slice_pool<u32>&, pipes: knix_pipes::Pipes&, terminals: knix_terminals::Terminals&,
             sockets: knix_unix_sockets::UnixSockets&,
             next: knix_windows_exec::Executable&, next_code: knix_x64_code::CodeMap&) -> i64 {
    let handles: u64[2] = [gate.ready, gate.thread];
    let deadline = session.deadline;
    session.switch_at = deadline;
    var process = guest::Process { cwd: session.initial_cwd, state: knix_windows_instructions::initial_state(sp), quantum_end: deadline };
    guest::set_exe(process, session.initial_exe[..session.initial_exe_len]);
    knix_windows_address_spaces::ensure(session.spaces, 0);
    session.spaces.entries[0].memory = knix_execution::GuestMemory { image: plan, stack_base: stack_base, arena_limit: arena_limit };
    var banks: guest::ParkedProcess[>..] = [];
    var codes = slice_pool<u8> {};
    var vectors = slice_pool<knix_windows_io::WriteSpan> {};
    var requests = knix_windows_io::IoRequests {};
    var sock_rt = knix_windows_sockets::SocketRuntime {};
    defer knix_windows_address_spaces::discard(session.spaces);
    defer knix_windows_parity::close_all_memfds(session.memfds);
    defer {
        for index in knix_execution::THREAD_LIMIT {
            knix_credential_store::release_groups(session.groups, group_storage, process.credentials[index].supplementary);
        }
        for p in banks.len {
            for index in knix_execution::THREAD_LIMIT {
                knix_credential_store::release_groups(session.groups, group_storage, banks[p].process.credentials[index].supplementary);
            }
        }
    }
    if session.terminal.master >= 0 {
        let init: knix_execution::ProcessEntry& = session.processes.entries[0];
        init.controlling_terminal = session.terminal.index;
        knix_terminals::attach(terminals.entries[session.terminal.index], init.sid, init.pgid);
    }
    knix_execution::add_thread(process.threads.group, 0, 0, 0);
    process.credentials[0] = knix_policy::launch_credentials(session.workspace.identity);
    session.workspace.synced_owners = knix_workspace_transport::owners(session.workspace.identity.uid, session.workspace.identity.gid);
    session.workspace.synced_group_generation = 0;
    process.threads.group.cursor = 1;
    let start = knix_windows_threads::monotonic_ms();
    if start >= deadline { return 124; }
    var resumed_at: i64 = 0;
    var resumed_charge_rate = knix_execution::DEADLINE_BANDWIDTH_LIMIT;
    var fast_memory_synced = true;
    knix_windows_sfi::g_memory = session.spaces.entries[0].memory;
    knix_windows_sfi::g_state = process.state;
    knix_windows_sfi::sync_windows(mappings, knix_windows_sfi::g_memory);
    knix_windows_sfi::g_ids = [
        session.processes.entries[0].pid as u64,
        process.threads.group.entries[0].id as u64,
        process.credentials[0].user.real,
        process.credentials[0].user.effective,
        process.credentials[0].group.real,
        process.credentials[0].group.effective,
    ];
    knix_windows_sfi::arm_fast_files(session.table, files);
    var init_until = deadline;
    if session.terminal.master >= 0 && session.terminal.next_transfer < init_until {
        init_until = session.terminal.next_transfer;
    }
    knix_windows_sfi::g_until_ms = init_until;
    knix_windows_sfi::g_steps = 0;
    knix_windows_sfi::g_faulted = false;
    knix_windows_sfi::g_yielded = false;
    knix_windows_sfi::g_armed = init_until > start;
    defer { knix_windows_sfi::g_armed = false; }
    if !knix_windows_gate::resume(gate) { return -1; }
    var event = knix_win::wait_for_handles(2, handles[..], 0, min(session.timeout_ms as u32, guest::native_timeout(start, deadline)));
    while true {
        knix_windows_sfi::g_armed = false;
        knix_windows_sfi::flush_fast_files(session.table);
        process.state = knix_windows_sfi::g_state;
        let now = knix_windows_threads::monotonic_ms();
        if event == 258 { return if knix_win::wait(gate.thread, 0) == 0 { -1 } else { 124 }; }
        if event != 0 { return -1; }
        if now >= deadline { return 124; }
        var realtime_expired = false;
        var fair_expired = false;
        var deadline_expired = false;
        let checkpoint_ns = if resumed_at != 0 || session.deadline_enabled { knix_windows_time::now(.Monotonic) } else { 0 };
        if resumed_at != 0 {
            let running: knix_execution::GuestThread& = process.threads.group.entries[process.slot];
            let elapsed = max(0, checkpoint_ns - resumed_at);
            if knix_execution::has_deadline_job(running) {
                deadline_expired = knix_execution::consume_deadline(knix_execution::deadline_job(running), elapsed, resumed_charge_rate);
                if deadline_expired && knix_execution::running_deadline_parameters(running).notify_overrun {
                    let signal = knix_execution::PendingSignal { number: knix_execution::SIG_XCPU as i32, code: 128 };
                    knix_windows_signals::post(process.shared_signals, process.actions, signal, process.signal_arrivals);
                }
            } else if running.scheduling.policy == .RoundRobin {
                realtime_expired = knix_execution::consume_round_robin(running.run_position, elapsed);
                if realtime_expired && running.run_position.ticket != 0 {
                    knix_execution::append_runnable(session.realtime_queue, running.run_position);
                }
            } else if running.fair_position.runnable {
                fair_expired = knix_execution::consume_fair(running.fair_position, running.scheduling, elapsed);
            }
        }
        var trap = guest::Trap {};
        if !read_trap(gate, trap) { return -1; }
        var timers_fired = guest::service_timers(session, process, banks[..], now);
        let current = session.processes.entries[session.active];
        var handled = DispatchResult.Continue;
        if knix_windows_sfi::g_yielded {
            knix_windows_sfi::g_yielded = false;
            if current.kill_pending { handled = terminate(trap, knix_execution::SIG_KILL as u32, true); }
            else { trap.registers[knix_windows_gate::RIP] = trap.address; }
        } else if knix_windows_sfi::g_faulted {
            knix_windows_sfi::g_faulted = false;
            if current.kill_pending { handled = terminate(trap, knix_execution::SIG_KILL as u32, true); }
            else if current.stopped { trap.registers[knix_windows_gate::RIP] = trap.address; }
            else {
                handled = fault_guest(trap, process, session.spaces.entries[session.spaces.active].memory,
                                      code_map, process.state.fault);
            }
        } else if current.kill_pending { handled = terminate(trap, knix_execution::SIG_KILL as u32, true); }
        else if current.stopped { trap.registers[knix_windows_gate::RIP] = trap.address; }
        else {
            handled = handle_trap(gate, mappings, trap, process, session, code_map, files, input, output,
                                  pipes, terminals, sockets, sock_rt, requests, banks, codes, group_storage, next, next_code);
        }
        if handled == .Failure { return -1; }
        if handled == .Timeout { return 124; }
        if session.timer_wake == 0 && guest::service_timers(session, process, banks[..], now) { timers_fired = true; }
        if timers_fired { guest::refresh_event_polls(session, process, banks[..], pipes, terminals, sockets); }
        let serviced = session.terminal.master >= 0 && (trap.syscall || now >= session.terminal.next_transfer);
        if serviced && !guest::service_terminal(session, process, banks[..], pipes, terminals, sockets, now) { return -1; }
        let entry = session.processes.entries[session.active];
        var exited = handled == .Exit;
        if entry.kill_pending {
            terminate(trap, knix_execution::SIG_KILL as u32, true);
            exited = true;
        }
        if trap.parked {
            let blocked: knix_execution::GuestThread& = process.threads.group.entries[process.slot];
            knix_execution::remove_runnable(blocked.run_position);
            knix_execution::observe_fair(blocked.fair_position, session.fair_floor, false);
            if blocked.scheduling.policy == .Deadline { knix_execution::block_deadline(blocked.deadline_position, blocked.scheduling.deadline); }
        }
        var rotate = now >= session.switch_at && knix_execution::has_other_process(session.processes, session.active);
        let check_realtime = session.realtime_scheduling && (trap.syscall || realtime_expired || timers_fired || serviced ||
                                                             now >= session.realtime_check_at);
        let check_fair = session.fair_enabled && (trap.syscall || fair_expired || timers_fired || serviced ||
                                                 now >= session.realtime_check_at);
        let check_deadline = session.deadline_enabled && (trap.syscall || deadline_expired || timers_fired || serviced ||
                                                         now >= session.realtime_check_at || checkpoint_ns >= session.deadline_check_ns);
        var schedule = rotate || trap.parked || trap.departed || entry.stopped ||
                       check_realtime || check_fair || check_deadline ||
                       (process.threads.group.active > 1 && (trap.syscall || now >= process.quantum_end));
        // This trap belongs to the last task that ran on the gate thread.
        var uncharged = !trap.departed;
        let regs = trap.registers[..];
        while true {
            if exited {
                if uncharged {
                    charge_cpu(gate, session, process.threads.group, process.slot);
                    uncharged = false;
                }
                let memory: const knix_execution::GuestMemory& = session.spaces.entries[session.spaces.active].memory;
                let wake = thread_exit_waker(session, memory, banks[..]);
                let clear_tid = knix_execution::address_space_users(session.processes, session.spaces.active) > 1;
                for index in knix_execution::THREAD_LIMIT {
                    process.threads.group.entries[index].wait = knix_execution::FutexWait {};
                }
                for thread, index in process.threads.group.entries {
                    if thread.id != 0 {
                        knix_windows_threads::cleanup_thread(process.threads.group, thread, memory, code_map, wake, clear_tid);
                        cleanup_priority_locks(session, memory, process.threads.group, banks[..], thread.id);
                        knix_credential_store::release_groups(session.groups, group_storage, process.credentials[index].supplementary);
                        process.credentials[index] = knix_policy::Credentials {};
                    }
                }
                if session.active == 0 {
                    if !knix_windows_terminal_bridge::flush(session.terminal, terminals) { return -1; }
                    return exit_guest(gate, trap.context, knix_execution::shell_status(trap.status));
                }
                guest::finish_child(session, process, banks[..], requests, terminals, sockets, sock_rt, trap.status);
                guest::refresh_event_polls(session, process, banks[..], pipes, terminals, sockets);
                schedule = true;
                rotate = true;
            }
            if schedule {
                let target, slot, result = guest::select_process(gate, session, process, banks[..], requests, pipes, terminals, sockets, sock_rt, rotate);
                if target < 0 { return result; }
                let previous = session.active;
                if target != previous || slot != process.slot {
                    if uncharged {
                        charge_cpu(gate, session, process.threads.group, process.slot);
                        uncharged = false;
                    }
                    if !exited && !trap.departed {
                        knix_windows_threads::save(process.threads.saved[process.slot], regs, trap.flags,
                                                   trap.context, process.state, process.signals);
                    }
                    if target != previous {
                        if !exited { guest::save_process(banks[previous], process, session, requests, vectors); }
                        let space = session.processes.entries[target].address_space;
                        let keep_current = knix_execution::address_space_users(session.processes, session.spaces.active) != 0;
                        if !knix_windows_address_spaces::switch_space(session.spaces, space, keep_current, mappings,
                                                                       code_map, codes, gate, session.backings) { return -1; }
                        knix_windows_sfi::g_flush_pending = true;
                        g_fast_memory_dirty = true;
                        g_code_mutated = true;
                        session.active = target;
                        guest::load_process(banks[target], process, session, requests, vectors);
                        if exited { guest::reap_shared(session, process.threads.group, banks[..]); }
                    }
                    process.slot = slot;
                    if !sync_workspace_credentials(session, process.credentials[slot]) { return -1; }
                    if !session.processes.entries[session.active].kill_pending &&
                       !knix_windows_threads::restore(process.threads.saved[slot], regs, trap.flags,
                                                      trap.context, process.state, process.signals) { return -1; }
                }
                if session.processes.entries[session.active].kill_pending {
                    terminate(trap, knix_execution::SIG_KILL as u32, true);
                    exited = true;
                    continue;
                }
                if rotate || target != previous { session.switch_at = knix_windows_threads::monotonic_ms() + guest::PROCESS_QUANTUM_MS; }
                trap.departed = false;
                exited = false;
                let completed = guest::complete_wait(trap, process, session, requests, code_map, pipes, terminals, sockets, sock_rt, banks[..]);
                guest::refresh_event_polls(session, process, banks[..], pipes, terminals, sockets);
                if !completed {
                    let blocked: knix_execution::GuestThread& = process.threads.group.entries[slot];
                    knix_execution::remove_runnable(blocked.run_position);
                    knix_execution::observe_fair(blocked.fair_position, session.fair_floor, false);
                    if blocked.scheduling.policy == .Deadline { knix_execution::block_deadline(blocked.deadline_position, blocked.scheduling.deadline); }
                    continue;
                }
                if session.processes.entries[session.active].stopped { rotate = true; continue; }
                if !knix_windows_signals::executable(session.spaces.entries[session.spaces.active].memory, code_map, regs[knix_windows_gate::RIP]) {
                    terminate(trap, 11, true);
                    exited = true;
                    continue;
                }
                process.quantum_end = knix_windows_threads::monotonic_ms() + knix_windows_threads::QUANTUM_MS;
            }
            if (trap.syscall || schedule || serviced || timers_fired) &&
               (process.signals.pending.len != 0 || process.shared_signals.pending.len != 0 || process.signals.restore_saved_mask) {
                let orphaned = knix_execution::orphaned(session.processes, session.active);
                let memory: const knix_execution::GuestMemory& = session.spaces.entries[session.spaces.active].memory;
                let alarm_pending = process.timers.real_waiting;
                let status = knix_windows_signals::deliver(memory, code_map, process.state, process.signals,
                                                          process.shared_signals, process.actions, regs, trap.context, trap.flags,
                                                          orphaned, process.timers);
                if alarm_pending && !process.timers.real_waiting { session.timer_wake = 0; }
                if status != 0 {
                    let number = status - 128;
                    if knix_execution::terminal_stop(number) {
                        guest::stop_guest(session, process, banks[..], session.active, number);
                        schedule = true;
                        rotate = true;
                    } else {
                        terminate(trap, number, true);
                        exited = true;
                    }
                    continue;
                }
            }
            break;
        }
        if trap.syscall || schedule || g_fast_memory_dirty {
            fast_memory_synced = false;
            g_fast_memory_dirty = false;
        }
        let now_resume = knix_windows_threads::monotonic_ms();
        let remaining = deadline - now_resume;
        if remaining <= 0 { return 124; }
        let running: knix_execution::GuestThread& = process.threads.group.entries[process.slot];
        if running.fair_position.runnable { knix_execution::start_fair(running.fair_position, running.scheduling); }
        let deadline_task = knix_execution::has_deadline_job(running);
        if deadline_task {
            resumed_charge_rate = knix_execution::deadline_charge_rate(knix_execution::running_deadline_parameters(running),
                                                                      session.deadline_active_bandwidth);
        }
        resumed_at = if deadline_task || running.scheduling.policy == .RoundRobin || running.fair_position.runnable {
            knix_windows_time::now(.Monotonic)
        } else { 0 };
        if !fast_memory_synced {
            knix_windows_sfi::g_memory = session.spaces.entries[session.spaces.active].memory;
            knix_windows_sfi::sync_windows(mappings, knix_windows_sfi::g_memory);
            fast_memory_synced = true;
        }
        knix_windows_sfi::g_state = process.state;
        knix_windows_sfi::g_faulted = false;
        knix_windows_sfi::g_yielded = false;
        knix_windows_sfi::g_armed = false;
        if resumed_at == 0 && !session.processes.entries[session.active].kill_pending &&
           !session.processes.entries[session.active].stopped {
            var until = deadline;
            let multi_task = process.threads.group.active > 1 ||
                             knix_execution::has_other_process(session.processes, session.active);
            if process.threads.group.active > 1 && process.quantum_end < until { until = process.quantum_end; }
            if session.switch_at < until && knix_execution::has_other_process(session.processes, session.active) {
                until = session.switch_at;
            }
            if session.timer_wake > 0 && session.timer_wake < until { until = session.timer_wake; }
            if session.terminal.master >= 0 && session.terminal.next_transfer < until {
                until = session.terminal.next_transfer;
            }
            if until > now_resume {
                let active_creds = process.credentials[process.slot];
                knix_windows_sfi::g_ids = [
                    session.processes.entries[session.active].pid as u64,
                    process.threads.group.entries[process.slot].id as u64,
                    active_creds.user.real,
                    active_creds.user.effective,
                    active_creds.group.real,
                    active_creds.group.effective,
                ];
                if !multi_task { knix_windows_sfi::arm_fast_files(session.table, files); }
                else { knix_windows_sfi::clear_fast_files(); }
                knix_windows_sfi::g_until_ms = until;
                knix_windows_sfi::g_steps = 0;
                knix_windows_sfi::g_armed = true;
            }
        }
        event = resume_guest(gate, trap, guest::native_timeout(now_resume, deadline));
    }
    return -1;
}

fn run_image(executable: knix_windows_exec::Executable&, code_map: knix_x64_code::CodeMap&,
             next: knix_windows_exec::Executable&, next_code: knix_x64_code::CodeMap&,
             files: const knix_resources::VirtualFiles&, input: const u8[:], output: u64,
             session: guest::Session&, group_storage: slice_pool<u32>&, pipes: knix_pipes::Pipes&,
             terminals: knix_terminals::Terminals&, sockets: knix_unix_sockets::UnixSockets&,
             arena_limit: u64, reply: u64[:], backing_image: const u8[:] = "") -> i64 {
    var mappings = knix_windows_space::Mappings {};
    defer knix_windows_space::release(mappings);
    let load_error = knix_windows_space::load(mappings, executable, code_map, backing_image);
    if load_error != .None {
        reply[3] = if load_error == .Arena { FAILED_GUEST_ARENA }
                   else if load_error == .Stack { FAILED_GUEST_STACK } else { FAILED_IMAGE_MAPPING };
        return -1;
    }
    if backing_image.len == 0 { knix_windows_exec::discard_image(executable); }
    else { executable.stack.clear(); }
    reply[3] = FAILED_GATE_RESOURCES;
    if !knix_windows_sfi::open() { return -1; }
    defer knix_windows_sfi::close();
    var gate = knix_windows_gate::Gate {};
    defer knix_windows_gate::close(gate);
    let gate_error = knix_windows_gate::open(gate);
    if gate_error != .None {
        reply[3] = if gate_error == .Resources { FAILED_GATE_RESOURCES } else { FAILED_GUEST_THREAD };
        return -1;
    }
    reply[3] = FAILED_GUEST_START;
    if session.terminal.master >= 0 && !knix_windows_code::enable_time_slicing(code_map) { return -1; }
    session.cpu_meter = knix_windows_cpu::sample(gate.thread);
    if !knix_windows_gate::install_sfi(gate, executable.program.transfer.value, executable.stack_pointer,
                                       c_fn_ptr(knix_windows_sfi::knix_windows_sfi_step),
                                       c_fn_ptr(knix_windows_sfi::knix_windows_sfi_veh),
                                       knix_windows_sfi::g_cache_base, knix_windows_sfi::CACHE_BYTES,
                                       knix_windows_sfi::g_table_base) { return -1; }
    knix_windows_sfi::g_exit_stub = gate.exit_stub;
    knix_windows_sfi::g_finish = gate.finish;
    knix_windows_sfi::g_mailbox = gate.mailbox;
    knix_windows_sfi::g_ready = gate.ready;
    knix_windows_sfi::g_resume = gate.resume;
    session.deadline = if session.terminal.master >= 0 && session.timeout_ms == 4000 { 0x7fffffffffffffff }
                       else { knix_windows_threads::monotonic_ms() + session.timeout_ms };
    reply[3] = FAILED_GUEST_DISPATCH;
    return dispatch(gate, mappings, executable.program.plan, executable.stack_pointer, executable.stack_base, arena_limit, code_map,
                    files, input, output, session, group_storage, pipes, terminals, sockets, next, next_code);
}

fn packed_has_key(packed: const u8[:], prefix: const u8[:]) -> bool {
    var start: i64 = 0;
    for idx in packed.len {
        if packed[idx] != 0 { continue; }
        let entry = packed[start..idx];
        if entry.len >= prefix.len && entry[..prefix.len] == prefix { return true; }
        start = idx + 1;
    }
    return false;
}

fn execute(first: knix_windows_exec::Executable&, packed_args: u8[:], files: knix_resources::VirtualFiles&,
           input: const u8[:], input_granted: bool, terminal: knix_terminal_transport::Handles,
           workspace: knix_workspace_transport::Events, identity: knix_policy::Identity,
           scheduling: knix_limit_calls::SchedulingGrant, reply: u64[:],
           packed_env: const u8[:] = "", initial_cwd: const u8[:] = "",
           worker_timeout_ms: u64 = 4000, output_limit: u64 = knix_windows_admission::OUTPUT_LIMIT,
           pre_output: u64 = 0, pre_prepared: bool = false, backing_image: const u8[:] = "") {
    let live = terminal.mutex != 0;
    g_code_mutated = false;
    if !pre_prepared { knix_x64_code::reset(knix_windows_sfi::g_code); }
    reply[1] = 125;
    reply[3] = FAILED_STREAM_MAPPING;
    let writable = workspace.request != 0;
    let output = if pre_output != 0 { pre_output } else { knix_windows_admission::worker_output(live, writable, output_limit) };
    if output == 0 { return; }
    defer { if pre_output == 0 { knix_win::unmap_view(output); } }

    var group_storage = slice_pool<u32> {};
    var session = guest::Session { timeout_ms: worker_timeout_ms as i64, output_limit: output_limit };
    session.deadline_granted = scheduling.deadline;
    let max_fds = knix_limit_calls::fd_limit(scheduling);
    session.table.allocation_limit = max_fds;
    let proc_lim = knix_limit_calls::process_limit(scheduling);
    session.processes.process_limit = proc_lim;
    var limits = knix_limits::Limits {
        processes: knix_limits::Limit { proc_lim as u64, proc_lim as u64 },
        open_files: knix_limits::Limit { max_fds as u64, max_fds as u64 },
    };
    knix_limit_calls::initialize_scheduling(limits, scheduling);
    knix_execution::start_group(session.processes, limits);
    session.workspace.identity = identity;
    defer shared::close(session.backings);
    if writable {
        session.workspace.link = knix_workspace_transport::Link {
            output + knix_windows_admission::output_mapping_size(live, false, output_limit), workspace
        };
        if !knix_workspace_files::init_mounts(session.workspace) { return; }
    }
    var arg0_end: i64 = 0;
    while arg0_end < packed_args.len && packed_args[arg0_end] != 0 { arg0_end += 1; }
    session.initial_exe_len = min(arg0_end, session.initial_exe.len);
    for i in session.initial_exe_len { session.initial_exe[i] = packed_args[i]; }
    var environment: u8[>..] = [];
    if packed_env.len != 0 { environment.append(packed_env); }
    if live && !packed_has_key(environment[..], "TERM=") { environment.append("TERM=xterm-256color\0"); }
    let read_interp = fn[mount: const knix_workspace_files::Mount& = session.workspace](interp: const u8[:], out: u8[>..]&) -> bool {
        return knix_workspace_files::read_whole_file(mount, interp, knix_execution::MAX_IMAGE_BYTES, out);
    };
    let prepared = if pre_prepared {
        knix_windows_exec::prepare_cached_stack(first, packed_args, environment[..], knix_policy::launch_credentials(identity))
    } else {
        knix_windows_exec::prepare_with(first, knix_windows_sfi::g_code, files, packed_args, environment[..],
                                        read_interp, knix_policy::launch_credentials(identity))
    };
    if prepared != 0 {
        reply[1] = 0;
        reply[3] = 0;
        if prepared == knix_windows_exec::STACK_ENTROPY_FAILED { reply[1] = 125; reply[3] = FAILED_INITIAL_STACK; }
        else { reply[0] = prepared; }
        return;
    }
    knix_windows_mounts::install(files, session.workspace);
    if initial_cwd.len != 0 {
        var cwd_buf: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
        let cwd_len = min(initial_cwd.len, cwd_buf.len);
        for i in cwd_len { cwd_buf[i] = initial_cwd[i]; }
        let loc, err = knix_windows_paths::locate(files, session.workspace, session.table, session.initial_cwd,
                                                  knix_io::AT_FDCWD, cwd_buf[..], cwd_len);
        if err < 0 {
            reply[0] = knix_windows_exec::INVALID_ARGUMENTS;
            reply[1] = 0;
            reply[3] = 0;
            return;
        }
        defer knix_workspace_files::close_directory(session.workspace, loc.owned);
        let ch = knix_windows_paths::change_directory(session.workspace, session.initial_cwd, loc.entry,
                                                      cwd_buf[loc.start..loc.end]);
        if ch < 0 {
            reply[0] = knix_windows_exec::INVALID_ARGUMENTS;
            reply[1] = 0;
            reply[3] = 0;
            return;
        }
    }
    var pipes = knix_pipes::Pipes {};
    var terminals = knix_terminals::Terminals {};
    var sockets = knix_unix_sockets::UnixSockets {};
    if live {
        let link = knix_terminal_transport::Link { output + output_limit, terminal };
        if input_granted || !knix_windows_terminal_bridge::create(session.terminal, link, terminals, session.table) { return; }
    } else {
        if input_granted { knix_resources::install_at(session.table, knix_resources::GuestFd { 0 }, .Input, 0); }
        knix_io::install_streams(session.table, knix_policy::GrantSet { stdout: true, stderr: true });
    }
    var second = knix_windows_exec::Executable {};
    var second_code = knix_x64_code::CodeMap {};
    let status = run_image(first, knix_windows_sfi::g_code, second, second_code, files, input, output, session, group_storage,
                           pipes, terminals, sockets, knix_limit_calls::arena_bytes(scheduling), reply, backing_image);
    if status >= 0 {
        reply[1] = status as u64;
        reply[2] = session.used;
        reply[3] = 0;
    }
}
