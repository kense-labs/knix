import std;
import os;
import application.clock_calls;
import application.file_calls;
import application.futex;
import application.page_requests;
import application.random_calls;
import application.robust_futex;
import application.thread_calls;
import application.windows_code;
import application.windows_exec;
import application.windows_files;
import application.windows_instructions;
import application.windows_pages;
import application.windows_pipes;
import application.windows_signals;
import application.windows_threads;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import domain.policy.grants;
import domain.resources.descriptor_table;
import domain.resources.pipes;
import domain.resources.virtual_files;
import platform.windows_admission;
import platform.windows_api;
import platform.windows_gate;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;
import shim.x86_64.user_mode;

namespace knix_windows_run;

let FAILED_IMAGE_MAPPING: u64 = 1;
let FAILED_STREAM_MAPPING: u64 = 2;
let FAILED_GATE_RESOURCES: u64 = 3;
let FAILED_GUEST_THREAD: u64 = 4;
let FAILED_GUEST_STACK: u64 = 6;
let FAILED_INITIAL_STACK: u64 = 7;
let FAILED_GUEST_START: u64 = 8;
let FAILED_GUEST_DISPATCH: u64 = 9;
let FAILED_GUEST_ARENA: u64 = 10;
let IMAGE_REPLACED: i64 = -2;

struct Process {
    table: knix_resources::DescriptorTable = knix_resources::DescriptorTable {},
    signals: knix_execution::SignalState = knix_execution::SignalState {},
    shared_signals: knix_execution::SignalState = knix_execution::SignalState {},
    actions: knix_execution::SignalActions = knix_execution::SignalActions {},
    next_tid: i32 = 2,
    deadline: i64 = 0,
    used: u64 = 0,
}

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
                      fd: u64, address: u64, length: u64) -> i64 {
    if fd != 1 && fd != 2 { return knix_abi::ERR_BADF; }
    if length == 0 { return 0; }
    let room = knix_windows_admission::OUTPUT_LIMIT - used;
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
                       fd: u64, address: u64, count: u64) -> i64 {
    var spans: knix_windows_pipes::WriteSpan[>..] = [];
    let status = knix_windows_pipes::load_vectors(memory, code, address, count, spans);
    if status < 0 { return status; }
    var total: i64 = 0;
    for span in spans {
        let result = write_guest_stream(memory, code, output, used, fd, span.address, span.size);
        if result < 0 { return if total == 0 { result } else { total }; }
        total += result;
        if (result as u64) != span.size { break; }
    }
    return total;
}

fn pipe_ready(requests: const knix_windows_pipes::PipeRequests&, slot: i64, threads: const knix_windows_threads::Threads&,
              table: const knix_resources::DescriptorTable&, pipes: const knix_pipes::Pipes&,
              signals: const knix_execution::SignalState&, shared: const knix_execution::SignalState&,
              actions: const knix_execution::SignalActions&, ready: bool[:]) {
    for i in knix_execution::THREAD_LIMIT {
        if knix_windows_pipes::ready(requests.entries[i], table, pipes) { ready[i] = true; }
        else if i == slot { ready[i] = knix_windows_signals::interrupting(signals, shared, actions) != 0; }
        else { ready[i] = knix_windows_signals::interrupting(threads.saved[i].signals, shared, actions) != 0; }
    }
}

fn clock_gettime(memory: const knix_execution::GuestMemory&, clock: u64, address: u64) -> i64 {
    let monotonic = fn() -> i64 { return clock_ns(); };
    var record: u8[knix_clock_calls::TIMESPEC_SIZE] = [0; knix_clock_calls::TIMESPEC_SIZE];
    let status = knix_clock_calls::sample(clock, monotonic, record);
    if status != 0 { return status; }
    let size = record.len as u64;
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < size {
        return knix_abi::ERR_FAULT;
    }
    knix_win::copy_native_bytes(address, record[0], size);
    return 0;
}

fn report_instruction(output: u64, used: u64&, ip: u64) {
    let message = str("knix: unsupported instruction at guest address ", ip, "\n");
    let length = message.len as u64;
    let room = knix_windows_admission::OUTPUT_LIMIT - used;
    if room < knix_windows_admission::OUTPUT_HEADER_SIZE + length { return; }
    let target = knix_windows_admission::worker_output_record(output, used, 2, length);
    knix_win::copy_native_bytes(target, message[0], length);
}

fn dispatch(gate: const knix_windows_gate::Gate&, plan: const knix_execution::LoadPlan&,
             sp: u64, code_map: knix_x64_code::CodeMap&, files: const knix_resources::VirtualFiles&,
             input: const u8[:], output: u64, process: Process&, pipes: knix_pipes::Pipes&,
             next: knix_windows_exec::Executable&, next_code: knix_x64_code::CodeMap&) -> i64 {
    let handles: u64[2] = [gate.ready, gate.thread];
    let deadline = process.deadline;
    var quantum_end = deadline;
    var state = knix_windows_instructions::initial_state(sp);
    var memory = knix_execution::GuestMemory { image: plan };
    let table: knix_resources::DescriptorTable& = process.table;
    var pipe_requests = knix_windows_pipes::PipeRequests {};
    let signals: knix_execution::SignalState& = process.signals;
    let shared_signals: knix_execution::SignalState& = process.shared_signals;
    let actions: knix_execution::SignalActions& = process.actions;
    let used: u64& = process.used;
    var threads = knix_windows_threads::Threads {};
    var slot: i64 = 0;
    knix_execution::add_thread(threads.group, slot, 0, 0);
    threads.group.next_id = process.next_tid;
    threads.group.cursor = 1;
    while true {
        let now = knix_windows_threads::monotonic_ms();
        if now >= deadline { return 124; }
        let event = knix_win::wait_for_handles(2, handles[0], 0, (deadline - now) as u32);
        if event == 258 { return 124; }
        if event != 0 { return -1; }
        var exception_pointers: u64[2] = [0; 2];
        var packet: u64 = 0;
        knix_win::read_native_words(packet, gate.mailbox, 8);
        if packet == 0 { return -1; }
        knix_win::read_native_words(exception_pointers[0], packet, 16);
        let context = exception_pointers[1];
        if context == 0 || exception_pointers[0] == 0 { return -1; }
        var exception: u64 = 0;
        knix_win::read_native_words(exception, exception_pointers[0], 8);
        var ip: u64 = 0;
        knix_win::read_native_words(ip, exception_pointers[0] + 16, 8); // EXCEPTION_RECORD.ExceptionAddress.
        var regs: u64[knix_windows_gate::REGISTER_WORDS] = [0; knix_windows_gate::REGISTER_WORDS];
        let register_address = context + knix_windows_gate::CONTEXT_REGISTER_OFFSET;
        let register_bytes = (regs.len * 8) as u64;
        knix_win::read_native_words(regs[0], register_address, register_bytes);
        let code = exception & 0xffffffff;
        if code == 0x80000003 && knix_x64_code::pending_at(code_map, ip) {
            let length = knix_x64_code::prepare_block(code_map, ip);
            if length == 0 {
                report_instruction(output, used, ip);
                return exit_guest(gate, context, 132);
            }
            if !knix_windows_code::publish(code_map, ip, length) { return -1; }
            regs[knix_windows_gate::RIP] = ip;
            knix_win::copy_native_words(register_address, regs[0], register_bytes);
            if knix_win::signal_event(gate.resume) == 0 { return -1; }
            continue;
        }
        let insn = knix_x64_code::instruction_at(code_map, ip);
        if (code != 0xc000001d && code != 0x80000003) || !insn.intercept {
            let status: u32 = if code == 0xc0000005 || code == 0xc0000096 { 139 }
                              else if code == 0xc0000094 || code == 0xc0000095 { 136 }
                              else if code == 0x80000003 { 133 } else { 132 };
            return exit_guest(gate, context, status);
        }
        if (insn.length == 1) != (code == 0x80000003) { return -1; }
        var flags: u64 = 0;
        knix_win::read_native_words(flags, context + knix_windows_gate::CONTEXT_EFLAGS_OFFSET, 4);
        var parked = false;
        var departed = false;
        if insn.flow == .Syscall && (regs[knix_windows_gate::RAX] & 0xffffffff) == knix_abi::SYS_RT_SIGRETURN {
            if !knix_windows_signals::restore(memory, code_map, state, signals, regs[..], context, flags) {
                return exit_guest(gate, context, 139);
            }
            knix_win::copy_native_words(context + knix_windows_gate::CONTEXT_EFLAGS_OFFSET, flags, 4);
        } else if insn.flow == .Syscall {
            if threads.group.active > 1 {
                knix_execution::expire_futex(threads.group, knix_windows_threads::monotonic_ms(), knix_abi::ERR_TIMEDOUT);
            }
            let operation = regs[knix_windows_gate::RAX] & 0xffffffff;
            let arg0 = regs[knix_windows_gate::RDI];
            let arg1 = regs[knix_windows_gate::RSI];
            let arg2 = regs[knix_windows_gate::RDX];
            if operation == knix_abi::SYS_EXIT_GROUP {
                return exit_guest(gate, context, knix_abi::exit_status(arg0) as u32);
            }
            var result = knix_abi::ERR_NOSYS;
            let pipe = knix_windows_pipes::endpoint(table, operation, arg0);
            if operation == knix_abi::SYS_EXIT {
                let status = knix_abi::exit_status(arg0);
                knix_windows_threads::exit_thread(threads, slot, memory, code_map, status);
                if threads.group.active == 0 { return exit_guest(gate, context, status as u32); }
                departed = true;
                result = 0;
            } else if operation == knix_abi::SYS_EXECVE {
                result = knix_windows_exec::replace(memory, code_map, files, arg0, arg1, arg2, next, next_code);
                if result == 0 {
                    for i in knix_execution::THREAD_LIMIT {
                        if pipe_requests.entries[i].description >= 0 { knix_windows_pipes::finish(pipe_requests, i, table); }
                    }
                    knix_resources::close_exec_descriptors(table);
                    knix_execution::reset_for_exec(actions);
                    signals.stack = knix_execution::AlternateStack {};
                    process.next_tid = threads.group.next_id;
                    let retired = exit_guest(gate, context, 0);
                    return if retired == 0 { IMAGE_REPLACED } else { -1 };
                }
            } else if pipe >= 0 {
                let response, broken = knix_windows_pipes::submit(pipe_requests, slot, memory, code_map, table, pipes,
                                                                 pipe, operation, arg1, arg2);
                parked = response == knix_windows_pipes::WAIT;
                result = if parked { 0 } else { response };
                if broken { knix_windows_signals::queue(signals, actions, knix_windows_pipes::SIGPIPE as u64, false); }
            } else if operation == knix_abi::SYS_WRITE || operation == knix_abi::SYS_WRITEV {
                let fd = knix_resources::GuestFd { (arg0 & 0xffffffff) as i64 };
                let description, found = knix_resources::describe(table, fd);
                if !found || description.kind != .Stream {
                    result = knix_abi::ERR_BADF;
                } else if operation == knix_abi::SYS_WRITEV {
                    result = write_guest_vectors(memory, code_map, output, used, description.resource as u64, arg1, arg2);
                } else {
                    result = write_guest_stream(memory, code_map, output, used, description.resource as u64, arg1, arg2);
                }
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
            } else if operation == knix_abi::SYS_KILL || operation == knix_abi::SYS_TKILL || operation == knix_abi::SYS_TGKILL {
                let frame: u64[4] = [operation, arg0, arg1, arg2];
                result = knix_windows_threads::signal(threads, slot, signals, shared_signals, actions, frame[..]);
            } else if operation == knix_abi::SYS_ARCH_PRCTL {
                result = knix_windows_instructions::arch_prctl(memory, state, arg0 & 0xffffffff, arg1);
            } else if operation == knix_abi::SYS_GETPID {
                result = 1;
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
                result = 0;
            } else if operation == knix_abi::SYS_CLONE || operation == knix_abi::SYS_CLONE3 || operation == knix_abi::SYS_FUTEX {
                let frame: u64[7] = [operation, arg0, arg1, arg2, regs[knix_windows_gate::R10],
                                     regs[knix_windows_gate::R8], regs[knix_windows_gate::R9]];
                let read = fn[code_map: const knix_x64_code::CodeMap&](address: u64, bytes: u8[:]) -> i64 {
                    knix_windows_code::read(code_map, address, bytes);
                    return bytes.len;
                };
                if operation == knix_abi::SYS_FUTEX {
                    let response, waits = knix_futex::dispatch_with_reader(threads.group, slot, memory, frame[..], deadline, read,
                        fn() -> i64 { return knix_windows_threads::monotonic_ms(); });
                    result = response;
                    parked = waits;
                } else {
                    let request, status = knix_threads::decode_request(memory, frame[..], read);
                    result = status;
                    if status == 0 {
                        let child = knix_execution::free_thread(threads.group);
                        result = knix_abi::ERR_AGAIN;
                        if child >= 0 {
                            if !knix_windows_code::enable_time_slicing(code_map) { return -1; }
                            result = knix_windows_threads::create(threads, child, request, regs[..], flags, ip + 2,
                                                                 context, state, signals.blocked);
                        }
                    }
                }
            } else if operation == knix_abi::SYS_CLOCK_GETTIME {
                result = clock_gettime(memory, arg0, arg1);
            } else if operation == knix_abi::SYS_GETRANDOM {
                let write = fn[deadline: i64](address: u64, data: const u8[:]) -> i64 {
                    if knix_windows_threads::monotonic_ms() >= deadline { return knix_abi::ERR_TIMEDOUT; }
                    knix_win::copy_native_bytes(address, data[0], data.len as u64);
                    return data.len;
                };
                result = knix_random_calls::getrandom(memory, arg0, arg1, arg2, write);
                if result == knix_abi::ERR_TIMEDOUT { return 124; }
            } else if knix_pages::is_page_call(operation) {
                let frame: u64[7] = [operation, arg0, arg1, arg2, regs[knix_windows_gate::R10],
                                     regs[knix_windows_gate::R8], regs[knix_windows_gate::R9]];
                let response, consistent = knix_windows_pages::apply(memory, code_map, table, files, frame[..]);
                if !consistent { return -1; }
                // A syscall can remove or replace its own executable mapping.
                if !knix_x64_code::permits_entry(code_map, ip + 2) ||
                   knix_execution::accessible(memory, knix_execution::GuestAddress { ip + 2 }, knix_execution::CAN_EXEC) == 0 {
                    return exit_guest(gate, context, 139);
                }
                result = response;
            } else {
                result = knix_windows_files::dispatch(memory, code_map, files, input, table, pipes,
                                                      operation, arg0, arg1, arg2, regs[knix_windows_gate::R10]);
            }
            regs[knix_windows_gate::RAX] = result as! u64;
            regs[knix_windows_gate::RIP] = ip + 2;
            regs[knix_windows_gate::RCX] = ip + 2;
            regs[knix_windows_gate::R11] = flags;
        } else if knix_x64_code::restore_direct_branch(code_map, ip, insn) {
            if !knix_windows_code::publish(code_map, ip, insn.length) { return -1; }
            regs[knix_windows_gate::RIP] = ip;
        } else {
            let native_sp = regs[knix_windows_gate::RSP];
            regs[knix_windows_gate::RSP] = state.stack_pointer;
            let fault = knix_windows_instructions::batch(memory, state, insn, regs[..], ip, context, flags, code_map);
            state.stack_pointer = regs[knix_windows_gate::RSP];
            regs[knix_windows_gate::RSP] = native_sp;
            if fault != 0 { return exit_guest(gate, context, fault as u32); }
            knix_win::copy_native_words(context + knix_windows_gate::CONTEXT_EFLAGS_OFFSET, flags, 4);
        }
        var switched = false;
        if parked || departed || (threads.group.active > 1 && (insn.flow == .Syscall || now >= quantum_end)) {
            while true {
                var ready: bool[knix_execution::THREAD_LIMIT] = [false; knix_execution::THREAD_LIMIT];
                var ready_count: i64 = 0;
                if pipe_requests.active != 0 {
                    ready_count = ready.len;
                    pipe_ready(pipe_requests, slot, threads, table, pipes, signals, shared_signals, actions, ready[..]);
                }
                let next, status = knix_windows_threads::select(threads.group, gate.thread, deadline, ready[..ready_count]);
                if next < 0 { return status; }
                if next != slot {
                    if !departed { knix_windows_threads::save(threads.saved[slot], regs[..], flags, context, state, signals); }
                    if !knix_windows_threads::restore(threads.saved[next], regs[..], flags, context, state, signals) { return -1; }
                    knix_win::copy_native_words(context + knix_windows_gate::CONTEXT_EFLAGS_OFFSET, flags, 4);
                    switched = true;
                    departed = false;
                    slot = next;
                }
                knix_windows_threads::reply(threads.group, slot, regs[..]);
                if pipe_requests.entries[slot].description >= 0 {
                    let response, broken = knix_windows_pipes::resume(pipe_requests, slot, memory, code_map, table, pipes);
                    if response == knix_windows_pipes::WAIT {
                        let number = knix_windows_signals::interrupting(signals, shared_signals, actions);
                        if number == 0 { continue; }
                        let request = pipe_requests.entries[slot];
                        knix_windows_pipes::finish(pipe_requests, slot, table);
                        if request.completed > 0 { regs[knix_windows_gate::RAX] = request.completed as u64; }
                        else if (actions.flags[number] & knix_execution::RESTART) != 0 {
                            regs[knix_windows_gate::RAX] = request.operation;
                            regs[knix_windows_gate::RIP] -= 2;
                        } else { regs[knix_windows_gate::RAX] = knix_abi::ERR_INTR as! u64; }
                    } else {
                        regs[knix_windows_gate::RAX] = response as! u64;
                        if broken { knix_windows_signals::queue(signals, actions, knix_windows_pipes::SIGPIPE as u64, false); }
                    }
                }
                break;
            }
            if !knix_windows_signals::executable(memory, code_map, regs[knix_windows_gate::RIP]) {
                return exit_guest(gate, context, 139);
            }
            quantum_end = knix_windows_threads::monotonic_ms() + knix_windows_threads::QUANTUM_MS;
        }
        if (insn.flow == .Syscall || switched) && (signals.pending.len != 0 || shared_signals.pending.len != 0) {
            let status = knix_windows_signals::deliver(memory, code_map, state, signals, shared_signals, actions, regs[..], context, flags);
            if status != 0 { return exit_guest(gate, context, status); }
        }
        knix_win::copy_native_words(register_address, regs[0], register_bytes);
        if knix_win::signal_event(gate.resume) == 0 { return -1; }
    }
    return -1;
}

fn map_image(image: const u8[:], segments: const knix_execution::LoadSegment[:],
             code_map: const knix_x64_code::CodeMap&) -> u64 {
    var lower = knix_execution::USER_END;
    var upper: u64 = 0;
    for segment in segments {
        let range = knix_execution::page_range(segment.address, segment.memory_size);
        lower = min(lower, range.start & ~65535);
        upper = max(upper, range.limit);
    }
    if lower >= upper || upper - lower > knix_execution::MAX_MAPPED_BYTES { return 0; }
    let reserve = knix_win::virtual_alloc(lower, upper - lower, 0x2000, 1);
    if reserve == 0 { return 0; }
    var complete = false;
    defer { if !complete { knix_win::virtual_free(reserve, 0, 0x8000); } }
    if reserve != lower { return 0; }
    for segment in segments {
        let range = knix_execution::page_range(segment.address, segment.memory_size);
        let length = range.limit - range.start;
        if knix_win::virtual_alloc(range.start, length, 0x1000, 4) != range.start { return 0; }
        if segment.file_size != 0 {
            let prefix = segment.address.value - range.start;
            knix_win::copy_native_bytes(range.start, image[(segment.file_offset - prefix) as i64], prefix + segment.file_size);
        }
        if (segment.permissions & knix_execution::CAN_EXEC) != 0 {
            let region = knix_x64_code::region_at(code_map, segment.address.value);
            if region.size == 0 { return 0; }
            knix_win::copy_native_bytes(segment.address.value, code_map.prepared[region.offset], region.size as u64);
        }
        if !knix_windows_pages::protect(range, segment.permissions) { return 0; }
    }
    complete = true;
    return reserve;
}

fn run_image(executable: const knix_windows_exec::Executable&, code_map: knix_x64_code::CodeMap&,
             next: knix_windows_exec::Executable&, next_code: knix_x64_code::CodeMap&,
             files: const knix_resources::VirtualFiles&, input: const u8[:], output: u64,
             process: Process&, pipes: knix_pipes::Pipes&, reply: u64[:]) -> i64 {
    if process.deadline != 0 && knix_windows_threads::monotonic_ms() >= process.deadline { return 124; }
    let program = executable.program;
    let plan = program.plan;
    let image = executable.image[..];
    reply[3] = FAILED_IMAGE_MAPPING;
    let mapped = map_image(image, plan.segments[..program.main_segment_count], code_map);
    if mapped == 0 { return -1; }
    defer knix_win::virtual_free(mapped, 0, 0x8000);
    var interpreter: u64 = 0;
    defer { if interpreter != 0 { knix_win::virtual_free(interpreter, 0, 0x8000); } }
    if program.main_segment_count < plan.segments.len {
        interpreter = map_image(image, plan.segments[program.main_segment_count..], code_map);
        if interpreter == 0 { return -1; }
    }
    reply[3] = FAILED_GUEST_ARENA;
    let arena = knix_win::virtual_alloc(knix_execution::ARENA_START, knix_execution::ARENA_END - knix_execution::ARENA_START, 0x2000, 1);
    if arena == 0 { return -1; }
    defer knix_win::virtual_free(arena, 0, 0x8000);
    if arena != knix_execution::ARENA_START { return -1; }
    reply[3] = FAILED_GUEST_STACK;
    let stack = knix_win::virtual_alloc(knix_execution::STACK_BASE, knix_execution::STACK_SIZE, 0x3000, 4);
    if stack == 0 { return -1; }
    defer knix_win::virtual_free(stack, 0, 0x8000);
    if stack != knix_execution::STACK_BASE { return -1; }
    let sp = executable.stack_pointer;
    knix_win::copy_native_bytes(sp, executable.stack[0], executable.stack.len as u64);
    var gate = knix_windows_gate::Gate {};
    defer knix_windows_gate::close(gate);
    let gate_error = knix_windows_gate::open(gate);
    if gate_error != .None {
        reply[3] = if gate_error == .Resources { FAILED_GATE_RESOURCES } else { FAILED_GUEST_THREAD };
        return -1;
    }
    reply[3] = FAILED_GUEST_START;
    if !knix_windows_gate::start(gate, program.transfer.value, executable.ranges[..]) { return -1; }
    if process.deadline == 0 { process.deadline = knix_windows_threads::monotonic_ms() + 4000; }
    reply[3] = FAILED_GUEST_DISPATCH;
    return dispatch(gate, plan, sp, code_map, files, input, output, process, pipes, next, next_code);
}

fn execute(first: knix_windows_exec::Executable&, packed_args: u8[:], files: const knix_resources::VirtualFiles&,
           input: const u8[:], input_granted: bool, reply: u64[:]) {
    var first_code = knix_x64_code::CodeMap {};
    let prepared = knix_windows_exec::prepare(first, first_code, files, packed_args, []);
    if prepared != 0 {
        if prepared == knix_windows_exec::STACK_ENTROPY_FAILED { reply[3] = FAILED_INITIAL_STACK; }
        else { reply[0] = prepared; }
        return;
    }
    reply[1] = 125;
    reply[3] = FAILED_STREAM_MAPPING;
    let output = knix_windows_admission::worker_output();
    if output == 0 { return; }
    defer knix_win::unmap_view(output);

    var process = Process {};
    if input_granted { knix_resources::install_at(process.table, knix_resources::GuestFd { 0 }, .Input, 0); }
    knix_io::install_streams(process.table, knix_policy::GrantSet { stdout: true, stderr: true });
    var pipes = knix_pipes::Pipes {};
    var second = knix_windows_exec::Executable {};
    var second_code = knix_x64_code::CodeMap {};
    var first_active = true;
    while true {
        let status = if first_active {
            run_image(first, first_code, second, second_code, files, input, output, process, pipes, reply)
        } else {
            run_image(second, second_code, first, first_code, files, input, output, process, pipes, reply)
        };
        if status == IMAGE_REPLACED {
            first_active = !first_active;
            continue;
        }
        if status >= 0 {
            reply[1] = status as u64;
            reply[2] = process.used;
            reply[3] = 0;
        }
        return;
    }
}
