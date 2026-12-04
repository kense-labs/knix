import std;
import os;
import application.futex;
import application.guest_io;
import application.guest_memory;
import application.linux_calls;
import application.file_calls;
import application.page_calls;
import application.partition_threads;
import application.program_image;
import application.random_calls;
import application.robust_futex;
import application.signal_calls;
import application.thread_calls;
import domain.execution.address_space;
import domain.execution.guest_process;
import domain.execution.page_arena;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import domain.policy.grants;
import domain.resources.descriptor_table;
import domain.resources.virtual_files;
import platform.linux_startup;
import platform.linux_syscall;
import platform.linux_trace;
import platform.native;
import shim.elf64;
import shim.initial_stack;
import shim.linux_aarch64.syscall;
import shim.linux_x86_64.syscall;
import shim.x86_64.partition;

namespace knix_run;

let PARTITION_CALLS = [
    knix_abi::SYS_READ, knix_abi::SYS_WRITE, knix_abi::SYS_OPEN, knix_abi::SYS_CLOSE, knix_abi::SYS_FSTAT,
    knix_abi::SYS_LSEEK, knix_abi::SYS_PREAD64, knix_abi::SYS_SCHED_YIELD, knix_abi::SYS_DUP,
    knix_abi::SYS_MMAP, knix_abi::SYS_MPROTECT, knix_abi::SYS_MUNMAP,
    knix_abi::SYS_GETPID, knix_abi::SYS_EXIT, knix_abi::SYS_ARCH_PRCTL, knix_abi::SYS_GETTID,
    knix_abi::SYS_SET_TID_ADDRESS, knix_abi::SYS_CLOCK_GETTIME, knix_abi::SYS_EXIT_GROUP, knix_abi::SYS_GETRANDOM,
    knix_abi::SYS_OPENAT, knix_abi::SYS_NEWFSTATAT, knix_abi::SYS_GETDENTS64,
    knix_abi::SYS_RT_SIGACTION, knix_abi::SYS_RT_SIGPROCMASK, knix_abi::SYS_RT_SIGPENDING,
    knix_abi::SYS_RT_SIGRETURN, knix_abi::SYS_SIGALTSTACK, knix_abi::SYS_KILL, knix_abi::SYS_TKILL, knix_abi::SYS_TGKILL,
    knix_abi::SYS_CLONE, knix_abi::SYS_CLONE3, knix_abi::SYS_FUTEX,
    knix_abi::SYS_SET_ROBUST_LIST, knix_abi::SYS_GET_ROBUST_LIST,
];

fn report(message: const u8[:]) {
    write_stderr("knix: ");
    write_stderr(message);
    write_stderr("\n");
}

fn report_backend(message: const u8[:], result: i64) {
    write_stderr(str("knix: ", message, " (errno ", -result, ")\n"));
}

fn unavailable() -> i64 {
    report("no supported guest execution backend is available");
    return 125;
}

fn run_with_standard_streams<Read, Fork>(argv: u8[:][:], inputs: u8[:][:], machine: i32,
                                         read: Read, fork: Fork) -> i64 {
    if machine == 0 { return unavailable(); }
    var files = knix_resources::VirtualFiles {};
    var contents: u8[>..] = [];
    for i in inputs.len / 2 {
        let guest = inputs[i * 2];
        let host = inputs[i * 2 + 1];
        if guest.len == 0 || guest[0] != 47 ||
           !read(host, knix_resources::remaining_bytes(files), contents) ||
           !knix_resources::add_file(files, guest, contents) {
            report("invalid read-only file grant");
            return 126;
        }
    }
    return launch(argv, knix_policy::GrantSet { stdout: true, stderr: true }, files, machine as u16, read, fork);
}

fn launch<Read, Fork>(argv: u8[:][:], grants: knix_policy::GrantSet, files: const knix_resources::VirtualFiles&,
                      machine: u16, read: Read, fork: Fork) -> i64 {
    let partition = knix_platform::knix_native_partition() != 0;
    var image: u8[>..] = [];
    if !read(argv[0], knix_execution::MAX_IMAGE_BYTES, image) {
        report("cannot read ELF image");
        return 126;
    }
    var program = knix_program::ProgramImage {};
    let problem = knix_program::prepare_program(image, files, machine, program);
    if problem.len != 0 {
        report(problem);
        return 126;
    }
    let plan = program.plan;
    var stack: u8[>..] = [];
    var entropy: u8[16] = [0; 16];
    if !random_bytes(entropy[..]) {
        report("cannot obtain guest startup entropy");
        return 125;
    }
    let stack_pointer = knix_stack::build_stack(argv, plan, entropy[..], stack);
    if stack_pointer == 0 {
        report("guest arguments exceed the initial stack limit");
        return 126;
    }

    let started = knix_platform::knix_monotonic_ms();
    if started < 0 {
        report_backend("cannot read monotonic clock", started);
        return 125;
    }
    let deadline = started + grants.timeout_ms;
    var child: i64 = 0;
    if partition {
        var layout = knix_partition::PartitionImage {};
        if !knix_partition::build(layout, plan, image, stack) {
            report("unsupported partition image layout");
            return 126;
        }
        let registers: u64[12] = [knix_partition::PHYSICAL_BASE, knix_partition::SYSCALL_ENTRY,
                                 knix_partition::GDT_ADDRESS, knix_partition::TSS_ADDRESS,
                                 knix_partition::GDT_LIMIT, program.transfer.value, stack_pointer,
                                 knix_partition::FLUSH_ENTRY, layout.reply_offset, knix_partition::SAVE_ENTRY,
                                 knix_partition::RESTORE_ENTRY, layout.context_offset];
        child = knix_platform::knix_partition_start(layout.ram, layout.ram.len + knix_partition::ARENA_BYTES,
                                                    registers[..], deadline);
    } else {
        child = start_traced(program, image, stack, stack_pointer, files, deadline, machine, fork);
    }
    if child < 0 {
        report_backend("cannot prepare guest process", child);
        return 125;
    }
    let pid = child as i32;
    defer {
        if partition { knix_platform::knix_native_stop(pid); }
        else { knix_linux_trace::stop(pid); }
    }
    return execute(pid, deadline, plan, grants, files, machine, partition);
}

fn start_traced<Fork>(program: const knix_program::ProgramImage&, image: const u8[:], stack: const u8[:],
                      stack_pointer: u64, files: const knix_resources::VirtualFiles&, deadline: i64,
                      machine: u16, fork: Fork) -> i64 {
    let count = program.plan.segments.len;
    let file_count = knix_resources::snapshot_count(files);
    if count == 0 || count > knix_linux_startup::MAX_MAPPINGS || file_count > knix_linux_startup::MAX_BACKINGS {
        return knix_linux_trace::ERR_INVAL;
    }
    var request = knix_linux_startup::Startup {
        stack_base: knix_execution::STACK_BASE,
        stack_size: knix_execution::STACK_SIZE,
        stack_pointer: stack_pointer,
        count: count as u64,
        file_count: file_count as u64,
    };
    for i in count {
        let segment = program.plan.segments[i];
        request.mappings[i] = knix_linux_startup::Mapping {
            address: segment.address.value,
            memory_size: segment.memory_size,
            file_offset: segment.file_offset,
            file_size: segment.file_size,
            flags: segment.permissions,
        };
    }
    for i in file_count {
        let id = knix_resources::FileId { i };
        request.files[i] = knix_linux_startup::Backing {
            offset: knix_resources::snapshot_offset(files, id) as u64,
            length: knix_resources::file_size(files, id) as u64,
        };
    }
    return knix_linux_startup::start(request, machine == knix_elf::AARCH64, program.transfer.value, image, stack,
                                     knix_resources::snapshot_bytes(files), deadline, fork);
}

fn partition_supports(call: u64) -> bool {
    for allowed in PARTITION_CALLS {
        if call == allowed { return true; }
    }
    return false;
}

fn execute(pid: i32, deadline: i64, plan: const knix_execution::LoadPlan&,
           grants: knix_policy::GrantSet, files: const knix_resources::VirtualFiles&, machine: u16,
           partition: bool) -> i64 {
    var process = knix_execution::GuestProcess {};
    knix_execution::start_process(process);
    var frame: u64[7] = [0; 7];
    var buffer: u8[65536] = [0; 65536];
    var table = knix_resources::DescriptorTable {};
    var memory = knix_execution::GuestMemory { image: plan };
    var output_left = grants.output_limit;
    var threads = knix_execution::ThreadGroup {};
    var actions = knix_execution::SignalActions {};
    var contexts = knix_partition_threads::PartitionThreads {};
    knix_execution::add_thread(threads, 0, pid, 0);
    knix_io::install_streams(table, grants);
    while process.state == knix_execution::READY {
        let now = knix_platform::knix_monotonic_ms();
        if now < 0 {
            report_backend("cannot read monotonic clock", now);
            knix_execution::finish_process(process, 125);
            break;
        }
        if now >= deadline {
            report("guest timed out");
            knix_execution::finish_process(process, 124);
            break;
        }
        knix_execution::expire_futex(threads, now, knix_abi::ERR_TIMEDOUT);
        if partition {
            knix_partition_threads::wake_interrupted_waiters(contexts, threads, actions);
        } else {
            let interrupted = knix_signals::wake_interrupted_waiters(threads, actions);
            if interrupted < 0 {
                report_backend("cannot inspect guest pending signals", interrupted);
                knix_execution::finish_process(process, 125);
                break;
            }
        }
        let slot = knix_execution::next_thread(threads);
        if slot < 0 {
            if threads.active == 0 {
                knix_execution::finish_process(process, threads.last_status);
                break;
            }
            sleep_ms(1);
            continue;
        }
        let thread = threads.entries[slot];
        let target = thread.kernel_id;
        if partition {
            let status, transport = knix_partition_threads::resume(target, contexts, threads, slot, actions, memory);
            if transport < 0 {
                report_backend("cannot restore partition thread", transport);
                knix_execution::finish_process(process, 125);
                break;
            }
            if status != 0 {
                knix_execution::finish_process(process, status);
                break;
            }
        } else if thread.reply_pending {
            let reply = knix_linux_calls::reply(target, machine, thread.reply);
            if reply < 0 {
                report_backend("cannot wake guest thread", reply);
                knix_execution::finish_process(process, 125);
                break;
            }
            threads.entries[slot].reply_pending = false;
        }
        var quantum: i32 = 0;
        if threads.active > 1 { quantum = 10; }
        if thread.delivery != 0 { knix_execution::deliver_signal(actions, thread.delivery); }
        let event = if partition {
            knix_platform::knix_native_next(pid, target, deadline, frame[..], thread.delivery, quantum)
        } else {
            knix_linux_trace::next(pid, target, deadline, frame[..], thread.delivery, quantum, machine == knix_elf::AARCH64)
        };
        threads.entries[slot].delivery = 0;
        if event == 1 && machine == knix_elf::AARCH64 {
            knix_arm64::decode(frame[..]);
        }
        if event == 1 && partition && !partition_supports(frame[0]) {
            frame[0] = 0xffffffffffffffff;
        }
        if event == 5 {
            if partition {
                let captured = knix_partition_threads::capture(target, contexts.entries[slot]);
                if captured == knix_abi::ERR_TIMEDOUT {
                    report("guest timed out");
                    knix_execution::finish_process(process, 124);
                } else if captured < 0 {
                    report_backend("cannot save preempted partition thread", captured);
                    knix_execution::finish_process(process, 125);
                }
            }
            continue;
        }
        if event == knix_abi::ERR_TIMEDOUT {
            report("guest timed out");
            knix_execution::finish_process(process, 124);
        } else if event < 0 {
            report_backend("cannot resume guest process", event);
            knix_execution::finish_process(process, 125);
        } else if event == 2 {
            if frame[1] != 0 {
                knix_execution::finish_process(process, frame[0] as i64);
            } else {
                knix_execution::remove_thread(threads, slot, frame[0] as i64);
            }
        } else if event == 3 {
            if partition {
                let status, transport = knix_partition_threads::fault(target, contexts.entries[slot], actions, memory, frame[..]);
                if transport == knix_abi::ERR_TIMEDOUT {
                    report("guest timed out");
                    knix_execution::finish_process(process, 124);
                } else if transport < 0 {
                    report_backend("cannot deliver partition fault", transport);
                    knix_execution::finish_process(process, 125);
                } else if status != 0 {
                    knix_execution::finish_process(process, status);
                }
            } else {
                knix_execution::finish_process(process, frame[0] as i64);
            }
        } else if event == 4 {
            threads.entries[slot].delivery = frame[0] as i32;
        } else if frame[0] == knix_abi::SYS_EXIT_GROUP {
            knix_execution::finish_process(process, knix_abi::exit_status(frame[1]));
        } else if frame[0] == knix_abi::SYS_EXIT {
            let code = knix_abi::exit_status(frame[1]);
            if threads.active > 1 { knix_robust::cleanup(threads, thread, memory); }
            knix_threads::clear_on_exit(threads, thread, memory);
            if threads.active > 1 && !partition {
                let status = knix_linux_calls::exit_thread(target, machine, code as i32, deadline);
                if status < 0 {
                    report_backend("cannot finish guest thread", status);
                    knix_execution::finish_process(process, 125);
                    break;
                }
            }
            knix_execution::remove_thread(threads, slot, code);
        } else {
            var result = 0;
            var backend_status: i32 = 0;
            var parked = false;
            if frame[0] == knix_abi::SYS_RT_SIGRETURN {
                if !partition { backend_status = knix_signals::sigreturn(target, deadline, machine); }
            } else if knix_signals::is_signal_call(frame[0]) {
                if partition {
                    result = knix_partition_threads::signal_call(target, contexts, threads, slot, actions, memory, frame[..]);
                } else {
                    let response, status = knix_signals::dispatch(pid, target, threads, actions, memory,
                                                                 frame[..], deadline, machine);
                    result = response;
                    backend_status = status;
                }
            } else if frame[0] == knix_abi::SYS_CLONE || frame[0] == knix_abi::SYS_CLONE3 {
                let request, validation = knix_threads::decode_clone(target, memory, frame[..]);
                if validation < 0 {
                    result = validation;
                } else if partition {
                    let response, status = knix_partition_threads::clone(target, contexts, threads, slot, request);
                    result = response;
                    backend_status = status;
                } else {
                    let response, status = knix_threads::clone(threads, slot, request, deadline, machine);
                    result = response;
                    backend_status = status;
                }
            } else if frame[0] == knix_abi::SYS_ARCH_PRCTL {
                result = arch_prctl(target, memory, frame[1], frame[2], partition);
            } else if frame[0] == knix_abi::SYS_GETPID {
                result = 1;
            } else if frame[0] == knix_abi::SYS_SCHED_YIELD {
                result = 0;
            } else if frame[0] == knix_abi::SYS_GETTID {
                result = thread.id;
            } else if frame[0] == knix_abi::SYS_SET_TID_ADDRESS {
                threads.entries[slot].clear_tid = frame[1];
                result = thread.id;
            } else if frame[0] == knix_abi::SYS_SET_ROBUST_LIST {
                result = knix_robust::set_list(threads.entries[slot], frame[1], frame[2]);
            } else if frame[0] == knix_abi::SYS_GET_ROBUST_LIST {
                result = knix_robust::get_list(threads, slot, memory, frame[1], frame[2], frame[3]);
            } else if frame[0] == knix_abi::SYS_FUTEX {
                let response, waits = knix_futex::dispatch(threads, slot, memory, frame[..], deadline);
                result = response;
                parked = waits;
            } else if frame[0] == knix_abi::SYS_CLOCK_GETTIME {
                result = knix_futex::clock_gettime(target, memory, frame[1], frame[2]);
            } else if frame[0] == knix_abi::SYS_GETRANDOM {
                let write = fn[target: i32, deadline: i64](address: u64, data: const u8[:]) -> i64 {
                    if knix_platform::knix_monotonic_ms() >= deadline { return knix_abi::ERR_TIMEDOUT; }
                    return knix_memory::write(target, address, data);
                };
                result = knix_random_calls::getrandom(memory, frame[1], frame[2], frame[3], write);
            } else if frame[0] == knix_abi::SYS_MMAP || frame[0] == knix_abi::SYS_MPROTECT ||
                      frame[0] == knix_abi::SYS_MUNMAP {
                let response, status = knix_pages::apply(target, memory, table, files, frame[..], deadline,
                                                         machine, partition);
                result = response;
                backend_status = status;
            } else {
                result = knix_io::dispatch(target, memory, files, table, frame[..], buffer[..],
                                           output_left, deadline, machine, partition);
            }
            if (result == knix_abi::ERR_TIMEDOUT && frame[0] != knix_abi::SYS_FUTEX) ||
               backend_status == knix_abi::ERR_TIMEDOUT {
                report("guest timed out");
                knix_execution::finish_process(process, 124);
            } else if backend_status < 0 {
                report_backend("guest operation lost synchronization", backend_status);
                knix_execution::finish_process(process, 125);
            } else if partition {
                let status, reply = knix_partition_threads::syscall_result(target, contexts, slot, memory, result,
                                                                           frame[0] == knix_abi::SYS_RT_SIGRETURN,
                                                                           threads.active > 1 || parked);
                if reply < 0 {
                    report_backend("cannot save partition thread", reply);
                    knix_execution::finish_process(process, 125);
                } else if status != 0 {
                    knix_execution::finish_process(process, status);
                }
            } else if !parked && frame[0] != knix_abi::SYS_RT_SIGRETURN {
                let reply = knix_linux_calls::reply(target, machine, result);
                if reply < 0 {
                    report_backend("cannot reply to guest process", reply);
                    knix_execution::finish_process(process, 125);
                }
            }
        }
    }
    return process.status;
}

fn arch_prctl(pid: i32, memory: const knix_execution::GuestMemory&, operation: u64, address: u64,
              partition: bool) -> i64 {
    if operation != knix_abi::ARCH_SET_FS { return knix_abi::ERR_INVAL; }
    if address != 0 &&
       knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) == 0 {
        return knix_abi::ERR_FAULT;
    }
    return if partition { knix_platform::knix_native_set_fs(pid, address) }
           else { knix_linux_syscall::set_fs(pid, address) };
}
