import std;
import os;
import application.guest_io;
import application.page_calls;
import application.program_image;
import application.signal_calls;
import domain.execution.address_space;
import domain.execution.guest_process;
import domain.execution.page_arena;
import domain.policy.grants;
import domain.resources.descriptor_table;
import domain.resources.virtual_files;
import platform.native;
import shim.linux_x86_64.initial_stack;
import shim.linux_x86_64.syscall;

namespace knix_run;

fn report(message: const u8[:]) {
    write_stderr("knix: ");
    write_stderr(message);
    write_stderr("\n");
}

fn report_backend(message: const u8[:], result: i64) {
    write_stderr(str("knix: ", message, " (errno ", -result, ")\n"));
}

fn run_with_standard_streams(argv: u8[:][:], inputs: u8[:][:]) -> i64 {
    if knix_platform::knix_native_available() == 0 {
        report("run requires Linux x86-64");
        return 125;
    }
    var files = knix_resources::VirtualFiles {};
    var contents: u8[>..] = [];
    for i in inputs.len / 2 {
        let guest = inputs[i * 2];
        let host = inputs[i * 2 + 1];
        if guest.len == 0 || guest[0] != 47 ||
           !knix_platform::read_image(host, knix_resources::remaining_bytes(files), contents) ||
           !knix_resources::add_file(files, guest, contents) {
            report("invalid read-only file grant");
            return 126;
        }
    }
    return launch(argv, knix_policy::GrantSet { stdout: true, stderr: true }, files);
}

fn launch(argv: u8[:][:], grants: knix_policy::GrantSet, files: const knix_resources::VirtualFiles&) -> i64 {
    var image: u8[>..] = [];
    if !knix_platform::read_image(argv[0], knix_execution::MAX_IMAGE_BYTES, image) {
        report("cannot read ELF image");
        return 126;
    }
    var program = knix_program::ProgramImage {};
    let problem = knix_program::prepare_program(image, files, program);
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

    var words: u64[>..] = [];
    words.push(program.transfer.value);
    words.push(knix_execution::STACK_BASE);
    words.push(knix_execution::STACK_SIZE);
    words.push(stack_pointer);
    for segment in plan.segments {
        words.push(segment.address.value);
        words.push(segment.memory_size);
        words.push(segment.file_offset);
        words.push(segment.file_size);
        words.push(segment.permissions);
    }
    let started = knix_platform::knix_monotonic_ms();
    if started < 0 {
        report_backend("cannot read monotonic clock", started);
        return 125;
    }
    let deadline = started + grants.timeout_ms;
    var file_layout: u64[>..] = [];
    for i in knix_resources::snapshot_count(files) {
        let id = knix_resources::FileId { i };
        file_layout.push(knix_resources::snapshot_offset(files, id) as u64);
        file_layout.push(knix_resources::file_size(files, id) as u64);
    }
    let child = knix_platform::knix_native_start(image, words, stack, knix_resources::snapshot_bytes(files),
                                                 file_layout, deadline);
    if child < 0 {
        report_backend("cannot prepare guest process", child);
        return 125;
    }
    let pid = child as i32;
    defer knix_platform::knix_native_stop(pid);
    return execute(pid, deadline, plan, grants, files);
}

fn execute(pid: i32, deadline: i64, plan: const knix_execution::LoadPlan&,
           grants: knix_policy::GrantSet, files: const knix_resources::VirtualFiles&) -> i64 {
    var process = knix_execution::GuestProcess {};
    knix_execution::start_process(process);
    var frame: u64[7] = [0; 7];
    var buffer: u8[65536] = [0; 65536];
    var table = knix_resources::DescriptorTable {};
    var memory = knix_execution::GuestMemory { image: plan };
    var output_left = grants.output_limit;
    var delivery: i32 = 0;
    knix_io::install_streams(table, grants);
    while process.state == knix_execution::READY {
        let event = knix_platform::knix_native_next(pid, deadline, frame[..], delivery);
        delivery = 0;
        if event == knix_abi::ERR_TIMEDOUT {
            report("guest timed out");
            knix_execution::finish_process(process, 124);
        } else if event < 0 {
            report_backend("cannot resume guest process", event);
            knix_execution::finish_process(process, 125);
        } else if event == 2 || event == 3 {
            knix_execution::finish_process(process, frame[0] as i64);
        } else if event == 4 {
            delivery = frame[0] as i32;
        } else if frame[0] == knix_abi::SYS_EXIT || frame[0] == knix_abi::SYS_EXIT_GROUP {
            knix_execution::finish_process(process, knix_abi::exit_status(frame[1]));
        } else {
            var result = 0;
            var backend_status: i32 = 0;
            if frame[0] == knix_abi::SYS_RT_SIGRETURN {
                backend_status = knix_signals::sigreturn(pid, deadline);
            } else if knix_signals::is_signal_call(frame[0]) {
                let response, status = knix_signals::dispatch(pid, memory, frame[..], deadline);
                result = response;
                backend_status = status;
            } else if frame[0] == knix_abi::SYS_ARCH_PRCTL {
                result = arch_prctl(pid, memory, frame[1], frame[2]);
            } else if frame[0] == knix_abi::SYS_SET_TID_ADDRESS || frame[0] == knix_abi::SYS_GETPID ||
                      frame[0] == knix_abi::SYS_GETTID {
                result = 1;
            } else if frame[0] == knix_abi::SYS_MMAP || frame[0] == knix_abi::SYS_MPROTECT ||
                      frame[0] == knix_abi::SYS_MUNMAP {
                let response, status = knix_pages::apply(pid, memory, table, frame[..], deadline);
                result = response;
                backend_status = status;
            } else {
                result = knix_io::dispatch(pid, memory, files, table, frame[..], buffer[..], output_left, deadline);
            }
            if result == knix_abi::ERR_TIMEDOUT || backend_status == knix_abi::ERR_TIMEDOUT {
                report("guest timed out");
                knix_execution::finish_process(process, 124);
            } else if backend_status < 0 {
                report_backend("guest operation lost synchronization", backend_status);
                knix_execution::finish_process(process, 125);
            } else if frame[0] != knix_abi::SYS_RT_SIGRETURN {
                let reply = knix_platform::knix_native_reply(pid, result);
                if reply < 0 {
                    report_backend("cannot reply to guest process", reply);
                    knix_execution::finish_process(process, 125);
                }
            }
        }
    }
    return process.status;
}

fn arch_prctl(pid: i32, memory: const knix_execution::GuestMemory&, operation: u64, address: u64) -> i64 {
    if operation != 0x1002 { return knix_abi::ERR_INVAL; }
    if address != 0 &&
       knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) == 0 {
        return knix_abi::ERR_FAULT;
    }
    return knix_platform::knix_native_set_fs(pid, address);
}
