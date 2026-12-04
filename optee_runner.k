import knix_core from "./src";
import knix_core.application.optee_deadline;
import knix_core.application.optee_guest;
import knix_core.application.optee_invocation;
import knix_core.application.optee_io;
import knix_core.platform.optee_timer;
import knix_core.shim.linux_aarch64.syscall;
import knix_core.shim.linux_x86_64.syscall;
import knix_core.shim.optee;

// The pseudo TA is serialized by OP-TEE. The bridge reads this record between K calls.
struct GuestGate {
    argument: u64,
    stack: u64,
    pc: u64,
    deadline: u64,
    input: knix_tee_abi::MemoryReference,
    output: knix_tee_abi::MemoryReference,
    scratch: knix_tee_abi::MemoryReference,
}

struct SyscallFrame {
    pad 16,
    x0: u64,
    x1: u64,
    x2: u64,
    x3: u64,
    pad 32,
    number: u64,
}

var invocation: knix_tee_invocation::Invocation = knix_tee_invocation::Invocation {};
var parameters: knix_tee_abi::Parameters = knix_tee_abi::Parameters {};

export fn knix_tee_prepare(command: u32, types: u32, secure_caller: bool, params: const knix_tee_abi::Parameters&,
                          native_interrupt: u32, foreign_interrupt: u32, gate: GuestGate&) -> u32 {
    parameters = params;
    var result = knix_tee_invocation::prepare(command, types, secure_caller, parameters, invocation);
    if result != 0 { return result; }
    var entry = knix_tee_guest::GuestEntry {};
    result = knix_tee_guest::stage(invocation.execution, invocation.image, invocation.context, entry);
    if result != 0 { return result; }
    var retry_ticks: u32 = 0;
    let ticks = knix_tee_deadline::timer_ticks(knix_tee_timer::frequency(), retry_ticks);
    result = knix_tee_deadline::start(invocation.deadline, entry.deadline_pc, ticks, retry_ticks,
                                      native_interrupt, foreign_interrupt);
    if result == 0 {
        gate = GuestGate { invocation.argument, entry.stack_pointer, entry.program_counter, invocation.deadline.end,
                            invocation.input, invocation.output, invocation.path };
    }
    return result;
}

export fn knix_tee_complete(params: knix_tee_abi::Parameters&, preparation: u32, status: u32, fault: bool) -> u32 {
    let result = knix_tee_invocation::complete(invocation, parameters, preparation, status, fault);
    params = parameters;
    return result;
}

export fn knix_tee_syscall(frame: SyscallFrame&,
                           input: const u8[:], output: u8[:], scratch: u8[:], deadline: u64) -> bool {
    if knix_tee_deadline::deadline_reached(knix_tee_timer::counter(), deadline) {
        frame.x0 = 0;
        return false;
    }
    let operation = knix_arm64::operation(frame.number);
    if operation == knix_abi::SYS_EXIT || operation == knix_abi::SYS_EXIT_GROUP {
        frame.x0 = knix_abi::exit_status(frame.x0) as u64;
        return false;
    }
    if operation == knix_abi::SYS_GETPID || operation == knix_abi::SYS_GETTID {
        frame.x0 = 1;
    } else {
        let arguments = [frame.x0, frame.x1, frame.x2, frame.x3];
        frame.x0 = knix_optee_io::dispatch(operation, arguments[..], input, output, scratch) as u64;
    }
    return true;
}

fn main() {}
