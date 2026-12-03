import knix_core from "./src";
import knix_core.application.optee_guest;
import knix_core.application.optee_invocation;
import knix_core.application.optee_io;
import knix_core.shim.linux_aarch64.syscall;
import knix_core.shim.linux_x86_64.syscall;
import knix_core.shim.optee;

export fn knix_tee_prepare(command: u32, types: u32, fixtures: u32, secure_caller: bool,
                          params: const knix_tee_abi::Parameters&, call: knix_tee_invocation::Invocation&) -> u32 {
    return knix_tee_invocation::prepare(command, types, fixtures, secure_caller, params, call);
}

export fn knix_tee_complete(call: const knix_tee_invocation::Invocation&, params: knix_tee_abi::Parameters&,
                           result: u32, status: u32) -> u32 {
    return knix_tee_invocation::complete(call, params, result, status);
}

export fn knix_tee_stage(call: knix_tee_invocation::Invocation&, image: const u8[:],
                        entry: knix_tee_guest::GuestEntry&) -> u32 {
    return knix_tee_guest::stage(call.execution, image, call.context_open, entry);
}

export fn knix_tee_timer_ticks(frequency: u32, retry: u32&) -> u64 {
    return knix_tee_guest::timer_ticks(frequency, retry);
}

export fn knix_tee_finish(counter: u64, deadline: u64, fault: bool) -> u32 {
    return knix_tee_guest::finish(counter, deadline, fault);
}

export fn knix_tee_syscall(frame: knix_tee_abi::ScallRegisters&, input: const u8[:], output: u8[:],
                           scratch: u8[:], counter: u64, deadline: u64) -> bool {
    if knix_tee_guest::deadline_reached(counter, deadline) {
        frame.arguments[0] = 0;
        return false;
    }
    let operation = knix_arm64::operation(frame.number);
    if operation == knix_abi::SYS_EXIT || operation == knix_abi::SYS_EXIT_GROUP {
        frame.arguments[0] = knix_abi::exit_status(frame.arguments[0]) as u64;
        return false;
    }
    if operation == knix_abi::SYS_GETPID || operation == knix_abi::SYS_GETTID {
        frame.arguments[0] = 1;
    } else {
        frame.arguments[0] = knix_optee_io::dispatch(operation, frame.arguments[..4], input, output, scratch) as u64;
    }
    return true;
}

fn main() {}
