import knix_core from "./src";
import knix_core.application.optee_deadline;
import knix_core.application.optee_guest;
import knix_core.application.optee_invocation;
import knix_core.application.optee_io;
import knix_core.platform.optee_timer;
import knix_core.shim.linux_aarch64.syscall;
import knix_core.shim.linux_x86_64.syscall;
import knix_core.shim.optee;

export fn knix_tee_prepare(command: u32, types: u32, fixtures: u32, secure_caller: bool,
                          params: const knix_tee_abi::Parameters&, call: knix_tee_invocation::Invocation&,
                          entry: knix_tee_guest::GuestEntry&) -> u32 {
    var result = knix_tee_invocation::prepare(command, types, fixtures, secure_caller, params, call);
    if result != 0 { return result; }
    result = knix_tee_guest::stage(call.execution, call.image, call.context, entry);
    if result != 0 { return result; }
    entry.budget_ticks = knix_tee_deadline::timer_ticks(knix_tee_timer::frequency(), entry.retry_ticks);
    return 0;
}

export fn knix_tee_complete(call: const knix_tee_invocation::Invocation&, params: knix_tee_abi::Parameters&,
                           result: u32, status: u32) -> u32 {
    return knix_tee_invocation::complete(call, params, result, status);
}

export fn knix_tee_start_deadline(deadline: knix_tee_deadline::Deadline&, entry: const knix_tee_guest::GuestEntry&,
                                 native_interrupt: u32, foreign_interrupt: u32) -> u32 {
    return knix_tee_deadline::start(deadline, entry.deadline_pc, entry.budget_ticks, entry.retry_ticks,
                                    native_interrupt, foreign_interrupt);
}

export fn knix_tee_stop_deadline(deadline: const knix_tee_deadline::Deadline&) -> u64 {
    return knix_tee_deadline::stop(deadline);
}

export fn knix_tee_finish(counter: u64, deadline: u64, fault: bool) -> u32 {
    return knix_tee_deadline::finish(counter, deadline, fault);
}

export fn knix_tee_syscall(number: u64, x0: u64&, x1: u64, x2: u64, x3: u64,
                           input: const u8[:], output: u8[:], scratch: u8[:], counter: u64, deadline: u64) -> bool {
    if knix_tee_deadline::deadline_reached(counter, deadline) {
        x0 = 0;
        return false;
    }
    let operation = knix_arm64::operation(number);
    if operation == knix_abi::SYS_EXIT || operation == knix_abi::SYS_EXIT_GROUP {
        x0 = knix_abi::exit_status(x0) as u64;
        return false;
    }
    if operation == knix_abi::SYS_GETPID || operation == knix_abi::SYS_GETTID {
        x0 = 1;
    } else {
        let arguments = [x0, x1, x2, x3];
        x0 = knix_optee_io::dispatch(operation, arguments[..], input, output, scratch) as u64;
    }
    return true;
}

fn main() {}
