import knix_core from "./src";
import knix_core.application.optee_guest;
import knix_core.application.optee_io;
import knix_core.shim.linux_aarch64.syscall;
import knix_core.shim.linux_x86_64.syscall;

export fn knix_tee_image_limit() -> i64 { return knix_tee_guest::MAX_IMAGE_BYTES; }

export fn knix_tee_command_shape(command: u32, types: u32, fixtures: u32, secure_caller: bool,
                                 result_index: u32&) -> u32 {
    return knix_tee_guest::command_shape(command, types, fixtures, secure_caller, result_index);
}

export fn knix_tee_accepts_io(input_size: u64, input_present: bool,
                              output_size: u64, output_present: bool) -> bool {
    return knix_optee_io::accepts_buffer(input_size, input_present) &&
           knix_optee_io::accepts_buffer(output_size, output_present);
}

export fn knix_tee_configure_io(input: bool, output: bool) {
    knix_optee_io::configure(input, output);
}

export fn knix_tee_output_size() -> i64 { return knix_optee_io::output_size(); }

export fn knix_tee_load(image: const u8[:], user_base: u64, user_size: u64, entropy: const u8[:],
                        entry: u64&, stack_pointer: u64&, deadline_pc: u64&) -> u32 {
    return knix_tee_guest::load(image, user_base, user_size, entropy, entry, stack_pointer, deadline_pc);
}

export fn knix_tee_timer_ticks(frequency: u32, retry: u32&) -> u64 {
    return knix_tee_guest::timer_ticks(frequency, retry);
}

export fn knix_tee_finish(counter: u64, deadline: u64, fault: bool) -> u32 {
    return knix_tee_guest::finish(counter, deadline, fault);
}

export fn knix_tee_syscall(frame: const u64[:], input: const u8[:], output: u8[:],
                           scratch: u8[:], reply: u64[:], counter: u64, deadline: u64) -> bool {
    if knix_tee_guest::deadline_reached(counter, deadline) { return false; }
    let operation = knix_arm64::operation(frame[0]);
    if operation == knix_abi::SYS_EXIT || operation == knix_abi::SYS_EXIT_GROUP {
        reply[0] = knix_abi::exit_status(frame[1]) as u64;
        return false;
    }
    if operation == knix_abi::SYS_GETPID || operation == knix_abi::SYS_GETTID {
        reply[0] = 1;
    } else {
        reply[0] = knix_optee_io::dispatch(operation, frame[1..], input, output, scratch) as u64;
    }
    return true;
}

fn main() {}
