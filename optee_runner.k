import knix_core from "./src";
import knix_core.application.optee_io;
import knix_core.domain.execution.address_space;
import knix_core.shim.elf64;
import knix_core.shim.initial_stack;
import knix_core.shim.linux_aarch64.syscall;
import knix_core.shim.linux_x86_64.syscall;

let INITIAL_WORDS: i64 = 2;
let SEGMENT_WORDS: i64 = 6;
let IMAGE_BIAS: u64 = 16 * 1024 * 1024;
let MAX_RUNNER_IMAGE_BYTES: i64 = 64 * 1024;
let MAX_RUNNER_MAPPED_BYTES: u64 = 1024 * 1024;

export fn knix_tee_budget_ms() -> u32 { return 50; }
export fn knix_tee_image_limit() -> i64 { return MAX_RUNNER_IMAGE_BYTES; }
export fn knix_tee_io_limit() -> i64 { return knix_optee_io::IO_LIMIT; }

export fn knix_tee_configure_io(input: bool, output: bool) {
    knix_optee_io::configure(input, output);
}

export fn knix_tee_output_size() -> i64 { return knix_optee_io::output_size(); }

export fn knix_tee_prepare(image: const u8[:], user_base: u64, stack_base: u64,
                           stack_top: u64, entropy: const u8[:], stack: u8[:],
                           mapping: u64[:]) -> i64 {
    let page = knix_execution::PAGE_SIZE;
    if image.len > MAX_RUNNER_IMAGE_BYTES || user_base >= stack_base ||
       stack_base >= stack_top || stack_top > knix_execution::USER_END ||
       (user_base | stack_base | stack_top) % page != 0 ||
       stack_base - user_base <= IMAGE_BIAS + page { return 0; }
    var plan = knix_execution::LoadPlan {};
    var link = knix_elf::LinkInfo {};
    let status = knix_elf::plan_elf(image, plan, link, user_base + IMAGE_BIAS);
    if status != 0 || link.machine != knix_elf::AARCH64 || link.interpreter_length != 0 ||
       plan.mapped_bytes > MAX_RUNNER_MAPPED_BYTES ||
       mapping.len < INITIAL_WORDS + SEGMENT_WORDS * plan.segments.len { return 0; }

    var offset = INITIAL_WORDS;
    for segment in plan.segments {
        let range = knix_execution::page_range(segment.address, segment.memory_size);
        if range.start < user_base + page || range.limit > stack_base - page { return 0; }
        mapping[offset] = range.start;
        mapping[offset + 1] = range.limit - range.start;
        mapping[offset + 2] = segment.address.value - range.start;
        mapping[offset + 3] = segment.file_offset;
        mapping[offset + 4] = segment.file_size;
        mapping[offset + 5] = segment.permissions;
        offset += SEGMENT_WORDS;
    }

    var name: u8[4] = [107, 110, 105, 120];
    var argv: u8[:][1] = [name[..]];
    let pointer = knix_stack::build_into(argv[..], plan, entropy, stack_top, stack);
    if pointer < stack_base { return 0; }
    mapping[0] = plan.entry.value;
    mapping[1] = pointer;
    return plan.segments.len;
}

export fn knix_tee_syscall(frame: const u64[:], input: const u8[:], output: u8[:],
                           scratch: u8[:], reply: u64[:]) -> bool {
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
