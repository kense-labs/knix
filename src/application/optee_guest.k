import domain.execution.address_space;
import platform.optee_memory;
import shim.elf64;
import shim.initial_stack;

namespace knix_tee_guest;

let IMAGE_BIAS: u64 = 16 * 1024 * 1024;
let MAX_IMAGE_BYTES: i64 = 64 * 1024;
let MAX_MAPPED_BYTES: u64 = 1024 * 1024;
let STACK_PAGES: u64 = 4;
let DEADLINE_MS: u64 = 50;
let ACCESS_DENIED: u32 = 0xffff0001;
let BAD_FORMAT: u32 = 0xffff0005;
let BAD_PARAMETERS: u32 = 0xffff0006;
let CANCELLED: u32 = 0xffff0002;
let NOT_SUPPORTED: u32 = 0xffff000a;
let TARGET_DEAD: u32 = 0xffff3024;
let EXECUTE_IMAGE: u32 = 0x100;
let EXECUTE_WITH_IO: u32 = 0x101;
let VALUE_OUTPUT: u32 = 2;
let MEMREF_INPUT: u32 = 5;
let MEMREF_OUTPUT: u32 = 6;

fn command_shape(command: u32, types: u32, fixtures: u32, secure_caller: bool, result_index: u32&) -> u32 {
    let supplied = command == EXECUTE_IMAGE || command == EXECUTE_WITH_IO;
    if !supplied && command >= fixtures { return NOT_SUPPORTED; }
    if supplied && secure_caller { return ACCESS_DENIED; }

    if command == EXECUTE_WITH_IO {
        // OP-TEE packs the four parameter types into successive four-bit fields.
        let input = (types >> 4) & 15;
        let output = (types >> 8) & 15;
        let expected = MEMREF_INPUT | (input << 4) | (output << 8) | (VALUE_OUTPUT << 12);
        if types != expected || (input != 0 && input != MEMREF_INPUT) ||
           (output != 0 && output != MEMREF_OUTPUT) { return BAD_PARAMETERS; }
        result_index = 3;
    } else if supplied {
        if types != (MEMREF_INPUT | (VALUE_OUTPUT << 4)) { return BAD_PARAMETERS; }
        result_index = 1;
    } else {
        if types != VALUE_OUTPUT { return BAD_PARAMETERS; }
        result_index = 0;
    }
    return 0;
}

fn timer_ticks(frequency: u32, retry: u32&) -> u64 {
    retry = frequency / 1000;
    return retry * DEADLINE_MS;
}

fn deadline_reached(counter: u64, deadline: u64) -> bool {
    // The budget spans less than half the counter range, including across a wrap.
    return counter - deadline < ((1 as u64) << 63);
}

fn finish(counter: u64, deadline: u64, fault: bool) -> u32 {
    if deadline_reached(counter, deadline) { return CANCELLED; }
    if fault { return TARGET_DEAD; }
    return 0;
}

fn load(image: const u8[:], user_base: u64, user_size: u64, entropy: const u8[:],
        entry: u64&, stack_pointer: u64&, deadline_pc: u64&) -> u32 {
    let page = knix_execution::PAGE_SIZE;
    if image.len > MAX_IMAGE_BYTES || user_base >= knix_execution::USER_END ||
       user_size > knix_execution::USER_END - user_base || (user_base | user_size) % page != 0 ||
       user_size <= IMAGE_BIAS + (STACK_PAGES + 3) * page { return BAD_FORMAT; }

    let continuation = user_base + user_size - page;
    let stack_top = continuation - page;
    let stack_base = stack_top - STACK_PAGES * page;
    var plan = knix_execution::LoadPlan {};
    var link = knix_elf::LinkInfo {};
    let decoded = knix_elf::plan_elf(image, plan, link, user_base + IMAGE_BIAS);
    if decoded != 0 || link.machine != knix_elf::AARCH64 || link.interpreter_length != 0 ||
       plan.mapped_bytes > MAX_MAPPED_BYTES { return BAD_FORMAT; }
    for segment in plan.segments {
        let range = knix_execution::page_range(segment.address, segment.memory_size);
        if range.start < user_base + page || range.limit > stack_base - page { return BAD_FORMAT; }
    }

    var stack: u8[512] = [0; 512];
    var name: u8[4] = [107, 110, 105, 120];
    var argv: u8[:][1] = [name[..]];
    let pointer = knix_stack::build_into(argv[..], plan, entropy, stack_top, stack[..]);
    if pointer < stack_base { return BAD_FORMAT; }

    for segment in plan.segments {
        let range = knix_execution::page_range(segment.address, segment.memory_size);
        let size = range.limit - range.start;
        var status = knix_tee_platform::knix_tee_map_guest(range.start, size);
        if status != 0 { return status; }
        if segment.file_size != 0 {
            let start = segment.file_offset as i64;
            let end = (segment.file_offset + segment.file_size) as i64;
            status = knix_tee_platform::knix_tee_copy_to_guest(segment.address.value, image[start..end]);
            if status != 0 { return status; }
        }
        status = knix_tee_platform::knix_tee_protect_guest(range.start, size, segment.permissions);
        if status != 0 { return status; }
    }

    var status = knix_tee_platform::knix_tee_map_guest(stack_base, stack_top - stack_base);
    if status != 0 { return status; }
    status = knix_tee_platform::knix_tee_copy_to_guest(pointer, stack[..(stack_top - pointer) as i64]);
    if status != 0 { return status; }

    // AArch64 SVC #0 and BRK #0 unwind a deadline without reading the guest stack.
    let trap: u8[8] = [0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x20, 0xd4];
    status = knix_tee_platform::knix_tee_map_guest(continuation, page);
    if status != 0 { return status; }
    status = knix_tee_platform::knix_tee_copy_to_guest(continuation, trap[..]);
    if status != 0 { return status; }
    status = knix_tee_platform::knix_tee_protect_guest(
        continuation, page, knix_execution::CAN_READ | knix_execution::CAN_EXEC);
    if status != 0 { return status; }

    entry = plan.entry.value;
    stack_pointer = pointer;
    deadline_pc = continuation;
    return 0;
}
