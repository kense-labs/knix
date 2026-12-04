import domain.execution.address_space;
import platform.optee_memory;
import shim.elf64;
import shim.initial_stack;
import shim.optee;

namespace knix_tee_guest;

let IMAGE_BIAS: u64 = 16 * 1024 * 1024;
let MAX_IMAGE_BYTES: i64 = 64 * 1024;
let MAX_MAPPED_BYTES: u64 = 1024 * 1024;
let STACK_PAGES: u64 = 4;
let DEADLINE_MS: u64 = 50;
let EXECUTE_IMAGE: u32 = 0x100;
let EXECUTE_WITH_IO: u32 = 0x101;

struct GuestEntry {
    program_counter: u64 = 0,
    stack_pointer: u64 = 0,
    deadline_pc: u64 = 0,
    budget_ticks: u64 = 0,
    retry_ticks: u32 = 0,
}

fn command_shape(command: u32, types: u32, fixtures: u32, secure_caller: bool, result_index: u32&) -> u32 {
    let supplied = command == EXECUTE_IMAGE || command == EXECUTE_WITH_IO;
    if !supplied && command >= fixtures { return knix_tee_abi::NOT_SUPPORTED; }
    if supplied && secure_caller { return knix_tee_abi::ACCESS_DENIED; }

    if command == EXECUTE_WITH_IO {
        // OP-TEE packs the four parameter types into successive four-bit fields.
        let input = (types >> 4) & 15;
        let output = (types >> 8) & 15;
        let expected = knix_tee_abi::MEMREF_INPUT | (input << 4) | (output << 8) | (knix_tee_abi::VALUE_OUTPUT << 12);
        if types != expected || (input != 0 && input != knix_tee_abi::MEMREF_INPUT) ||
           (output != 0 && output != knix_tee_abi::MEMREF_OUTPUT) { return knix_tee_abi::BAD_PARAMETERS; }
        result_index = 3;
    } else if supplied {
        if types != (knix_tee_abi::MEMREF_INPUT | (knix_tee_abi::VALUE_OUTPUT << 4)) {
            return knix_tee_abi::BAD_PARAMETERS;
        }
        result_index = 1;
    } else {
        if types != knix_tee_abi::VALUE_OUTPUT { return knix_tee_abi::BAD_PARAMETERS; }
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
    if deadline_reached(counter, deadline) { return knix_tee_abi::CANCELLED; }
    if fault { return knix_tee_abi::TARGET_DEAD; }
    return 0;
}

fn map_zeroed(context: u64, address: u64, size: u64) -> u32 {
    let mapping = knix_tee_platform::knix_tee_new_mapping(size / knix_execution::PAGE_SIZE);
    if mapping == 0 { return knix_tee_abi::OUT_OF_MEMORY; }
    let status = knix_tee_platform::knix_tee_map_guest(context, address, size, knix_tee_abi::PRIVATE_WRITABLE, mapping);
    knix_tee_platform::knix_tee_put_mapping(mapping);
    if status != 0 { return status; }
    return knix_tee_platform::knix_tee_clear_guest(address, size);
}

fn snapshot_region(image: knix_tee_abi::MemoryReference, offset: u64, size: u64) -> u64 {
    if offset > image.size || size > image.size - offset { return 0; }
    return image.address + offset;
}

fn stage(execution: u64, image: knix_tee_abi::MemoryReference, context: u64&, entry: GuestEntry&) -> u32 {
    var entropy: u8[16] = [0; 16];
    var status = knix_tee_platform::knix_tee_get_entropy(entropy[..]);
    if status != 0 { return status; }
    var user_base: u64 = 0;
    var user_size: u64 = 0;
    knix_tee_platform::knix_tee_get_user_range(user_base, user_size);

    let page = knix_execution::PAGE_SIZE;
    if image.address == 0 || image.size > (MAX_IMAGE_BYTES as u64) ||
       image.address > 0xffffffffffffffff - image.size || user_base >= knix_execution::USER_END ||
       user_size > knix_execution::USER_END - user_base || (user_base | user_size) % page != 0 ||
       user_size <= IMAGE_BIAS + (STACK_PAGES + 3) * page { return knix_tee_abi::BAD_FORMAT; }

    let continuation = user_base + user_size - page;
    let stack_top = continuation - page;
    let stack_base = stack_top - STACK_PAGES * page;
    var plan = knix_execution::LoadPlan {};
    var link = knix_elf::LinkInfo {};
    let read = fn[image: knix_tee_abi::MemoryReference](offset: i64, bytes: u8[:]) -> bool {
        let source = snapshot_region(image, offset as! u64, bytes.len as u64);
        if source == 0 { return false; }
        if bytes.len != 0 { knix_tee_platform::knix_tee_read_snapshot(bytes[0], source, bytes.len as u64); }
        return true;
    };
    let decoded = knix_elf::plan_reader(image.size as i64, read, plan, link, user_base + IMAGE_BIAS);
    if decoded != 0 || link.machine != knix_elf::AARCH64 || link.interpreter_length != 0 ||
       plan.mapped_bytes > MAX_MAPPED_BYTES { return knix_tee_abi::BAD_FORMAT; }
    for segment in plan.segments {
        let range = knix_execution::page_range(segment.address, segment.memory_size);
        if range.start < user_base + page || range.limit > stack_base - page { return knix_tee_abi::BAD_FORMAT; }
    }

    var stack: u8[512] = [0; 512];
    var name: u8[4] = [107, 110, 105, 120];
    var argv: u8[:][1] = [name[..]];
    let pointer = knix_stack::build_into(argv[..], plan, entropy[..], stack_top, stack[..]);
    if pointer < stack_base { return knix_tee_abi::BAD_FORMAT; }

    status = knix_tee_platform::knix_tee_open_context(execution, context);
    if status != 0 { return status; }

    for segment in plan.segments {
        let range = knix_execution::page_range(segment.address, segment.memory_size);
        let size = range.limit - range.start;
        status = map_zeroed(context, range.start, size);
        if status != 0 { return status; }
        if segment.file_size != 0 {
            let source = snapshot_region(image, segment.file_offset, segment.file_size);
            if source == 0 { return knix_tee_abi::BAD_FORMAT; }
            status = knix_tee_platform::copy_snapshot_to_guest(segment.address.value, source, segment.file_size);
            if status != 0 { return status; }
        }
        let attributes = knix_tee_abi::page_attributes(segment.permissions);
        status = knix_tee_platform::knix_tee_protect_guest(context, range.start, size, attributes);
        if status != 0 { return status; }
    }

    status = map_zeroed(context, stack_base, stack_top - stack_base);
    if status != 0 { return status; }
    status = knix_tee_platform::knix_tee_copy_to_guest(pointer, stack[..(stack_top - pointer) as i64]);
    if status != 0 { return status; }

    // AArch64 SVC #0 and BRK #0 unwind a deadline without reading the guest stack.
    let trap: u8[8] = [0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x20, 0xd4];
    status = map_zeroed(context, continuation, page);
    if status != 0 { return status; }
    status = knix_tee_platform::knix_tee_copy_to_guest(continuation, trap[..]);
    if status != 0 { return status; }
    let executable = knix_tee_abi::page_attributes(knix_execution::CAN_READ | knix_execution::CAN_EXEC);
    status = knix_tee_platform::knix_tee_protect_guest(context, continuation, page, executable);
    if status != 0 { return status; }

    entry = GuestEntry { program_counter: plan.entry.value, stack_pointer: pointer, deadline_pc: continuation };
    return 0;
}
