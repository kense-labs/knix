import application.optee_deadline;
import application.optee_fixtures;
import application.optee_guest;
import application.optee_io;
import platform.optee_memory;
import shim.optee;

namespace knix_tee_invocation;

struct Invocation {
    execution: u64 = 0,
    context: u64 = 0,
    image: knix_tee_abi::MemoryReference = knix_tee_abi::MemoryReference {},
    input: knix_tee_abi::MemoryReference = knix_tee_abi::MemoryReference {},
    output: knix_tee_abi::MemoryReference = knix_tee_abi::MemoryReference {},
    path: knix_tee_abi::MemoryReference = knix_tee_abi::MemoryReference {},
    deadline: knix_tee_deadline::Deadline = knix_tee_deadline::Deadline {},
    argument: u64 = 0,
    result_index: u32 = 0,
    image_owned: bool = false,
    output_requested: bool = false,
}

fn allocate(size: u64) -> knix_tee_abi::MemoryReference {
    if size == 0 { return knix_tee_abi::MemoryReference {}; }
    return knix_tee_abi::MemoryReference { knix_tee_platform::knix_tee_allocate(size), size };
}

fn snapshot(source: knix_tee_abi::MemoryReference) -> knix_tee_abi::MemoryReference {
    let target = allocate(source.size);
    if target.address != 0 { knix_tee_platform::knix_tee_copy_memory(target.address, source.address, source.size); }
    return target;
}

fn prepare(command: u32, types: u32, secure_caller: bool,
           params: const knix_tee_abi::Parameters&, call: Invocation&) -> u32 {
    call = Invocation {};
    let supplied = knix_tee_guest::uses_supplied_image(command);
    let fixtures = if supplied { knix_tee_fixtures::FixtureTable {} } else { knix_tee_fixtures::linked_table() };
    let shape = knix_tee_guest::command_shape(command, types, fixtures.count, secure_caller, call.result_index);
    if shape != 0 { return shape; }

    let image = params.slots[0];
    if supplied {
        if image.address == 0 || image.size == 0 { return knix_tee_abi::BAD_PARAMETERS; }
    } else {
        let status = knix_tee_fixtures::select(fixtures, command, call.image, call.argument);
        if status != 0 { return status; }
    }

    call.execution = knix_tee_platform::knix_tee_new_execution();
    if call.execution == 0 { return knix_tee_abi::OUT_OF_MEMORY; }
    let io = command == knix_tee_guest::EXECUTE_WITH_IO;
    call.output_requested = io && ((types >> 8) & 15) == knix_tee_abi::MEMREF_OUTPUT;

    if supplied {
        if image.size > (knix_tee_guest::MAX_IMAGE_BYTES as u64) ||
           image.address > 0xffffffffffffffff - image.size { return knix_tee_abi::BAD_PARAMETERS; }
        call.image = snapshot(image);
        if call.image.address == 0 { return knix_tee_abi::OUT_OF_MEMORY; }
        call.image_owned = true;
    }

    if io {
        let input_requested = ((types >> 4) & 15) == knix_tee_abi::MEMREF_INPUT;
        let empty = knix_tee_abi::MemoryReference {};
        let input = if input_requested { params.slots[1] } else { empty };
        let output = if call.output_requested { params.slots[2] } else { empty };
        if !knix_optee_io::accepts_buffer(input.size, input.address != 0) ||
           !knix_optee_io::accepts_buffer(output.size, output.address != 0) ||
           input.address > 0xffffffffffffffff - input.size || output.address > 0xffffffffffffffff - output.size {
            return knix_tee_abi::BAD_PARAMETERS;
        }
        call.input = snapshot(input);
        if input.size != 0 && call.input.address == 0 { return knix_tee_abi::OUT_OF_MEMORY; }
        call.output = allocate(output.size);
        if output.size != 0 && call.output.address == 0 { return knix_tee_abi::OUT_OF_MEMORY; }
        call.path = allocate(knix_optee_io::PATH_BYTES);
        if call.path.address == 0 { return knix_tee_abi::OUT_OF_MEMORY; }
        knix_optee_io::configure(input_requested, call.output_requested);
    }
    return 0;
}

fn complete(call: const Invocation&, params: knix_tee_abi::Parameters&, preparation: u32,
            status: u32, fault: bool) -> u32 {
    var outcome = preparation;
    if preparation == 0 {
        let counter = knix_tee_deadline::stop(call.deadline);
        knix_tee_platform::clear_user_vfp(call.context);
        outcome = knix_tee_deadline::finish(counter, call.deadline.end, fault);
    }
    knix_tee_platform::knix_tee_close_context(call.context);
    if call.output_requested {
        params.slots[2].size = 0;
        if outcome == 0 {
            let written = knix_optee_io::output_size();
            if written < 0 || (written as u64) > call.output.size {
                outcome = knix_tee_abi::BAD_STATE;
            } else if written > 0 {
                let size = written as u64;
                knix_tee_platform::knix_tee_copy_memory(params.slots[2].address, call.output.address, size);
                params.slots[2].size = size;
            }
        }
    }
    if call.image_owned { knix_tee_platform::knix_tee_release(call.image.address); }
    knix_tee_platform::knix_tee_release(call.input.address);
    knix_tee_platform::knix_tee_release(call.output.address);
    knix_tee_platform::knix_tee_release(call.path.address);
    knix_tee_platform::knix_tee_release(call.execution);
    if outcome == 0 { params.slots[call.result_index as i64].address = status; }
    return outcome;
}
