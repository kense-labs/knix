import domain.execution.address_space;
import domain.resources.virtual_files;
import shim.elf64;

namespace knix_program;

let WRONG_MACHINE: i64 = 260;
let INVALID_INTERPRETER_PATH: i64 = 261;
let MISSING_INTERPRETER: i64 = 262;
let INVALID_INTERPRETER: i64 = 263;
let IMAGE_LIMIT: i64 = 264;
let OVERLAPPING_IMAGES: i64 = 265;

struct ProgramImage {
    plan: knix_execution::LoadPlan = knix_execution::LoadPlan {},
    transfer: knix_execution::GuestAddress = knix_execution::GuestAddress {},
    main_segment_count: i64 = 0,
}

fn attach_interpreter(image: u8[>..]&, file: const u8[:], machine: u16,
                      plan: knix_execution::LoadPlan&, transfer: knix_execution::GuestAddress&,
                      image_limit: i64 = knix_execution::MAX_IMAGE_BYTES,
                      interpreter_bias: u64 = knix_elf::INTERPRETER_BIAS) -> i64 {
    var loader = knix_execution::LoadPlan {};
    var loader_link = knix_elf::LinkInfo {};
    let loader_result = knix_elf::plan_elf(file, loader, loader_link, interpreter_bias);
    if loader_result != 0 || loader_link.machine != machine ||
       loader_link.interpreter_length != 0 || loader_link.load_bias == 0 {
        return INVALID_INTERPRETER;
    }

    let page = knix_execution::PAGE_SIZE as i64;
    let start = (image.len + page - 1) / page * page;
    if start > image_limit || file.len > image_limit - start {
        return IMAGE_LIMIT;
    }
    for segment in loader.segments {
        var relocated = segment;
        relocated.file_offset += start as u64;
        if !knix_execution::add_segment(plan, relocated, max(knix_execution::MAX_MAPPED_BYTES, image_limit as u64)) { return OVERLAPPING_IMAGES; }
    }
    image.resize(start, 0);
    image.append(file);
    plan.interpreter_base = loader_link.load_bias;
    transfer = loader.entry;
    return 0;
}

fn plan_program_with<ReadInterp>(image: u8[>..]&, files: const knix_resources::VirtualFiles&,
                                 machine: u16, program: ProgramImage&, read_interp: ReadInterp,
                                 image_limit: i64 = knix_execution::MAX_IMAGE_BYTES,
                      interpreter_bias: u64 = knix_elf::INTERPRETER_BIAS) -> i64 {
    var plan = knix_execution::LoadPlan {};
    var link = knix_elf::LinkInfo {};
    let result = knix_elf::plan_elf(image, plan, link, knix_elf::EXECUTABLE_BIAS, false, image_limit);
    if result != 0 { return result; }
    if link.machine != machine { return WRONG_MACHINE; }

    var transfer = plan.entry;
    let main_segment_count = plan.segments.len;
    if link.interpreter_length > 0 {
        let path = image[link.interpreter_start..link.interpreter_start + link.interpreter_length];
        var key: u8[>..] = [];
        if !knix_resources::path_key(path, key) { return INVALID_INTERPRETER_PATH; }
        let id = knix_resources::find_file(files, key);
        var attach_result: i64 = 0;
        if id.value >= 0 {
            let file = knix_resources::file_bytes(files, id, 0, knix_execution::MAX_IMAGE_BYTES);
            attach_result = attach_interpreter(image, file, machine, plan, transfer, image_limit, interpreter_bias);
        } else {
            var fallback: u8[>..] = [];
            if !read_interp(key[..], fallback) { return MISSING_INTERPRETER; }
            attach_result = attach_interpreter(image, fallback[..], machine, plan, transfer, image_limit, interpreter_bias);
            let _ = read_interp("", fallback);
        }
        if attach_result != 0 { return attach_result; }
    }

    program = ProgramImage { plan, transfer, main_segment_count };
    return 0;
}

fn plan_program(image: u8[>..]&, files: const knix_resources::VirtualFiles&,
                machine: u16, program: ProgramImage&, interpreter_bias: u64 = knix_elf::INTERPRETER_BIAS) -> i64 {
    return plan_program_with(image, files, machine, program,
                             fn(_path: const u8[:], _out: u8[>..]&) -> bool { return false; },
                             knix_execution::MAX_IMAGE_BYTES, interpreter_bias);
}

fn reason(problem: i64) -> const u8[:] {
    if problem == 0 { return ""; }
    if problem == WRONG_MACHINE { return "guest ELF machine does not match the host backend"; }
    if problem == INVALID_INTERPRETER_PATH { return "invalid guest interpreter path"; }
    if problem == MISSING_INTERPRETER { return "guest interpreter requires a read-only file grant"; }
    if problem == INVALID_INTERPRETER { return "unsupported guest interpreter image"; }
    if problem == IMAGE_LIMIT { return "guest executable and interpreter exceed the image limit"; }
    if problem == OVERLAPPING_IMAGES { return "overlapping guest images"; }
    return knix_elf::reason(problem);
}

fn prepare_program(image: u8[>..]&, files: const knix_resources::VirtualFiles&,
                   machine: u16, program: ProgramImage&) -> const u8[:] {
    return reason(plan_program(image, files, machine, program));
}

fn prepare_program_with<ReadInterp>(image: u8[>..]&, files: const knix_resources::VirtualFiles&,
                                    machine: u16, program: ProgramImage&, read_interp: ReadInterp) -> const u8[:] {
    return reason(plan_program_with(image, files, machine, program, read_interp));
}
