import domain.execution.address_space;
import domain.resources.virtual_files;
import shim.elf64;

namespace knix_program;

struct ProgramImage {
    plan: knix_execution::LoadPlan = knix_execution::LoadPlan {},
    transfer: knix_execution::GuestAddress = knix_execution::GuestAddress {},
}

fn prepare_program(image: u8[>..]&, files: const knix_resources::VirtualFiles&,
                   machine: u16, interpreter: bool, program: ProgramImage&) -> const u8[:] {
    var plan = knix_execution::LoadPlan {};
    var link = knix_elf::LinkInfo {};
    let result = knix_elf::plan_elf(image, plan, link, knix_elf::EXECUTABLE_BIAS);
    if result != 0 { return knix_elf::reason(result); }
    if link.machine != machine { return "guest ELF machine does not match the host backend"; }

    var transfer = plan.entry;
    if link.interpreter_length > 0 {
        if !interpreter { return "this execution backend requires an ELF without an interpreter"; }
        let path = image[link.interpreter_start..link.interpreter_start + link.interpreter_length];
        var key: u8[>..] = [];
        if !knix_resources::path_key(path, key) { return "invalid guest interpreter path"; }
        let id = knix_resources::find_file(files, key);
        if id.value < 0 { return "guest interpreter requires a read-only file grant"; }
        let file = knix_resources::file_bytes(files, id, 0, knix_execution::MAX_IMAGE_BYTES);
        var loader = knix_execution::LoadPlan {};
        var loader_link = knix_elf::LinkInfo {};
        let loader_result = knix_elf::plan_elf(file, loader, loader_link, knix_elf::INTERPRETER_BIAS);
        if loader_result != 0 || loader_link.machine != machine ||
           loader_link.interpreter_length != 0 || loader_link.load_bias == 0 {
            return "unsupported guest interpreter image";
        }

        let page = knix_execution::PAGE_SIZE as i64;
        let start = (image.len + page - 1) / page * page;
        if start > knix_execution::MAX_IMAGE_BYTES ||
           file.len > knix_execution::MAX_IMAGE_BYTES - start {
            return "guest executable and interpreter exceed the image limit";
        }
        for segment in loader.segments {
            var relocated = segment;
            relocated.file_offset += start as u64;
            if !knix_execution::add_segment(plan, relocated) { return "overlapping guest images"; }
        }
        image.resize(start, 0);
        image.append(file);
        plan.interpreter_base = loader_link.load_bias;
        transfer = loader.entry;
    }

    program = ProgramImage { plan, transfer };
    return "";
}
