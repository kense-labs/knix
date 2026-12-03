import domain.execution.address_space;
import shim.elf64;

namespace knix_windows_image;

let UNSUPPORTED_ARCHITECTURE: i64 = 256;
let INTERPRETER_REQUIRED: i64 = 257;

fn inspect_static_image(image: const u8[:], reply: u64[:]) {
    var plan = knix_execution::LoadPlan {};
    let result = static_plan(image, plan);
    reply[0] = result as u64;
    if result == 0 {
        reply[1] = plan.entry.value;
        reply[2] = plan.segments.len as u64;
        reply[3] = plan.mapped_bytes;
    }
}

fn static_plan(image: const u8[:], plan: knix_execution::LoadPlan&) -> i64 {
    var link = knix_elf::LinkInfo {};
    let result = knix_elf::plan_elf(image, plan, link, knix_elf::EXECUTABLE_BIAS);
    if result != 0 { return result; }
    if link.machine != knix_elf::X86_64 { return UNSUPPORTED_ARCHITECTURE; }
    if link.interpreter_length != 0 { return INTERPRETER_REQUIRED; }
    return 0;
}

fn reason(status: i64) -> const u8[:] {
    if status == UNSUPPORTED_ARCHITECTURE { return "Windows user-mode admission requires x86-64 ELF"; }
    if status == INTERPRETER_REQUIRED { return "Windows user-mode admission requires a static ELF"; }
    return knix_elf::reason(status);
}
