import knix_core from "./src";
import knix_core.domain.execution.address_space;
import knix_core.shim.elf64;

export fn knix_tee_admit(bytes: const u8[:]) -> u64 {
    var plan = knix_execution::LoadPlan {};
    var link = knix_elf::LinkInfo {};
    let status = knix_elf::plan_elf(bytes, plan, link, knix_elf::EXECUTABLE_BIAS);
    if status != 0 || link.machine != knix_elf::AARCH64 || link.interpreter_length != 0 { return 0; }
    return plan.entry.value;
}

fn main() {}
