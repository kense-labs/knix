import domain.execution.address_space;
import platform.optee_ta;
import shim.elf64;
import shim.optee;

namespace knix_tee_admission;

let MAX_IMAGE_BYTES: u64 = 1024 * 1024;
let ADMIT_ELF: u32 = 0;
let FILL_ZERO: u32 = 0;

fn admit(command: u32, types: u32, params: knix_tee_abi::AdmissionParams&) -> u32 {
    if command != ADMIT_ELF { return knix_tee_abi::NOT_SUPPORTED; }
    if types != (knix_tee_abi::MEMREF_INPUT | (knix_tee_abi::VALUE_OUTPUT << 4)) {
        return knix_tee_abi::BAD_PARAMETERS;
    }
    let size = params.size;
    let address = params.address;
    if address == 0 || size == 0 || size > MAX_IMAGE_BYTES || address > 0xffffffffffffffff - size {
        return knix_tee_abi::BAD_PARAMETERS;
    }

    let snapshot = knix_tee_ta::allocate(size, FILL_ZERO);
    if snapshot == 0 { return knix_tee_abi::OUT_OF_MEMORY; }
    defer knix_tee_ta::release(snapshot);
    knix_tee_ta::snapshot(snapshot, address, size);

    let read = fn[snapshot: u64, size: i64 = size as i64](offset: i64, out: u8[:]) -> bool {
        if offset < 0 || offset > size || out.len > size - offset { return false; }
        if out.len != 0 {
            knix_tee_ta::knix_tee_read_memory(out[0], snapshot + (offset as u64), out.len as u64);
        }
        return true;
    };
    var plan = knix_execution::LoadPlan {};
    var link = knix_elf::LinkInfo {};
    let result = knix_elf::plan_reader(size as i64, read, plan, link, knix_elf::EXECUTABLE_BIAS);
    if result != 0 || link.machine != knix_elf::AARCH64 || link.interpreter_length != 0 {
        return knix_tee_abi::BAD_FORMAT;
    }

    params.entry_high = (plan.entry.value >> 32) as u32;
    params.entry_low = (plan.entry.value & 0xffffffff) as u32;
    return 0;
}
