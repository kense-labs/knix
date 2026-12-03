import std;
import os;
import domain.execution.address_space;
import shim.elf64;

namespace knix_inspect;

fn inspect_image<Read>(path: const u8[:], read: Read) -> i64 {
    var image: u8[>..] = [];
    if !read(path, knix_execution::MAX_IMAGE_BYTES, image) {
        write_stderr("knix: cannot read ELF image\n");
        return 2;
    }
    return inspect_bytes(image[..]);
}

fn inspect_bytes(image: const u8[:]) -> i64 {
    var plan = knix_execution::LoadPlan {};
    var link = knix_elf::LinkInfo {};
    let result = knix_elf::plan_elf(image, plan, link, knix_elf::EXECUTABLE_BIAS);
    if result != 0 {
        write_stderr("knix: ");
        write_stderr(knix_elf::reason(result));
        write_stderr("\n");
        return 2;
    }
    write_stdout(str("entry=", plan.entry.value, " segments=", plan.segments.len,
                     " mapped_bytes=", plan.mapped_bytes));
    if link.machine == knix_elf::AARCH64 { write_stdout(" machine=aarch64"); }
    write_stdout("\n");
    return 0;
}
