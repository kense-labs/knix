import std;
import os;
import domain.execution.address_space;
import platform.native;
import shim.linux_x86_64.elf;

namespace knix_inspect;

fn inspect_image(path: const u8[:]) -> i64 {
    var image: u8[>..] = [];
    if !knix_platform::read_image(path, knix_execution::MAX_IMAGE_BYTES, image) {
        write_stderr("knix: cannot read ELF image\n");
        return 2;
    }

    var plan = knix_execution::LoadPlan {};
    let result = knix_elf::plan_load(image, plan);
    if result != 0 {
        write_stderr("knix: ");
        write_stderr(knix_elf::reason(result));
        write_stderr("\n");
        return 2;
    }
    write_stdout(str("entry=", plan.entry.value, " segments=", plan.segments.len,
                     " mapped_bytes=", plan.mapped_bytes, "\n"));
    return 0;
}
