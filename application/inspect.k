import std;
import os;
import domain.execution.address_space;
import shim.elf64;

namespace knix_inspect;

fn read_failed(structured: bool) -> i64 {
    if structured {
        write_stdout("{\"schema\":1,\"error\":\"read_failed\"}\n");
        return 2;
    }
    write_stderr("knix: cannot read ELF image\n");
    return 2;
}

fn inspect_reader<Read>(size: i64, read: Read, structured: bool, limit: i64) -> i64 {
    var plan = knix_execution::LoadPlan {};
    var link = knix_elf::LinkInfo {};
    let result = knix_elf::plan_reader(size, read, plan, link, knix_elf::EXECUTABLE_BIAS, false, limit);
    return report(result, plan, link, structured);
}

fn inspect_image<Read>(path: const u8[:], read: Read, structured: bool = false, image_limit: i64 = knix_execution::MAX_IMAGE_BYTES) -> i64 {
    var image: u8[>..] = [];
    if !read(path, image_limit, image) {
        return read_failed(structured);
    }
    return inspect_bytes(image[..], structured, image_limit);
}

fn inspect_bytes(image: const u8[:], structured: bool = false, image_limit: i64 = knix_execution::MAX_IMAGE_BYTES) -> i64 {
    var plan = knix_execution::LoadPlan {};
    var link = knix_elf::LinkInfo {};
    let result = knix_elf::plan_elf(image, plan, link, knix_elf::EXECUTABLE_BIAS, false, image_limit);
    return report(result, plan, link, structured);
}

fn report(result: i64, plan: const knix_execution::LoadPlan&, link: const knix_elf::LinkInfo&, structured: bool) -> i64 {
    if result != 0 {
        if structured {
            write_stdout(str("{\"schema\":1,\"error\":\"elf_rejected\",\"code\":", result, "}\n"));
            return 2;
        }
        write_stderr("knix: ");
        write_stderr(knix_elf::reason(result));
        write_stderr("\n");
        return 2;
    }
    if structured {
        write_stdout(str("{\"schema\":1,\"machine\":", link.machine, ",\"entry\":", plan.entry.value,
                         ",\"segments\":", plan.segments.len, ",\"mapped_bytes\":", plan.mapped_bytes, "}\n"));
        return 0;
    }
    write_stdout(str("entry=", plan.entry.value, " segments=", plan.segments.len,
                     " mapped_bytes=", plan.mapped_bytes));
    if link.machine == knix_elf::AARCH64 { write_stdout(" machine=aarch64"); }
    write_stdout("\n");
    return 0;
}
