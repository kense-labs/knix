import application.guest_memory;
import application.linux_calls;
import application.page_requests;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import domain.resources.virtual_files;
import shim.linux_x86_64.syscall;
import shim.x86_64.partition;
import platform.native;

namespace knix_pages;

fn apply(pid: i32, memory: knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
         files: const knix_resources::VirtualFiles&, frame: const u64[:], deadline: i64,
         machine: u16, partition: bool) -> i64, i32 {
    var proposed = knix_execution::GuestMemory {};
    let change, validation = plan_change(memory, table, frame, proposed);
    if validation < 0 || change.range.limit == 0 { return validation, 0; }

    let result, status = apply_change(pid, files, change, deadline, machine, partition);
    if status < 0 { return 0, status; }
    // A failed change can have affected some VMAs. Terminate the worker
    // instead of resuming it with a page table that may differ from ours.
    if (change.action != MAP || change.replace != 0) && result < 0 { return 0, result as i32; }
    if result >= 0 { memory = proposed; }
    return result, 0;
}

fn apply_change(pid: i32, files: const knix_resources::VirtualFiles&, change: PageChange,
                deadline: i64, machine: u16, partition: bool) -> i64, i32 {
    let length = change.range.limit - change.range.start;
    if partition {
        if knix_platform::knix_monotonic_ms() >= deadline { return 0, knix_abi::ERR_TIMEDOUT; }
        var empty: u8[0] = [];
        let ram_length = knix_platform::knix_partition_memory(pid, 1);
        if ram_length < 0 { return 0, ram_length as i32; }
        let from_file = change.file >= 0;
        let contents = if from_file {
            knix_resources::file_bytes(files, knix_resources::FileId { change.file }, change.offset, length as i64)
        } else { empty[..] };
        if !knix_partition::change_pages(ram_length, knix_memory::physical(pid), change.action, change.range.start, length as i64,
                                         change.permissions, from_file, contents) { return 0, knix_abi::ERR_PROTO; }
        if knix_platform::knix_monotonic_ms() >= deadline { return 0, knix_abi::ERR_TIMEDOUT; }
        return if change.action == MAP { change.range.start as i64 } else { 0 }, 0;
    }
    let native_protection = (((change.permissions & 1) << 2) | (change.permissions & 2) |
                             ((change.permissions & 4) >> 2)) as u64;
    var result: i64 = 0;
    let status = knix_linux_calls::pages(pid, machine, change.action, change.range.start, length, native_protection,
                                        change.file, change.offset, change.replace, deadline, result);
    return result, status;
}
