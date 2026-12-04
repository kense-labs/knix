import application.linux_calls;
import application.page_requests;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;

namespace knix_pages;

fn apply(pid: i32, memory: knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
         frame: const u64[:], deadline: i64, machine: u16) -> i64, i32 {
    var proposed = knix_execution::GuestMemory {};
    let change, validation = plan_change(memory, table, frame, proposed);
    if validation < 0 || change.range.limit == 0 { return validation, 0; }

    let result, status = apply_change(pid, change, deadline, machine);
    if status < 0 { return 0, status; }
    // A failed change can have affected some VMAs. Terminate the worker
    // instead of resuming it with a page table that may differ from ours.
    if (change.action != MAP || change.replace != 0) && result < 0 { return 0, result as i32; }
    if result >= 0 { memory = proposed; }
    return result, 0;
}

fn apply_change(pid: i32, change: PageChange, deadline: i64, machine: u16) -> i64, i32 {
    let length = change.range.limit - change.range.start;
    let native_protection = (((change.permissions & 1) << 2) | (change.permissions & 2) |
                             ((change.permissions & 4) >> 2)) as u64;
    var result: i64 = 0;
    let status = knix_linux_calls::pages(pid, machine, change.action, change.range.start, length, native_protection,
                                        change.file, change.offset, change.replace, deadline, result);
    return result, status;
}
