import application.guest_memory;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import domain.resources.virtual_files;
import shim.linux_x86_64.syscall;
import shim.x86_64.partition;
import platform.native;

namespace knix_pages;

let MAP = knix_execution::MAP_PAGES;
let PROTECT = knix_execution::PROTECT_PAGES;
let UNMAP = knix_execution::UNMAP_PAGES;

struct PageChange {
    action: i32 = UNMAP,
    range: knix_execution::PageRange = knix_execution::PageRange {},
    permissions: u32 = 0,
    file: i32 = -1,
    offset: u64 = 0,
    replace: i32 = 0,
}

fn apply(pid: i32, memory: knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
         files: const knix_resources::VirtualFiles&, frame: const u64[:], deadline: i64, partition: bool) -> i64, i32 {
    let address = frame[1];
    let length = frame[2];
    var native_protection: u64 = 0;
    var action = UNMAP;
    if frame[0] == knix_abi::SYS_MMAP { action = MAP; }
    else if frame[0] == knix_abi::SYS_MPROTECT { action = PROTECT; }

    if action != UNMAP {
        native_protection = frame[3];
        if native_protection > 7 { return knix_abi::ERR_INVAL, 0; }
    }
    let permissions = (((native_protection & 1) << 2) | (native_protection & 2) |
                       ((native_protection & 4) >> 2)) as u32;
    if !knix_execution::valid_permissions(permissions) { return knix_abi::ERR_ACCES, 0; }

    if length == 0 {
        if action == PROTECT && address % knix_execution::PAGE_SIZE == 0 { return 0, 0; }
        return knix_abi::ERR_INVAL, 0;
    }
    var next = knix_execution::PageArena {};
    var range = knix_execution::PageRange {};
    var file: i32 = -1;
    var offset: u64 = 0;
    var replace: i32 = 0;
    if action == MAP {
        let flags = frame[4];
        let fixed = (flags & 0x10) != 0;
        let exclusive = (flags & 0x100000) != 0;
        if (flags & ~0x125832) != 0 || (flags & 0xf) != 2 || (fixed && exclusive) {
            return knix_abi::ERR_INVAL, 0;
        }
        if (flags & 0x20) == 0 {
            let id = knix_resources::GuestFd { (frame[5] & 0xffffffff) as i64 };
            let description, found = knix_resources::describe(table, id);
            if !found { return knix_abi::ERR_BADF, 0; }
            if description.kind != .File { return knix_abi::ERR_ACCES, 0; }
            file = description.resource as i32;
            offset = frame[6];
            if offset > 0x7fffffffffffffff || offset % knix_execution::PAGE_SIZE != 0 {
                return knix_abi::ERR_INVAL, 0;
            }
        }
        if fixed || exclusive {
            range = knix_execution::arena_range(address, length);
            if range.limit == 0 { return knix_abi::ERR_INVAL, 0; }
            if exclusive && !knix_execution::free_range(memory.arena, range) { return knix_abi::ERR_EXIST, 0; }
        } else {
            range = knix_execution::next_range(memory.arena, address, length);
            if range.limit == 0 { return knix_abi::ERR_NOMEM, 0; }
        }
        var available = memory.arena;
        if fixed {
            replace = 1;
            available = knix_execution::PageArena {};
            if !knix_execution::with_page_change(memory.arena, range, 0, true, available) {
                return knix_abi::ERR_NOMEM, 0;
            }
        }
        if !knix_execution::with_mapping(available, range, permissions, next) {
            return knix_abi::ERR_NOMEM, 0;
        }
    } else {
        range = knix_execution::arena_range(address, length);
        if range.limit == 0 && action == PROTECT && native_protection == 1 {
            return seal_image(pid, memory, files, address, length, deadline, partition);
        }
        if range.limit == 0 { return knix_abi::ERR_INVAL, 0; }
        if action == PROTECT &&
           knix_execution::arena_access(memory.arena, range.start, 0) < range.limit - range.start {
            return knix_abi::ERR_NOMEM, 0;
        }
        if !knix_execution::with_page_change(memory.arena, range, permissions, action == UNMAP, next) {
            return knix_abi::ERR_NOMEM, 0;
        }
    }

    let change = PageChange { action, range, permissions, file, offset, replace };
    let result, status = apply_change(pid, files, change, deadline, partition);
    if status < 0 { return 0, status; }
    // A failed change can have affected some VMAs. Terminate the worker
    // instead of resuming it with a page table that may differ from ours.
    if (action != MAP || replace != 0) && result < 0 { return 0, result as i32; }
    if result >= 0 { memory.arena = next; }
    return result, 0;
}

fn seal_image(pid: i32, memory: knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
              address: u64, length: u64, deadline: i64, partition: bool) -> i64, i32 {
    var proposed = memory;
    let range = knix_execution::seal_image(proposed, address, length);
    if range.limit == 0 { return knix_abi::ERR_INVAL, 0; }
    let change = PageChange { action: PROTECT, range: range, permissions: knix_execution::CAN_READ };
    let result, status = apply_change(pid, files, change, deadline, partition);
    if status < 0 { return 0, status; }
    if result < 0 { return 0, result as i32; }
    memory = proposed;
    return 0, 0;
}

fn apply_change(pid: i32, files: const knix_resources::VirtualFiles&, change: PageChange,
                deadline: i64, partition: bool) -> i64, i32 {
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
    let status = knix_platform::knix_native_pages(pid, change.action, change.range.start, length, native_protection,
                                                 change.file, change.offset, change.replace, deadline, result);
    return result, status;
}
