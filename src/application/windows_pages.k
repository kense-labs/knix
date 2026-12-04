import std;
import application.page_requests;
import application.windows_workspace_files;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import domain.resources.virtual_files;
import platform.windows_api;
import platform.windows_page_reservation;
import shim.elf64;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;

namespace knix_windows_pages;

let MEM_COMMIT: u32 = 0x1000;
let PAGE_READWRITE: u32 = 4;

fn protect(range: knix_execution::PageRange, permissions: u32) -> bool {
    if range.limit <= range.start { return true; }
    let length = range.limit - range.start;
    let executable = (permissions & knix_execution::CAN_EXEC) != 0;
    let protection: u32 = if executable {
        if (permissions & knix_execution::CAN_READ) != 0 { 0x20 } else { 0x10 }
    } else if (permissions & knix_execution::CAN_WRITE) != 0 { PAGE_READWRITE }
      else if (permissions & knix_execution::CAN_READ) != 0 { 2 } else { 1 };
    let allocation = if knix_execution::inside_arena(range) { knix_execution::PAGE_SIZE } else { length };
    for page in (length / allocation) as i64 {
        var previous: u32 = 0;
        if knix_win::virtual_protect(range.start + (page as u64) * allocation, allocation, protection, previous) == 0 { return false; }
    }
    return !executable || knix_win::flush_instructions(knix_win::current_process(), range.start, length) != 0;
}

fn protect_backed(holes: const knix_execution::PageArena&, change: knix_pages::PageChange) -> bool {
    var start = change.range.start;
    let limit = change.range.limit;
    for hole in holes.regions {
        if hole.pages.limit <= start { continue; }
        if hole.pages.start >= limit { break; }
        if !protect(knix_execution::PageRange { start, hole.pages.start }, change.permissions) { return false; }
        start = min(hole.pages.limit, limit);
    }
    return protect(knix_execution::PageRange { start, limit }, change.permissions);
}

fn prepare_executable(file: const u8[:], change: knix_pages::PageChange, code: knix_x64_code::CodeMap&) -> bool {
    var elf = knix_execution::LoadPlan {};
    var link = knix_elf::LinkInfo {};
    // An executable file mapping validates a segment and never follows PT_INTERP.
    if knix_elf::plan_elf(file, elf, link, knix_elf::INTERPRETER_BIAS, true) != 0 ||
       link.machine != knix_elf::X86_64 || link.load_bias == 0 {
        return false;
    }

    let map_start = change.offset;
    let map_limit = map_start + change.range.limit - change.range.start;
    for segment in elf.segments {
        if (segment.permissions & knix_execution::CAN_EXEC) == 0 || segment.file_size != segment.memory_size ||
           segment.file_size == 0 { continue; }
        let file_pages = knix_execution::page_range(knix_execution::GuestAddress { segment.file_offset }, segment.file_size);
        if file_pages.start != map_start || file_pages.limit != map_limit { continue; }
        let start = segment.file_offset as i64;
        let end = start + (segment.file_size as i64);
        let address = change.range.start + segment.file_offset - map_start;
        return knix_x64_code::index(code, address, file[start..end]) && knix_x64_code::seal(code);
    }
    return false;
}

fn with_holes(current: const knix_execution::PageArena&, change: knix_pages::PageChange, backed: u64,
              proposed: knix_execution::PageArena&) -> bool {
    let range = change.range;
    var remaining = knix_execution::PageArena {};
    if !knix_execution::with_page_change(current, range, 0, true, remaining) { return false; }
    if change.action == knix_pages::UNMAP || range.start + backed == range.limit {
        proposed = remaining;
        return true;
    }
    proposed = knix_execution::PageArena {};
    return knix_execution::with_mapping(remaining, knix_execution::PageRange { range.start + backed, range.limit },
                                        0, proposed);
}

fn map_backed(change: knix_pages::PageChange, bytes: const u8[:], backed: u64, code: const knix_x64_code::CodeMap&) -> bool {
    let range = change.range;
    if change.replace != 0 && !knix_windows_page_reservation::clear(range.start, range.limit) {
        return false;
    }
    if backed == 0 { return true; }
    if !knix_windows_page_reservation::commit(range.start, backed) { return false; }
    if bytes.len != 0 { knix_win::copy_native_bytes(range.start, bytes[0], bytes.len as u64); }
    for region in code.regions {
        knix_win::copy_native_bytes(region.address, code.prepared[region.offset], region.size as u64);
    }
    return protect(knix_execution::PageRange { range.start, range.start + backed }, change.permissions);
}

fn apply(memory: knix_execution::GuestMemory&, code: knix_x64_code::CodeMap&,
         table: const knix_resources::DescriptorTable&, files: const knix_resources::VirtualFiles&,
         frame: const u64[:], mount: const knix_workspace_files::Mount&) -> i64, bool {
    var proposed = knix_execution::GuestMemory {};
    let change, validation = knix_pages::plan_change(memory, table, frame, proposed, knix_workspace_files::installed(mount));
    if validation < 0 || change.range.limit == 0 { return validation, true; }

    let range = change.range;
    let length = range.limit - range.start;
    let executable = (change.permissions & knix_execution::CAN_EXEC) != 0;
    let removes_code = change.action != knix_pages::PROTECT || !executable;
    if change.action == knix_pages::PROTECT && executable &&
       knix_execution::arena_access(memory.arena, range.start, knix_execution::CAN_EXEC) < length {
        return knix_abi::ERR_ACCES, true;
    }

    var addition = knix_x64_code::CodeMap { time_slicing: code.time_slicing };
    var remaining = code.regions.len;
    if removes_code {
        remaining = knix_x64_code::count_after_removal(code, range);
        if remaining < 0 { return knix_abi::ERR_ACCES, true; }
    }

    if change.action == knix_pages::MAP {
        let snapshot = change.file >= 0;
        let workspace = change.workspace != 0;
        let id = knix_resources::FileId { change.file };
        var loaded: u8[>..] = [];
        if workspace {
            let status = knix_workspace_files::load_mapping(mount, change.workspace, change.offset, length, loaded);
            if status < 0 { return status, true; }
        }
        let data = if snapshot { knix_resources::file_bytes(files, id, change.offset, length as i64) } else { loaded[..] };
        let backed = if snapshot || workspace { knix_execution::page_range(knix_execution::GuestAddress {}, data.len as u64).limit }
                     else { length };
        if executable {
            if !snapshot { return knix_abi::ERR_ACCES, true; }
            let file = knix_resources::file_bytes(files, id, 0, knix_resources::MAX_FILE_BYTES);
            if !prepare_executable(file, change, addition) { return knix_abi::ERR_ACCES, true; }
        }
        if remaining + addition.regions.len > knix_execution::MAX_SEGMENTS ||
           !with_holes(memory.file_holes, change, backed, proposed.file_holes) { return knix_abi::ERR_NOMEM, true; }
        if !map_backed(change, data, backed, addition) { return 0, false; }
    } else if change.action == knix_pages::UNMAP {
        if !with_holes(memory.file_holes, change, 0, proposed.file_holes) { return knix_abi::ERR_NOMEM, true; }
        if !knix_windows_page_reservation::clear(range.start, range.limit) { return 0, false; }
    } else if !protect_backed(memory.file_holes, change) {
        return 0, false;
    }

    if removes_code && (remaining != code.regions.len || addition.regions.len != 0) {
        knix_x64_code::replace(code, range, addition);
    }
    memory = proposed;
    return if change.action == knix_pages::MAP { range.start as i64 } else { 0 }, true;
}
