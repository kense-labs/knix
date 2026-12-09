import std;
import application.page_requests;
import application.windows_parity;
import application.windows_workspace_files;
import application.windows_shared_memory;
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
namespace shared = knix_windows_shared_memory;

let MEM_COMMIT: u32 = 0x1000;
let PAGE_READWRITE: u32 = 4;

fn protect(range: knix_execution::PageRange, permissions: u32) -> bool {
    if range.limit <= range.start { return true; }
    let length = range.limit - range.start;
    let executable = (permissions & knix_execution::CAN_EXEC) != 0;
    // Guest code executes exclusively via the SFI CodeCache; raw guest pages stay non-executable (stronger W^X).
    let protection: u32 = if executable {
        if (permissions & knix_execution::CAN_READ) != 0 { 2 } else { 1 }
    } else if (permissions & knix_execution::CAN_WRITE) != 0 { PAGE_READWRITE }
      else if (permissions & knix_execution::CAN_READ) != 0 { 2 } else { 1 };
    let allocation = if knix_execution::inside_arena(range) { knix_execution::PAGE_SIZE } else { length };
    for page in (length / allocation) as i64 {
        var previous: u32 = 0;
        if knix_win::virtual_protect(range.start + (page as u64) * allocation, allocation, protection, previous) == 0 { return false; }
    }
    return true;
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
    return protect(knix_execution::PageRange { range.start, range.start + backed }, change.permissions);
}

fn refresh_shared(memory: knix_execution::GuestMemory&, backings: const shared::Backings&, reload: bool = false) -> bool {
    if memory.shared_ranges.entries.len == 0 { return true; }
    let epoch = shared::epoch(backings);
    if !reload && memory.workspace_epoch == epoch { return true; }
    for binding in memory.shared_ranges.entries {
        let index = shared::lease_index(backings, binding.lease);
        if index < 0 { return false; }
        let lease = backings.leases[index];
        let page_size = knix_execution::PAGE_SIZE;
        let start = binding.pages.start;
        let length = binding.pages.limit - start;
        let offset = lease.offset + binding.first * page_size;
        let size = shared::file_size(backings, lease);
        let data = if size > offset { min(length, size - offset) } else { 0 };
        let backed = (data + page_size - 1) & ~(page_size - 1);
        let change = knix_pages::PageChange { action: knix_pages::MAP, range: binding.pages };
        var holes = knix_execution::PageArena {};
        if !with_holes(memory.file_holes, change, backed, holes) ||
           !knix_windows_page_reservation::clear(start + backed, binding.pages.limit) { return false; }
        memory.file_holes = holes;
        for i in (backed / page_size) as i64 {
            let page = start + (i as u64) * page_size;
            var info = knix_win::MemoryInfo {};
            if !knix_windows_page_reservation::query(page, info) { return false; }
            if info.kind == knix_windows_page_reservation::MEM_MAPPED { continue; }
            let lease_page = binding.first + (i as u64);
            if lease_page >= lease.pages { return false; }
            let section_page = shared::section_offset(lease, lease_page);
            if !knix_windows_page_reservation::map_shared(page, shared::section(backings, lease), section_page, lease.writable) ||
               !protect(knix_execution::PageRange { page, page + page_size },
                        knix_execution::page_permissions(memory.arena, page)) { return false; }
        }
    }
    memory.workspace_epoch = epoch;
    return true;
}

fn sync(memory: const knix_execution::GuestMemory&, mount: const knix_workspace_files::Mount&, backings: const shared::Backings&,
        address: u64, length: u64, flags: u64) -> i64 {
    if address % knix_execution::PAGE_SIZE != 0 || (flags & ~7) != 0 || (flags & 5) == 5 {
        return knix_abi::ERR_INVAL;
    }
    if length == 0 { return 0; }
    let range = knix_execution::arena_range(address, length);
    if range.limit == 0 || knix_execution::arena_access(memory.arena, range.start, 0) < range.limit - range.start {
        return knix_abi::ERR_NOMEM;
    }
    for binding in memory.shared_ranges.entries {
        let start = max(range.start, binding.pages.start);
        let limit = min(range.limit, binding.pages.limit);
        if start >= limit { continue; }
        let index = shared::lease_index(backings, binding.lease);
        if index < 0 { return knix_abi::ERR_IO; }
        if backings.leases[index].local_section != 0 { continue; }
        let offset = binding.first * knix_execution::PAGE_SIZE + start - binding.pages.start;
        let result = knix_workspace_files::sync_mapping(mount, binding.lease, offset, limit - start, (flags & 4) != 0);
        if result < 0 { return result; }
    }
    return 0;
}

fn apply(memory: knix_execution::GuestMemory&, code: knix_x64_code::CodeMap&,
         table: const knix_resources::DescriptorTable&, files: const knix_resources::VirtualFiles&,
         frame: const u64[:], mount: const knix_workspace_files::Mount&, backings: shared::Backings&,
         memfds: knix_windows_parity::MemFds&) -> i64, bool {
    var proposed = knix_execution::GuestMemory {};
    let ws_exec = knix_workspace_files::installed(mount) && mount.ro_mounts.records.len > 0;
    let change, validation = knix_pages::plan_change(memory, table, frame, proposed, knix_workspace_files::installed(mount), true, ws_exec);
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

    if change.action == knix_pages::PROTECT && (change.permissions & knix_execution::CAN_WRITE) != 0 {
        for binding in memory.shared_ranges.entries {
            if !knix_execution::overlaps(binding.pages, range) { continue; }
            let index = shared::lease_index(backings, binding.lease);
            if index < 0 { return 0, false; }
            if !backings.leases[index].writable { return knix_abi::ERR_ACCES, true; }
        }
    }
    if change.replace != 0 || change.action == knix_pages::UNMAP {
        proposed.shared_ranges = knix_execution::SharedRanges {};
        if !knix_execution::retain_shared_ranges(memory.shared_ranges, range, proposed.shared_ranges) {
            return knix_abi::ERR_NOMEM, true;
        }
    }

    if change.shared {
        if proposed.shared_ranges.entries.len == 128 { return knix_abi::ERR_NOMEM, true; }
        var lease_first: u64 = 0;
        var result: i64 = 0;
        if change.memfd >= 0 {
            result = knix_windows_parity::memfd_ensure_shared(memfds, backings, change.memfd, change.offset + length,
                                                              (change.permissions & knix_execution::CAN_WRITE) != 0);
            lease_first = change.offset / knix_execution::PAGE_SIZE;
        } else if change.workspace == 0 {
            result = shared::map_anonymous(backings, length, change.writable);
        } else {
            result = shared::map_file(backings, mount, change.workspace, change.offset,
                                      length / knix_execution::PAGE_SIZE, change.writable);
        }
        if result < 0 { return result, true; }
        proposed.shared_ranges.entries.push(knix_execution::SharedRange { range, result as u64, lease_first });
        if (change.replace != 0 && !knix_windows_page_reservation::clear(range.start, range.limit)) ||
           !refresh_shared(proposed, backings, true) { return 0, false; }
    } else if change.action == knix_pages::MAP {
        let snapshot = change.file >= 0;
        let workspace = change.workspace != 0;
        let memfd_map = change.memfd >= 0;
        let id = knix_resources::FileId { change.file };
        var loaded: u8[>..] = [];
        if workspace {
            let status = knix_workspace_files::load_mapping(mount, change.workspace, change.offset, length, loaded);
            if status < 0 { return status, true; }
        } else if memfd_map {
            loaded.resize(length as i64, 0);
            let got = knix_windows_parity::memfd_read_slice(memfds, backings, change.memfd, change.offset, loaded[..]);
            if got < 0 { return got, true; }
            loaded.resize(got, 0);
        }
        let data = if snapshot { knix_resources::file_bytes(files, id, change.offset, length as i64) } else { loaded[..] };
        let backed = if snapshot || workspace || memfd_map {
            knix_execution::page_range(knix_execution::GuestAddress {}, data.len as u64).limit
        } else { length };
        if executable {
            if snapshot {
                let file = knix_resources::file_bytes(files, id, 0, knix_resources::MAX_FILE_BYTES);
                if !prepare_executable(file, change, addition) { return knix_abi::ERR_ACCES, true; }
            } else if workspace && knix_workspace_files::is_ro_token(mount, change.workspace) {
                var full: u8[>..] = [];
                let fstatus = knix_workspace_files::load_mapping(mount, change.workspace, 0, knix_resources::MAX_FILE_BYTES as u64, full);
                if fstatus < 0 || !prepare_executable(full[..], change, addition) { return knix_abi::ERR_ACCES, true; }
            } else { return knix_abi::ERR_ACCES, true; }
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
