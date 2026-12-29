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

// The index and the mapped pages must consume exactly the same bytes.
fn prepare_mapped<Read>(file_size: i64, read: Read, change: knix_pages::PageChange,
                        data: const u8[:], code: knix_x64_code::CodeMap&) -> bool {
    var elf = knix_execution::LoadPlan {};
    var link = knix_elf::LinkInfo {};
    // An executable file mapping validates a segment and never follows PT_INTERP.
    if knix_elf::plan_reader(file_size, read, elf, link, knix_elf::INTERPRETER_BIAS, true) != 0 ||
       link.machine != knix_elf::X86_64 || link.load_bias == 0 {
        return false;
    }

    let map_start = change.offset;
    let map_limit = map_start + change.range.limit - change.range.start;
    for segment, index in elf.segments {
        if (segment.permissions & knix_execution::CAN_EXEC) == 0 || segment.file_size != segment.memory_size ||
           segment.file_size == 0 { continue; }
        let file_pages = knix_execution::page_range(knix_execution::GuestAddress { segment.file_offset }, segment.file_size);
        if file_pages.start != map_start { continue; }
        if file_pages.limit != map_limit {
            // glibc reserves the complete ET_DYN span using the first PT_LOAD
            // before replacing later segments and protecting alignment holes.
            if index != 0 || elf.segments.len < 2 || map_limit < file_pages.limit { continue; }
            let first = knix_execution::page_range(segment.address, segment.memory_size);
            let last = elf.segments[elf.segments.len - 1];
            let end = knix_execution::page_range(last.address, last.memory_size).limit;
            if map_limit - map_start != end - first.start { continue; }
        }
        let start = (segment.file_offset - map_start) as i64;
        let end = start + (segment.file_size as i64);
        if end > data.len { return false; }
        let address = change.range.start + segment.file_offset - map_start;
        return knix_x64_code::index(code, address, data[start..end]) && knix_x64_code::seal(code, false);
    }
    return false;
}

// Most ELF program headers fit in two pages. A nonstandard header table or
// PT_INTERP outside the prefix still goes through the bounded range reader.
fn prepare_workspace<Read>(file_size: u64, read: Read, change: knix_pages::PageChange,
                           loaded: u8[>..]&, code: knix_x64_code::CodeMap&) -> bool {
    if file_size > (knix_resources::MAX_FILE_BYTES as u64) || change.offset >= file_size ||
       change.range.limit <= change.range.start { return false; }
    let size = min(file_size - change.offset, change.range.limit - change.range.start) as i64;
    loaded.resize(size, 0);
    if !read(change.offset, loaded[..]) { return false; }
    var prefix: u8[8192] = [0; 8192];
    let count = min(change.offset, prefix.len as u64) as i64;
    if count != 0 && !read(0, prefix[..count]) { return false; }
    let metadata = fn[head: const u8[:] = prefix[..count], mapped: const u8[:] = loaded[..],
                      start: i64 = change.offset as i64, read: Read](offset: i64, bytes: u8[:]) -> bool {
        if offset < 0 { return false; }
        var used: i64 = 0;
        while used < bytes.len {
            let pos = offset + used;
            if pos < head.len {
                let n = min(head.len - pos, bytes.len - used);
                bytes[used..used + n].move_from(head[pos..pos + n]);
                used += n;
            } else if pos >= start && pos - start < mapped.len {
                let n = min(mapped.len - (pos - start), bytes.len - used);
                bytes[used..used + n].move_from(mapped[pos - start..pos - start + n]);
                used += n;
            } else {
                let n = if pos < start { min(start - pos, bytes.len - used) } else { bytes.len - used };
                if !read(pos as u64, bytes[used..used + n]) { return false; }
                used += n;
            }
        }
        return true;
    };
    return prepare_mapped(file_size as i64, metadata, change, loaded[..], code);
}

// Strip execute permission from the reservation beyond the validated
// segment. The host keeps all guest text non-executable under SFI.
fn restrict_text(arena: knix_execution::PageArena&, change: knix_pages::PageChange,
                 addition: const knix_x64_code::CodeMap&) -> bool {
    if addition.regions.len != 1 { return false; }
    let text = addition.regions[0];
    let pages = knix_execution::page_range(knix_execution::GuestAddress { text.address }, text.size as u64);
    if pages.start != change.range.start || pages.limit > change.range.limit { return false; }
    if pages.limit == change.range.limit { return true; }
    var result = knix_execution::PageArena {};
    let tail = knix_execution::PageRange { pages.limit, change.range.limit };
    if !knix_execution::with_page_change(arena, tail, change.permissions & ~knix_execution::CAN_EXEC, false, result) {
        return false;
    }
    arena = result;
    return true;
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
         memfds: knix_windows_parity::MemFds&, existing: u64 = 0) -> i64, bool {
    var proposed = knix_execution::GuestMemory {};
    let ws_exec = knix_workspace_files::installed(mount) && mount.ro_mounts.records.len > 0;
    let change, validation = knix_pages::plan_change(memory, table, frame, proposed, knix_workspace_files::installed(mount), true, ws_exec, true);
    if validation < 0 || change.range.limit == 0 { return validation, true; }

    let range = change.range;
    let length = range.limit - range.start;
    let executable = (change.permissions & knix_execution::CAN_EXEC) != 0;
    let sealing = change.action == knix_pages::PROTECT && executable &&
        knix_execution::arena_access(memory.arena, range.start, knix_execution::CAN_EXEC) < length;
    let removes_code = change.action != knix_pages::PROTECT || !executable || sealing;
    var addition = knix_x64_code::CodeMap { time_slicing: code.time_slicing };
    if sealing {
        // All guest threads are parked. Only read committed private data.
        // Host pages remain non-executable, including after the RX transition.
        if change.permissions != (knix_execution::CAN_READ | knix_execution::CAN_EXEC) ||
           !knix_execution::private_anonymous(memory.arena, range) ||
           knix_execution::arena_access(memory.arena, range.start, knix_execution::CAN_READ) < length {
            return knix_abi::ERR_ACCES, true;
        }
        if length > (knix_execution::MAX_IMAGE_BYTES as u64) { return knix_abi::ERR_NOMEM, true; }
        var bytes: u8[>..] = [];
        bytes.resize(length as i64, 0);
        knix_win::read_native_bytes(bytes[0], range.start, length);
        if !knix_x64_code::index_generated(addition, range.start, bytes[..]) {
            return knix_abi::ERR_ACCES, true;
        }
    }
    var remaining = code.regions.len;
    if removes_code {
        remaining = knix_x64_code::count_after_removal(code, range);
        if remaining < 0 { return knix_abi::ERR_ACCES, true; }
        if remaining + addition.regions.len > knix_x64_code::MAX_CODE_REGIONS { return knix_abi::ERR_NOMEM, true; }
    }

    if change.action == knix_pages::PROTECT && (change.permissions & knix_execution::CAN_WRITE) != 0 {
        for binding in memory.shared_ranges.entries {
            if !knix_execution::overlaps(binding.pages, range) { continue; }
            let index = shared::lease_index(backings, binding.lease);
            if index < 0 { return 0, false; }
            if binding.read_only || !backings.leases[index].writable { return knix_abi::ERR_ACCES, true; }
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
        if existing != 0 {
            let index = shared::lease_index(backings, existing);
            if index < 0 || backings.leases[index].ipc.size == 0 ||
               backings.leases[index].pages * shared::PAGE != length { return knix_abi::ERR_INVAL, true; }
            result = existing as i64;
        } else if change.memfd >= 0 {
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
        let read_only = existing != 0 && (change.permissions & knix_execution::CAN_WRITE) == 0;
        proposed.shared_ranges.entries.push(knix_execution::SharedRange { range, result as u64, lease_first, read_only });
        if (change.replace != 0 && !knix_windows_page_reservation::clear(range.start, range.limit)) ||
           !refresh_shared(proposed, backings, true) { return 0, false; }
    } else if change.action == knix_pages::MAP {
        let snapshot = change.file >= 0;
        let workspace = change.workspace != 0;
        let memfd_map = change.memfd >= 0;
        let id = knix_resources::FileId { change.file };
        var loaded: u8[>..] = [];
        if workspace && executable {
            if !knix_workspace_files::is_ro_token(mount, change.workspace) { return knix_abi::ERR_ACCES, true; }
            let info = knix_workspace_files::stat(mount, change.workspace, "", false, false);
            if info.result < 0 { return info.result, true; }
            let read = fn[mount: const knix_workspace_files::Mount&, token: u64 = change.workspace](
                    offset: u64, bytes: u8[:]) -> bool {
                return knix_workspace_files::read_range(mount, token, offset, bytes) == bytes.len;
            };
            if !prepare_workspace(info.size, read, change, loaded, addition) { return knix_abi::ERR_ACCES, true; }
        } else if workspace {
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
        if executable && !workspace {
            if !snapshot { return knix_abi::ERR_ACCES, true; }
            let file = knix_resources::file_bytes(files, id, 0, knix_resources::MAX_FILE_BYTES);
            let read = fn[file: const u8[:]](offset: i64, bytes: u8[:]) -> bool {
                if offset < 0 || offset > file.len || bytes.len > file.len - offset { return false; }
                bytes.move_from(file[offset..offset + bytes.len]);
                return true;
            };
            if !prepare_mapped(file.len, read, change, data, addition) { return knix_abi::ERR_ACCES, true; }
        }
        if executable && !restrict_text(proposed.arena, change, addition) { return knix_abi::ERR_ACCES, true; }
        if remaining + addition.regions.len > knix_x64_code::MAX_CODE_REGIONS ||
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

fn has_shared_overlap(memory: const knix_execution::GuestMemory&, start: u64, limit: u64) -> bool {
    let probe = knix_execution::PageRange { start, limit };
    for b in memory.shared_ranges.entries {
        if knix_execution::overlaps(b.pages, probe) { return true; }
    }
    return false;
}

fn apply_brk(memory: knix_execution::GuestMemory&, req_addr: u64, data_limit: u64, as_limit: u64) -> i64, bool {
    let page = knix_execution::PAGE_SIZE;
    if memory.brk_base == 0 {
        let base = knix_execution::default_brk_base(memory);
        memory.brk_base = base;
        memory.brk_current = base;
        memory.brk_mapped_end = base;
    }
    if req_addr == 0 || req_addr == memory.brk_current { return memory.brk_current as i64, true; }
    let limit = knix_execution::arena_end(memory);
    if req_addr < memory.brk_base || req_addr > limit || (req_addr - memory.brk_base) > data_limit {
        return memory.brk_current as i64, true;
    }
    let new_end = (req_addr + page - 1) & ~(page - 1);
    if new_end < req_addr || new_end > limit { return memory.brk_current as i64, true; }
    if new_end > memory.brk_mapped_end {
        let grow = knix_execution::PageRange { memory.brk_mapped_end, new_end };
        let delta = grow.limit - grow.start;
        if !knix_execution::free_range(memory.arena, grow) { return memory.brk_current as i64, true; }
        let mapped = knix_execution::total_mapped_bytes(memory);
        if delta > as_limit || mapped > as_limit - delta { return memory.brk_current as i64, true; }
        var next = knix_execution::PageArena {};
        if !knix_execution::with_mapping(memory.arena, grow, knix_execution::CAN_READ | knix_execution::CAN_WRITE, next, limit) {
            return memory.brk_current as i64, true;
        }
        if !knix_windows_page_reservation::commit(grow.start, delta) { return 0, false; }
        memory.arena = next;
        memory.brk_mapped_end = new_end;
        memory.brk_current = req_addr;
        return memory.brk_current as i64, true;
    }
    if new_end < memory.brk_mapped_end {
        let shrink = knix_execution::PageRange { new_end, memory.brk_mapped_end };
        var next = knix_execution::PageArena {};
        if !knix_execution::with_page_change(memory.arena, shrink, 0, true, next) {
            return memory.brk_current as i64, true;
        }
        if !knix_windows_page_reservation::clear(shrink.start, shrink.limit) { return 0, false; }
        memory.arena = next;
        memory.brk_mapped_end = new_end;
        memory.brk_current = req_addr;
        return memory.brk_current as i64, true;
    }
    memory.brk_current = req_addr;
    return memory.brk_current as i64, true;
}

fn apply_mremap(memory: knix_execution::GuestMemory&, code: knix_x64_code::CodeMap&,
                old_addr: u64, old_size: u64, new_size: u64, flags: u64, new_addr: u64,
                as_limit: u64) -> i64, bool {
    let page = knix_execution::PAGE_SIZE;
    if old_addr % page != 0 || (flags & ~7) != 0 || old_size == 0 || new_size == 0 {
        return knix_abi::ERR_INVAL, true;
    }
    let maymove = (flags & 1) != 0;
    let fixed = (flags & 2) != 0;
    let dontunmap = (flags & 4) != 0;
    if (fixed || dontunmap) && !maymove { return knix_abi::ERR_INVAL, true; }
    let limit = knix_execution::arena_end(memory);
    let old_range = knix_execution::arena_range(old_addr, old_size, limit);
    if old_range.limit == 0 || knix_execution::arena_access(memory.arena, old_range.start, 0) < old_range.limit - old_range.start {
        return knix_abi::ERR_FAULT, true;
    }
    let old_len = old_range.limit - old_range.start;
    if new_size > limit - knix_execution::ARENA_START { return knix_abi::ERR_NOMEM, true; }
    let new_len = (new_size + page - 1) & ~(page - 1);
    if new_len < new_size { return knix_abi::ERR_NOMEM, true; }
    if dontunmap && old_len != new_len { return knix_abi::ERR_INVAL, true; }
    let perms = knix_execution::page_permissions(memory.arena, old_range.start);
    if !fixed && !dontunmap && new_len == old_len { return old_addr as i64, true; }
    if !fixed && !dontunmap && new_len < old_len {
        let tail = knix_execution::PageRange { old_range.start + new_len, old_range.limit };
        var next = knix_execution::PageArena {};
        var holes = knix_execution::PageArena {};
        let remaining = knix_x64_code::count_after_removal(code, tail);
        if remaining < 0 { return knix_abi::ERR_ACCES, true; }
        if !knix_execution::with_page_change(memory.arena, tail, 0, true, next) ||
           !with_holes(memory.file_holes, knix_pages::PageChange { action: knix_pages::UNMAP, range: tail }, 0, holes) {
            return knix_abi::ERR_NOMEM, true;
        }
        var sh = knix_execution::SharedRanges {};
        if !knix_execution::retain_shared_ranges(memory.shared_ranges, tail, sh) { return knix_abi::ERR_NOMEM, true; }
        if !knix_windows_page_reservation::clear(tail.start, tail.limit) { return 0, false; }
        if remaining != code.regions.len {
            let empty = knix_x64_code::CodeMap { time_slicing: code.time_slicing };
            knix_x64_code::replace(code, tail, empty);
        }
        memory.arena = next;
        memory.file_holes = holes;
        memory.shared_ranges = sh;
        return old_addr as i64, true;
    }
    // shortcut: moving shared file/anonymous mappings is rejected with EINVAL; anonymous private mappings support full in-place/move/fixed/dontunmap.
    if has_shared_overlap(memory, old_range.start, old_range.limit) { return knix_abi::ERR_INVAL, true; }
    if (perms & knix_execution::CAN_EXEC) != 0 { return knix_abi::ERR_ACCES, true; }
    let mapped = knix_execution::total_mapped_bytes(memory);
    if !fixed && !dontunmap && new_len > old_len && old_range.limit <= limit && new_len - old_len <= limit - old_range.limit {
        let grow = knix_execution::PageRange { old_range.limit, old_range.start + new_len };
        let delta = grow.limit - grow.start;
        if knix_execution::free_range(memory.arena, grow) {
            if delta > as_limit || mapped > as_limit - delta { return knix_abi::ERR_NOMEM, true; }
            var next = knix_execution::PageArena {};
            if knix_execution::with_mapping(memory.arena, grow, perms, next, limit) {
                if !knix_windows_page_reservation::commit(grow.start, delta) || !protect(grow, perms) { return 0, false; }
                memory.arena = next;
                return old_addr as i64, true;
            }
        }
    }
    if !maymove { return knix_abi::ERR_NOMEM, true; }
    var dst_range = knix_execution::PageRange {};
    if fixed {
        dst_range = knix_execution::arena_range(new_addr, new_len, limit);
        if dst_range.limit == 0 || knix_execution::overlaps(old_range, dst_range) { return knix_abi::ERR_INVAL, true; }
        if knix_x64_code::count_after_removal(code, dst_range) < 0 { return knix_abi::ERR_ACCES, true; }
    } else {
        dst_range = knix_execution::next_range(memory.arena, 0, new_len, limit);
        if dst_range.limit == 0 { return knix_abi::ERR_NOMEM, true; }
    }
    let add_bytes: u64 = if dontunmap { new_len } else if new_len > old_len { new_len - old_len } else { 0 };
    if add_bytes > as_limit || mapped > as_limit - add_bytes { return knix_abi::ERR_NOMEM, true; }
    var after = memory.arena;
    var holes = memory.file_holes;
    var sh = memory.shared_ranges;
    if !dontunmap {
        var cleared = knix_execution::PageArena {};
        var ch = knix_execution::PageArena {};
        if !knix_execution::with_page_change(after, old_range, 0, true, cleared) ||
           !with_holes(holes, knix_pages::PageChange { action: knix_pages::UNMAP, range: old_range }, 0, ch) {
            return knix_abi::ERR_NOMEM, true;
        }
        after = cleared;
        holes = ch;
    }
    if fixed {
        var cleared = knix_execution::PageArena {};
        var ch = knix_execution::PageArena {};
        var next_sh = knix_execution::SharedRanges {};
        if !knix_execution::with_page_change(after, dst_range, 0, true, cleared) ||
           !with_holes(holes, knix_pages::PageChange { action: knix_pages::UNMAP, range: dst_range }, 0, ch) ||
           !knix_execution::retain_shared_ranges(sh, dst_range, next_sh) {
            return knix_abi::ERR_NOMEM, true;
        }
        after = cleared;
        holes = ch;
        sh = next_sh;
        if !knix_windows_page_reservation::clear(dst_range.start, dst_range.limit) { return 0, false; }
        let rem = knix_x64_code::count_after_removal(code, dst_range);
        if rem >= 0 && rem != code.regions.len {
            let empty = knix_x64_code::CodeMap { time_slicing: code.time_slicing };
            knix_x64_code::replace(code, dst_range, empty);
        }
    }
    var next = knix_execution::PageArena {};
    if !knix_execution::with_mapping(after, dst_range, perms, next, limit) { return knix_abi::ERR_NOMEM, true; }
    if !knix_windows_page_reservation::commit(dst_range.start, new_len) { return 0, false; }
    let copy_len = min(old_len, new_len);
    var buf: u8[4096] = [0; 4096];
    var off: u64 = 0;
    while off < copy_len {
        let chunk = min(copy_len - off, 4096) as i64;
        if (perms & knix_execution::CAN_READ) != 0 &&
           knix_execution::arena_access(memory.file_holes, old_range.start + off, 0) == 0 {
            knix_win::read_native_bytes(buf[0], old_range.start + off, chunk as u64);
            knix_win::copy_native_bytes(dst_range.start + off, buf[0], chunk as u64);
        }
        off += chunk as u64;
    }
    if !protect(dst_range, perms) { return 0, false; }
    if !dontunmap {
        if !knix_windows_page_reservation::clear(old_range.start, old_range.limit) { return 0, false; }
    } else if (perms & knix_execution::CAN_WRITE) != 0 {
        var zeros: u8[4096] = [0; 4096];
        var zoff: u64 = 0;
        while zoff < old_len {
            let chunk = min(old_len - zoff, 4096) as i64;
            knix_win::copy_native_bytes(old_range.start + zoff, zeros[0], chunk as u64);
            zoff += chunk as u64;
        }
    }
    memory.arena = next;
    memory.file_holes = holes;
    memory.shared_ranges = sh;
    return dst_range.start as i64, true;
}

fn apply_madvise(memory: const knix_execution::GuestMemory&, addr: u64, length: u64, advice: u64) -> i64 {
    let page = knix_execution::PAGE_SIZE;
    if addr % page != 0 { return knix_abi::ERR_INVAL; }
    let valid = advice <= 4 || advice == 8 || (advice >= 10 && advice <= 23);
    if !valid { return knix_abi::ERR_INVAL; }
    if length == 0 { return 0; }
    if length > knix_execution::USER_END || addr > knix_execution::USER_END - length { return knix_abi::ERR_NOMEM; }
    let aligned = (length + page - 1) & ~(page - 1);
    if aligned < length { return knix_abi::ERR_NOMEM; }
    let limit = knix_execution::arena_end(memory);
    let in_arena = addr >= knix_execution::ARENA_START && addr < limit;
    if in_arena {
        let rng = knix_execution::arena_range(addr, aligned, limit);
        if rng.limit == 0 || knix_execution::arena_access(memory.arena, rng.start, 0) < rng.limit - rng.start {
            return knix_abi::ERR_NOMEM;
        }
        if advice == 4 {
            var zeros: u8[4096] = [0; 4096];
            var cur = rng.start;
            while cur < rng.limit {
                if !has_shared_overlap(memory, cur, cur + page) &&
                   knix_execution::arena_access(memory.file_holes, cur, 0) == 0 &&
                   knix_execution::arena_access(memory.arena, cur, knix_execution::CAN_WRITE) >= page {
                    knix_win::copy_native_bytes(cur, zeros[0], page);
                }
                cur += page;
            }
        }
        return 0;
    }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, 0) < length {
        return knix_abi::ERR_NOMEM;
    }
    return 0;
}
