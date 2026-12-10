import std;
import application.guest_memory;
import application.linux_calls;
import application.page_requests;
import application.ro_mount_io;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import platform.linux_ro_mounts;
import shim.linux_x86_64.syscall;

namespace knix_pages;

fn apply(pid: i32, memory: knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
         ro_mounts: const knix_ro_mount_io::HostMounts&, frame: const u64[:], deadline: i64, machine: u16,
         out_change: PageChange&) -> i64, i32 {
    out_change = PageChange {};
    var proposed = knix_execution::GuestMemory {};
    var change, validation = plan_change(memory, table, frame, proposed, true, true, false);
    if validation < 0 || change.range.limit == 0 { return validation, 0; }

    if change.action == MAP && change.host_ro_slot >= 0 {
        let slot = change.host_ro_slot;
        if slot < 0 || slot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[slot] < 0 {
            return knix_abi::ERR_BADF, 0;
        }
        let mount_idx = ro_mounts.open_mounts[slot];
        if !knix_ro_mount_io::is_read_only(ro_mounts, mount_idx) &&
           (change.permissions & knix_execution::CAN_EXEC) != 0 {
            return knix_abi::ERR_ACCES, 0;
        }
        if change.shared && change.writable && knix_ro_mount_io::is_read_only(ro_mounts, mount_idx) {
            return knix_abi::ERR_ACCES, 0;
        }
        if change.shared && mount_idx == knix_ro_mount_io::MEMFD_MOUNT {
            let seals = knix_linux_ro_mounts::fcntl_cmd(ro_mounts.open_fds[slot], 1034, 0);
            if seals >= 0 && (seals & 8) != 0 {
                if (change.permissions & knix_execution::CAN_WRITE) != 0 { return knix_abi::ERR_PERM, 0; }
                change.writable = false;
            }
        }
        let result, status = apply_host_ro_map(pid, ro_mounts, change, deadline, machine);
        if status < 0 { return 0, status; }
        if change.replace != 0 && result < 0 { return 0, result as i32; }
        if result >= 0 {
            memory = proposed;
            out_change = change;
        }
        return result, 0;
    }

    let result, status = apply_change(pid, change, deadline, machine);
    if status < 0 { return 0, status; }
    // A failed change can have affected some VMAs. Terminate the worker
    // instead of resuming it with a page table that may differ from ours.
    if (change.action != MAP || change.replace != 0) && result < 0 { return 0, result as i32; }
    if result >= 0 {
        memory = proposed;
        out_change = change;
    }
    return result, 0;
}

fn apply_host_ro_map(pid: i32, ro_mounts: const knix_ro_mount_io::HostMounts&,
                     change: PageChange, deadline: i64, machine: u16) -> i64, i32 {
    let slot = change.host_ro_slot;
    if slot < 0 || slot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[slot] < 0 {
        return knix_abi::ERR_BADF, 0;
    }
    let host_fd = ro_mounts.open_fds[slot];
    var st = knix_linux_ro_mounts::HostStat {};
    let st_rc = knix_ro_mount_io::refresh_stat(ro_mounts, slot, st);
    if st_rc < 0 { return st_rc as i64, 0; }
    let file_size = st.size;
    let length = change.range.limit - change.range.start;
    let native_protection = (((change.permissions & 1) << 2) | (change.permissions & 2) |
                             ((change.permissions & 4) >> 2)) as u64;
    var result: i64 = 0;
    // Map anonymous RW inside the arena (zero child fds, strict seccomp preserved), populate, then lock down.
    // Non-writable MAP_SHARED uses MAP_PRIVATE in the worker so controller FOLL_FORCE refreshes work on PROT_READ VMAs.
    let status = knix_linux_calls::pages(pid, machine, MAP, change.range.start, length, 3,
                                         -1, 0, change.replace, deadline, result, change.shared && change.writable);
    if status < 0 || result < 0 { return result, status; }
    if file_size > 0 && change.offset < (file_size as u64) {
        let to_copy = min(length, (file_size as u64) - change.offset);
        var chunk: u8[65536] = [0; 65536];
        var copied: u64 = 0;
        while copied < to_copy {
            let want = min(to_copy - copied, chunk.len) as i64;
            let got = knix_linux_ro_mounts::read_at(host_fd, chunk[..want], (change.offset + copied) as i64);
            if got == -4 { continue; }
            if got < 0 { return 0, got as i32; }
            if got == 0 { break; }
            if knix_memory::write(pid, change.range.start + copied, chunk[..got]) != got {
                return 0, knix_abi::ERR_IO as i32;
            }
            copied += got as u64;
        }
    }
    if native_protection != 3 {
        var prot_result: i64 = 0;
        let prot_status = knix_linux_calls::pages(pid, machine, PROTECT, change.range.start, length,
                                                  native_protection, -1, 0, 0, deadline, prot_result);
        if prot_status < 0 { return 0, prot_status; }
        if prot_result < 0 { return 0, prot_result as i32; }
    }
    return result, 0;
}

fn apply_change(pid: i32, change: PageChange, deadline: i64, machine: u16) -> i64, i32 {
    let length = change.range.limit - change.range.start;
    let native_protection = (((change.permissions & 1) << 2) | (change.permissions & 2) |
                             ((change.permissions & 4) >> 2)) as u64;
    var result: i64 = 0;
    let status = knix_linux_calls::pages(pid, machine, change.action, change.range.start, length, native_protection,
                                        change.file, change.offset, change.replace, deadline, result, change.shared);
    return result, status;
}

fn apply_brk(pid: i32, memory: knix_execution::GuestMemory&, req_addr: u64,
             data_limit: u64, as_limit: u64, deadline: i64, machine: u16) -> i64, i32 {
    let page = knix_execution::PAGE_SIZE;
    if memory.brk_base == 0 {
        let base = knix_execution::default_brk_base(memory);
        memory.brk_base = base;
        memory.brk_current = base;
        memory.brk_mapped_end = base;
    }
    if req_addr == 0 || req_addr == memory.brk_current { return memory.brk_current as i64, 0; }
    let limit = knix_execution::arena_end(memory);
    if req_addr < memory.brk_base || req_addr > limit || (req_addr - memory.brk_base) > data_limit {
        return memory.brk_current as i64, 0;
    }
    let new_end = (req_addr + page - 1) & ~(page - 1);
    if new_end < req_addr || new_end > limit { return memory.brk_current as i64, 0; }
    if new_end > memory.brk_mapped_end {
        let grow = knix_execution::PageRange { memory.brk_mapped_end, new_end };
        let delta = grow.limit - grow.start;
        if !knix_execution::free_range(memory.arena, grow) { return memory.brk_current as i64, 0; }
        let mapped = knix_execution::total_mapped_bytes(memory);
        if delta > as_limit || mapped > as_limit - delta { return memory.brk_current as i64, 0; }
        var next = knix_execution::PageArena {};
        if !knix_execution::with_mapping(memory.arena, grow, knix_execution::CAN_READ | knix_execution::CAN_WRITE, next, limit) {
            return memory.brk_current as i64, 0;
        }
        var res: i64 = 0;
        let st = knix_linux_calls::pages(pid, machine, MAP, grow.start, delta, 3, -1, 0, 0, deadline, res, false);
        if st < 0 { return 0, st; }
        if res < 0 { return memory.brk_current as i64, 0; }
        memory.arena = next;
        memory.brk_mapped_end = new_end;
        memory.brk_current = req_addr;
        return memory.brk_current as i64, 0;
    }
    if new_end < memory.brk_mapped_end {
        let shrink = knix_execution::PageRange { new_end, memory.brk_mapped_end };
        var next = knix_execution::PageArena {};
        if !knix_execution::with_page_change(memory.arena, shrink, 0, true, next) {
            return memory.brk_current as i64, 0;
        }
        var res: i64 = 0;
        let st = knix_linux_calls::pages(pid, machine, UNMAP, shrink.start, shrink.limit - shrink.start, 0, -1, 0, 0, deadline, res, false);
        if st < 0 { return 0, st; }
        if res < 0 { return 0, res as i32; }
        memory.arena = next;
        memory.brk_mapped_end = new_end;
        memory.brk_current = req_addr;
        return memory.brk_current as i64, 0;
    }
    memory.brk_current = req_addr;
    return memory.brk_current as i64, 0;
}

fn apply_mremap(pid: i32, memory: knix_execution::GuestMemory&, frame: const u64[:],
                as_limit: u64, deadline: i64, machine: u16, is_shared_region: bool) -> i64, i32 {
    let page = knix_execution::PAGE_SIZE;
    let old_addr = frame[1];
    let old_size = frame[2];
    let new_size = frame[3];
    let flags = frame[4];
    let new_addr = frame[5];
    if old_addr % page != 0 || (flags & ~7) != 0 || old_size == 0 || new_size == 0 {
        return knix_abi::ERR_INVAL, 0;
    }
    let maymove = (flags & 1) != 0;
    let fixed = (flags & 2) != 0;
    let dontunmap = (flags & 4) != 0;
    if (fixed || dontunmap) && !maymove { return knix_abi::ERR_INVAL, 0; }
    let limit = knix_execution::arena_end(memory);
    let old_range = knix_execution::arena_range(old_addr, old_size, limit);
    if old_range.limit == 0 || knix_execution::arena_access(memory.arena, old_range.start, 0) < old_range.limit - old_range.start {
        return knix_abi::ERR_FAULT, 0;
    }
    let old_len = old_range.limit - old_range.start;
    if new_size > limit - knix_execution::ARENA_START { return knix_abi::ERR_NOMEM, 0; }
    let new_len = (new_size + page - 1) & ~(page - 1);
    if new_len < new_size { return knix_abi::ERR_NOMEM, 0; }
    if dontunmap && old_len != new_len { return knix_abi::ERR_INVAL, 0; }
    let perms = knix_execution::page_permissions(memory.arena, old_range.start);
    let native_prot = (((perms & 1) << 2) | (perms & 2) | ((perms & 4) >> 2)) as u64;
    if !fixed && !dontunmap && new_len == old_len { return old_addr as i64, 0; }
    if !fixed && !dontunmap && new_len < old_len {
        let tail = knix_execution::PageRange { old_range.start + new_len, old_range.limit };
        var next = knix_execution::PageArena {};
        if !knix_execution::with_page_change(memory.arena, tail, 0, true, next) { return knix_abi::ERR_NOMEM, 0; }
        var res: i64 = 0;
        let st = knix_linux_calls::pages(pid, machine, UNMAP, tail.start, tail.limit - tail.start, 0, -1, 0, 0, deadline, res, false);
        if st < 0 { return 0, st; }
        if res < 0 { return 0, res as i32; }
        memory.arena = next;
        return old_addr as i64, 0;
    }
    // shortcut: moving shared file/anonymous mappings is rejected with ENOSYS/EINVAL; anonymous private mappings support full in-place/move/fixed/dontunmap.
    if is_shared_region { return knix_abi::ERR_INVAL, 0; }
    if (perms & knix_execution::CAN_EXEC) != 0 { return knix_abi::ERR_ACCES, 0; }
    let mapped = knix_execution::total_mapped_bytes(memory);
    if !fixed && !dontunmap && new_len > old_len && old_range.limit <= limit && new_len - old_len <= limit - old_range.limit {
        let grow = knix_execution::PageRange { old_range.limit, old_range.start + new_len };
        let delta = grow.limit - grow.start;
        if knix_execution::free_range(memory.arena, grow) {
            if delta > as_limit || mapped > as_limit - delta { return knix_abi::ERR_NOMEM, 0; }
            var next = knix_execution::PageArena {};
            if knix_execution::with_mapping(memory.arena, grow, perms, next, limit) {
                var res: i64 = 0;
                let st = knix_linux_calls::pages(pid, machine, MAP, grow.start, delta, native_prot, -1, 0, 0, deadline, res, false);
                if st < 0 { return 0, st; }
                if res >= 0 {
                    memory.arena = next;
                    return old_addr as i64, 0;
                }
            }
        }
    }
    if !maymove { return knix_abi::ERR_NOMEM, 0; }
    var dst_range = knix_execution::PageRange {};
    var replace: i32 = 0;
    if fixed {
        dst_range = knix_execution::arena_range(new_addr, new_len, limit);
        if dst_range.limit == 0 || knix_execution::overlaps(old_range, dst_range) { return knix_abi::ERR_INVAL, 0; }
        replace = 1;
    } else {
        dst_range = knix_execution::next_range(memory.arena, 0, new_len, limit);
        if dst_range.limit == 0 { return knix_abi::ERR_NOMEM, 0; }
    }
    let add_bytes: u64 = if dontunmap { new_len } else if new_len > old_len { new_len - old_len } else { 0 };
    if add_bytes > as_limit || mapped > as_limit - add_bytes { return knix_abi::ERR_NOMEM, 0; }
    var after = memory.arena;
    if !dontunmap {
        var cleared = knix_execution::PageArena {};
        if !knix_execution::with_page_change(after, old_range, 0, true, cleared) { return knix_abi::ERR_NOMEM, 0; }
        after = cleared;
    }
    if fixed {
        var cleared = knix_execution::PageArena {};
        if !knix_execution::with_page_change(after, dst_range, 0, true, cleared) { return knix_abi::ERR_NOMEM, 0; }
        after = cleared;
    }
    var next = knix_execution::PageArena {};
    if !knix_execution::with_mapping(after, dst_range, perms, next, limit) { return knix_abi::ERR_NOMEM, 0; }
    var map_res: i64 = 0;
    let map_st = knix_linux_calls::pages(pid, machine, MAP, dst_range.start, new_len, 3, -1, 0, replace, deadline, map_res, false);
    if map_st < 0 { return 0, map_st; }
    if map_res < 0 { return if replace != 0 { 0 } else { map_res }, if replace != 0 { map_res as i32 } else { 0 }; }
    let copy_len = min(old_len, new_len);
    var buf: u8[4096] = [0; 4096];
    var off: u64 = 0;
    while off < copy_len {
        let chunk = min(copy_len - off, 4096) as i64;
        if (perms & knix_execution::CAN_READ) != 0 &&
           knix_memory::read(pid, old_range.start + off, buf[..chunk]) == chunk {
            knix_memory::write(pid, dst_range.start + off, buf[..chunk]);
        }
        off += chunk as u64;
    }
    if native_prot != 3 {
        var pr: i64 = 0;
        let ps = knix_linux_calls::pages(pid, machine, PROTECT, dst_range.start, new_len, native_prot, -1, 0, 0, deadline, pr, false);
        if ps < 0 { return 0, ps; }
        if pr < 0 { return 0, pr as i32; }
    }
    if !dontunmap {
        var ur: i64 = 0;
        let us = knix_linux_calls::pages(pid, machine, UNMAP, old_range.start, old_len, 0, -1, 0, 0, deadline, ur, false);
        if us < 0 { return 0, us; }
        if ur < 0 { return 0, ur as i32; }
    } else if (perms & knix_execution::CAN_WRITE) != 0 {
        var zeros: u8[4096] = [0; 4096];
        var zoff: u64 = 0;
        while zoff < old_len {
            let chunk = min(old_len - zoff, 4096) as i64;
            knix_memory::write(pid, old_range.start + zoff, zeros[..chunk]);
            zoff += chunk as u64;
        }
    }
    memory.arena = next;
    return dst_range.start as i64, 0;
}

fn apply_madvise<IsShared>(pid: i32, memory: const knix_execution::GuestMemory&,
                           addr: u64, length: u64, advice: u64, is_shared: IsShared) -> i64 {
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
                if !is_shared(cur) &&
                   knix_execution::arena_access(memory.arena, cur, knix_execution::CAN_WRITE) >= page {
                    knix_memory::write(pid, cur, zeros[..]);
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
