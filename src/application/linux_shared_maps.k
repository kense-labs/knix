import std;
import os;
import application.futex;
import application.guest_memory;
import application.linux_calls;
import application.linux_processes;
import application.page_requests;
import application.ro_mount_io;
import application.robust_futex;
import domain.execution.address_space;
import domain.execution.futex_priority;
import domain.execution.page_arena;
import domain.execution.process_group;
import domain.execution.thread_group;
import domain.resources.descriptor_table;
import platform.linux_ptrace;
import platform.linux_ro_mounts;
import platform.native;
import shim.elf64;
import shim.linux_clock;
import shim.linux_x86_64.syscall;

namespace knix_linux_shared;

let PAGE: u64 = knix_execution::PAGE_SIZE;
let MS_ASYNC: u64 = 1;
let MS_INVALIDATE: u64 = 2;
let MS_SYNC: u64 = 4;
let FUTEX_THREAD_SLOTS: i64 = knix_execution::PROCESS_LIMIT * knix_execution::THREAD_LIMIT;

struct SharedRegion {
    active: bool = false,
    proc_idx: i64 = 0,
    start: u64 = 0,
    limit: u64 = 0,
    object_id: u64 = 0,
    file_offset: u64 = 0,
    writable: bool = false,
    is_file: bool = false,
    mount_idx: i64 = -1,
    host_inode: u64 = 0,
    host_fd: i32 = -1,
}

struct InodeObject {
    mount_idx: i64 = -1,
    host_inode: u64 = 0,
    object_id: u64 = 0,
}

// shortcut: file-backed MAP_SHARED aliases sync via controller diff-sync at syscall boundaries; pass host fds only if zero-syscall intra-process aliasing is needed.
root struct SharedMapTable {
    regions: SharedRegion[>..] = [],
    inodes: InodeObject[>..] = [],
    next_object_id: u64 = 1,
    file_region_count: i64 = 0,
    next_wait_order: u64 = 1,
    machine: u16 = 0,
    deadline: i64 = 0,
}

fn close_all(maps: SharedMapTable&) {
    for r in maps.regions {
        if r.active && r.host_fd >= 0 {
            knix_linux_ro_mounts::close_fd(r.host_fd);
        }
    }
    maps.regions.clear();
    maps.inodes.clear();
    maps.file_region_count = 0;
}

fn inode_object_id(maps: SharedMapTable&, mount_idx: i64, host_inode: u64) -> u64 {
    for item in maps.inodes {
        if item.mount_idx == mount_idx && item.host_inode == host_inode {
            return item.object_id;
        }
    }
    let id = maps.next_object_id;
    maps.next_object_id += 1;
    maps.inodes.push(InodeObject { mount_idx: mount_idx, host_inode: host_inode, object_id: id });
    return id;
}

fn dup_cloexec(fd: i32) -> i32 {
    if fd < 0 { return -1; }
    let duped = knix_linux_ro_mounts::fcntl_cmd(fd, knix_linux_ro_mounts::F_DUPFD_CLOEXEC, 3);
    return if duped < 0 { -1 } else { duped as i32 };
}

fn push_region(maps: SharedMapTable&, region: SharedRegion) {
    if region.is_file { maps.file_region_count += 1; }
    for i in maps.regions.len {
        if !maps.regions[i].active {
            maps.regions[i] = region;
            return;
        }
    }
    maps.regions.push(region);
}

fn drop_region(maps: SharedMapTable&, idx: i64) {
    let r = maps.regions[idx];
    if !r.active { return; }
    if r.host_fd >= 0 { knix_linux_ro_mounts::close_fd(r.host_fd); }
    if r.is_file && maps.file_region_count > 0 { maps.file_region_count -= 1; }
    maps.regions[idx] = SharedRegion {};
}

fn has_writable_inode(maps: const SharedMapTable&, mount_idx: i64, host_inode: u64) -> bool {
    if maps.file_region_count == 0 { return false; }
    for r in maps.regions {
        if r.active && r.is_file && r.writable && r.mount_idx == mount_idx && r.host_inode == host_inode {
            return true;
        }
    }
    return false;
}

fn write_guest_force(maps: const SharedMapTable&, pid: i32, memory: const knix_execution::GuestMemory&,
                     addr: u64, data: const u8[:]) -> bool {
    if data.len == 0 { return true; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_WRITE) >= (data.len as u64) {
        return knix_memory::write(pid, addr, data) == data.len;
    }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_READ) < (data.len as u64) {
        return false;
    }
    var off: i64 = 0;
    var ok = true;
    while off < data.len {
        let cur = addr + (off as u64);
        let aligned = cur & ~7;
        let shift = (cur & 7) as i64;
        let take = min(8 - shift, data.len - off);
        var word: u64 = 0;
        if take < 8 {
            let existing, st = knix_ptrace::peek_word(pid, aligned);
            if st != 0 { ok = false; break; }
            word = existing;
        }
        for b in take {
            let bit = ((shift + b) * 8) as u64;
            word = (word & ~((255 as u64) << bit)) | ((data[off + b] as u64) << bit);
        }
        if knix_ptrace::poke_word(pid, aligned, word) != 0 { ok = false; break; }
        off += take;
    }
    if ok { return true; }
    // Fallback for VM_SHARED PROT_READ pages where kernel FOLL_FORCE rejects PTRACE_POKEDATA:
    // briefly elevate page protection to RW, write, then restore original protection.
    if maps.machine == 0 { return false; }
    let page_start = addr & ~(PAGE - 1);
    let page_end = (addr + (data.len as u64) + PAGE - 1) & ~(PAGE - 1);
    let length = page_end - page_start;
    var tmp_res: i64 = 0;
    if knix_linux_calls::pages(pid, maps.machine, knix_pages::PROTECT, page_start, length, 3,
                               -1, 0, 0, maps.deadline, tmp_res) < 0 || tmp_res < 0 {
        return false;
    }
    let wrote = knix_memory::write(pid, addr, data) == data.len;
    let perm = knix_execution::page_permissions(memory.arena, page_start);
    let native_prot = (((perm & 1) << 2) | (perm & 2) | ((perm & 4) >> 2)) as u64;
    knix_linux_calls::pages(pid, maps.machine, knix_pages::PROTECT, page_start, length, native_prot,
                            -1, 0, 0, maps.deadline, tmp_res);
    return wrote;
}

fn propagate_file_page(maps: const SharedMapTable&, pool: const knix_linux_procs::ProcessPool&,
                       mount_idx: i64, host_inode: u64, file_off: u64, data: const u8[:],
                       skip_proc: i64, skip_start: u64) {
    let page_end = file_off + (data.len as u64);
    for other in maps.regions {
        if !other.active || !other.is_file { continue; }
        if other.mount_idx != mount_idx || other.host_inode != host_inode { continue; }
        if other.proc_idx == skip_proc && other.start == skip_start { continue; }
        if other.proc_idx < 0 || other.proc_idx >= pool.entries.len || !pool.entries[other.proc_idx].alive { continue; }
        let o_len = other.limit - other.start;
        let o_end = other.file_offset + o_len;
        if page_end <= other.file_offset || file_off >= o_end { continue; }
        let lo = max(file_off, other.file_offset);
        let hi = min(page_end, o_end);
        let dst = other.start + (lo - other.file_offset);
        let src_off = (lo - file_off) as i64;
        let count = (hi - lo) as i64;
        write_guest_force(maps, pool.entries[other.proc_idx].host_pid, pool.entries[other.proc_idx].memory,
                          dst, data[src_off..src_off + count]);
    }
}

fn sync_process_file_maps(maps: const SharedMapTable&, pool: const knix_linux_procs::ProcessPool&, proc_idx: i64) {
    if maps.file_region_count == 0 { return; }
    if proc_idx < 0 || proc_idx >= pool.entries.len || !pool.entries[proc_idx].alive { return; }
    let pid = pool.entries[proc_idx].host_pid;
    let memory: const knix_execution::GuestMemory& = pool.entries[proc_idx].memory;
    var guest_buf: u8[4096] = [0; 4096];
    var disk_buf: u8[4096] = [0; 4096];
    for r in maps.regions {
        if !r.active || !r.is_file || !r.writable || r.proc_idx != proc_idx || r.host_fd < 0 { continue; }
        var st = knix_linux_ro_mounts::HostStat {};
        if knix_linux_ro_mounts::fstat_fd(r.host_fd, st) < 0 || st.size <= 0 { continue; }
        let file_size = st.size as u64;
        var addr = r.start;
        while addr < r.limit {
            let foff = r.file_offset + (addr - r.start);
            if foff >= file_size { break; }
            let valid = min(PAGE, file_size - foff) as i64;
            if knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_WRITE) >= (valid as u64) &&
               knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_READ) >= (valid as u64) &&
               knix_memory::read(pid, addr, guest_buf[..valid]) == valid {
                for i in valid { disk_buf[i] = 0; }
                let got = knix_linux_ro_mounts::read_at(r.host_fd, disk_buf[..valid], foff as i64);
                let disk_len = if got > 0 { got } else { 0 };
                var dirty = disk_len < valid;
                if !dirty {
                    for i in valid {
                        if guest_buf[i] != disk_buf[i] { dirty = true; break; }
                    }
                }
                if dirty {
                    var written: i64 = 0;
                    while written < valid {
                        let w = knix_linux_ro_mounts::write_at(r.host_fd, guest_buf[written..valid], (foff as i64) + written);
                        if w == knix_abi::ERR_INTR { continue; }
                        if w <= 0 { break; }
                        written += w;
                    }
                    propagate_file_page(maps, pool, r.mount_idx, r.host_inode, foff, guest_buf[..valid], proc_idx, r.start);
                }
            }
            addr += PAGE;
        }
    }
}

fn sync_inode_to_disk(maps: const SharedMapTable&, pool: const knix_linux_procs::ProcessPool&,
                      mount_idx: i64, host_inode: u64) {
    if maps.file_region_count == 0 { return; }
    for p in pool.entries.len {
        if !pool.entries[p].alive { continue; }
        var has = false;
        for r in maps.regions {
            if r.active && r.is_file && r.writable && r.proc_idx == p &&
               r.mount_idx == mount_idx && r.host_inode == host_inode {
                has = true;
                break;
            }
        }
        if has { sync_process_file_maps(maps, pool, p); }
    }
}

fn reload_inode_mappings(maps: const SharedMapTable&, pool: const knix_linux_procs::ProcessPool&,
                         mount_idx: i64, host_inode: u64, host_fd: i32) {
    if maps.file_region_count == 0 || host_fd < 0 { return; }
    var st = knix_linux_ro_mounts::HostStat {};
    if knix_linux_ro_mounts::fstat_fd(host_fd, st) < 0 { return; }
    let file_size = if st.size > 0 { st.size as u64 } else { 0 };
    var page_buf: u8[4096] = [0; 4096];
    for r in maps.regions {
        if !r.active || !r.is_file || r.mount_idx != mount_idx || r.host_inode != host_inode { continue; }
        if r.proc_idx < 0 || r.proc_idx >= pool.entries.len || !pool.entries[r.proc_idx].alive { continue; }
        let pid = pool.entries[r.proc_idx].host_pid;
        let memory: const knix_execution::GuestMemory& = pool.entries[r.proc_idx].memory;
        let max_sync = if r.limit - r.start > 16 * 1024 * 1024 {
            let aligned_sz = (file_size + PAGE - 1) & ~(PAGE - 1);
            let max_end = if aligned_sz > r.file_offset { r.start + (aligned_sz - r.file_offset) } else { r.start };
            min(r.limit, max_end + PAGE)
        } else { r.limit };
        var addr = r.start;
        while addr < max_sync {
            if knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_READ) >= PAGE {
                for i in 4096 { page_buf[i] = 0; }
                let foff = r.file_offset + (addr - r.start);
                if foff < file_size {
                    let want = min(PAGE, file_size - foff) as i64;
                    var got_total: i64 = 0;
                    while got_total < want {
                        let g = knix_linux_ro_mounts::read_at(host_fd, page_buf[got_total..want], (foff as i64) + got_total);
                        if g == knix_abi::ERR_INTR { continue; }
                        if g <= 0 { break; }
                        got_total += g;
                    }
                }
                write_guest_force(maps, pid, memory, addr, page_buf[..]);
            }
            addr += PAGE;
        }
    }
}

fn reload_region_range(maps: const SharedMapTable&, r: SharedRegion, pid: i32,
                       memory: const knix_execution::GuestMemory&, start: u64, limit: u64) {
    if !r.is_file || r.host_fd < 0 { return; }
    var st = knix_linux_ro_mounts::HostStat {};
    if knix_linux_ro_mounts::fstat_fd(r.host_fd, st) < 0 { return; }
    let file_size = if st.size > 0 { st.size as u64 } else { 0 };
    let lo = max(r.start, start);
    var hi = min(r.limit, limit);
    if r.limit - r.start > 16 * 1024 * 1024 {
        let aligned_sz = (file_size + PAGE - 1) & ~(PAGE - 1);
        let max_end = if aligned_sz > r.file_offset { r.start + (aligned_sz - r.file_offset) } else { r.start };
        hi = min(hi, max_end + PAGE);
    }
    var page_buf: u8[4096] = [0; 4096];
    var addr = lo;
    while addr < hi {
        if knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_READ) >= PAGE {
            for i in 4096 { page_buf[i] = 0; }
            let foff = r.file_offset + (addr - r.start);
            if foff < file_size {
                let want = min(PAGE, file_size - foff) as i64;
                let g = knix_linux_ro_mounts::read_at(r.host_fd, page_buf[..want], foff as i64);
                if g < 0 { addr += PAGE; continue; }
            }
            write_guest_force(maps, pid, memory, addr, page_buf[..]);
        }
        addr += PAGE;
    }
}

fn trim_process_range(maps: SharedMapTable&, proc_idx: i64, start: u64, limit: u64) {
    var i: i64 = 0;
    let initial = maps.regions.len;
    while i < initial {
        let r = maps.regions[i];
        if r.active && r.proc_idx == proc_idx && r.limit > start && r.start < limit {
            if start <= r.start && limit >= r.limit {
                drop_region(maps, i);
            } else if start <= r.start {
                maps.regions[i].file_offset += limit - r.start;
                maps.regions[i].start = limit;
            } else if limit >= r.limit {
                maps.regions[i].limit = start;
            } else {
                // Split into left [r.start, start) and right [limit, r.limit)
                maps.regions[i].limit = start;
                var right = r;
                right.start = limit;
                right.file_offset = r.file_offset + (limit - r.start);
                if right.is_file { right.host_fd = dup_cloexec(r.host_fd); }
                push_region(maps, right);
            }
        }
        i += 1;
    }
}

fn pre_page_call(maps: const SharedMapTable&, pool: const knix_linux_procs::ProcessPool&,
                 proc_idx: i64, frame: const u64[:]) -> i64 {
    let op = frame[0];
    if op == knix_abi::SYS_MPROTECT {
        let addr = frame[1];
        let len = frame[2];
        let prot = frame[3];
        if len == 0 || prot > 7 { return 0; }
        let limit = knix_execution::arena_end(pool.entries[proc_idx].memory);
        let range = knix_execution::arena_range(addr, len, limit);
        if range.limit == 0 { return 0; }
        let want_write = (prot & 2) != 0;
        let want_exec = (prot & 4) != 0;
        var touches_file = false;
        for r in maps.regions {
            if !r.active || r.proc_idx != proc_idx { continue; }
            if r.limit <= range.start || r.start >= range.limit { continue; }
            if want_write && !r.writable { return knix_abi::ERR_ACCES; }
            if want_exec { return knix_abi::ERR_ACCES; }
            if r.is_file && r.writable { touches_file = true; }
        }
        if touches_file && (prot & 3) != 3 {
            sync_process_file_maps(maps, pool, proc_idx);
        }
        return 0;
    }
    if op == knix_abi::SYS_MUNMAP || (op == knix_abi::SYS_MMAP && (frame[4] & 0x10) != 0) {
        if maps.file_region_count > 0 {
            sync_process_file_maps(maps, pool, proc_idx);
        }
    }
    return 0;
}

fn on_page_change(maps: SharedMapTable&, pool: const knix_linux_procs::ProcessPool&,
                  proc_idx: i64, ro_mounts: const knix_ro_mount_io::HostMounts&,
                  change: knix_pages::PageChange, was_unreadable: bool = false) {
    if change.range.limit == 0 { return; }
    if change.action == knix_pages::UNMAP {
        trim_process_range(maps, proc_idx, change.range.start, change.range.limit);
        return;
    }
    if change.action == knix_pages::PROTECT {
        if was_unreadable && (change.permissions & knix_execution::CAN_READ) != 0 {
            let pid = pool.entries[proc_idx].host_pid;
            for r in maps.regions {
                if r.active && r.is_file && r.proc_idx == proc_idx &&
                   r.limit > change.range.start && r.start < change.range.limit {
                    reload_region_range(maps, r, pid, pool.entries[proc_idx].memory, change.range.start, change.range.limit);
                }
            }
        }
        return;
    }
    if change.action == knix_pages::MAP {
        if change.replace != 0 {
            trim_process_range(maps, proc_idx, change.range.start, change.range.limit);
        }
        if !change.shared { return; }
        if change.host_ro_slot >= 0 && change.host_ro_slot < knix_resources::FD_LIMIT &&
           ro_mounts.open_fds[change.host_ro_slot] >= 0 {
            let mount_idx = ro_mounts.open_mounts[change.host_ro_slot];
            var st = knix_linux_ro_mounts::HostStat {};
            if knix_ro_mount_io::refresh_stat(ro_mounts, change.host_ro_slot, st) < 0 { return; }
            let dup_fd = dup_cloexec(ro_mounts.open_fds[change.host_ro_slot]);
            let obj_id = inode_object_id(maps, mount_idx, st.inode);
            push_region(maps, SharedRegion {
                active: true,
                proc_idx: proc_idx,
                start: change.range.start,
                limit: change.range.limit,
                object_id: obj_id,
                file_offset: change.offset,
                writable: change.writable,
                is_file: true,
                mount_idx: mount_idx,
                host_inode: st.inode,
                host_fd: dup_fd,
            });
            // Sync any prior dirty writes from other processes to this new view.
            sync_inode_to_disk(maps, pool, mount_idx, st.inode);
            if dup_fd >= 0 {
                let r_ref = SharedRegion {
                    active: true, proc_idx: proc_idx, start: change.range.start, limit: change.range.limit,
                    object_id: obj_id, file_offset: change.offset, writable: change.writable,
                    is_file: true, mount_idx: mount_idx, host_inode: st.inode, host_fd: dup_fd,
                };
                reload_region_range(maps, r_ref, pool.entries[proc_idx].host_pid, pool.entries[proc_idx].memory,
                                    change.range.start, change.range.limit);
            }
        } else {
            let obj_id = maps.next_object_id;
            maps.next_object_id += 1;
            push_region(maps, SharedRegion {
                active: true,
                proc_idx: proc_idx,
                start: change.range.start,
                limit: change.range.limit,
                object_id: obj_id,
                file_offset: 0,
                writable: true,
                is_file: false,
            });
        }
    }
}

fn on_fork(maps: SharedMapTable&, pool: const knix_linux_procs::ProcessPool&, parent_idx: i64, child_idx: i64) {
    sync_process_file_maps(maps, pool, parent_idx);
    let count = maps.regions.len;
    for i in count {
        let r = maps.regions[i];
        if !r.active || r.proc_idx != parent_idx { continue; }
        var cloned = r;
        cloned.proc_idx = child_idx;
        if cloned.is_file { cloned.host_fd = dup_cloexec(r.host_fd); }
        push_region(maps, cloned);
    }
}

fn on_process_clear(maps: SharedMapTable&, pool: const knix_linux_procs::ProcessPool&, proc_idx: i64, flush: bool) {
    if flush { sync_process_file_maps(maps, pool, proc_idx); }
    for i in maps.regions.len {
        if maps.regions[i].active && maps.regions[i].proc_idx == proc_idx {
            drop_region(maps, i);
        }
    }
}

fn handle_msync(maps: const SharedMapTable&, pool: const knix_linux_procs::ProcessPool&,
                proc_idx: i64, addr: u64, length: u64, flags: u64) -> i64 {
    if (addr & (PAGE - 1)) != 0 { return knix_abi::ERR_INVAL; }
    if (flags & ~7) != 0 || (flags & (MS_ASYNC | MS_SYNC)) == (MS_ASYNC | MS_SYNC) {
        return knix_abi::ERR_INVAL;
    }
    if length == 0 { return 0; }
    let memory: const knix_execution::GuestMemory& = pool.entries[proc_idx].memory;
    let range = knix_execution::arena_range(addr, length, knix_execution::arena_end(memory));
    if range.limit == 0 ||
       knix_execution::arena_access(memory.arena, range.start, 0) < range.limit - range.start {
        return knix_abi::ERR_NOMEM;
    }
    if maps.file_region_count == 0 { return 0; }
    sync_process_file_maps(maps, pool, proc_idx);
    let do_sync = (flags & MS_SYNC) != 0;
    if do_sync {
        for r in maps.regions {
            if !r.active || !r.is_file || r.proc_idx != proc_idx || r.host_fd < 0 { continue; }
            if r.limit <= range.start || r.start >= range.limit { continue; }
            let rc = knix_linux_ro_mounts::fsync_fd(r.host_fd, true);
            if rc < 0 && rc != knix_abi::ERR_INVAL && rc != knix_abi::ERR_ROFS { return rc as i64; }
        }
    }
    return 0;
}

fn futex_location(maps: const SharedMapTable&, proc_idx: i64, address: u64, private: bool) -> knix_execution::FutexLocation {
    if !private {
        for r in maps.regions {
            if !r.active || r.proc_idx != proc_idx { continue; }
            if address < r.start || address >= r.limit { continue; }
            let offset = r.file_offset + (address - r.start);
            return knix_execution::FutexLocation {
                key: knix_execution::FutexKey { address: offset + 1, process_private: false, backing: r.object_id, address_space_id: 0 },
                lease: r.object_id,
            };
        }
    }
    return knix_execution::FutexLocation {
        key: knix_execution::FutexKey {
            address: address,
            process_private: private,
            backing: 0,
            address_space_id: (proc_idx + 1) as u64,
        },
    };
}

fn has_priority_waiter_all(pool_entries: const knix_linux_procs::LinuxProcess[:], active: i64,
                           cur: const knix_execution::ThreadGroup&, key: knix_execution::FutexKey) -> bool {
    if key.process_private { return knix_execution::has_priority_waiter(cur, key); }
    for p in pool_entries.len {
        if !pool_entries[p].alive { continue; }
        let g: const knix_execution::ThreadGroup& = if p == active { cur } else { pool_entries[p].threads };
        if knix_execution::has_priority_waiter(g, key) { return true; }
    }
    return false;
}

fn first_waiter_all(pool_entries: const knix_linux_procs::LinuxProcess[:], active: i64,
                    cur: const knix_execution::ThreadGroup&, key: knix_execution::FutexKey,
                    bitset: u32, after: knix_execution::FutexMatch = knix_execution::FutexMatch {},
                    include_pi: bool = false) -> i64, knix_execution::FutexMatch {
    if key.process_private {
        return active, knix_execution::first_futex_waiter(cur, key, bitset, after, include_pi);
    }
    var best_proc: i64 = -1;
    var best = knix_execution::FutexMatch {};
    for p in pool_entries.len {
        if !pool_entries[p].alive { continue; }
        let g: const knix_execution::ThreadGroup& = if p == active { cur } else { pool_entries[p].threads };
        let cand = knix_execution::first_futex_waiter(g, key, bitset, after, include_pi);
        if knix_execution::earlier_futex_match(cand, best) {
            best = cand;
            best_proc = p;
        }
    }
    return best_proc, best;
}

fn wake_all(pool_entries: knix_linux_procs::LinuxProcess[:], active: i64,
            cur: knix_execution::ThreadGroup&, key: knix_execution::FutexKey,
            bitset: u32, limit: i64) -> i64 {
    if key.process_private { return knix_execution::wake_futex(cur, key, bitset, limit); }
    var count: i64 = 0;
    while count < limit {
        let p, selected = first_waiter_all(pool_entries, active, cur, key, bitset);
        if p < 0 || selected.thread < 0 { break; }
        if p == active { knix_execution::wake_futex_match(cur, selected); }
        else { knix_execution::wake_futex_match(pool_entries[p].threads, selected); }
        count += 1;
    }
    return count;
}

fn requeue_all(pool_entries: knix_linux_procs::LinuxProcess[:], active: i64,
               cur: knix_execution::ThreadGroup&, source: knix_execution::FutexKey,
               destination: knix_execution::FutexLocation, limit: i64) -> i64 {
    if source.process_private { return knix_execution::requeue_futex(cur, source, destination, limit); }
    var moved: i64 = 0;
    var after = knix_execution::FutexMatch {};
    while moved < limit {
        let p, selected = first_waiter_all(pool_entries, active, cur, source, 0xffffffff, after);
        if p < 0 || selected.thread < 0 { break; }
        if p == active { knix_execution::move_futex(cur, selected, destination); }
        else { knix_execution::move_futex(pool_entries[p].threads, selected, destination); }
        after = selected;
        moved += 1;
    }
    return moved;
}

fn dispatch_futex(maps: SharedMapTable&, pool: knix_linux_procs::ProcessPool&,
                  proc_idx: i64, slot: i64, storage: knix_execution::FutexVectorStorage&,
                  frame: const u64[:], deadline: i64) -> i64, bool {
    if maps.file_region_count > 0 { sync_process_file_maps(maps, pool, proc_idx); }
    var cur_group = pool.entries[proc_idx].threads;
    let memory = pool.entries[proc_idx].memory;
    let pid = cur_group.entries[slot].kernel_id;
    let entries = pool.entries[..];
    let read = fn[pid: i32](address: u64, bytes: u8[:]) -> i64 { return knix_memory::read(pid, address, bytes); };
    let now = fn() -> i64 { return knix_platform::knix_monotonic_ms(); };
    let locate = fn[maps: const SharedMapTable&, proc_idx: i64](address: u64, private: bool) -> knix_execution::FutexLocation {
        return futex_location(maps, proc_idx, address, private);
    };
    let wake = fn[entries: knix_linux_procs::LinuxProcess[:], proc_idx: i64]
                 (group: knix_execution::ThreadGroup&, key: knix_execution::FutexKey, bitset: u32, limit: i64) -> i64 {
        if limit > 0 && has_priority_waiter_all(entries, proc_idx, group, key) { return knix_abi::ERR_INVAL; }
        return wake_all(entries, proc_idx, group, key, bitset, limit);
    };
    let requeue = fn[entries: knix_linux_procs::LinuxProcess[:], proc_idx: i64]
                    (group: knix_execution::ThreadGroup&, source: knix_execution::FutexKey,
                     destination: knix_execution::FutexLocation, limit: i64) -> i64 {
        if limit > 0 && has_priority_waiter_all(entries, proc_idx, group, source) { return knix_abi::ERR_INVAL; }
        return requeue_all(entries, proc_idx, group, source, destination, limit);
    };
    var result: i64 = 0;
    var parked = false;
    if frame[0] != knix_abi::SYS_FUTEX {
        let read_word = fn[pid: i32](address: u64) -> u32, i64 { return knix_futex::peek_word(pid, address); };
        let storage_slot = proc_idx * knix_execution::THREAD_LIMIT + slot;
        let response, waits = knix_futex::dispatch_futex2(cur_group, slot, storage, storage_slot, FUTEX_THREAD_SLOTS,
            memory, frame, read, locate, read_word,
            fn(wall: bool) -> i64 { return if wall { time_ns() } else { clock_ns() }; },
            wake, requeue);
        result = response;
        parked = waits;
    } else if knix_futex::priority_command(frame[2]) {
        var tasks: knix_execution::PriorityThread[FUTEX_THREAD_SLOTS] =
            [knix_execution::PriorityThread {}; FUTEX_THREAD_SLOTS];
        let now_ns = clock_ns();
        for p in entries.len {
            if p >= knix_execution::PROCESS_LIMIT { break; }
            if !entries[p].alive { continue; }
            let base = p * knix_execution::THREAD_LIMIT;
            if p == proc_idx {
                knix_execution::snapshot_priority(cur_group, tasks[base..base + knix_execution::THREAD_LIMIT], now_ns);
            } else {
                knix_execution::snapshot_priority(entries[p].threads, tasks[base..base + knix_execution::THREAD_LIMIT], now_ns);
            }
        }
        let word = fn[pid: i32](address: u64) -> u32, i64 { return knix_futex::peek_word(pid, address); };
        let replace = fn[pid: i32](address: u64, _expected: u32, desired: u32) -> bool {
            return knix_futex::write_word(pid, address, desired);
        };
        let first = fn[entries: const knix_linux_procs::LinuxProcess[:], proc_idx: i64]
                      (group: const knix_execution::ThreadGroup&, key: knix_execution::FutexKey) -> knix_execution::FutexMatch {
            let owner, found = first_waiter_all(entries, proc_idx, group, key, 0xffffffff, knix_execution::FutexMatch {}, true);
            var out = found;
            if owner >= 0 && out.thread >= 0 { out.thread += owner * knix_execution::THREAD_LIMIT; }
            return out;
        };
        let handoff = fn[entries: knix_linux_procs::LinuxProcess[:], proc_idx: i64]
                        (group: knix_execution::ThreadGroup&, key: knix_execution::FutexKey, successor: i32) {
            if key.process_private {
                knix_execution::handoff_priority_wait(group, key, successor);
                return;
            }
            for p in entries.len {
                if !entries[p].alive { continue; }
                if p == proc_idx { knix_execution::handoff_priority_wait(group, key, successor); }
                else { knix_execution::handoff_priority_wait(entries[p].threads, key, successor); }
            }
        };
        let next_ord: u64& = maps.next_wait_order;
        let move = fn[entries: knix_linux_procs::LinuxProcess[:], proc_idx: i64, next_ord: u64&]
                     (group: knix_execution::ThreadGroup&, selected: i64, owner: i32) {
            let p = selected / knix_execution::THREAD_LIMIT;
            let s = selected % knix_execution::THREAD_LIMIT;
            if p == proc_idx { knix_execution::requeue_priority_wait(group, s, owner, next_ord); }
            else { knix_execution::requeue_priority_wait(entries[p].threads, s, owner, next_ord); }
            if owner != 0 { next_ord += 1; }
        };
        let response, waits = knix_futex::dispatch_priority(cur_group, slot, memory, frame, tasks[..],
            read, locate, word, replace,
            fn(wall: bool) -> i64 { return if wall { time_ns() } else { clock_ns() }; },
            first, handoff, move);
        result = response;
        parked = waits;
    } else {
        let update = fn[pid: i32](address: u64, operation: knix_execution::FutexWordUpdate) -> u32, i64 {
            let previous, status = knix_futex::peek_word(pid, address);
            if status != 0 { return 0, knix_abi::ERR_FAULT; }
            let next = knix_execution::updated_futex_word(operation, previous);
            return previous, if knix_futex::write_word(pid, address, next) { 0 } else { knix_abi::ERR_FAULT };
        };
        let response, waits = knix_futex::dispatch_with_keys(cur_group, slot, memory, frame, deadline,
            read, now, locate, wake, requeue, update);
        result = response;
        parked = waits;
    }
    if parked {
        let w: knix_execution::FutexWait& = cur_group.entries[slot].wait;
        w.order = maps.next_wait_order;
        maps.next_wait_order += if w.vector.len == 0 { 1 } else { w.vector.len as u64 };
    }
    pool.entries[proc_idx].threads = cur_group;
    if maps.file_region_count > 0 { sync_process_file_maps(maps, pool, proc_idx); }
    return result, parked;
}

fn cleanup_priority_all(maps: const SharedMapTable&, entries: knix_linux_procs::LinuxProcess[:],
                        proc_idx: i64, cur_group: knix_execution::ThreadGroup&,
                        memory: const knix_execution::GuestMemory&, owner: i32, pid: i32) {
    var has_dep = knix_execution::has_priority_dependants(cur_group, owner);
    if !has_dep {
        for p in entries.len {
            if p == proc_idx || !entries[p].alive { continue; }
            if knix_execution::has_priority_dependants(entries[p].threads, owner) {
                has_dep = true;
                break;
            }
        }
    }
    if !has_dep { return; }
    var tasks: knix_execution::PriorityThread[FUTEX_THREAD_SLOTS] =
        [knix_execution::PriorityThread {}; FUTEX_THREAD_SLOTS];
    let now_ns = clock_ns();
    for p in entries.len {
        if p >= knix_execution::PROCESS_LIMIT { break; }
        if !entries[p].alive { continue; }
        let base = p * knix_execution::THREAD_LIMIT;
        if p == proc_idx {
            knix_execution::snapshot_priority(cur_group, tasks[base..base + knix_execution::THREAD_LIMIT], now_ns);
        } else {
            knix_execution::snapshot_priority(entries[p].threads, tasks[base..base + knix_execution::THREAD_LIMIT], now_ns);
        }
    }
    let address_of = fn[maps: const SharedMapTable&, memory: const knix_execution::GuestMemory&, proc_idx: i64]
                       (task: knix_execution::PriorityThread) -> u64 {
        if task.wait_key.backing != 0 && task.wait_key.address > 0 {
            let off = task.wait_key.address - 1;
            for r in maps.regions {
                if !r.active || r.proc_idx != proc_idx || r.object_id != task.wait_key.backing { continue; }
                let len = r.limit - r.start;
                if off >= r.file_offset && off + 4 <= r.file_offset + len {
                    let va = r.start + (off - r.file_offset);
                    if knix_execution::accessible(memory, knix_execution::GuestAddress { va }, knix_execution::CAN_WRITE) >= 4 {
                        return va;
                    }
                }
            }
        }
        return if knix_execution::accessible(memory, knix_execution::GuestAddress { task.address }, knix_execution::CAN_WRITE) >= 4 {
            task.address
        } else { 0 };
    };
    let word = fn[pid: i32](address: u64) -> u32, i64 { return knix_futex::peek_word(pid, address); };
    let replace = fn[pid: i32](address: u64, _expected: u32, desired: u32) -> bool {
        return knix_futex::write_word(pid, address, desired);
    };
    let finish = fn[entries: knix_linux_procs::LinuxProcess[:], proc_idx: i64]
                   (group: knix_execution::ThreadGroup&, key: knix_execution::FutexKey, successor: i32, status: i64) {
        if key.process_private {
            knix_execution::handoff_priority_wait(group, key, successor, status);
            return;
        }
        for p in entries.len {
            if !entries[p].alive { continue; }
            if p == proc_idx { knix_execution::handoff_priority_wait(group, key, successor, status); }
            else { knix_execution::handoff_priority_wait(entries[p].threads, key, successor, status); }
        }
    };
    knix_futex::release_priority_owner(cur_group, owner, tasks[..], address_of, word, replace, finish);
}

fn cleanup_thread_robust(maps: const SharedMapTable&, pool: knix_linux_procs::ProcessPool&,
                         proc_idx: i64, thread: knix_execution::GuestThread) {
    var cur_group = pool.entries[proc_idx].threads;
    let memory = pool.entries[proc_idx].memory;
    let pid = thread.kernel_id;
    let entries = pool.entries[..];
    let read = fn[pid: i32](address: u64, bytes: u8[:]) -> i64 { return knix_memory::read(pid, address, bytes); };
    let write = fn[pid: i32](address: u64, value: u32) -> bool { return knix_futex::write_word(pid, address, value); };
    let wake = fn[maps: const SharedMapTable&, entries: knix_linux_procs::LinuxProcess[:], proc_idx: i64]
                 (group: knix_execution::ThreadGroup&, address: u64) {
        let loc = futex_location(maps, proc_idx, address, false);
        wake_all(entries, proc_idx, group, loc.key, 0xffffffff, 1);
    };
    if thread.robust_head != 0 {
        knix_robust::cleanup_with_waker(cur_group, thread, memory, read, write, wake);
    }
    cleanup_priority_all(maps, entries, proc_idx, cur_group, memory, thread.id, pid);
    if thread.clear_tid != 0 &&
       knix_execution::accessible(memory, knix_execution::GuestAddress { thread.clear_tid }, knix_execution::CAN_WRITE) >= 4 {
        knix_futex::write_word(pid, thread.clear_tid, 0);
        wake(cur_group, thread.clear_tid);
    }
    pool.entries[proc_idx].threads = cur_group;
    if maps.file_region_count > 0 { sync_process_file_maps(maps, pool, proc_idx); }
}

fn cleanup_process_robust(maps: const SharedMapTable&, pool: knix_linux_procs::ProcessPool&, proc_idx: i64) {
    if proc_idx < 0 || proc_idx >= pool.entries.len || !pool.entries[proc_idx].alive { return; }
    for s in knix_execution::THREAD_LIMIT {
        let t = pool.entries[proc_idx].threads.entries[s];
        if t.id != 0 { cleanup_thread_robust(maps, pool, proc_idx, t); }
    }
}

fn has_shared_overlap(maps: const SharedMapTable&, proc_idx: i64, start: u64, limit: u64) -> bool {
    for r in maps.regions {
        if r.active && r.proc_idx == proc_idx && r.start < limit && start < r.limit { return true; }
    }
    return false;
}

fn pre_io_sync(maps: const SharedMapTable&, pool: const knix_linux_procs::ProcessPool&,
               table: const knix_resources::DescriptorTable&, ro_mounts: const knix_ro_mount_io::HostMounts&,
               frame: const u64[:]) -> i64 {
    if maps.file_region_count == 0 { return 0; }
    let call = frame[0];
    if call == knix_abi::SYS_FCNTL && (frame[2] & 0xffffffff) == 1033 && (frame[3] & 8) != 0 {
        let desc, found = knix_resources::describe(table, knix_resources::GuestFd { (frame[1] & 0xffffffff) as i64 });
        if found && desc.kind == .HostRoFile && desc.resource >= 0 && desc.resource < knix_resources::FD_LIMIT &&
           ro_mounts.open_mounts[desc.resource] == knix_ro_mount_io::MEMFD_MOUNT {
            var st = knix_linux_ro_mounts::HostStat {};
            if knix_ro_mount_io::refresh_stat(ro_mounts, desc.resource, st) == 0 &&
               has_writable_inode(maps, knix_ro_mount_io::MEMFD_MOUNT, st.inode) {
                return knix_abi::ERR_BUSY;
            }
        }
        return 0;
    }
    if call == knix_abi::SYS_TRUNCATE {
        for r in maps.regions {
            if r.active && r.is_file && r.writable && r.host_fd >= 0 {
                sync_process_file_maps(maps, pool, r.proc_idx);
            }
        }
        return 0;
    }
    if call == knix_abi::SYS_READ || call == knix_abi::SYS_PREAD64 || call == knix_abi::SYS_READV ||
       call == knix_abi::SYS_PREADV || call == knix_abi::SYS_PREADV2 ||
       call == knix_abi::SYS_WRITE || call == knix_abi::SYS_PWRITE64 || call == knix_abi::SYS_WRITEV ||
       call == knix_abi::SYS_PWRITEV || call == knix_abi::SYS_PWRITEV2 ||
       call == knix_abi::SYS_FTRUNCATE || call == knix_abi::SYS_FALLOCATE ||
       call == knix_abi::SYS_FSYNC || call == knix_abi::SYS_FDATASYNC ||
       call == knix_abi::SYS_SENDFILE || call == knix_abi::SYS_COPY_FILE_RANGE {
        let fd_arg = if call == knix_abi::SYS_SENDFILE { frame[2] } else { frame[1] };
        let desc, found = knix_resources::describe(table, knix_resources::GuestFd { (fd_arg & 0xffffffff) as i64 });
        if found && desc.kind == .HostRoFile && desc.resource >= 0 && desc.resource < knix_resources::FD_LIMIT {
            var st = knix_linux_ro_mounts::HostStat {};
            if knix_ro_mount_io::refresh_stat(ro_mounts, desc.resource, st) == 0 {
                sync_inode_to_disk(maps, pool, ro_mounts.open_mounts[desc.resource], st.inode);
            }
        }
        if call == knix_abi::SYS_SENDFILE || call == knix_abi::SYS_COPY_FILE_RANGE {
            let dst_arg = if call == knix_abi::SYS_SENDFILE { frame[1] } else { frame[3] };
            let ddesc, dfound = knix_resources::describe(table, knix_resources::GuestFd { (dst_arg & 0xffffffff) as i64 });
            if dfound && ddesc.kind == .HostRoFile && ddesc.resource >= 0 && ddesc.resource < knix_resources::FD_LIMIT {
                var dst_st = knix_linux_ro_mounts::HostStat {};
                if knix_ro_mount_io::refresh_stat(ro_mounts, ddesc.resource, dst_st) == 0 {
                    sync_inode_to_disk(maps, pool, ro_mounts.open_mounts[ddesc.resource], dst_st.inode);
                }
            }
        }
    }
    return 0;
}

fn post_io_sync(maps: const SharedMapTable&, pool: const knix_linux_procs::ProcessPool&,
                table: const knix_resources::DescriptorTable&, ro_mounts: const knix_ro_mount_io::HostMounts&,
                frame: const u64[:], result: i64) {
    if maps.file_region_count == 0 || result < 0 { return; }
    let call = frame[0];
    if call == knix_abi::SYS_WRITE || call == knix_abi::SYS_PWRITE64 || call == knix_abi::SYS_WRITEV ||
       call == knix_abi::SYS_PWRITEV || call == knix_abi::SYS_PWRITEV2 ||
       call == knix_abi::SYS_FTRUNCATE || call == knix_abi::SYS_FALLOCATE ||
       call == knix_abi::SYS_SENDFILE || call == knix_abi::SYS_COPY_FILE_RANGE {
        let fd_arg = if call == knix_abi::SYS_COPY_FILE_RANGE { frame[3] } else { frame[1] };
        let desc, found = knix_resources::describe(table, knix_resources::GuestFd { (fd_arg & 0xffffffff) as i64 });
        if found && desc.kind == .HostRoFile && desc.resource >= 0 && desc.resource < knix_resources::FD_LIMIT {
            let slot = desc.resource;
            var st = knix_linux_ro_mounts::HostStat {};
            if knix_ro_mount_io::refresh_stat(ro_mounts, slot, st) == 0 {
                if call == knix_abi::SYS_PWRITE64 && result > 0 {
                    let w_start = frame[4];
                    let w_end = w_start + (result as u64);
                    let m_idx = ro_mounts.open_mounts[slot];
                    for r in maps.regions {
                        if !r.active || !r.is_file || r.mount_idx != m_idx || r.host_inode != st.inode { continue; }
                        if r.proc_idx < 0 || r.proc_idx >= pool.entries.len || !pool.entries[r.proc_idx].alive { continue; }
                        let r_end = r.file_offset + (r.limit - r.start);
                        if w_end <= r.file_offset || w_start >= r_end { continue; }
                        let lo = (r.start + (if w_start > r.file_offset { w_start - r.file_offset } else { 0 })) & ~(PAGE - 1);
                        let hi = min(r.limit, ((r.start + (min(w_end, r_end) - r.file_offset)) + PAGE - 1) & ~(PAGE - 1));
                        reload_region_range(maps, r, pool.entries[r.proc_idx].host_pid, pool.entries[r.proc_idx].memory, lo, hi);
                    }
                } else {
                    reload_inode_mappings(maps, pool, ro_mounts.open_mounts[slot], st.inode, ro_mounts.open_fds[slot]);
                }
            }
        }
        return;
    }
    if (call == knix_abi::SYS_OPEN && (frame[2] & 0x200) != 0) ||
       (call == knix_abi::SYS_OPENAT && (frame[3] & 0x200) != 0) {
        let desc, found = knix_resources::describe(table, knix_resources::GuestFd { result });
        if found && desc.kind == .HostRoFile && desc.resource >= 0 && desc.resource < knix_resources::FD_LIMIT {
            let slot = desc.resource;
            var st = knix_linux_ro_mounts::HostStat {};
            if knix_ro_mount_io::refresh_stat(ro_mounts, slot, st) == 0 {
                reload_inode_mappings(maps, pool, ro_mounts.open_mounts[slot], st.inode, ro_mounts.open_fds[slot]);
            }
        }
        return;
    }
    if call == knix_abi::SYS_TRUNCATE {
        for r in maps.regions {
            if r.active && r.is_file && r.host_fd >= 0 && r.proc_idx >= 0 &&
               r.proc_idx < pool.entries.len && pool.entries[r.proc_idx].alive {
                reload_region_range(maps, r, pool.entries[r.proc_idx].host_pid, pool.entries[r.proc_idx].memory, r.start, r.limit);
            }
        }
    }
}
