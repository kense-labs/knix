import std;
import application.file_calls;
import application.windows_code;
import application.windows_io;
import application.windows_paths;
import application.windows_shared_memory;
import application.windows_workspace_files;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import domain.resources.device_nodes;
import domain.resources.file_locks;
import domain.resources.file_metadata;
import domain.resources.pipes;
import domain.resources.unix_sockets;
import domain.resources.virtual_files;
import platform.windows_admission;
import platform.windows_api;
import platform.windows_workspace_transport;
import shim.elf64;
import shim.linux_stat;
import shim.linux_statfs;
import shim.linux_x86_64.syscall;
import shim.linux_x86_64.workspace;
import shim.x86_64.code_map;

namespace knix_windows_parity;

let MEMFD_LIMIT: i64 = 32;
let MEMFD_MAX_BYTES: u64 = 16 * 1024 * 1024;
let PAGE: u64 = knix_execution::PAGE_SIZE;
let MAX_IO: u64 = 65536;

let MFD_CLOEXEC: u64 = 1;
let MFD_ALLOW_SEALING: u64 = 2;
let MFD_NOEXEC_SEAL: u64 = 8;
let MFD_EXEC: u64 = 16;

let F_ADD_SEALS: u64 = 1033;
let F_GET_SEALS: u64 = 1034;
let F_SEAL_SEAL: u32 = 1;
let F_SEAL_SHRINK: u32 = 2;
let F_SEAL_GROW: u32 = 4;
let F_SEAL_WRITE: u32 = 8;
let F_SEAL_FUTURE_WRITE: u32 = 16;
let F_SEAL_EXEC: u32 = 32;

struct MemFdEntry {
    active: bool = false,
    seals: u32 = 0,
    allow_sealing: bool = false,
    size: u64 = 0,
    capacity: u64 = 0,
    buffer: u64 = 0,
    shared_lease: u64 = 0,
    shared_cap: u64 = 0,
    inode: u64 = 0,
}

struct MemFds {
    entries: MemFdEntry[MEMFD_LIMIT] = [MemFdEntry {}; MEMFD_LIMIT],
    next_inode: u64 = 0x50000001,
}

fn copy_uts_field(buf: u8[:], offset: i64, value: const u8[:]) {
    let n = min(value.len, 64);
    for i in n { buf[offset + i] = value[i]; }
}

fn write_uname(memory: const knix_execution::GuestMemory&, addr: u64) -> i64 {
    if addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_WRITE) < 390 {
        return knix_abi::ERR_FAULT;
    }
    var buf: u8[390] = [0; 390];
    copy_uts_field(buf[..], 0, "Linux");
    copy_uts_field(buf[..], 65, "knix");
    copy_uts_field(buf[..], 130, "6.6.0");
    copy_uts_field(buf[..], 195, "#1 SMP");
    copy_uts_field(buf[..], 260, "x86_64");
    copy_uts_field(buf[..], 325, "(none)");
    knix_win::copy_native_bytes(addr, buf[0], 390);
    return 0;
}

fn write_sysinfo(memory: const knix_execution::GuestMemory&, addr: u64, arena_limit: u64,
                 uptime_sec: u64, active_procs: i64) -> i64 {
    if addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_WRITE) < 112 {
        return knix_abi::ERR_FAULT;
    }
    var buf: u8[112] = [0; 112];
    knix_stat::put_field(buf[..], 0, uptime_sec, 8);
    knix_stat::put_field(buf[..], 32, arena_limit, 8);
    knix_stat::put_field(buf[..], 40, arena_limit / 2, 8);
    knix_stat::put_field(buf[..], 80, max(1, active_procs) as u64, 2);
    knix_stat::put_field(buf[..], 104, 1, 4);
    knix_win::copy_native_bytes(addr, buf[0], 112);
    return 0;
}

fn close_all_memfds(memfds: MemFds&) {
    for i in MEMFD_LIMIT {
        if memfds.entries[i].buffer != 0 {
            knix_win::heap_free(knix_win::heap(), 0, memfds.entries[i].buffer);
        }
        memfds.entries[i] = MemFdEntry {};
    }
}

fn memfd_base(entry: MemFdEntry, backings: const knix_windows_shared_memory::Backings&) -> u64 {
    if entry.shared_lease != 0 {
        let idx = knix_windows_shared_memory::lease_index(backings, entry.shared_lease);
        if idx >= 0 { return backings.leases[idx].local_view; }
        return 0;
    }
    return entry.buffer;
}

fn memfd_ensure_cap(entry: MemFdEntry&, backings: const knix_windows_shared_memory::Backings&,
                    needed: u64) -> i64 {
    if needed > MEMFD_MAX_BYTES { return knix_abi::ERR_FBIG; }
    if entry.shared_lease != 0 {
        return if needed <= entry.shared_cap { 0 } else { knix_abi::ERR_NOMEM };
    }
    if needed <= entry.capacity { return 0; }
    var cap: u64 = if entry.capacity == 0 { PAGE } else { entry.capacity };
    while cap < needed {
        let next = cap * 2;
        cap = if next > MEMFD_MAX_BYTES { MEMFD_MAX_BYTES } else { next };
    }
    let next_buf = knix_win::heap_alloc(knix_win::heap(), 8, cap);
    if next_buf == 0 { return knix_abi::ERR_NOMEM; }
    if entry.buffer != 0 {
        if entry.size > 0 { knix_win::copy_native_range(next_buf, entry.buffer, entry.size); }
        knix_win::heap_free(knix_win::heap(), 0, entry.buffer);
    }
    entry.buffer = next_buf;
    entry.capacity = cap;
    return 0;
}

fn zero_native(addr: u64, length: u64) {
    var zeros: u8[4096] = [0; 4096];
    var done: u64 = 0;
    while done < length {
        let chunk = min(length - done, 4096);
        knix_win::copy_native_bytes(addr + done, zeros[0], chunk);
        done += chunk;
    }
}

fn create_memfd(memfds: MemFds&, memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                table: knix_resources::DescriptorTable&, name_addr: u64, flags: u64) -> i64 {
    if name_addr == 0 { return knix_abi::ERR_FAULT; }
    var name: u8[250] = [0; 250];
    let nlen = knix_windows_paths::read_path(memory, code, name_addr, name[..]);
    if nlen == knix_abi::ERR_NAMETOOLONG { return knix_abi::ERR_INVAL; }
    if nlen < 0 { return nlen; }
    if (flags & MFD_EXEC) != 0 { return knix_abi::ERR_PERM; }
    if (flags & ~(MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL)) != 0 { return knix_abi::ERR_INVAL; }
    var slot: i64 = -1;
    for i in MEMFD_LIMIT {
        if !memfds.entries[i].active { slot = i; break; }
    }
    if slot < 0 { return knix_abi::ERR_MFILE; }
    let allow_sealing = (flags & (MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL)) != 0;
    let initial_seals: u32 = if (flags & MFD_NOEXEC_SEAL) != 0 { F_SEAL_EXEC }
                             else if !allow_sealing { F_SEAL_SEAL } else { 0 };
    let fd = knix_resources::open_resource(table, .MemFd, slot, (flags & MFD_CLOEXEC) != 0, 2);
    if fd < 0 { return knix_io::fd_result(fd); }
    let ino = memfds.next_inode;
    memfds.next_inode += 1;
    memfds.entries[slot] = MemFdEntry {
        active: true,
        seals: initial_seals,
        allow_sealing: allow_sealing,
        inode: ino,
    };
    return fd;
}

fn memfd_seals_fcntl(memfds: MemFds&, backings: knix_windows_shared_memory::Backings&,
                     slot: i64, cmd: u64, arg: u64, has_writable_map: bool) -> i64 {
    if slot < 0 || slot >= MEMFD_LIMIT || !memfds.entries[slot].active { return knix_abi::ERR_BADF; }
    let entry: MemFdEntry& = memfds.entries[slot];
    if cmd == F_GET_SEALS { return entry.seals; }
    if cmd != F_ADD_SEALS { return knix_abi::ERR_INVAL; }
    if (entry.seals & F_SEAL_SEAL) != 0 { return knix_abi::ERR_PERM; }
    if (arg & ~0x3f) != 0 { return knix_abi::ERR_INVAL; }
    let add = arg as u32;
    if (add & F_SEAL_WRITE) != 0 {
        if has_writable_map { return knix_abi::ERR_BUSY; }
        if entry.shared_lease != 0 {
            let idx = knix_windows_shared_memory::lease_index(backings, entry.shared_lease);
            if idx >= 0 { backings.leases[idx].writable = false; }
        }
    }
    entry.seals |= add;
    return 0;
}

fn memfd_ensure_shared(memfds: MemFds&, backings: knix_windows_shared_memory::Backings&,
                       slot: i64, min_end: u64, want_write: bool) -> i64 {
    if slot < 0 || slot >= MEMFD_LIMIT || !memfds.entries[slot].active { return knix_abi::ERR_BADF; }
    let entry: MemFdEntry& = memfds.entries[slot];
    let sealed_write = (entry.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) != 0;
    if sealed_write && want_write { return knix_abi::ERR_PERM; }
    let aligned_end = (max(max(entry.size, min_end), PAGE) + PAGE - 1) & ~(PAGE - 1);
    if aligned_end > MEMFD_MAX_BYTES { return knix_abi::ERR_NOMEM; }
    if entry.shared_lease == 0 {
        let token = knix_windows_shared_memory::map_anonymous(backings, aligned_end, !sealed_write);
        if token < 0 { return token; }
        let idx = knix_windows_shared_memory::lease_index(backings, token as u64);
        if idx < 0 { return knix_abi::ERR_NOMEM; }
        if entry.buffer != 0 {
            if entry.size > 0 {
                knix_win::copy_native_range(backings.leases[idx].local_view, entry.buffer, entry.size);
            }
            knix_win::heap_free(knix_win::heap(), 0, entry.buffer);
            entry.buffer = 0;
            entry.capacity = 0;
        }
        entry.shared_lease = token as u64;
        entry.shared_cap = aligned_end;
        return token;
    }
    if aligned_end > entry.shared_cap { return knix_abi::ERR_NOMEM; }
    return entry.shared_lease as i64;
}

fn memfd_read_slice(memfds: const MemFds&, backings: const knix_windows_shared_memory::Backings&,
                    slot: i64, offset: u64, out: u8[:]) -> i64 {
    if slot < 0 || slot >= MEMFD_LIMIT || !memfds.entries[slot].active { return knix_abi::ERR_BADF; }
    let entry = memfds.entries[slot];
    if offset >= entry.size || out.len == 0 { return 0; }
    let avail = min(entry.size - offset, out.len as u64);
    let base = memfd_base(entry, backings);
    if base == 0 { return 0; }
    knix_win::read_native_bytes(out[0], base + offset, avail);
    return avail as i64;
}

fn memfd_write_slice(memfds: MemFds&, backings: const knix_windows_shared_memory::Backings&,
                     slot: i64, offset: u64, data: const u8[:], file_limit: u64) -> i64 {
    if slot < 0 || slot >= MEMFD_LIMIT || !memfds.entries[slot].active { return knix_abi::ERR_BADF; }
    let entry: MemFdEntry& = memfds.entries[slot];
    if (entry.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) != 0 { return knix_abi::ERR_PERM; }
    if data.len == 0 { return 0; }
    if offset >= file_limit { return knix_workspace_files::FILE_LIMIT_HIT; }
    var count = min(data.len as u64, file_limit - offset);
    if offset >= MEMFD_MAX_BYTES || count > MEMFD_MAX_BYTES - offset { return knix_abi::ERR_FBIG; }
    let end = offset + count;
    if end > entry.size && (entry.seals & F_SEAL_GROW) != 0 { return knix_abi::ERR_PERM; }
    let cap_rc = memfd_ensure_cap(entry, backings, end);
    if cap_rc < 0 { return cap_rc; }
    let base = memfd_base(entry, backings);
    if base == 0 { return knix_abi::ERR_IO; }
    if offset > entry.size { zero_native(base + entry.size, offset - entry.size); }
    knix_win::copy_native_bytes(base + offset, data[0], count);
    if end > entry.size { entry.size = end; }
    return count as i64;
}

fn memfd_transfer(memfds: MemFds&, backings: const knix_windows_shared_memory::Backings&,
                  memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                  table: knix_resources::DescriptorTable&, fd: knix_resources::GuestFd,
                  description: knix_resources::OpenFileDescription, operation: u64,
                  arg1: u64, arg2: u64, arg3: u64, file_limit: u64) -> i64 {
    let slot = description.resource;
    if slot < 0 || slot >= MEMFD_LIMIT || !memfds.entries[slot].active { return knix_abi::ERR_BADF; }
    let writing = operation == knix_abi::SYS_WRITE || operation == knix_abi::SYS_PWRITE64 || operation == knix_abi::SYS_WRITEV;
    let positioned = operation == knix_abi::SYS_PREAD64 || operation == knix_abi::SYS_PWRITE64;
    let vectored = operation == knix_abi::SYS_WRITEV || operation == knix_abi::SYS_READV;
    let acc = description.status_flags & knix_workspace_abi::O_ACCMODE;
    if (writing && acc == 0) || (!writing && acc == 1) { return knix_abi::ERR_BADF; }
    var offset = if positioned { arg3 }
                 else if writing && (description.status_flags & knix_workspace_abi::O_APPEND) != 0 { memfds.entries[slot].size }
                 else { description.offset };
    if offset > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
    var buf: u8[65536] = [0; 65536];
    if vectored {
        var spans: knix_windows_io::WriteSpan[>..] = [];
        let loaded = knix_windows_io::load_vectors(memory, code, arg1, arg2, spans);
        if loaded < 0 { return loaded; }
        var total: i64 = 0;
        for span in spans {
            if span.size == 0 { continue; }
            let want = min(span.size, MAX_IO);
            if writing {
                let readable = knix_execution::accessible(memory, knix_execution::GuestAddress { span.address }, knix_execution::CAN_READ);
                let take = min(want, readable);
                if take == 0 { return if total == 0 { knix_abi::ERR_FAULT } else { total }; }
                knix_windows_code::read(code, span.address, buf[..(take as i64)]);
                let w = memfd_write_slice(memfds, backings, slot, offset, buf[..(take as i64)], file_limit);
                if w < 0 { return if total == 0 { w } else { total }; }
                offset += w as u64;
                total += w;
                if (w as u64) < span.size { break; }
            } else {
                let writable = knix_execution::accessible(memory, knix_execution::GuestAddress { span.address }, knix_execution::CAN_WRITE);
                let take = min(want, writable);
                if take == 0 { return if total == 0 { knix_abi::ERR_FAULT } else { total }; }
                let r = memfd_read_slice(memfds, backings, slot, offset, buf[..(take as i64)]);
                if r <= 0 { break; }
                knix_win::copy_native_bytes(span.address, buf[0], r as u64);
                offset += r as u64;
                total += r;
                if (r as u64) < span.size { break; }
            }
        }
        if total > 0 { knix_resources::seek(table, fd, offset); }
        return total;
    }
    if arg2 == 0 { return 0; }
    let want = min(arg2, MAX_IO);
    if writing {
        let readable = knix_execution::accessible(memory, knix_execution::GuestAddress { arg1 }, knix_execution::CAN_READ);
        let take = min(want, readable);
        if take == 0 { return knix_abi::ERR_FAULT; }
        knix_windows_code::read(code, arg1, buf[..(take as i64)]);
        let w = memfd_write_slice(memfds, backings, slot, offset, buf[..(take as i64)], file_limit);
        if w > 0 && !positioned { knix_resources::seek(table, fd, offset + (w as u64)); }
        return w;
    }
    let writable = knix_execution::accessible(memory, knix_execution::GuestAddress { arg1 }, knix_execution::CAN_WRITE);
    let take = min(want, writable);
    if take == 0 { return knix_abi::ERR_FAULT; }
    let r = memfd_read_slice(memfds, backings, slot, offset, buf[..(take as i64)]);
    if r > 0 {
        knix_win::copy_native_bytes(arg1, buf[0], r as u64);
        if !positioned { knix_resources::seek(table, fd, offset + (r as u64)); }
    }
    return r;
}

fn memfd_control(memfds: MemFds&, backings: const knix_windows_shared_memory::Backings&,
                 table: knix_resources::DescriptorTable&, fd: knix_resources::GuestFd,
                 description: knix_resources::OpenFileDescription, operation: u64,
                 arg1: u64, arg2: u64, file_limit: u64) -> i64 {
    let slot = description.resource;
    if slot < 0 || slot >= MEMFD_LIMIT || !memfds.entries[slot].active { return knix_abi::ERR_BADF; }
    if operation == knix_abi::SYS_FSYNC || operation == knix_abi::SYS_FDATASYNC { return 0; }
    if operation == knix_abi::SYS_GETDENTS64 { return knix_abi::ERR_NOTDIR; }
    if operation == knix_abi::SYS_LSEEK {
        return knix_io::seek_file(table, fd, description.offset, memfds.entries[slot].size as i64, arg1, arg2 & 0xffffffff);
    }
    if operation == knix_abi::SYS_FTRUNCATE {
        let len = arg1 as! i64;
        if len < 0 { return knix_abi::ERR_INVAL; }
        if (description.status_flags & knix_workspace_abi::O_ACCMODE) == 0 { return knix_abi::ERR_INVAL; }
        let entry: MemFdEntry& = memfds.entries[slot];
        let new_size = len as u64;
        if new_size > MEMFD_MAX_BYTES { return knix_abi::ERR_FBIG; }
        if new_size > file_limit && new_size > entry.size { return knix_workspace_files::FILE_LIMIT_HIT; }
        if (entry.seals & F_SEAL_WRITE) != 0 { return knix_abi::ERR_PERM; }
        if new_size < entry.size && (entry.seals & F_SEAL_SHRINK) != 0 { return knix_abi::ERR_PERM; }
        if new_size > entry.size && (entry.seals & F_SEAL_GROW) != 0 { return knix_abi::ERR_PERM; }
        if new_size > entry.size {
            let cap_rc = memfd_ensure_cap(entry, backings, new_size);
            if cap_rc < 0 { return cap_rc; }
            let base = memfd_base(entry, backings);
            if base != 0 { zero_native(base + entry.size, new_size - entry.size); }
        } else if new_size < entry.size {
            let base = memfd_base(entry, backings);
            if base != 0 { zero_native(base + new_size, entry.size - new_size); }
        }
        entry.size = new_size;
        return 0;
    }
    return knix_abi::ERR_INVAL;
}

fn memfd_metadata(memfds: const MemFds&, slot: i64, uid: u32, gid: u32) -> knix_resources::FileMetadata {
    if slot < 0 || slot >= MEMFD_LIMIT || !memfds.entries[slot].active { return knix_resources::FileMetadata {}; }
    let e = memfds.entries[slot];
    return knix_resources::FileMetadata {
        device: 99,
        inode: e.inode,
        size: e.size,
        blocks: (e.size + 511) / 512,
        mode: 0x8180,
        links: 1,
        uid: uid,
        gid: gid,
        block_size: PAGE as u32,
    };
}

fn memfd_statfs() -> knix_statfs::Statistics {
    return knix_statfs::Statistics {
        magic: knix_statfs::TMPFS,
        block_size: PAGE,
        name_limit: 255,
        flags: knix_statfs::VALID | knix_statfs::NO_SUID | knix_statfs::NO_DEV | knix_statfs::NO_EXEC,
    };
}

fn reap_memfds(memfds: MemFds&, table: const knix_resources::DescriptorTable&) {
    for i in MEMFD_LIMIT {
        if !memfds.entries[i].active { continue; }
        var live = false;
        for desc in table.descriptions {
            if desc.references > 0 && desc.kind == .MemFd && desc.resource == i {
                live = true;
                break;
            }
        }
        if !live {
            if memfds.entries[i].buffer != 0 {
                knix_win::heap_free(knix_win::heap(), 0, memfds.entries[i].buffer);
            }
            memfds.entries[i] = MemFdEntry {};
        }
    }
}

fn lock_file_key(mount: const knix_workspace_files::Mount&, memfds: const MemFds&,
                 desc: knix_resources::OpenFileDescription) -> knix_file_locks::LockFileKey {
    var file_key = desc.identity;
    if knix_workspace_files::mounted(desc.kind) {
        let st = knix_workspace_files::stat(mount, desc.resource as u64, "", false, false);
        if st.result == 0 { file_key = st.inode; }
    } else if desc.kind == .MemFd && desc.resource >= 0 && desc.resource < MEMFD_LIMIT {
        file_key = memfds.entries[desc.resource].inode;
    } else if desc.kind == .File || desc.kind == .Directory {
        file_key = desc.resource as u64;
    }
    return knix_file_locks::LockFileKey { kind: desc.kind, id: file_key };
}

fn lock_file_size(files: const knix_resources::VirtualFiles&, mount: const knix_workspace_files::Mount&,
                  memfds: const MemFds&, desc: knix_resources::OpenFileDescription) -> i64 {
    if knix_workspace_files::mounted(desc.kind) {
        let st = knix_workspace_files::stat(mount, desc.resource as u64, "", false, false);
        if st.result == 0 { return st.size as i64; }
        return 0;
    }
    if desc.kind == .MemFd && desc.resource >= 0 && desc.resource < MEMFD_LIMIT {
        return memfds.entries[desc.resource].size as i64;
    }
    if desc.kind == .File {
        return knix_resources::file_size(files, knix_resources::FileId { desc.resource }) as i64;
    }
    return 0;
}

fn release_posix_on_close(locks: knix_file_locks::FileLockTable&, mount: const knix_workspace_files::Mount&,
                          memfds: const MemFds&, desc: knix_resources::OpenFileDescription, owner_pid: i32) {
    if owner_pid <= 0 || desc.references == 0 { return; }
    if knix_workspace_files::mounted(desc.kind) || desc.kind == .MemFd ||
       desc.kind == .File || desc.kind == .Directory {
        knix_file_locks::release_posix_file(locks, lock_file_key(mount, memfds, desc), owner_pid);
    }
}

fn release_posix_for_close_op(locks: knix_file_locks::FileLockTable&, mount: const knix_workspace_files::Mount&,
                              memfds: const MemFds&, table: const knix_resources::DescriptorTable&,
                              owner_pid: i32, operation: u64, arg0: u64, arg1: u64, arg2: u64) {
    if owner_pid <= 0 { return; }
    if operation == knix_abi::SYS_CLOSE {
        let desc, found = knix_resources::describe(table, knix_resources::GuestFd { (arg0 & 0xffffffff) as i64 });
        if found { release_posix_on_close(locks, mount, memfds, desc, owner_pid); }
        return;
    }
    if operation == knix_abi::SYS_CLOSE_RANGE {
        let first = arg0 & 0xffffffff;
        let last = arg1 & 0xffffffff;
        let flags = arg2 & 0xffffffff;
        if first > last || (flags & ~6) != 0 || (flags & 4) != 0 { return; }
        let limit = min(last, (knix_resources::FD_LIMIT - 1) as u64);
        var cur = first;
        while cur <= limit {
            let desc, found = knix_resources::describe(table, knix_resources::GuestFd { cur as i64 });
            if found { release_posix_on_close(locks, mount, memfds, desc, owner_pid); }
            cur += 1;
        }
        return;
    }
    if operation == knix_abi::SYS_DUP2 || operation == knix_abi::SYS_DUP3 {
        let src = (arg0 & 0xffffffff) as i64;
        let dst = (arg1 & 0xffffffff) as i64;
        if src == dst { return; }
        let _, src_ok = knix_resources::describe(table, knix_resources::GuestFd { src });
        if !src_ok { return; }
        let dst_desc, dst_ok = knix_resources::describe(table, knix_resources::GuestFd { dst });
        if dst_ok { release_posix_on_close(locks, mount, memfds, dst_desc, owner_pid); }
    }
}

fn handle_file_lock(locks: knix_file_locks::FileLockTable&, memory: const knix_execution::GuestMemory&,
                    code: const knix_x64_code::CodeMap&, files: const knix_resources::VirtualFiles&,
                    mount: const knix_workspace_files::Mount&, memfds: const MemFds&,
                    table: const knix_resources::DescriptorTable&, owner_pid: i32,
                    operation: u64, arg0: u64, arg1: u64, arg2: u64,
                    out_wait: knix_file_locks::LockWait&) -> i64 {
    out_wait = knix_file_locks::LockWait {};
    let fd = knix_resources::GuestFd { (arg0 & 0xffffffff) as i64 };
    let desc, found = knix_resources::describe(table, fd);
    if !found || (desc.status_flags & knix_workspace_abi::O_PATH) != 0 { return knix_abi::ERR_BADF; }
    let key = lock_file_key(mount, memfds, desc);
    if operation == knix_abi::SYS_FLOCK {
        let op = arg1 & 0xffffffff;
        let rc = knix_file_locks::flock_apply(locks, key, desc.identity, op);
        if rc == knix_file_locks::WAIT {
            out_wait = knix_file_locks::LockWait {
                active: true,
                is_flock: true,
                exclusive: (op & ~knix_file_locks::LOCK_NB) == knix_file_locks::LOCK_EX,
                key: key,
                owner_pid: owner_pid,
                desc_id: desc.identity,
                syscall_op: knix_abi::SYS_FLOCK,
            };
        }
        return rc;
    }
    let cmd = arg1 & 0xffffffff;
    if !knix_workspace_files::mounted(desc.kind) && desc.kind != .MemFd &&
       desc.kind != .File && desc.kind != .Directory {
        return knix_abi::ERR_BADF;
    }
    let is_get = knix_file_locks::is_get_cmd(cmd);
    let need = if is_get { knix_execution::CAN_READ | knix_execution::CAN_WRITE } else { knix_execution::CAN_READ };
    if arg2 == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { arg2 }, need) < 32 {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[32] = [0; 32];
    knix_windows_code::read(code, arg2, raw[..]);
    let spec = knix_file_locks::decode_flock(raw[..]);
    let vrc = knix_file_locks::validate_spec(cmd, spec, desc.status_flags);
    if vrc < 0 { return vrc; }
    let ofd = knix_file_locks::is_ofd_cmd(cmd);
    let fsize = lock_file_size(files, mount, memfds, desc);
    let cur_off = desc.offset as i64;
    if is_get {
        let out_spec, grc = knix_file_locks::get_record_lock(locks, key, ofd, owner_pid,
                                                             desc.identity, spec, cur_off, fsize);
        if grc < 0 { return grc; }
        knix_file_locks::encode_flock(out_spec, raw[..]);
        knix_win::copy_native_bytes(arg2, raw[0], 32);
        return 0;
    }
    let start, end, rrc = knix_file_locks::resolve_range(spec.whence, spec.start, spec.length, cur_off, fsize);
    if rrc < 0 { return rrc; }
    let blocking = knix_file_locks::is_blocking_cmd(cmd);
    let unlock = spec.lock_type == knix_file_locks::F_UNLCK;
    let exclusive = spec.lock_type == knix_file_locks::F_WRLCK;
    let src = knix_file_locks::set_record_lock(locks, key, ofd, owner_pid, desc.identity,
                                               exclusive, unlock, blocking, start, end);
    if src == knix_file_locks::WAIT {
        out_wait = knix_file_locks::LockWait {
            active: true,
            is_flock: false,
            ofd: ofd,
            exclusive: exclusive,
            key: key,
            owner_pid: owner_pid,
            desc_id: desc.identity,
            start: start,
            end: end,
            syscall_op: knix_abi::SYS_FCNTL,
        };
    }
    return src;
}

fn reap_locks(locks: knix_file_locks::FileLockTable&, table: const knix_resources::DescriptorTable&) {
    knix_file_locks::reap_descriptions(locks, table.descriptions[..]);
}

fn handle_fadvise(table: const knix_resources::DescriptorTable&, fd_raw: u64, _off: u64, len_raw: u64, advice_raw: u64) -> i64 {
    let desc, found = knix_resources::describe(table, knix_resources::GuestFd { (fd_raw & 0xffffffff) as i64 });
    if !found || (desc.status_flags & knix_workspace_abi::O_PATH) != 0 { return knix_abi::ERR_BADF; }
    if knix_resources::is_pipe(desc.kind) || desc.kind == .UnixSocket || desc.kind == .Stream || desc.kind == .Input {
        return knix_abi::ERR_SPIPE;
    }
    if (len_raw as! i64) < 0 || (advice_raw & 0xffffffff) > 5 { return knix_abi::ERR_INVAL; }
    return 0;
}

fn handle_fallocate(mount: const knix_workspace_files::Mount&, memfds: MemFds&,
                    backings: const knix_windows_shared_memory::Backings&,
                    table: const knix_resources::DescriptorTable&,
                    fd_raw: u64, mode_raw: u64, off_raw: u64, len_raw: u64, file_limit: u64) -> i64 {
    let mode = mode_raw & 0xffffffff;
    let off = off_raw as! i64;
    let len = len_raw as! i64;
    if off < 0 || len <= 0 || off > 0x7fffffffffffffff - len { return knix_abi::ERR_INVAL; }
    if (mode & ~1) != 0 { return knix_abi::ERR_OPNOTSUPP; }
    let desc, found = knix_resources::describe(table, knix_resources::GuestFd { (fd_raw & 0xffffffff) as i64 });
    if !found || (desc.status_flags & knix_workspace_abi::O_PATH) != 0 { return knix_abi::ERR_BADF; }
    if knix_resources::is_pipe(desc.kind) || desc.kind == .UnixSocket || desc.kind == .Stream || desc.kind == .Input {
        return knix_abi::ERR_SPIPE;
    }
    if desc.kind == .Directory || desc.kind == .WorkspaceDirectory { return knix_abi::ERR_NODEV; }
    if (desc.status_flags & knix_workspace_abi::O_ACCMODE) == 0 { return knix_abi::ERR_BADF; }
    let end_off = (off + len) as u64;
    if desc.kind == .MemFd {
        let slot = desc.resource;
        if slot < 0 || slot >= MEMFD_LIMIT || !memfds.entries[slot].active { return knix_abi::ERR_BADF; }
        let e: MemFdEntry& = memfds.entries[slot];
        if (e.seals & F_SEAL_GROW) != 0 { return knix_abi::ERR_PERM; }
        if end_off > MEMFD_MAX_BYTES { return knix_abi::ERR_FBIG; }
        if (mode & 1) == 0 && end_off > e.size {
            if end_off > file_limit { return knix_workspace_files::FILE_LIMIT_HIT; }
            let cap_rc = memfd_ensure_cap(e, backings, end_off);
            if cap_rc < 0 { return cap_rc; }
            let base = memfd_base(e, backings);
            if base != 0 { zero_native(base + e.size, end_off - e.size); }
            e.size = end_off;
        }
        return 0;
    }
    if desc.kind == .WorkspaceFile {
        if knix_workspace_files::is_ro_token(mount, desc.resource as u64) { return knix_abi::ERR_BADF; }
        let st = knix_workspace_files::stat(mount, desc.resource as u64, "", false, false);
        if st.result < 0 { return st.result; }
        if (mode & 1) == 0 && end_off > st.size {
            if end_off > file_limit { return knix_workspace_files::FILE_LIMIT_HIT; }
            var req = knix_workspace_transport::request(knix_workspace_transport::RESIZE, desc.resource as u64);
            req.offset = end_off;
            req.extra = file_limit;
            return knix_workspace_files::command(mount.link, req).result;
        }
        return 0;
    }
    return if desc.kind == .File { knix_abi::ERR_BADF } else { knix_abi::ERR_NODEV };
}

fn handle_positional_vectors(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                             files: const knix_resources::VirtualFiles&, mount: const knix_workspace_files::Mount&,
                             memfds: MemFds&, backings: const knix_windows_shared_memory::Backings&,
                             table: knix_resources::DescriptorTable&, output: u64, used: u64&,
                             operation: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64, arg5: u64,
                             file_limit: u64, output_limit: u64) -> i64 {
    let is_write = operation == knix_abi::SYS_PWRITEV || operation == knix_abi::SYS_PWRITEV2;
    let is_v2 = operation == knix_abi::SYS_PREADV2 || operation == knix_abi::SYS_PWRITEV2;
    let rw_flags = if is_v2 { arg5 & 0xffffffff } else { 0 };
    if (rw_flags & ~0x1f) != 0 { return knix_abi::ERR_OPNOTSUPP; }
    let off_signed = arg3 as! i64;
    if (!is_v2 && off_signed < 0) || (is_v2 && off_signed < -1) { return knix_abi::ERR_INVAL; }
    let use_explicit = off_signed >= 0;
    let force_append = is_write && (rw_flags & 0x10) != 0;
    let fd = knix_resources::GuestFd { (arg0 & 0xffffffff) as i64 };
    let desc, found = knix_resources::describe(table, fd);
    if !found || (desc.status_flags & knix_workspace_abi::O_PATH) != 0 { return knix_abi::ERR_BADF; }
    let iovcnt = (arg2 & 0xffffffff) as! i32;
    if iovcnt < 0 || iovcnt > 1024 { return knix_abi::ERR_INVAL; }
    if use_explicit && (knix_resources::is_pipe(desc.kind) || desc.kind == .UnixSocket || desc.kind == .Stream ||
                        desc.kind == .Input || knix_resources::is_terminal(desc.kind) ||
                        knix_resources::is_anonymous(desc.kind)) {
        return knix_abi::ERR_SPIPE;
    }
    if iovcnt == 0 { return 0; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { arg1 }, knix_execution::CAN_READ) < ((iovcnt as u64) * 16) {
        return knix_abi::ERR_FAULT;
    }
    if is_write && desc.kind != .Stream && (desc.status_flags & knix_workspace_abi::O_ACCMODE) == 0 {
        return knix_abi::ERR_BADF;
    }
    if !is_write && (desc.status_flags & knix_workspace_abi::O_ACCMODE) == 1 { return knix_abi::ERR_BADF; }
    var cur_off = if use_explicit { off_signed as u64 } else { desc.offset };
    var total: i64 = 0;
    var pair: u8[16] = [0; 16];
    var buf: u8[knix_workspace_transport::IO_LIMIT] = [0; knix_workspace_transport::IO_LIMIT];
    for i in iovcnt as i64 {
        knix_windows_code::read(code, arg1 + (i as u64) * 16, pair[..]);
        let base = knix_elf::le64(pair[..], 0);
        let len = knix_elf::le64(pair[..], 8);
        if len == 0 { continue; }
        let want = min(len, buf.len) as i64;
        var step: i64 = knix_abi::ERR_BADF;
        if is_write {
            if knix_execution::accessible(memory, knix_execution::GuestAddress { base }, knix_execution::CAN_READ) < (want as u64) {
                return if total > 0 { total } else { knix_abi::ERR_FAULT };
            }
            knix_windows_code::read(code, base, buf[..want]);
            let eff_append = force_append || (desc.status_flags & knix_workspace_abi::O_APPEND) != 0;
            if desc.kind == .WorkspaceFile {
                if knix_workspace_files::is_ro_token(mount, desc.resource as u64) { step = knix_abi::ERR_BADF; }
                else {
                    var req = knix_workspace_transport::request(knix_workspace_transport::WRITE, desc.resource as u64);
                    req.offset = cur_off;
                    req.flags = if eff_append { 1 } else { 0 };
                    req.extra = file_limit;
                    req.count = want as u64;
                    let rep = knix_workspace_files::command(mount.link, req, buf[..want]);
                    step = rep.result;
                    if step > 0 {
                        if !use_explicit { knix_resources::seek(table, fd, rep.size); cur_off = rep.size; }
                        else { cur_off += step as u64; }
                    }
                }
            } else if desc.kind == .MemFd {
                var woff = cur_off;
                if eff_append && desc.resource >= 0 && desc.resource < MEMFD_LIMIT { woff = memfds.entries[desc.resource].size; }
                step = memfd_write_slice(memfds, backings, desc.resource, woff, buf[..want], file_limit);
                if step > 0 {
                    cur_off = woff + (step as u64);
                    if !use_explicit { knix_resources::seek(table, fd, cur_off); }
                }
            } else if desc.kind == .Stream && !use_explicit {
                let room = output_limit - used;
                let overhead = knix_windows_admission::OUTPUT_HEADER_SIZE;
                if room <= overhead { step = knix_abi::ERR_FBIG; }
                else {
                    let sw = min(want as u64, room - overhead);
                    let dst = knix_windows_admission::worker_output_record(output, used, desc.resource as u64, sw);
                    knix_win::copy_native_bytes(dst, buf[0], sw);
                    step = sw as i64;
                }
            }
        } else {
            if knix_execution::accessible(memory, knix_execution::GuestAddress { base }, knix_execution::CAN_WRITE) < (want as u64) {
                return if total > 0 { total } else { knix_abi::ERR_FAULT };
            }
            if desc.kind == .WorkspaceFile {
                var req = knix_workspace_transport::request(knix_workspace_transport::READ, desc.resource as u64);
                req.offset = cur_off;
                req.count = want as u64;
                let rep = knix_workspace_files::call(mount.link, req, "", buf[..want]);
                step = rep.result;
            } else if desc.kind == .MemFd {
                step = memfd_read_slice(memfds, backings, desc.resource, cur_off, buf[..want]);
            } else if desc.kind == .File {
                let chunk = knix_resources::file_bytes(files, knix_resources::FileId { desc.resource }, cur_off, want);
                for b_i in chunk.len { buf[b_i] = chunk[b_i]; }
                step = chunk.len;
            }
            if step > 0 {
                knix_win::copy_native_bytes(base, buf[0], step as u64);
                cur_off += step as u64;
                if !use_explicit { knix_resources::seek(table, fd, cur_off); }
            }
        }
        if step < 0 { return if total > 0 { total } else { step }; }
        total += step;
        if (step as u64) < len { break; }
    }
    return total;
}

// shortcut: splice transfers immediately available pipe/file bytes and returns EAGAIN if pipe is empty/full; add pipe wait if blocking splice is needed.
fn handle_splice(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                 files: const knix_resources::VirtualFiles&, mount: const knix_workspace_files::Mount&,
                 memfds: MemFds&, backings: const knix_windows_shared_memory::Backings&,
                 table: knix_resources::DescriptorTable&, pipes: knix_pipes::Pipes&,
                 in_fd_raw: u64, in_off_ptr: u64, out_fd_raw: u64, out_off_ptr: u64,
                 count_raw: u64, flags_raw: u64, file_limit: u64) -> i64 {
    if (flags_raw & ~0x0f) != 0 { return knix_abi::ERR_INVAL; }
    let in_fd = knix_resources::GuestFd { (in_fd_raw & 0xffffffff) as i64 };
    let out_fd = knix_resources::GuestFd { (out_fd_raw & 0xffffffff) as i64 };
    let in_desc, in_ok = knix_resources::describe(table, in_fd);
    let out_desc, out_ok = knix_resources::describe(table, out_fd);
    if !in_ok || !out_ok || (in_desc.status_flags & knix_workspace_abi::O_PATH) != 0 ||
       (out_desc.status_flags & knix_workspace_abi::O_PATH) != 0 { return knix_abi::ERR_BADF; }
    let in_pipe = in_desc.kind == .PipeRead;
    let out_pipe = out_desc.kind == .PipeWrite;
    if !in_pipe && !out_pipe { return knix_abi::ERR_INVAL; }
    if in_pipe && in_off_ptr != 0 { return knix_abi::ERR_SPIPE; }
    if out_pipe && out_off_ptr != 0 { return knix_abi::ERR_SPIPE; }
    if !in_pipe && (in_desc.status_flags & knix_workspace_abi::O_ACCMODE) == 1 { return knix_abi::ERR_BADF; }
    if !out_pipe && (out_desc.status_flags & knix_workspace_abi::O_ACCMODE) == 0 { return knix_abi::ERR_BADF; }
    if !out_pipe && (out_desc.status_flags & knix_workspace_abi::O_APPEND) != 0 { return knix_abi::ERR_INVAL; }
    if !in_pipe && in_desc.kind != .File && in_desc.kind != .WorkspaceFile && in_desc.kind != .MemFd { return knix_abi::ERR_INVAL; }
    if !out_pipe && out_desc.kind != .WorkspaceFile && out_desc.kind != .MemFd {
        return if out_desc.kind == .File { knix_abi::ERR_BADF } else { knix_abi::ERR_INVAL };
    }
    if out_desc.kind == .WorkspaceFile && knix_workspace_files::is_ro_token(mount, out_desc.resource as u64) { return knix_abi::ERR_BADF; }
    if in_pipe && out_pipe && in_desc.resource == out_desc.resource { return knix_abi::ERR_INVAL; }
    if count_raw == 0 { return 0; }

    var in_off = in_desc.offset;
    if !in_pipe && in_off_ptr != 0 {
        let rc = read_guest_off(memory, code, in_off_ptr, in_off);
        if rc < 0 { return rc; }
    }
    var out_off = out_desc.offset;
    if !out_pipe && out_off_ptr != 0 {
        let rc = read_guest_off(memory, code, out_off_ptr, out_off);
        if rc < 0 { return rc; }
    }
    if out_pipe && !knix_pipes::has_end(table, out_desc.resource, .PipeRead) { return knix_abi::ERR_PIPE; }
    var buf: u8[knix_workspace_transport::IO_LIMIT] = [0; knix_workspace_transport::IO_LIMIT];
    var cap = min(count_raw, buf.len) as i64;
    if in_pipe {
        let avail = knix_pipes::available(pipes, in_desc.resource);
        if avail == 0 { return if knix_pipes::has_end(table, in_desc.resource, .PipeWrite) { knix_abi::ERR_AGAIN } else { 0 }; }
        if avail < cap { cap = avail; }
    }
    if out_pipe {
        let space = knix_pipes::CAPACITY - knix_pipes::available(pipes, out_desc.resource);
        if space == 0 { return knix_abi::ERR_AGAIN; }
        if space < cap { cap = space; }
    }
    var got: i64 = 0;
    if in_pipe {
        if !knix_pipes::take(pipes, in_desc.resource, buf[..cap]) { return knix_abi::ERR_AGAIN; }
        got = cap;
    } else if in_desc.kind == .File {
        let chunk = knix_resources::file_bytes(files, knix_resources::FileId { in_desc.resource }, in_off, cap);
        for i in chunk.len { buf[i] = chunk[i]; }
        got = chunk.len;
    } else if in_desc.kind == .MemFd {
        got = memfd_read_slice(memfds, backings, in_desc.resource, in_off, buf[..cap]);
        if got < 0 { return got; }
    } else {
        var req = knix_workspace_transport::request(knix_workspace_transport::READ, in_desc.resource as u64);
        req.offset = in_off;
        req.count = cap as u64;
        let rep = knix_workspace_files::call(mount.link, req, "", buf[..cap]);
        if rep.result < 0 { return rep.result; }
        got = rep.result;
    }
    if got == 0 { return 0; }
    var written: i64 = 0;
    if out_pipe {
        if !knix_pipes::append(pipes, out_desc.resource, buf[..got]) { return knix_abi::ERR_AGAIN; }
        written = got;
    } else if out_desc.kind == .MemFd {
        written = memfd_write_slice(memfds, backings, out_desc.resource, out_off, buf[..got], file_limit);
        if written < 0 { return written; }
        out_off += written as u64;
    } else {
        var req = knix_workspace_transport::request(knix_workspace_transport::WRITE, out_desc.resource as u64);
        req.offset = out_off;
        req.extra = file_limit;
        req.count = got as u64;
        let rep = knix_workspace_files::command(mount.link, req, buf[..got]);
        if rep.result < 0 { return rep.result; }
        written = rep.result;
        out_off = rep.size;
    }
    if !in_pipe {
        in_off += written as u64;
        if in_off_ptr != 0 {
            let rc = write_guest_off(memory, in_off_ptr, in_off);
            if rc < 0 { return rc; }
        } else {
            knix_resources::seek(table, in_fd, in_off);
        }
    }
    if !out_pipe {
        if out_off_ptr != 0 {
            let rc = write_guest_off(memory, out_off_ptr, out_off);
            if rc < 0 { return rc; }
        } else {
            knix_resources::seek(table, out_fd, out_off);
        }
    }
    return written;
}

fn read_guest_off(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                  addr: u64, out: u64&) -> i64 {
    if knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_READ) < 8 {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[8] = [0; 8];
    knix_windows_code::read(code, addr, raw[..]);
    let signed = knix_elf::le64(raw[..], 0) as! i64;
    if signed < 0 { return knix_abi::ERR_INVAL; }
    out = signed as u64;
    return 0;
}

fn write_guest_off(memory: const knix_execution::GuestMemory&, addr: u64, value: u64) -> i64 {
    if knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_WRITE) < 8 {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[8] = [0; 8];
    knix_stat::put_field(raw[..], 0, value, 8);
    knix_win::copy_native_bytes(addr, raw[0], 8);
    return 0;
}

fn copy_between_fds(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                    files: const knix_resources::VirtualFiles&, mount: const knix_workspace_files::Mount&,
                    memfds: MemFds&, backings: const knix_windows_shared_memory::Backings&,
                    table: knix_resources::DescriptorTable&, pipes: knix_pipes::Pipes&,
                    sockets: knix_unix_sockets::UnixSockets&, output: u64, used: u64&,
                    in_fd_raw: u64, in_off_ptr: u64, out_fd_raw: u64, out_off_ptr: u64,
                    count_raw: u64, is_sendfile: bool, file_limit: u64,
                    output_limit: u64 = knix_windows_admission::OUTPUT_LIMIT) -> i64 {
    let in_fd = knix_resources::GuestFd { (in_fd_raw & 0xffffffff) as i64 };
    let out_fd = knix_resources::GuestFd { (out_fd_raw & 0xffffffff) as i64 };
    let in_desc, in_ok = knix_resources::describe(table, in_fd);
    let out_desc, out_ok = knix_resources::describe(table, out_fd);
    if !in_ok || !out_ok { return knix_abi::ERR_BADF; }
    if (in_desc.status_flags & knix_workspace_abi::O_PATH) != 0 ||
       (out_desc.status_flags & knix_workspace_abi::O_PATH) != 0 { return knix_abi::ERR_BADF; }
    if (in_desc.status_flags & knix_workspace_abi::O_ACCMODE) == 1 { return knix_abi::ERR_BADF; }
    if out_desc.kind != .Stream && out_desc.kind != .PipeWrite && out_desc.kind != .UnixSocket &&
       (out_desc.status_flags & knix_workspace_abi::O_ACCMODE) == 0 {
        return knix_abi::ERR_BADF;
    }
    if in_desc.kind != .File && in_desc.kind != .WorkspaceFile && in_desc.kind != .MemFd {
        return knix_abi::ERR_INVAL;
    }
    if !is_sendfile {
        if out_desc.kind != .WorkspaceFile && out_desc.kind != .MemFd { return knix_abi::ERR_INVAL; }
    } else if out_desc.kind != .WorkspaceFile && out_desc.kind != .MemFd &&
              out_desc.kind != .Stream && out_desc.kind != .Character &&
              out_desc.kind != .PipeWrite && out_desc.kind != .UnixSocket {
        return knix_abi::ERR_INVAL;
    }
    if out_desc.kind == .WorkspaceFile && knix_workspace_files::is_ro_token(mount, out_desc.resource as u64) {
        return knix_abi::ERR_BADF;
    }
    var in_off = in_desc.offset;
    if in_off_ptr != 0 {
        let rc = read_guest_off(memory, code, in_off_ptr, in_off);
        if rc < 0 { return rc; }
    }
    var out_off = out_desc.offset;
    if out_off_ptr != 0 {
        let rc = read_guest_off(memory, code, out_off_ptr, out_off);
        if rc < 0 { return rc; }
    }
    let out_append = out_off_ptr == 0 && (out_desc.status_flags & knix_workspace_abi::O_APPEND) != 0;
    if out_append && out_desc.kind == .MemFd && out_desc.resource >= 0 && out_desc.resource < MEMFD_LIMIT {
        out_off = memfds.entries[out_desc.resource].size;
    }
    let limit = min(count_raw, 1024 * 1024);
    var total: u64 = 0;
    var buf: u8[knix_workspace_transport::IO_LIMIT] = [0; knix_workspace_transport::IO_LIMIT];
    while total < limit {
        var want = min(limit - total, buf.len) as i64;
        if out_desc.kind == .Stream {
            let room = output_limit - used;
            let overhead = knix_windows_admission::OUTPUT_HEADER_SIZE;
            if room <= overhead { return if total == 0 { knix_abi::ERR_FBIG } else { total as i64 }; }
            want = min(want as u64, room - overhead) as i64;
        }
        var got: i64 = 0;
        if in_desc.kind == .File {
            let chunk = knix_resources::file_bytes(files, knix_resources::FileId { in_desc.resource }, in_off, want);
            got = chunk.len;
            for i in got { buf[i] = chunk[i]; }
        } else if in_desc.kind == .MemFd {
            got = memfd_read_slice(memfds, backings, in_desc.resource, in_off, buf[..want]);
            if got < 0 { return if total == 0 { got } else { total as i64 }; }
        } else {
            var req = knix_workspace_transport::request(knix_workspace_transport::READ, in_desc.resource as u64);
            req.offset = in_off;
            req.count = want as u64;
            let rep = knix_workspace_files::call(mount.link, req, "", buf[..want]);
            if rep.result < 0 { return if total == 0 { rep.result } else { total as i64 }; }
            got = rep.result;
        }
        if got == 0 { break; }

        var written: i64 = 0;
        if out_desc.kind == .WorkspaceFile {
            var req = knix_workspace_transport::request(knix_workspace_transport::WRITE, out_desc.resource as u64);
            req.offset = out_off;
            req.flags = if out_append { 1 } else { 0 };
            req.extra = file_limit;
            req.count = got as u64;
            let rep = knix_workspace_files::command(mount.link, req, buf[..got]);
            if rep.result < 0 { return if total == 0 { rep.result } else { total as i64 }; }
            written = rep.result;
            out_off = rep.size;
        } else if out_desc.kind == .MemFd {
            written = memfd_write_slice(memfds, backings, out_desc.resource, out_off, buf[..got], file_limit);
            if written < 0 { return if total == 0 { written } else { total as i64 }; }
            out_off += written as u64;
        } else if out_desc.kind == .Stream {
            let dst = knix_windows_admission::worker_output_record(output, used, out_desc.resource as u64, got as u64);
            knix_win::copy_native_bytes(dst, buf[0], got as u64);
            written = got;
        } else if out_desc.kind == .PipeWrite {
            let p_idx = out_desc.resource;
            if p_idx < 0 || p_idx >= pipes.buffers.len || !knix_pipes::has_end(table, p_idx, .PipeRead) {
                return if total == 0 { knix_abi::ERR_PIPE } else { total as i64 };
            }
            let space = knix_pipes::CAPACITY - knix_pipes::available(pipes, p_idx);
            if space <= 0 { return if total == 0 { knix_abi::ERR_AGAIN } else { total as i64 }; }
            let put = min(got, space);
            knix_pipes::append(pipes, p_idx, buf[..put]);
            written = put;
        } else if out_desc.kind == .UnixSocket {
            let s_idx = out_desc.resource;
            if !knix_unix_sockets::valid_id(sockets, s_idx) {
                return if total == 0 { knix_abi::ERR_BADF } else { total as i64 };
            }
            let peer = sockets.entries[s_idx].peer;
            if sockets.entries[s_idx].kind != .Stream || peer < 0 || !knix_unix_sockets::valid_id(sockets, peer) ||
               sockets.entries[s_idx].shut_wr || sockets.entries[peer].shut_rd {
                return if total == 0 { knix_abi::ERR_PIPE } else { total as i64 };
            }
            let space = knix_unix_sockets::rx_room(sockets, peer);
            if space <= 0 { return if total == 0 { knix_abi::ERR_AGAIN } else { total as i64 }; }
            let put = min(got, space);
            knix_unix_sockets::rx_append(sockets, peer, buf[..put]);
            written = put;
        } else {
            if out_desc.resource == knix_devices::FULL {
                return if total == 0 { knix_abi::ERR_NOSPC } else { total as i64 };
            }
            written = got;
        }
        in_off += written as u64;
        total += written as u64;
        if written < got { break; }
    }
    if in_off_ptr != 0 {
        let rc = write_guest_off(memory, in_off_ptr, in_off);
        if rc < 0 { return rc; }
    } else {
        knix_resources::seek(table, in_fd, in_off);
    }
    if out_off_ptr != 0 {
        let rc = write_guest_off(memory, out_off_ptr, out_off);
        if rc < 0 { return rc; }
    } else if out_desc.kind == .WorkspaceFile || out_desc.kind == .MemFd {
        knix_resources::seek(table, out_fd, out_off);
    }
    return total as i64;
}

fn format_dec_u64(val: u64, out: u8[24]&) -> i64 {
    if val == 0 { out[0] = 48; return 1; }
    var tmp: u8[24] = [0; 24];
    var v = val;
    var n: i64 = 0;
    while v > 0 {
        tmp[n] = (48 + (v % 10)) as u8;
        v /= 10;
        n += 1;
    }
    for i in n { out[i] = tmp[n - 1 - i]; }
    return n;
}

// Match /proc/self/{exe,fd,fd/N} and /proc/<self_pid>/{exe,fd,fd/N}.
// Returns: 0 = not handled, 2 = /proc/self/fd dir, 3 = exe symlink, 4 = fd/N symlink.
fn match_proc_special(path: const u8[:], self_pid: i32, out_fd: i64&) -> i64 {
    out_fd = -1;
    if path.len < 10 || path[0] != 47 { return 0; }
    var pid_buf: u8[24] = [0; 24];
    let pid_len = format_dec_u64(if self_pid > 0 { self_pid as u64 } else { 1 }, pid_buf);
    var pid_prefix: u8[32] = [0; 32];
    pid_prefix[0] = '/'; pid_prefix[1] = 'p'; pid_prefix[2] = 'r'; pid_prefix[3] = 'o'; pid_prefix[4] = 'c'; pid_prefix[5] = '/';
    for i in pid_len { pid_prefix[6 + i] = pid_buf[i]; }
    let pid_dir_len = 6 + pid_len;
    var sub_start: i64 = 0;
    if path.len > 11 && path[..11] == "/proc/self/" { sub_start = 11; }
    else if path.len > pid_dir_len + 1 && path[..pid_dir_len] == pid_prefix[..pid_dir_len] && path[pid_dir_len] == '/' {
        sub_start = pid_dir_len + 1;
    } else { return 0; }
    var end = path.len;
    while end > sub_start && path[end - 1] == 47 { end -= 1; }
    let sub = path[sub_start..end];
    if sub == "exe" { return 3; }
    if sub == "fd" { return 2; }
    if sub.len > 3 && sub[..3] == "fd/" {
        let digits = sub[3..];
        if digits.len == 0 || digits.len > 6 { return 0; }
        var num: i64 = 0;
        for b in digits {
            if b < 48 || b > 57 { return 0; }
            num = num * 10 + (b - 48);
        }
        out_fd = num;
        return 4;
    }
    return 0;
}

fn proc_fd_link(files: const knix_resources::VirtualFiles&, memfds: const MemFds&,
                table: const knix_resources::DescriptorTable&, fd_num: i64, out: u8[>..]&) -> bool {
    out.clear();
    let desc, ok = knix_resources::describe(table, knix_resources::GuestFd { fd_num });
    if !ok { return false; }
    if desc.kind == .File {
        let p = knix_resources::file_path(files, knix_resources::FileId { desc.resource });
        out.append(if p.len != 0 { p } else { "/snapshot" });
        return true;
    }
    if desc.kind == .Directory {
        let p = knix_resources::directory_path(files, knix_resources::DirectoryId { desc.resource });
        out.append(if p.len != 0 { p } else { "/" });
        return true;
    }
    if desc.kind == .MemFd {
        out.append("/memfd:");
        out.append(str(desc.resource));
        return true;
    }
    if desc.kind == .WorkspaceFile || desc.kind == .WorkspaceDirectory { out.append("/work"); return true; }
    if desc.kind == .PipeRead || desc.kind == .PipeWrite { out.append("pipe:["); out.append(str(desc.resource)); out.append("]"); return true; }
    if desc.kind == .UnixSocket { out.append("socket:["); out.append(str(desc.resource)); out.append("]"); return true; }
    if desc.kind == .EventPoll { out.append("anon_inode:[eventpoll]"); return true; }
    if desc.kind == .EventCounter { out.append("anon_inode:[eventfd]"); return true; }
    if desc.kind == .TimerFd { out.append("anon_inode:[timerfd]"); return true; }
    if desc.kind == .PidFd { out.append("anon_inode:[pidfd]"); return true; }
    if desc.kind == .SignalFd { out.append("anon_inode:[signalfd]"); return true; }
    if desc.kind == .TerminalMaster { out.append("/dev/ptmx"); return true; }
    if desc.kind == .TerminalSlave {
        if desc.resource < 0 { out.append("/dev/tty"); }
        else { out.append("/dev/pts/"); out.append(str(desc.resource)); }
        return true;
    }
    if desc.kind == .Character {
        if desc.resource == knix_devices::NULL { out.append("/dev/null"); }
        else if desc.resource == knix_devices::ZERO { out.append("/dev/zero"); }
        else if desc.resource == knix_devices::FULL { out.append("/dev/full"); }
        else if desc.resource == knix_devices::RANDOM { out.append("/dev/random"); }
        else { out.append("/dev/urandom"); }
        return true;
    }
    out.append(if desc.kind == .Input { "/dev/stdin" } else if desc.resource == 2 { "/dev/stderr" } else { "/dev/stdout" });
    return true;
}

fn handle_proc_special(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                       files: const knix_resources::VirtualFiles&, memfds: const MemFds&,
                       table: const knix_resources::DescriptorTable&, self_pid: i32, exe: const u8[:],
                       operation: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64) -> i64, bool {
    let is_readlink = operation == knix_abi::SYS_READLINK || operation == knix_abi::SYS_READLINKAT;
    let is_stat = operation == knix_abi::SYS_STAT || operation == knix_abi::SYS_LSTAT ||
                  operation == knix_abi::SYS_NEWFSTATAT || operation == knix_abi::SYS_STATX;
    if !is_readlink && !is_stat { return 0, false; }
    let path_addr = if operation == knix_abi::SYS_READLINK || operation == knix_abi::SYS_STAT || operation == knix_abi::SYS_LSTAT {
        arg0
    } else { arg1 };
    var path_buf: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let plen = knix_windows_paths::read_path(memory, code, path_addr, path_buf[..]);
    if plen <= 0 { return 0, false; }
    var fd_num: i64 = -1;
    let kind = match_proc_special(path_buf[..plen], self_pid, fd_num);
    if kind == 0 { return 0, false; }
    if is_readlink {
        let out_addr = if operation == knix_abi::SYS_READLINKAT { arg2 } else { arg1 };
        let cap = ((if operation == knix_abi::SYS_READLINKAT { arg3 } else { arg2 }) & 0xffffffff) as! i32;
        if cap <= 0 { return knix_abi::ERR_INVAL, true; }
        if kind == 2 { return knix_abi::ERR_INVAL, true; }
        var target: u8[>..] = [];
        if kind == 3 {
            if exe.len == 0 { return knix_abi::ERR_NOENT, true; }
            target.append(exe);
        } else if !proc_fd_link(files, memfds, table, fd_num, target) {
            return knix_abi::ERR_NOENT, true;
        }
        let want = min(cap as i64, target.len);
        if knix_execution::accessible(memory, knix_execution::GuestAddress { out_addr }, knix_execution::CAN_WRITE) < (want as u64) {
            return knix_abi::ERR_FAULT, true;
        }
        if want > 0 { knix_win::copy_native_bytes(out_addr, target[0], want as u64); }
        return want, true;
    }
    let nofollow = operation == knix_abi::SYS_LSTAT ||
                   ((operation == knix_abi::SYS_NEWFSTATAT || operation == knix_abi::SYS_STATX) && (arg3 & 0x100) != 0);
    var meta = knix_resources::FileMetadata {};
    if kind == 2 {
        meta = knix_resources::FileMetadata { inode: 0x60000002, mode: 0x416d };
    } else if kind == 3 {
        if exe.len == 0 { return knix_abi::ERR_NOENT, true; }
        meta = knix_resources::FileMetadata { inode: 0x60000001, size: exe.len as u64, mode: if nofollow { 0xa1ff } else { 0x816d } };
    } else {
        let _, exists = knix_resources::describe(table, knix_resources::GuestFd { fd_num });
        if !exists { return knix_abi::ERR_NOENT, true; }
        meta = knix_resources::FileMetadata { inode: 0x60000100 + (fd_num as u64), mode: 0xa1ff };
    }
    if operation == knix_abi::SYS_STATX {
        if knix_execution::accessible(memory, knix_execution::GuestAddress { arg4 }, knix_execution::CAN_WRITE) < (knix_stat::STATX_BYTES as u64) {
            return knix_abi::ERR_FAULT, true;
        }
        var raw: u8[knix_stat::STATX_BYTES] = [0; knix_stat::STATX_BYTES];
        knix_stat::encode_statx(raw[..], meta);
        knix_win::copy_native_bytes(arg4, raw[0], knix_stat::STATX_BYTES as u64);
        return 0, true;
    }
    let dst = if operation == knix_abi::SYS_NEWFSTATAT { arg2 } else { arg1 };
    var raw: u8[144] = [0; 144];
    let len = knix_stat::encode_metadata(raw[..], knix_elf::X86_64, meta);
    if knix_execution::accessible(memory, knix_execution::GuestAddress { dst }, knix_execution::CAN_WRITE) < (len as u64) {
        return knix_abi::ERR_FAULT, true;
    }
    knix_win::copy_native_bytes(dst, raw[0], len as u64);
    return 0, true;
}
