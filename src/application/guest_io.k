import std;
import application.file_calls;
import application.guest_memory;
import application.ro_mount_io;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import domain.resources.file_metadata;
import domain.resources.ro_mounts;
import domain.resources.virtual_files;
import platform.linux_ro_mounts;
import platform.linux_stream;
import shim.elf64;
import shim.linux_stat;
import shim.linux_statfs;
import shim.linux_x86_64.syscall;

namespace knix_io;

let MAX_IO: u64 = 65536;
let F_DUPFD: u64 = 0;
let F_GETFD: u64 = 1;
let F_SETFD: u64 = 2;
let F_GETFL: u64 = 3;
let F_DUPFD_CLOEXEC: u64 = 1030;

fn release_if_host(ro_mounts: knix_ro_mount_io::HostMounts&, desc: knix_resources::OpenFileDescription) {
    if desc.references == 1 && (desc.kind == .HostRoFile || desc.kind == .HostRoDir) {
        knix_ro_mount_io::release_slot(ro_mounts, desc.resource);
    }
}

fn ro_mount_filesystem() -> knix_statfs::Statistics {
    return knix_statfs::Statistics {
        magic: knix_statfs::TMPFS,
        block_size: knix_execution::PAGE_SIZE,
        name_limit: 255,
        flags: knix_statfs::VALID | knix_statfs::READ_ONLY | knix_statfs::NO_SUID | knix_statfs::NO_DEV,
    };
}

fn resolve_base_path(files: const knix_resources::VirtualFiles&, ro_mounts: const knix_ro_mount_io::HostMounts&,
                     table: const knix_resources::DescriptorTable&, directory: u64) -> const u8[:], bool, i64 {
    if (directory & 0xffffffff) == AT_FDCWD { return "/", false, 0; }
    let desc, found = knix_resources::describe(table, knix_resources::GuestFd { (directory & 0xffffffff) as i64 });
    if !found { return "", false, knix_abi::ERR_BADF; }
    if desc.kind == .HostRoDir { return knix_ro_mount_io::slot_dir_path(ro_mounts, desc.resource), true, 0; }
    if desc.kind == .Directory {
        let dir_path = knix_resources::directory_path(files, knix_resources::DirectoryId { desc.resource });
        return if dir_path.len == 0 { "/" } else { dir_path }, false, 0;
    }
    return "", false, knix_abi::ERR_NOTDIR;
}

fn dispatch(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
            ro_mounts: knix_ro_mount_io::HostMounts&, table: knix_resources::DescriptorTable&,
            frame: const u64[:], buffer: u8[:], output_left: u64&, deadline: i64, machine: u16) -> i64 {
    let fd = knix_resources::GuestFd { (frame[1] & 0xffffffff) as i64 };
    if frame[0] == knix_abi::SYS_OPEN {
        return open_at(pid, memory, files, ro_mounts, table, AT_FDCWD, frame[1], frame[2] & 0xffffffff, buffer, machine);
    }
    if frame[0] == knix_abi::SYS_OPENAT {
        return open_at(pid, memory, files, ro_mounts, table, frame[1], frame[2], frame[3] & 0xffffffff, buffer, machine);
    }
    if frame[0] == knix_abi::SYS_STAT {
        return stat_at(pid, memory, files, ro_mounts, table, AT_FDCWD, frame[1], frame[2], 0, buffer, machine);
    }
    if frame[0] == knix_abi::SYS_LSTAT {
        return stat_at(pid, memory, files, ro_mounts, table, AT_FDCWD, frame[1], frame[2], 0x100, buffer, machine);
    }
    if frame[0] == knix_abi::SYS_NEWFSTATAT {
        return stat_at(pid, memory, files, ro_mounts, table, frame[1], frame[2], frame[3], frame[4] & 0xffffffff, buffer, machine);
    }
    if frame[0] == knix_abi::SYS_ACCESS {
        return access_at(pid, memory, files, ro_mounts, table, AT_FDCWD, frame[1], frame[2] & 0xffffffff, 0, buffer);
    }
    if frame[0] == knix_abi::SYS_FACCESSAT {
        return access_at(pid, memory, files, ro_mounts, table, frame[1], frame[2], frame[3] & 0xffffffff, 0, buffer);
    }
    if frame[0] == knix_abi::SYS_FACCESSAT2 {
        return access_at(pid, memory, files, ro_mounts, table, frame[1], frame[2], frame[3] & 0xffffffff, frame[4] & 0xffffffff, buffer);
    }
    if frame[0] == knix_abi::SYS_READLINK {
        return readlink_at(pid, memory, files, ro_mounts, table, AT_FDCWD, frame[1], frame[2], frame[3], buffer);
    }
    if frame[0] == knix_abi::SYS_READLINKAT {
        return readlink_at(pid, memory, files, ro_mounts, table, frame[1], frame[2], frame[3], frame[4], buffer);
    }
    if frame[0] == knix_abi::SYS_STATFS {
        let length = read_path(pid, memory, frame[1], buffer[..knix_resources::MAX_PATH]);
        if length < 0 { return length; }
        let path = buffer[..length];
        if knix_ro_mount_io::has_mounts(ro_mounts) {
            var m_idx: i64 = -1;
            var st = knix_linux_ro_mounts::HostStat {};
            var resolved: u8[>..] = [];
            let rc = knix_ro_mount_io::stat_path(ro_mounts, "/", path, true, m_idx, st, resolved);
            if rc == 0 || (rc == knix_ro_mount_io::VIRTUAL_ANCESTOR && resolved != "/") {
                return write_statfs(pid, memory, frame[2], buffer, ro_mount_filesystem());
            }
            if rc < 0 { return rc; }
        }
        let _, status = find_path(files, table, AT_FDCWD, path);
        if status < 0 { return status; }
        return write_statfs(pid, memory, frame[2], buffer, snapshot_filesystem(files));
    }
    if frame[0] == knix_abi::SYS_DUP { return fd_result(knix_resources::duplicate(table, fd)); }
    if frame[0] == knix_abi::SYS_DUP2 {
        let target = knix_resources::GuestFd { (frame[2] & 0xffffffff) as i64 };
        let res, released = knix_resources::duplicate_to_and_release(table, fd, target, false);
        release_if_host(ro_mounts, released);
        return fd_result(res);
    }
    if frame[0] == knix_abi::SYS_DUP3 {
        let target = knix_resources::GuestFd { (frame[2] & 0xffffffff) as i64 };
        let flags = frame[3] & 0xffffffff;
        if (flags & ~O_CLOEXEC) != 0 || fd.value == target.value { return knix_abi::ERR_INVAL; }
        let res, released = knix_resources::duplicate_to_and_release(table, fd, target, (flags & O_CLOEXEC) != 0);
        release_if_host(ro_mounts, released);
        return fd_result(res);
    }
    if frame[0] == knix_abi::SYS_CLOSE {
        let closed, released = knix_resources::close_and_release(table, fd);
        if !closed { return knix_abi::ERR_BADF; }
        release_if_host(ro_mounts, released);
        return 0;
    }
    if frame[0] != knix_abi::SYS_WRITE && frame[0] != knix_abi::SYS_WRITEV &&
       frame[0] != knix_abi::SYS_READ && frame[0] != knix_abi::SYS_PREAD64 &&
       frame[0] != knix_abi::SYS_GETDENTS64 && frame[0] != knix_abi::SYS_LSEEK &&
       frame[0] != knix_abi::SYS_FSTAT && frame[0] != knix_abi::SYS_FSTATFS &&
       frame[0] != knix_abi::SYS_FCNTL {
        return knix_abi::ERR_NOSYS;
    }

    let description, found = knix_resources::describe(table, fd);
    if !found { return knix_abi::ERR_BADF; }
    if frame[0] == knix_abi::SYS_FCNTL {
        let cmd = frame[2] & 0xffffffff;
        let arg = frame[3];
        if cmd == F_GETFD { return if knix_resources::get_close_on_exec(table, fd) { 1 } else { 0 }; }
        if cmd == F_SETFD { knix_resources::set_close_on_exec(table, fd, (arg & 1) != 0); return 0; }
        if cmd == F_GETFL { return description.status_flags as i64; }
        if cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC {
            let minimum = (arg & 0xffffffff) as i64;
            if minimum >= table.allocation_limit { return knix_abi::ERR_INVAL; }
            return fd_result(knix_resources::duplicate(table, fd, minimum, cmd == F_DUPFD_CLOEXEC));
        }
        return knix_abi::ERR_INVAL;
    }
    if frame[0] == knix_abi::SYS_WRITE {
        if description.kind != .Stream { return knix_abi::ERR_BADF; }
        if frame[3] == 0 { return 0; }
        if output_left == 0 { return knix_abi::ERR_FBIG; }
        let count = min(frame[3], output_left);
        let result = write_stream(pid, memory, description.resource as i32, frame[2], count, buffer, deadline);
        if result > 0 { output_left -= result as u64; }
        return result;
    }
    if frame[0] == knix_abi::SYS_WRITEV {
        if description.kind != .Stream { return knix_abi::ERR_BADF; }
        return write_vectors(pid, memory, description.resource as i32, frame[2], frame[3], buffer, output_left, deadline);
    }
    if frame[0] == knix_abi::SYS_FSTAT {
        if description.kind == .HostRoFile || description.kind == .HostRoDir {
            return stat_host_slot(pid, memory, ro_mounts, description.resource, frame[2], buffer, machine);
        }
        return stat_file(pid, memory, files, description, frame[2], buffer, machine);
    }
    if frame[0] == knix_abi::SYS_FSTATFS {
        let stats = if description.kind == .HostRoFile || description.kind == .HostRoDir { ro_mount_filesystem() }
                    else if description.kind == .File || description.kind == .Directory { snapshot_filesystem(files) }
                    else { knix_statfs::Statistics { magic: knix_statfs::PIPEFS } };
        return write_statfs(pid, memory, frame[2], buffer, stats);
    }
    if frame[0] == knix_abi::SYS_GETDENTS64 {
        let address = frame[2];
        let limit = min(frame[3] & 0xffffffff, buffer.len as u64) as i64;
        let writable = knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE);
        if description.kind == .HostRoDir {
            return read_host_directory(pid, ro_mounts, table, fd, description, address, buffer[..limit], writable);
        }
        let write = fn[pid: i32, address: u64](bytes: const u8[:]) -> i64 {
            return knix_memory::write(pid, address, bytes);
        };
        let written = read_directory(files, table, fd, description, buffer[..limit], writable, write);
        if written != 0 || description.kind != .Directory || !knix_ro_mount_io::has_mounts(ro_mounts) {
            return written;
        }
        return read_virtual_mount_entries(pid, files, ro_mounts, table, fd, description, address, buffer[..limit], writable);
    }
    if description.kind == .HostRoDir {
        if frame[0] == knix_abi::SYS_LSEEK {
            let slot = description.resource;
            let host_fd = ro_mounts.open_fds[slot];
            if host_fd == knix_ro_mount_io::VIRTUAL_FD {
                return seek_file(table, fd, description.offset, ro_mounts.mounts.records.len + 2,
                                 frame[2], frame[3] & 0xffffffff);
            }
            return knix_linux_ro_mounts::seek(host_fd, frame[2] as! i64, frame[3] & 0xffffffff);
        }
        return knix_abi::ERR_ISDIR;
    }
    if description.kind == .HostRoFile {
        let slot = description.resource;
        if slot < 0 || slot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[slot] < 0 { return knix_abi::ERR_BADF; }
        let host_fd = ro_mounts.open_fds[slot];
        let st = ro_mounts.open_stats[slot];
        if frame[0] == knix_abi::SYS_LSEEK {
            return seek_file(table, fd, description.offset, st.size, frame[2], frame[3] & 0xffffffff);
        }
        let count = min(frame[3], MAX_IO) as i64;
        var offset = description.offset;
        if frame[0] == knix_abi::SYS_PREAD64 {
            offset = frame[4];
            if offset > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
        }
        if count == 0 { return 0; }
        let span = knix_execution::accessible(memory, knix_execution::GuestAddress { frame[2] }, knix_execution::CAN_WRITE);
        if span == 0 { return knix_abi::ERR_FAULT; }
        let want = min(count as u64, span) as i64;
        var got: i64 = 0;
        while true {
            got = knix_linux_ro_mounts::read_at(host_fd, buffer[..want], offset as i64);
            if got != knix_abi::ERR_INTR { break; }
        }
        if got <= 0 { return got; }
        let transferred = write_memory(pid, memory, frame[2], buffer[..got]);
        if transferred > 0 && frame[0] == knix_abi::SYS_READ {
            knix_resources::seek(table, fd, description.offset + (transferred as u64));
        }
        return transferred;
    }
    if description.kind == .Directory {
        if frame[0] == knix_abi::SYS_LSEEK {
            return seek_file(table, fd, description.offset, knix_resources::directory_end(files),
                             frame[2], frame[3] & 0xffffffff);
        }
        return knix_abi::ERR_ISDIR;
    }
    if description.kind != .File {
        if frame[0] == knix_abi::SYS_LSEEK || frame[0] == knix_abi::SYS_PREAD64 {
            return knix_abi::ERR_SPIPE;
        }
        return knix_abi::ERR_BADF;
    }
    let id = knix_resources::FileId { description.resource };
    if frame[0] == knix_abi::SYS_LSEEK {
        return seek_file(table, fd, description.offset, knix_resources::file_size(files, id),
                         frame[2], frame[3] & 0xffffffff);
    }
    let count = min(frame[3], MAX_IO) as i64;
    var offset = description.offset;
    if frame[0] == knix_abi::SYS_PREAD64 {
        offset = frame[4];
        if offset > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
    }
    let data = knix_resources::file_bytes(files, id, offset, count);
    let transferred = write_memory(pid, memory, frame[2], data);
    if transferred > 0 && frame[0] == knix_abi::SYS_READ {
        knix_resources::seek(table, fd, description.offset + (transferred as u64));
    }
    return transferred;
}

fn open_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
           ro_mounts: knix_ro_mount_io::HostMounts&, table: knix_resources::DescriptorTable&,
           directory: u64, address: u64, flags: u64, buffer: u8[:], machine: u16) -> i64 {
    let require_directory = directory_flag(machine);
    let nofollow = nofollow_flag(machine);
    let access = readonly_flags(flags & ~(require_directory | nofollow | O_NONBLOCK | O_NOCTTY), machine);
    if access < 0 { return access; }

    let length = read_path(pid, memory, address, buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    let path = buffer[..length];
    let cloexec = (flags & O_CLOEXEC) != 0;
    let status_flags = flags & ~O_CLOEXEC;

    if knix_ro_mount_io::has_mounts(ro_mounts) {
        var base: const u8[:] = "/";
        var from_host = false;
        if path.len > 0 && path[0] != 47 {
            let b, h, err = resolve_base_path(files, ro_mounts, table, directory);
            if err < 0 { return err; }
            base = b;
            from_host = h;
        }
        var host_fd: i32 = -1;
        var mount_idx: i64 = -1;
        var st = knix_linux_ro_mounts::HostStat {};
        var resolved: u8[>..] = [];
        let rc = knix_ro_mount_io::resolve_open(ro_mounts, base, path, (flags & nofollow) == 0,
                                                (flags & require_directory) != 0,
                                                host_fd, mount_idx, st, resolved);
        if rc == 0 {
            let slot = knix_ro_mount_io::alloc_slot(ro_mounts, host_fd, mount_idx, st, resolved[..]);
            if slot < 0 {
                knix_linux_ro_mounts::close_fd(host_fd);
                return knix_abi::ERR_MFILE;
            }
            let kind = if st.is_dir { knix_resources::ResourceKind.HostRoDir }
                       else { knix_resources::ResourceKind.HostRoFile };
            let opened = knix_resources::open_resource(table, kind, slot, cloexec, status_flags);
            if opened < 0 {
                knix_ro_mount_io::release_slot(ro_mounts, slot);
                return fd_result(opened);
            }
            return opened;
        }
        if rc == knix_ro_mount_io::VIRTUAL_ANCESTOR && resolved != "/" {
            let entry, vstatus = find_path(files, table, AT_FDCWD, resolved[..]);
            if vstatus == 0 {
                if (flags & require_directory) != 0 && entry.kind != .Directory { return knix_abi::ERR_NOTDIR; }
                return fd_result(knix_resources::open_resource(table, entry.kind, entry.resource, cloexec, status_flags));
            }
            let vstat = knix_linux_ro_mounts::HostStat { is_dir: true };
            let slot = knix_ro_mount_io::alloc_slot(ro_mounts, knix_ro_mount_io::VIRTUAL_FD, -1, vstat, resolved[..]);
            if slot < 0 { return knix_abi::ERR_MFILE; }
            let opened = knix_resources::open_resource(table, .HostRoDir, slot, cloexec, status_flags);
            if opened < 0 {
                knix_ro_mount_io::release_slot(ro_mounts, slot);
                return fd_result(opened);
            }
            return opened;
        }
        if rc < 0 { return rc; }
        if from_host {
            var normalized: u8[>..] = [];
            if !knix_ro_mount_io::join_and_normalize(base, path, normalized) { return knix_abi::ERR_NOENT; }
            let entry, vstatus = find_path(files, table, AT_FDCWD, normalized[..]);
            if vstatus < 0 { return vstatus; }
            if (flags & require_directory) != 0 && entry.kind != .Directory { return knix_abi::ERR_NOTDIR; }
            return fd_result(knix_resources::open_resource(table, entry.kind, entry.resource, cloexec, status_flags));
        }
    }

    let entry, status = find_path(files, table, directory, path);
    if status < 0 { return status; }
    if (flags & require_directory) != 0 && entry.kind != .Directory { return knix_abi::ERR_NOTDIR; }
    return fd_result(knix_resources::open_resource(table, entry.kind, entry.resource, cloexec, status_flags));
}

fn read_path(pid: i32, memory: const knix_execution::GuestMemory&, address: u64, buffer: u8[:]) -> i64 {
    var length: i64 = 0;
    while length < buffer.len {
        let current = address + (length as u64);
        if current < address { return knix_abi::ERR_FAULT; }
        let page_remaining = knix_execution::PAGE_SIZE - current % knix_execution::PAGE_SIZE;
        let span = knix_execution::accessible(memory, knix_execution::GuestAddress { current },
                                                     knix_execution::CAN_READ);
        let chunk = min(min(span, page_remaining), (buffer.len - length) as u64) as i64;
        if chunk == 0 { return knix_abi::ERR_FAULT; }
        let copied = knix_memory::read(pid, current, buffer[length..length + chunk]);
        if copied <= 0 { return knix_abi::ERR_FAULT; }
        for i in copied {
            if buffer[length + i] == 0 { return length + i; }
        }
        length += copied;
    }
    return knix_abi::ERR_NAMETOOLONG;
}

fn write_stat_metadata(pid: i32, memory: const knix_execution::GuestMemory&, meta: knix_resources::FileMetadata,
                       address: u64, buffer: u8[:], machine: u16) -> i64 {
    let count = knix_stat::encode_metadata(buffer, machine, meta);
    let data = buffer[..count];
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address },
                                   knix_execution::CAN_WRITE) < (data.len as u64) {
        return knix_abi::ERR_FAULT;
    }
    if write_memory(pid, memory, address, data) != data.len { return knix_abi::ERR_FAULT; }
    return 0;
}

fn stat_host_slot(pid: i32, memory: const knix_execution::GuestMemory&, ro_mounts: const knix_ro_mount_io::HostMounts&,
                  slot: i64, address: u64, buffer: u8[:], machine: u16) -> i64 {
    if slot < 0 || slot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[slot] == -1 { return knix_abi::ERR_BADF; }
    let meta = knix_ro_mount_io::metadata(ro_mounts.open_mounts[slot], ro_mounts.open_stats[slot],
                                          knix_ro_mount_io::slot_dir_path(ro_mounts, slot));
    return write_stat_metadata(pid, memory, meta, address, buffer, machine);
}

fn stat_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
           ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
           directory: u64, path_addr: u64, stat_addr: u64, flags: u64, buffer: u8[:], machine: u16) -> i64 {
    if (flags & ~FSTATAT_FLAGS) != 0 { return knix_abi::ERR_INVAL; }
    let length = read_path(pid, memory, path_addr, buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    let path = buffer[..length];
    if path.len == 0 && (flags & 0x1000) != 0 {
        let fd = directory & 0xffffffff;
        if fd != AT_FDCWD {
            let desc, found = knix_resources::describe(table, knix_resources::GuestFd { fd as i64 });
            if !found { return knix_abi::ERR_BADF; }
            if desc.kind == .HostRoFile || desc.kind == .HostRoDir {
                return stat_host_slot(pid, memory, ro_mounts, desc.resource, stat_addr, buffer, machine);
            }
            return stat_file(pid, memory, files, desc, stat_addr, buffer, machine);
        }
        return stat_file(pid, memory, files, knix_resources::OpenFileDescription { kind: .Directory }, stat_addr, buffer, machine);
    }
    if knix_ro_mount_io::has_mounts(ro_mounts) {
        var base: const u8[:] = "/";
        var from_host = false;
        if path.len > 0 && path[0] != 47 {
            let b, h, err = resolve_base_path(files, ro_mounts, table, directory);
            if err < 0 { return err; }
            base = b;
            from_host = h;
        }
        var mount_idx: i64 = -1;
        var st = knix_linux_ro_mounts::HostStat {};
        var resolved: u8[>..] = [];
        let follow = (flags & 0x100) == 0;
        let rc = knix_ro_mount_io::stat_path(ro_mounts, base, path, follow, mount_idx, st, resolved);
        if rc == 0 {
            let meta = knix_ro_mount_io::metadata(mount_idx, st, resolved[..]);
            return write_stat_metadata(pid, memory, meta, stat_addr, buffer, machine);
        }
        if rc == knix_ro_mount_io::VIRTUAL_ANCESTOR && resolved != "/" {
            let entry, vstatus = find_path(files, table, AT_FDCWD, resolved[..]);
            if vstatus == 0 {
                return stat_file(pid, memory, files,
                                 knix_resources::OpenFileDescription { kind: entry.kind, resource: entry.resource },
                                 stat_addr, buffer, machine);
            }
            let meta = knix_ro_mount_io::metadata(-1, knix_linux_ro_mounts::HostStat { is_dir: true }, resolved[..]);
            return write_stat_metadata(pid, memory, meta, stat_addr, buffer, machine);
        }
        if rc < 0 { return rc; }
        if from_host {
            var normalized: u8[>..] = [];
            if !knix_ro_mount_io::join_and_normalize(base, path, normalized) { return knix_abi::ERR_NOENT; }
            let entry, vstatus = find_path(files, table, AT_FDCWD, normalized[..]);
            if vstatus < 0 { return vstatus; }
            return stat_file(pid, memory, files,
                             knix_resources::OpenFileDescription { kind: entry.kind, resource: entry.resource },
                             stat_addr, buffer, machine);
        }
    }
    let description, status = stat_description(files, table, directory, path, flags);
    if status < 0 { return status; }
    return stat_file(pid, memory, files, description, stat_addr, buffer, machine);
}

fn access_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
             ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
             directory: u64, path_addr: u64, mode: u64, flags: u64, buffer: u8[:]) -> i64 {
    if mode > 7 || (flags & ~0x300) != 0 { return knix_abi::ERR_INVAL; }
    let length = read_path(pid, memory, path_addr, buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    let path = buffer[..length];
    if knix_ro_mount_io::has_mounts(ro_mounts) {
        var base: const u8[:] = "/";
        var from_host = false;
        if path.len > 0 && path[0] != 47 {
            let b, h, err = resolve_base_path(files, ro_mounts, table, directory);
            if err < 0 { return err; }
            base = b;
            from_host = h;
        }
        var mount_idx: i64 = -1;
        var st = knix_linux_ro_mounts::HostStat {};
        var resolved: u8[>..] = [];
        let rc = knix_ro_mount_io::stat_path(ro_mounts, base, path, (flags & 0x100) == 0, mount_idx, st, resolved);
        if rc == 0 || rc == knix_ro_mount_io::VIRTUAL_ANCESTOR {
            if (mode & 2) != 0 { return knix_abi::ERR_ROFS; }
            if (mode & 1) != 0 && rc == 0 && !st.is_dir && (st.mode & 0x49) == 0 { return knix_abi::ERR_ACCES; }
            return 0;
        }
        if rc < 0 { return rc; }
        if from_host {
            var normalized: u8[>..] = [];
            if !knix_ro_mount_io::join_and_normalize(base, path, normalized) { return knix_abi::ERR_NOENT; }
            let entry, vstatus = find_path(files, table, AT_FDCWD, normalized[..]);
            if vstatus < 0 { return vstatus; }
            if (mode & 2) != 0 { return knix_abi::ERR_ROFS; }
            if (mode & 1) != 0 && entry.kind != .Directory { return knix_abi::ERR_ACCES; }
            return 0;
        }
    }
    let entry, status = find_path(files, table, directory, path);
    if status < 0 { return status; }
    if (mode & 2) != 0 { return knix_abi::ERR_ROFS; }
    if (mode & 1) != 0 && entry.kind != .Directory { return knix_abi::ERR_ACCES; }
    return 0;
}

fn readlink_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
               ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
               directory: u64, path_addr: u64, out_addr: u64, bufsiz: u64, buffer: u8[:]) -> i64 {
    let cap = bufsiz as! i64;
    if cap <= 0 { return knix_abi::ERR_INVAL; }
    let length = read_path(pid, memory, path_addr, buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    let path = buffer[..length];
    if knix_ro_mount_io::has_mounts(ro_mounts) {
        var base: const u8[:] = "/";
        if path.len > 0 && path[0] != 47 {
            let b, _, err = resolve_base_path(files, ro_mounts, table, directory);
            if err < 0 { return err; }
            base = b;
        }
        var target: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
        let found, handled = knix_ro_mount_io::readlink_path(ro_mounts, base, path, target[..]);
        if handled {
            if found < 0 { return found; }
            let want = min(found, cap);
            if want == 0 { return 0; }
            let copied = write_memory(pid, memory, out_addr, target[..want]);
            return if copied == want { want } else { knix_abi::ERR_FAULT };
        }
    }
    let _, status = find_path(files, table, directory, path);
    if status < 0 { return status; }
    return knix_abi::ERR_INVAL;
}

fn read_host_directory(pid: i32, ro_mounts: const knix_ro_mount_io::HostMounts&, table: knix_resources::DescriptorTable&,
                       fd: knix_resources::GuestFd, description: knix_resources::OpenFileDescription,
                       address: u64, buffer: u8[:], writable: u64) -> i64 {
    let slot = description.resource;
    if slot < 0 || slot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[slot] == -1 { return knix_abi::ERR_BADF; }
    let host_fd = ro_mounts.open_fds[slot];
    if host_fd == knix_ro_mount_io::VIRTUAL_FD {
        let dir_path = knix_ro_mount_io::slot_dir_path(ro_mounts, slot);
        var offset = description.offset;
        var used: i64 = 0;
        while true {
            var name: const u8[:] = "";
            var ino: u64 = 0;
            var next: u64 = offset;
            if offset == 0 {
                name = ".";
                ino = knix_ro_mount_io::ancestor_inode(dir_path);
                next = 1;
            } else if offset == 1 {
                name = "..";
                ino = knix_ro_mount_io::ancestor_inode("/");
                next = 2;
            } else {
                let child, nxt = knix_ro_mounts::next_child_component(ro_mounts.mounts, dir_path, (offset - 2) as i64);
                if child.len == 0 { break; }
                name = child;
                ino = knix_ro_mount_io::ancestor_inode(child);
                next = (nxt + 2) as u64;
            }
            let size = knix_stat::directory_record_size(name);
            if size > buffer.len - used {
                if used == 0 { return knix_abi::ERR_INVAL; }
                break;
            }
            if ((used + size) as u64) > writable {
                if used == 0 { return knix_abi::ERR_FAULT; }
                break;
            }
            knix_stat::encode_dirent64(buffer[used..used + size], ino, next, true, name);
            used += size;
            offset = next;
        }
        if used == 0 { return 0; }
        if knix_memory::write(pid, address, buffer[..used]) != used { return knix_abi::ERR_FAULT; }
        knix_resources::seek(table, fd, offset);
        return used;
    }
    if buffer.len == 0 { return knix_abi::ERR_INVAL; }
    if writable == 0 { return knix_abi::ERR_FAULT; }
    let cap = min(buffer.len as u64, writable) as i64;
    let got = knix_linux_ro_mounts::getdents64(host_fd, buffer[..cap]);
    if got <= 0 { return got; }
    knix_ro_mount_io::rewrite_dirent_inodes(ro_mounts.open_mounts[slot], buffer[..got]);
    if knix_memory::write(pid, address, buffer[..got]) != got { return knix_abi::ERR_FAULT; }
    return got;
}

fn read_virtual_mount_entries(pid: i32, files: const knix_resources::VirtualFiles&,
                              ro_mounts: const knix_ro_mount_io::HostMounts&, table: knix_resources::DescriptorTable&,
                              fd: knix_resources::GuestFd, description: knix_resources::OpenFileDescription,
                              address: u64, buffer: u8[:], writable: u64) -> i64 {
    let dir_id = knix_resources::DirectoryId { description.resource };
    let vprefix = knix_resources::directory_path(files, dir_id);
    let dir_path = if vprefix.len == 0 { "/" } else { vprefix };
    let base_off = knix_resources::directory_end(files) as u64;
    var offset = if description.offset < base_off { base_off } else { description.offset };
    var used: i64 = 0;
    while true {
        let idx = (offset - base_off) as i64;
        let child, nxt = knix_ro_mounts::next_child_component(ro_mounts.mounts, dir_path, idx);
        if child.len == 0 { break; }
        offset = base_off + (nxt as u64);
        let existing = knix_resources::child_entry(files, dir_id, child);
        if existing.resource >= 0 { continue; }
        let size = knix_stat::directory_record_size(child);
        if size > buffer.len - used {
            if used == 0 { return knix_abi::ERR_INVAL; }
            offset = base_off + (idx as u64);
            break;
        }
        if ((used + size) as u64) > writable {
            if used == 0 { return knix_abi::ERR_FAULT; }
            offset = base_off + (idx as u64);
            break;
        }
        knix_stat::encode_dirent64(buffer[used..used + size], knix_ro_mount_io::ancestor_inode(child), offset, true, child);
        used += size;
    }
    if used == 0 { return 0; }
    if knix_memory::write(pid, address, buffer[..used]) != used { return knix_abi::ERR_FAULT; }
    knix_resources::seek(table, fd, offset);
    return used;
}

fn stat_file(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
             description: knix_resources::OpenFileDescription, address: u64, buffer: u8[:], machine: u16) -> i64 {
    let count = encode_stat(files, description, buffer, machine);
    let data = buffer[..count];
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address },
                                   knix_execution::CAN_WRITE) < (data.len as u64) {
        return knix_abi::ERR_FAULT;
    }
    if write_memory(pid, memory, address, data) != data.len { return knix_abi::ERR_FAULT; }
    return 0;
}

fn write_statfs(pid: i32, memory: const knix_execution::GuestMemory&, address: u64, buffer: u8[:],
                stats: knix_statfs::Statistics) -> i64 {
    let data = buffer[..knix_statfs::BYTES];
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < (data.len as u64) {
        return knix_abi::ERR_FAULT;
    }
    knix_statfs::encode(data, stats);
    return if knix_memory::write(pid, address, data) == data.len { 0 } else { knix_abi::ERR_FAULT };
}

fn write_memory(pid: i32, memory: const knix_execution::GuestMemory&, address: u64, bytes: const u8[:]) -> i64 {
    if bytes.len == 0 { return 0; }
    let span = knix_execution::accessible(memory, knix_execution::GuestAddress { address },
                                                 knix_execution::CAN_WRITE);
    if span == 0 { return knix_abi::ERR_FAULT; }
    let size = min(span, bytes.len as u64) as i64;
    let count = knix_memory::write(pid, address, bytes[..size]);
    if count <= 0 { return knix_abi::ERR_FAULT; }
    return count;
}

fn write_stream(pid: i32, memory: const knix_execution::GuestMemory&, fd: i32,
                address: u64, length: u64, buffer: u8[:], deadline: i64) -> i64 {
    let span = knix_execution::accessible(memory, knix_execution::GuestAddress { address },
                                                 knix_execution::CAN_READ);
    let count = min(length, MAX_IO);
    if count > span { return knix_abi::ERR_FAULT; }
    let transferred = knix_memory::read(pid, address, buffer[..(count as i64)]);
    if transferred <= 0 { return knix_abi::ERR_FAULT; }
    return knix_linux_stream::relay(fd, buffer[..transferred], deadline);
}

fn write_vectors(pid: i32, memory: const knix_execution::GuestMemory&, fd: i32,
                 iov_addr: u64, iovcnt_raw: u64, buffer: u8[:], output_left: u64&, deadline: i64) -> i64 {
    let count = iovcnt_raw as! i64;
    if count < 0 || count > 1024 { return knix_abi::ERR_INVAL; }
    if count == 0 { return 0; }
    let table_bytes = (count as u64) * 16;
    if knix_execution::accessible(memory, knix_execution::GuestAddress { iov_addr }, knix_execution::CAN_READ) < table_bytes {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[16] = [0; 16];
    var total: i64 = 0;
    for i in count {
        if knix_memory::read(pid, iov_addr + (i as u64) * 16, raw[..]) != 16 {
            return if total == 0 { knix_abi::ERR_FAULT } else { total };
        }
        let base = knix_elf::le64(raw[..], 0);
        let len = knix_elf::le64(raw[..], 8);
        if len == 0 { continue; }
        if output_left == 0 { return if total == 0 { knix_abi::ERR_FBIG } else { total }; }
        let want = min(len, output_left);
        let written = write_stream(pid, memory, fd, base, want, buffer, deadline);
        if written < 0 { return if total == 0 { written } else { total }; }
        output_left -= written as u64;
        total += written;
        if (written as u64) < len { break; }
    }
    return total;
}