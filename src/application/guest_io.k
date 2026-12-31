import std;
import application.file_calls;
import application.guest_memory;
import application.random_calls;
import application.ro_mount_io;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.process_group;
import domain.policy.credentials;
import domain.resources.descriptor_table;
import domain.resources.device_nodes;
import domain.resources.file_locks;
import domain.resources.file_metadata;
import domain.resources.pipes;
import domain.resources.ro_mounts;
import domain.resources.terminals;
import domain.resources.unix_sockets;
import domain.resources.virtual_files;
import platform.linux_ro_mounts;
import platform.linux_stream;
import shim.elf64;
import shim.linux_stat;
import shim.linux_statfs;
import shim.linux_x86_64.syscall;
import shim.linux_x86_64.terminal;

namespace knix_io;

let MAX_IO: u64 = 65536;
let F_DUPFD: u64 = 0;
let F_GETFD: u64 = 1;
let F_SETFD: u64 = 2;
let F_GETFL: u64 = 3;
let F_SETFL: u64 = 4;
let F_GETLK: u64 = 5;
let F_SETLK: u64 = 6;
let F_SETLKW: u64 = 7;
let F_DUPFD_CLOEXEC: u64 = 1030;
let F_GETPIPE_SZ: u64 = 1032;
let F_ADD_SEALS: u64 = 1033;
let F_GET_SEALS: u64 = 1034;
let MFD_CLOEXEC: u64 = 1;
let MFD_ALLOW_SEALING: u64 = 2;
let MFD_NOEXEC_SEAL: u64 = 8;
let MFD_EXEC: u64 = 16;
let O_APPEND: u64 = 0x400;
let O_PATH: u64 = 0x200000;
let AT_REMOVEDIR: u64 = 0x200;
let AT_SYMLINK_FOLLOW: u64 = 0x400;
let FIONBIO: u64 = 0x5421;
let FIONCLEX: u64 = 0x5450;
let FIOCLEX: u64 = 0x5451;
let PROC_FD_DIR: i64 = 99;
let PROC_DIR: i64 = 98;
let PROC_ROOT_DIR: i64 = 97;

// shortcut: cwd tracked as normalized virtual path; if unlinked underneath, lookups fail cleanly with ENOENT.
root struct ProcessFs {
    cwd: u8[>..] = [],
    umask: u32 = 0x12,
    stdin_data: u8[>..] = [],
    exe_path: u8[>..] = [],
    comm: u8[16] = [0; 16],
    fsize_limit: u64 = 0xffffffffffffffff,
    sigxfsz_hit: bool = false,
    self_pid: i32 = 1,
}

fn current_cwd(fs: const ProcessFs&) -> const u8[:] {
    return if fs.cwd.len == 0 { "/" } else { fs.cwd[..] };
}

fn set_cwd(fs: ProcessFs&, path: const u8[:]) {
    fs.cwd.clear();
    if path.len == 0 { fs.cwd.push(47); }
    else { fs.cwd.append(path); }
}

fn release_posix_close(ro_mounts: knix_ro_mount_io::HostMounts&, desc: knix_resources::OpenFileDescription, owner_pid: i32) {
    if desc.references == 0 || owner_pid <= 0 { return; }
    if desc.kind == .HostRoFile || desc.kind == .HostRoDir || desc.kind == .File || desc.kind == .Directory {
        let key = knix_ro_mount_io::lock_file_key(ro_mounts, desc);
        knix_file_locks::release_posix_file(ro_mounts.locks, key, owner_pid);
    }
}

fn release_if_host(ro_mounts: knix_ro_mount_io::HostMounts&, desc: knix_resources::OpenFileDescription) {
    if desc.references == 1 {
        knix_file_locks::release_description(ro_mounts.locks, desc.identity);
        if desc.kind == .HostRoFile || desc.kind == .HostRoDir {
            knix_ro_mount_io::release_slot(ro_mounts, desc.resource);
        }
    }
}

fn release_description_resource(ro_mounts: knix_ro_mount_io::HostMounts&, table: knix_resources::DescriptorTable&,
                                sockets: knix_unix_sockets::UnixSockets&, desc: knix_resources::OpenFileDescription) {
    if desc.references != 1 { return; }
    knix_file_locks::release_description(ro_mounts.locks, desc.identity);
    if desc.kind == .HostRoFile || desc.kind == .HostRoDir {
        knix_ro_mount_io::release_slot(ro_mounts, desc.resource);
        return;
    }
    if desc.kind != .UnixSocket { return; }
    var pending: i64[>..] = [];
    knix_unix_sockets::close_socket(sockets, desc.resource, pending);
    while pending.len > 0 {
        let idx = pending[pending.len - 1];
        pending.pop();
        if idx < 0 || idx >= knix_resources::FD_LIMIT { continue; }
        let prev = table.descriptions[idx];
        if prev.references == 0 { continue; }
        knix_resources::release_description(table, idx);
        if prev.references == 1 {
            knix_file_locks::release_description(ro_mounts.locks, prev.identity);
            if prev.kind == .HostRoFile || prev.kind == .HostRoDir {
                knix_ro_mount_io::release_slot(ro_mounts, prev.resource);
            } else if prev.kind == .UnixSocket {
                knix_unix_sockets::close_socket(sockets, prev.resource, pending);
            }
        }
    }
}

fn handle_file_lock(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
                    ro_mounts: knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
                    fs: const ProcessFs&, call: u64, frame: const u64[:],
                    out_wait: knix_file_locks::LockWait&) -> i64 {
    out_wait = knix_file_locks::LockWait {};
    let fd = knix_resources::GuestFd { (frame[1] & 0xffffffff) as i64 };
    let desc, found = knix_resources::describe(table, fd);
    if !found || (desc.status_flags & O_PATH) != 0 { return knix_abi::ERR_BADF; }
    let key = knix_ro_mount_io::lock_file_key(ro_mounts, desc);
    if call == knix_abi::SYS_FLOCK {
        let op = frame[2] & 0xffffffff;
        let rc = knix_file_locks::flock_apply(ro_mounts.locks, key, desc.identity, op);
        if rc == knix_file_locks::WAIT {
            out_wait = knix_file_locks::LockWait {
                active: true,
                is_flock: true,
                exclusive: (op & ~knix_file_locks::LOCK_NB) == knix_file_locks::LOCK_EX,
                key: key,
                owner_pid: fs.self_pid,
                desc_id: desc.identity,
                syscall_op: knix_abi::SYS_FLOCK,
            };
        }
        return rc;
    }
    let cmd = frame[2] & 0xffffffff;
    let arg = frame[3];
    if desc.kind != .HostRoFile && desc.kind != .HostRoDir && desc.kind != .File && desc.kind != .Directory {
        return knix_abi::ERR_BADF;
    }
    let is_get = knix_file_locks::is_get_cmd(cmd);
    let need = if is_get { knix_execution::CAN_READ | knix_execution::CAN_WRITE } else { knix_execution::CAN_READ };
    if arg == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { arg }, need) < 32 {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[32] = [0; 32];
    if knix_memory::read(pid, arg, raw[..]) != 32 { return knix_abi::ERR_FAULT; }
    let spec = knix_file_locks::decode_flock(raw[..]);
    let vrc = knix_file_locks::validate_spec(cmd, spec, desc.status_flags);
    if vrc < 0 { return vrc; }
    let ofd = knix_file_locks::is_ofd_cmd(cmd);
    let fsize = knix_ro_mount_io::lock_file_size(ro_mounts, files, desc);
    let cur_off = desc.offset as i64;
    if is_get {
        let out_spec, grc = knix_file_locks::get_record_lock(ro_mounts.locks, key, ofd, fs.self_pid,
                                                             desc.identity, spec, cur_off, fsize);
        if grc < 0 { return grc; }
        knix_file_locks::encode_flock(out_spec, raw[..]);
        return if write_memory(pid, memory, arg, raw[..]) == 32 { 0 } else { knix_abi::ERR_FAULT };
    }
    let start, end, rrc = knix_file_locks::resolve_range(spec.whence, spec.start, spec.length, cur_off, fsize);
    if rrc < 0 { return rrc; }
    let blocking = knix_file_locks::is_blocking_cmd(cmd);
    let unlock = spec.lock_type == knix_file_locks::F_UNLCK;
    let exclusive = spec.lock_type == knix_file_locks::F_WRLCK;
    let src = knix_file_locks::set_record_lock(ro_mounts.locks, key, ofd, fs.self_pid, desc.identity,
                                               exclusive, unlock, blocking, start, end);
    if src == knix_file_locks::WAIT {
        out_wait = knix_file_locks::LockWait {
            active: true,
            is_flock: false,
            ofd: ofd,
            exclusive: exclusive,
            key: key,
            owner_pid: fs.self_pid,
            desc_id: desc.identity,
            start: start,
            end: end,
            syscall_op: knix_abi::SYS_FCNTL,
        };
    }
    return src;
}

fn capacity_valid(unit: u64, blocks: u64, free_blocks: u64, available: u64) -> bool
    ensures bounded: !result || (available <= free_blocks && free_blocks <= blocks)
    ensures unit_range: !result || (unit > 0 && unit <= 65536)
    ensures safe_bytes: !result || blocks <= 140737488355327
    ensures accepts: unit == 0 || unit > 65536 || blocks > 140737488355327 || free_blocks > blocks || available > free_blocks || result
{
    return unit > 0 && unit <= 65536 && blocks <= 140737488355327 && free_blocks <= blocks && available <= free_blocks;
}

fn mount_filesystem(ro_mounts: const knix_ro_mount_io::HostMounts&, mount_idx: i64) -> knix_statfs::Statistics {
    let ro = knix_ro_mount_io::is_read_only(ro_mounts, mount_idx);
    let flags = if ro { knix_statfs::VALID | knix_statfs::READ_ONLY | knix_statfs::NO_SUID | knix_statfs::NO_DEV }
                else { knix_statfs::VALID | knix_statfs::NO_SUID | knix_statfs::NO_DEV | knix_statfs::NO_EXEC };
    if !ro && mount_idx >= 0 && mount_idx < ro_mounts.root_fds.len {
        var record: u64[16] = [0;16];
        if knix_linux_ro_mounts::filesystem_capacity(ro_mounts.root_fds[mount_idx], record) &&
           capacity_valid(record[1], record[2], record[3], record[4]) {
            return knix_statfs::Statistics {
                magic: knix_statfs::TMPFS, block_size: record[1], blocks: record[2],
                free: record[3], available: record[4], name_limit: 255, flags: flags,
            };
        }
    }
    return knix_statfs::Statistics {
        magic: knix_statfs::TMPFS,
        block_size: knix_execution::PAGE_SIZE,
        name_limit: 255,
        flags: flags,
    };
}

fn resolve_base_path(files: const knix_resources::VirtualFiles&, ro_mounts: const knix_ro_mount_io::HostMounts&,
                     table: const knix_resources::DescriptorTable&, fs: const ProcessFs&,
                     directory: u64, path: const u8[:]) -> const u8[:], bool, i64 {
    if path.len > 0 && path[0] == 47 { return "/", false, 0; }
    if (directory & 0xffffffff) == AT_FDCWD {
        let cwd = current_cwd(fs);
        return cwd, cwd != "/", 0;
    }
    let desc, found = knix_resources::describe(table, knix_resources::GuestFd { (directory & 0xffffffff) as i64 });
    if !found { return "", false, knix_abi::ERR_BADF; }
    if desc.kind == .HostRoDir { return knix_ro_mount_io::slot_dir_path(ro_mounts, desc.resource), true, 0; }
    if desc.kind == .DeviceDirectory {
        if desc.resource == PROC_FD_DIR { return "/proc/self/fd", true, 0; }
        if desc.resource == PROC_DIR { return "/proc/self", true, 0; }
        if desc.resource == PROC_ROOT_DIR { return "/proc", true, 0; }
        if desc.resource == knix_devices::PTS { return "/dev/pts", true, 0; }
        return "/dev", true, 0;
    }
    if desc.kind == .Directory {
        let dir_path = knix_resources::directory_path(files, knix_resources::DirectoryId { desc.resource });
        return if dir_path.len == 0 { "/" } else { dir_path }, false, 0;
    }
    return "", false, knix_abi::ERR_NOTDIR;
}

fn parse_pts_number(name: const u8[:]) -> i64 {
    if name.len == 0 || (name.len > 1 && name[0] == 48) { return -1; }
    var idx: i64 = 0;
    for b in name {
        if b < 48 || b > 57 { return -1; }
        idx = idx * 10 + (b - 48);
        if idx >= knix_resources::FD_LIMIT { return -1; }
    }
    return idx;
}

fn resolve_device_path(base: const u8[:], path: const u8[:],
                       terminals: const knix_terminals::Terminals&,
                       out_kind: knix_resources::ResourceKind&, out_res: i64&) -> bool {
    var norm: u8[>..] = [];
    if !knix_ro_mount_io::join_and_normalize(base, path, norm) { return false; }
    let p = norm[..];
    if p == "/dev" {
        out_kind = .DeviceDirectory;
        out_res = knix_devices::DEV;
        return true;
    }
    if p == "/dev/pts" {
        out_kind = .DeviceDirectory;
        out_res = knix_devices::PTS;
        return true;
    }
    if p == "/dev/ptmx" {
        out_kind = .TerminalMaster;
        out_res = knix_tty_abi::PTMX;
        return true;
    }
    if p == "/dev/tty" {
        out_kind = .TerminalSlave;
        out_res = knix_tty_abi::CTTY;
        return true;
    }
    if p.len > 9 && p[..9] == "/dev/pts/" {
        let sub = p[9..];
        let num = parse_pts_number(sub);
        if num >= 0 && num < terminals.entries.len && terminals.entries[num].allocated && !terminals.entries[num].hung_up {
            out_kind = .TerminalSlave;
            out_res = num;
            return true;
        }
        return false;
    }
    if p.len > 5 && p[..5] == "/dev/" {
        let leaf = p[5..];
        for b in leaf { if b == 47 { return false; } }
        let minor = knix_devices::find(leaf);
        if minor >= 0 {
            out_kind = .Character;
            out_res = minor;
            return true;
        }
    }
    return false;
}

fn match_dev_fd_path(base: const u8[:], path: const u8[:], out_fd: i64&) -> bool {
    out_fd = -1;
    var norm: u8[>..] = [];
    if !knix_ro_mount_io::join_and_normalize(base, path, norm) { return false; }
    let p = norm[..];
    if p == "/dev/stdin" { out_fd = 0; return true; }
    if p == "/dev/stdout" { out_fd = 1; return true; }
    if p == "/dev/stderr" { out_fd = 2; return true; }
    if p.len > 8 && p[..8] == "/dev/fd/" {
        let digits = p[8..];
        if digits.len == 0 || digits.len > 6 { return false; }
        var num: i64 = 0;
        for b in digits {
            if b < 48 || b > 57 { return false; }
            num = num * 10 + (b - 48);
        }
        out_fd = num;
        return true;
    }
    return false;
}

// Match /proc, /proc/self, /proc/<self_pid>, /proc/self/exe, /proc/self/fd, /proc/self/fd/N.
// Returns: 0 = not proc, 1 = dir (/proc or /proc/self), 2 = /proc/self/fd dir, 3 = exe symlink, 4 = fd/N symlink (out_fd = N).
fn match_proc_path(base: const u8[:], path: const u8[:], self_pid: i32, out_fd: i64&) -> i64 {
    out_fd = -1;
    var norm: u8[>..] = [];
    if !knix_ro_mount_io::join_and_normalize(base, path, norm) { return 0; }
    let p = norm[..];
    if p == "/proc" { return 5; }
    if p == "/proc/self" { return 1; }
    var pid_buf: u8[24] = [0; 24];
    let pid_len = format_u64_dec(if self_pid > 0 { self_pid as u64 } else { 1 }, pid_buf);
    var pid_prefix: u8[32] = [0; 32];
    pid_prefix[0] = '/'; pid_prefix[1] = 'p'; pid_prefix[2] = 'r'; pid_prefix[3] = 'o'; pid_prefix[4] = 'c'; pid_prefix[5] = '/';
    for i in pid_len { pid_prefix[6 + i] = pid_buf[i]; }
    let pid_dir_len = 6 + pid_len;
    if p.len == pid_dir_len && p[..] == pid_prefix[..pid_dir_len] { return 1; }
    var sub_start: i64 = 0;
    if p.len > 10 && p[..11] == "/proc/self/" { sub_start = 11; }
    else if p.len > pid_dir_len && p[..pid_dir_len] == pid_prefix[..pid_dir_len] && p[pid_dir_len] == '/' { sub_start = pid_dir_len + 1; }
    else { return 0; }
    let sub = p[sub_start..];
    if sub == "exe" { return 3; }
    if sub == "fd" { return 2; }
    if sub.len > 3 && sub[..3] == "fd/" {
        var num: i64 = 0;
        let digits = sub[3..];
        if digits.len == 0 || digits.len > 6 { return 0; }
        for b in digits {
            if b < 48 || b > 57 { return 0; }
            num = num * 10 + (b - 48);
        }
        out_fd = num;
        return 4;
    }
    return 0;
}

fn format_u64_dec(val: u64, out: u8[24]&) -> i64 {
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

fn proc_fd_target(files: const knix_resources::VirtualFiles&, ro_mounts: const knix_ro_mount_io::HostMounts&,
                  table: const knix_resources::DescriptorTable&, fd_num: i64, out: u8[>..]&) -> bool {
    out.clear();
    let desc, found = knix_resources::describe(table, knix_resources::GuestFd { fd_num });
    if !found { return false; }
    if desc.kind == .HostRoDir { out.append(knix_ro_mount_io::slot_dir_path(ro_mounts, desc.resource)); return true; }
    if desc.kind == .HostRoFile {
        if desc.resource >= 0 && desc.resource < knix_resources::FD_LIMIT &&
           ro_mounts.open_mounts[desc.resource] == knix_ro_mount_io::MEMFD_MOUNT {
            out.append("/memfd:knix (deleted)");
        } else {
            out.append("/work");
        }
        return true;
    }
    if desc.kind == .PidFd { out.append("anon_inode:[pidfd]"); return true; }
    if desc.kind == .SignalFd { out.append("anon_inode:[signalfd]"); return true; }
    if desc.kind == .File { out.append(knix_resources::file_path(files, knix_resources::FileId { desc.resource })); return true; }
    if desc.kind == .Directory {
        let p = knix_resources::directory_path(files, knix_resources::DirectoryId { desc.resource });
        if p.len == 0 { out.push(47); } else { out.append(p); }
        return true;
    }
    if desc.kind == .Character { out.append("/dev/"); out.append(knix_devices::name(desc.resource)); return true; }
    if desc.kind == .DeviceDirectory {
        if desc.resource == knix_devices::PTS { out.append("/dev/pts"); }
        else if desc.resource == PROC_FD_DIR { out.append("/proc/self/fd"); }
        else if desc.resource == PROC_DIR { out.append("/proc/self"); }
        else if desc.resource == PROC_ROOT_DIR { out.append("/proc"); }
        else { out.append("/dev"); }
        return true;
    }
    if desc.kind == .TerminalMaster { out.append("/dev/ptmx"); return true; }
    if desc.kind == .TerminalSlave {
        out.append("/dev/pts/");
        var num_buf: u8[24] = [0; 24];
        let nlen = format_u64_dec(desc.resource as u64, num_buf);
        out.append(num_buf[..nlen]);
        return true;
    }
    if knix_resources::is_pipe(desc.kind) { out.append("pipe:[0]"); return true; }
    if desc.kind == .UnixSocket { out.append("socket:[0]"); return true; }
    if desc.kind == .Stream || desc.kind == .Input { out.append("/dev/null"); return true; }
    out.append("anon_inode:[knix]");
    return true;
}

fn device_filesystem() -> knix_statfs::Statistics {
    return knix_statfs::Statistics {
        magic: knix_statfs::TMPFS,
        block_size: knix_execution::PAGE_SIZE,
        name_limit: 255,
        flags: knix_statfs::VALID | knix_statfs::NO_SUID | knix_statfs::NO_DEV | knix_statfs::NO_EXEC,
    };
}

fn devpts_filesystem() -> knix_statfs::Statistics {
    return knix_statfs::Statistics {
        magic: knix_statfs::DEVPTS,
        block_size: knix_execution::PAGE_SIZE,
        name_limit: 255,
        flags: knix_statfs::VALID | knix_statfs::NO_SUID | knix_statfs::NO_EXEC,
    };
}

fn find_virtual_path(files: const knix_resources::VirtualFiles&, table: const knix_resources::DescriptorTable&,
                     fs: const ProcessFs&, directory: u64, path: const u8[:]) -> knix_resources::PathEntry, i64 {
    if path.len > 0 && path[0] != 47 && (directory & 0xffffffff) == AT_FDCWD && fs.cwd.len > 1 {
        var normalized: u8[>..] = [];
        if !knix_ro_mount_io::join_and_normalize(current_cwd(fs), path, normalized) {
            return knix_resources::PathEntry {}, knix_abi::ERR_NOENT;
        }
        return find_path(files, table, AT_FDCWD, normalized[..]);
    }
    return find_path(files, table, directory, path);
}

fn dispatch(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
            ro_mounts: knix_ro_mount_io::HostMounts&, table: knix_resources::DescriptorTable&,
            fs: ProcessFs&, terminals: knix_terminals::Terminals&, caller: knix_execution::ProcessEntry&,
            sockets: knix_unix_sockets::UnixSockets&, creds: knix_policy::Credentials,
            frame: const u64[:], buffer: u8[:], output_left: u64&, deadline: i64, machine: u16) -> i64 {
    fs.self_pid = caller.pid;
    let call = frame[0];
    let fd = knix_resources::GuestFd { (frame[1] & 0xffffffff) as i64 };
    if call == knix_abi::SYS_OPEN {
        return open_at(pid, memory, files, ro_mounts, table, fs, terminals, caller, sockets, AT_FDCWD, frame[1], frame[2] & 0xffffffff, frame[3], buffer, machine);
    }
    if call == knix_abi::SYS_CREAT {
        return open_at(pid, memory, files, ro_mounts, table, fs, terminals, caller, sockets, AT_FDCWD, frame[1], 0x241, frame[2], buffer, machine);
    }
    if call == knix_abi::SYS_OPENAT {
        return open_at(pid, memory, files, ro_mounts, table, fs, terminals, caller, sockets, frame[1], frame[2], frame[3] & 0xffffffff, frame[4], buffer, machine);
    }
    if call == knix_abi::SYS_OPENAT2 {
        return open_at2(pid, memory, files, ro_mounts, table, fs, terminals, caller, sockets, frame[1], frame[2], frame[3], frame[4], buffer, machine);
    }
    if call == knix_abi::SYS_SYNC { return 0; }
    if call == knix_abi::SYS_SYNCFS {
        let _, ok = knix_resources::describe(table, fd);
        return if ok { 0 } else { knix_abi::ERR_BADF };
    }
    if call == knix_abi::SYS_STAT {
        return stat_at(pid, memory, files, ro_mounts, table, fs, terminals, sockets, AT_FDCWD, frame[1], frame[2], 0, buffer, machine);
    }
    if call == knix_abi::SYS_LSTAT {
        return stat_at(pid, memory, files, ro_mounts, table, fs, terminals, sockets, AT_FDCWD, frame[1], frame[2], 0x100, buffer, machine);
    }
    if call == knix_abi::SYS_NEWFSTATAT {
        return stat_at(pid, memory, files, ro_mounts, table, fs, terminals, sockets, frame[1], frame[2], frame[3], frame[4] & 0xffffffff, buffer, machine);
    }
    if call == knix_abi::SYS_STATX {
        return statx_at(pid, memory, files, ro_mounts, table, fs, terminals, sockets, frame[1], frame[2], frame[3] & 0xffffffff, frame[4] & 0xffffffff, frame[5], buffer);
    }
    if call == knix_abi::SYS_ACCESS {
        return access_at(pid, memory, files, ro_mounts, table, fs, terminals, sockets, AT_FDCWD, frame[1], frame[2] & 0xffffffff, 0, buffer);
    }
    if call == knix_abi::SYS_FACCESSAT {
        return access_at(pid, memory, files, ro_mounts, table, fs, terminals, sockets, frame[1], frame[2], frame[3] & 0xffffffff, 0, buffer);
    }
    if call == knix_abi::SYS_FACCESSAT2 {
        return access_at(pid, memory, files, ro_mounts, table, fs, terminals, sockets, frame[1], frame[2], frame[3] & 0xffffffff, frame[4] & 0xffffffff, buffer);
    }
    if call == knix_abi::SYS_READLINK {
        return readlink_at(pid, memory, files, ro_mounts, table, fs, AT_FDCWD, frame[1], frame[2], frame[3], buffer);
    }
    if call == knix_abi::SYS_READLINKAT {
        return readlink_at(pid, memory, files, ro_mounts, table, fs, frame[1], frame[2], frame[3], frame[4], buffer);
    }
    if call == knix_abi::SYS_GETCWD {
        return get_cwd(pid, memory, fs, frame[1], frame[2]);
    }
    if call == knix_abi::SYS_CHDIR {
        return chdir_path(pid, memory, files, ro_mounts, table, fs, terminals, frame[1], buffer);
    }
    if call == knix_abi::SYS_FCHDIR {
        return fchdir_fd(files, ro_mounts, table, fs, fd);
    }
    if call == knix_abi::SYS_UMASK {
        let old = fs.umask;
        fs.umask = (frame[1] & 0x1ff) as u32;
        return old as i64;
    }
    if call == knix_abi::SYS_MKDIR {
        return mkdir_at(pid, memory, files, ro_mounts, table, fs, AT_FDCWD, frame[1], frame[2], buffer);
    }
    if call == knix_abi::SYS_MKDIRAT {
        return mkdir_at(pid, memory, files, ro_mounts, table, fs, frame[1], frame[2], frame[3], buffer);
    }
    if call == knix_abi::SYS_RMDIR {
        return unlink_at(pid, memory, files, ro_mounts, table, fs, sockets, AT_FDCWD, frame[1], AT_REMOVEDIR, buffer);
    }
    if call == knix_abi::SYS_UNLINK {
        return unlink_at(pid, memory, files, ro_mounts, table, fs, sockets, AT_FDCWD, frame[1], 0, buffer);
    }
    if call == knix_abi::SYS_UNLINKAT {
        return unlink_at(pid, memory, files, ro_mounts, table, fs, sockets, frame[1], frame[2], frame[3] & 0xffffffff, buffer);
    }
    if call == knix_abi::SYS_RENAME {
        return rename_at(pid, memory, files, ro_mounts, table, fs, AT_FDCWD, frame[1], AT_FDCWD, frame[2], 0, buffer);
    }
    if call == knix_abi::SYS_RENAMEAT {
        return rename_at(pid, memory, files, ro_mounts, table, fs, frame[1], frame[2], frame[3], frame[4], 0, buffer);
    }
    if call == knix_abi::SYS_RENAMEAT2 {
        return rename_at(pid, memory, files, ro_mounts, table, fs, frame[1], frame[2], frame[3], frame[4], frame[5] & 0xffffffff, buffer);
    }
    if call == knix_abi::SYS_SYMLINK {
        return symlink_at(pid, memory, files, ro_mounts, table, fs, frame[1], AT_FDCWD, frame[2], buffer);
    }
    if call == knix_abi::SYS_SYMLINKAT {
        return symlink_at(pid, memory, files, ro_mounts, table, fs, frame[1], frame[2], frame[3], buffer);
    }
    if call == knix_abi::SYS_LINK {
        return link_at(pid, memory, files, ro_mounts, table, fs, AT_FDCWD, frame[1], AT_FDCWD, frame[2], 0, buffer);
    }
    if call == knix_abi::SYS_LINKAT {
        return link_at(pid, memory, files, ro_mounts, table, fs, frame[1], frame[2], frame[3], frame[4], frame[5] & 0xffffffff, buffer);
    }
    if call == knix_abi::SYS_TRUNCATE {
        return truncate_path(pid, memory, files, ro_mounts, table, fs, frame[1], frame[2], buffer);
    }
    if call == knix_abi::SYS_CHMOD {
        return chmod_at(pid, memory, files, ro_mounts, table, fs, AT_FDCWD, frame[1], frame[2], 0, buffer);
    }
    if call == knix_abi::SYS_FCHMODAT {
        return chmod_at(pid, memory, files, ro_mounts, table, fs, frame[1], frame[2], frame[3], 0, buffer);
    }
    if call == knix_abi::SYS_FCHMODAT2 {
        return chmod_at(pid, memory, files, ro_mounts, table, fs, frame[1], frame[2], frame[3], frame[4] & 0xffffffff, buffer);
    }
    if call == knix_abi::SYS_CHOWN {
        return chown_at(pid, memory, files, ro_mounts, table, fs, sockets, creds, AT_FDCWD, frame[1], frame[2], frame[3], 0, false, buffer);
    }
    if call == knix_abi::SYS_LCHOWN {
        return chown_at(pid, memory, files, ro_mounts, table, fs, sockets, creds, AT_FDCWD, frame[1], frame[2], frame[3], 0x100, false, buffer);
    }
    if call == knix_abi::SYS_FCHOWNAT {
        return chown_at(pid, memory, files, ro_mounts, table, fs, sockets, creds, frame[1], frame[2], frame[3], frame[4], frame[5] & 0xffffffff, false, buffer);
    }
    if call == knix_abi::SYS_FCHOWN {
        return chown_at(pid, memory, files, ro_mounts, table, fs, sockets, creds, frame[1], 0, frame[2], frame[3], 0, true, buffer);
    }
    if call == knix_abi::SYS_SENDFILE {
        return copy_between_fds(pid, memory, files, ro_mounts, table, frame[2], frame[3], frame[1], 0, frame[4], true, buffer, output_left, deadline);
    }
    if call == knix_abi::SYS_COPY_FILE_RANGE {
        if (frame[6] & 0xffffffff) != 0 { return knix_abi::ERR_INVAL; }
        return copy_between_fds(pid, memory, files, ro_mounts, table, frame[1], frame[2], frame[3], frame[4], frame[5], false, buffer, output_left, deadline);
    }
    if call == knix_abi::SYS_MEMFD_CREATE {
        return create_memfd(pid, memory, ro_mounts, table, frame[1], frame[2] & 0xffffffff, buffer);
    }
    if call == knix_abi::SYS_UTIMENSAT {
        return utimens_at(pid, memory, files, ro_mounts, table, fs, frame[1], frame[2], frame[3], frame[4] & 0xffffffff, buffer, 0);
    }
    if call == knix_abi::SYS_UTIMES {
        return utimens_at(pid, memory, files, ro_mounts, table, fs, AT_FDCWD, frame[1], frame[2], 0, buffer, 1);
    }
    if call == knix_abi::SYS_FUTIMESAT {
        return utimens_at(pid, memory, files, ro_mounts, table, fs, frame[1], frame[2], frame[3], 0, buffer, 1);
    }
    if call == knix_abi::SYS_UTIME {
        return utimens_at(pid, memory, files, ro_mounts, table, fs, AT_FDCWD, frame[1], frame[2], 0, buffer, 2);
    }
    if call == knix_abi::SYS_STATFS {
        let length = read_path(pid, memory, frame[1], buffer[..knix_resources::MAX_PATH]);
        if length < 0 { return length; }
        let path = buffer[..length];
        if knix_ro_mount_io::has_mounts(ro_mounts) {
            var m_idx: i64 = -1;
            var st = knix_linux_ro_mounts::HostStat {};
            var resolved: u8[>..] = [];
            let rc = knix_ro_mount_io::stat_path(ro_mounts, current_cwd(fs), path, true, m_idx, st, resolved);
            if rc == 0 || (rc == knix_ro_mount_io::VIRTUAL_ANCESTOR && resolved != "/") {
                return write_statfs(pid, memory, frame[2], buffer, mount_filesystem(ro_mounts, m_idx));
            }
            if rc < 0 { return rc; }
        }
        var dev_kind = knix_resources::ResourceKind.File;
        var dev_res: i64 = 0;
        if resolve_device_path(current_cwd(fs), path, terminals, dev_kind, dev_res) {
            let fs_stats = if (dev_kind == .DeviceDirectory && dev_res == knix_devices::PTS) ||
                              (dev_kind == .TerminalSlave && dev_res >= 0) {
                devpts_filesystem()
            } else { device_filesystem() };
            return write_statfs(pid, memory, frame[2], buffer, fs_stats);
        }
        let _, status = find_virtual_path(files, table, fs, AT_FDCWD, path);
        if status < 0 { return status; }
        return write_statfs(pid, memory, frame[2], buffer, snapshot_filesystem(files));
    }
    if call == knix_abi::SYS_DUP { return fd_result(knix_resources::duplicate(table, fd)); }
    if call == knix_abi::SYS_DUP2 {
        let target = knix_resources::GuestFd { (frame[2] & 0xffffffff) as i64 };
        let prev_desc, had_prev = knix_resources::describe(table, target);
        let res, released = knix_resources::duplicate_to_and_release(table, fd, target, false);
        if res >= 0 && fd.value != target.value && had_prev { release_posix_close(ro_mounts, prev_desc, fs.self_pid); }
        release_description_resource(ro_mounts, table, sockets, released);
        return fd_result(res);
    }
    if call == knix_abi::SYS_DUP3 {
        let target = knix_resources::GuestFd { (frame[2] & 0xffffffff) as i64 };
        let flags = frame[3] & 0xffffffff;
        if (flags & ~O_CLOEXEC) != 0 || fd.value == target.value { return knix_abi::ERR_INVAL; }
        let prev_desc, had_prev = knix_resources::describe(table, target);
        let res, released = knix_resources::duplicate_to_and_release(table, fd, target, (flags & O_CLOEXEC) != 0);
        if res >= 0 && had_prev { release_posix_close(ro_mounts, prev_desc, fs.self_pid); }
        release_description_resource(ro_mounts, table, sockets, released);
        return fd_result(res);
    }
    if call == knix_abi::SYS_CLOSE {
        let prev_desc, had_prev = knix_resources::describe(table, fd);
        let closed, released = knix_resources::close_and_release(table, fd);
        if !closed { return knix_abi::ERR_BADF; }
        if had_prev { release_posix_close(ro_mounts, prev_desc, fs.self_pid); }
        release_description_resource(ro_mounts, table, sockets, released);
        return 0;
    }
    if call == knix_abi::SYS_CLOSE_RANGE {
        let first = frame[1] & 0xffffffff;
        let last = frame[2] & 0xffffffff;
        let flags = frame[3] & 0xffffffff;
        if first > last || (flags & ~6) != 0 { return knix_abi::ERR_INVAL; }
        let limit = min(last, (knix_resources::FD_LIMIT - 1) as u64);
        let cloexec_only = (flags & 4) != 0;
        var cur = first;
        while cur <= limit {
            let gfd = knix_resources::GuestFd { cur as i64 };
            if cloexec_only {
                knix_resources::set_close_on_exec(table, gfd, true);
            } else {
                let prev_desc, had_prev = knix_resources::describe(table, gfd);
                let closed, released = knix_resources::close_and_release(table, gfd);
                if closed {
                    if had_prev { release_posix_close(ro_mounts, prev_desc, fs.self_pid); }
                    release_description_resource(ro_mounts, table, sockets, released);
                }
            }
            cur += 1;
        }
        return 0;
    }
    if call != knix_abi::SYS_WRITE && call != knix_abi::SYS_WRITEV && call != knix_abi::SYS_PWRITE64 &&
       call != knix_abi::SYS_PWRITEV && call != knix_abi::SYS_PWRITEV2 &&
       call != knix_abi::SYS_READ && call != knix_abi::SYS_PREAD64 && call != knix_abi::SYS_READV &&
       call != knix_abi::SYS_PREADV && call != knix_abi::SYS_PREADV2 &&
       call != knix_abi::SYS_GETDENTS64 && call != knix_abi::SYS_LSEEK &&
       call != knix_abi::SYS_FSTAT && call != knix_abi::SYS_FSTATFS &&
       call != knix_abi::SYS_FCNTL && call != knix_abi::SYS_IOCTL && call != knix_abi::SYS_FTRUNCATE &&
       call != knix_abi::SYS_FALLOCATE && call != knix_abi::SYS_FADVISE64 &&
       call != knix_abi::SYS_FSYNC && call != knix_abi::SYS_FDATASYNC &&
       call != knix_abi::SYS_FCHMOD && call != knix_abi::SYS_FLOCK {
        // ARM64 decoding maps unknown calls to all ones. Only x86 has an x32 ABI bit.
        if call == 0xfffffffffffffffe || call == 101 || call == 165 || call == 272 || call == 321 || call == 425 ||
           (machine == knix_elf::X86_64 && (call & 0x40000000) != 0) {
            return knix_abi::ERR_PERM;
        }
        return knix_abi::ERR_NOSYS;
    }

    let description, found = knix_resources::describe(table, fd);
    if !found { return knix_abi::ERR_BADF; }
    if (description.status_flags & O_PATH) != 0 &&
       call != knix_abi::SYS_FSTAT && call != knix_abi::SYS_FSTATFS && call != knix_abi::SYS_FCNTL {
        return knix_abi::ERR_BADF;
    }
    if call == knix_abi::SYS_IOCTL {
        let req = frame[2] & 0xffffffff;
        if req == FIOCLEX || req == FIONCLEX {
            knix_resources::set_close_on_exec(table, fd, req == FIOCLEX);
            return 0;
        }
        if req == FIONBIO {
            let addr = frame[3];
            if knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_READ) < 4 {
                return knix_abi::ERR_FAULT;
            }
            var raw: u8[4] = [0; 4];
            if knix_memory::read(pid, addr, raw[..]) != 4 { return knix_abi::ERR_FAULT; }
            let enabled = knix_elf::le32(raw[..], 0) != 0;
            let next = (description.status_flags & ~O_NONBLOCK) | (if enabled { O_NONBLOCK } else { 0 });
            knix_resources::set_status_flags(table, fd, next);
            return 0;
        }
        return knix_abi::ERR_NOTTY;
    }
    if call == knix_abi::SYS_FCNTL {
        let cmd = frame[2] & 0xffffffff;
        let arg = frame[3];
        if cmd == F_GETFD { return if knix_resources::get_close_on_exec(table, fd) { 1 } else { 0 }; }
        if cmd == F_SETFD { knix_resources::set_close_on_exec(table, fd, (arg & 1) != 0); return 0; }
        if cmd == F_GETFL { return description.status_flags as i64; }
        if (description.status_flags & O_PATH) != 0 && cmd != F_DUPFD && cmd != F_DUPFD_CLOEXEC {
            return knix_abi::ERR_BADF;
        }
        if cmd == F_SETFL {
            let next = (description.status_flags & ~(O_APPEND | O_NONBLOCK)) | (arg & (O_APPEND | O_NONBLOCK));
            knix_resources::set_status_flags(table, fd, next);
            return 0;
        }
        if cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC {
            let minimum = (arg & 0xffffffff) as i64;
            if minimum >= table.allocation_limit { return knix_abi::ERR_INVAL; }
            return fd_result(knix_resources::duplicate(table, fd, minimum, cmd == F_DUPFD_CLOEXEC));
        }
        if cmd == F_GETPIPE_SZ {
            return if knix_resources::is_pipe(description.kind) { knix_pipes::CAPACITY } else { knix_abi::ERR_INVAL };
        }
        if cmd == F_ADD_SEALS || cmd == F_GET_SEALS {
            if description.kind != .HostRoFile { return knix_abi::ERR_INVAL; }
            let slot = description.resource;
            if slot < 0 || slot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[slot] < 0 ||
               ro_mounts.open_mounts[slot] != knix_ro_mount_io::MEMFD_MOUNT {
                return knix_abi::ERR_INVAL;
            }
            return knix_linux_ro_mounts::fcntl_cmd(ro_mounts.open_fds[slot], cmd, arg);
        }
        return knix_abi::ERR_INVAL;
    }
    if call == knix_abi::SYS_FSYNC || call == knix_abi::SYS_FDATASYNC {
        if description.kind == .HostRoFile || description.kind == .HostRoDir {
            let slot = description.resource;
            if slot < 0 || slot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[slot] == -1 { return knix_abi::ERR_BADF; }
            let host_fd = ro_mounts.open_fds[slot];
            if host_fd == knix_ro_mount_io::VIRTUAL_FD { return 0; }
            return knix_linux_ro_mounts::fsync_fd(host_fd, call == knix_abi::SYS_FDATASYNC) as i64;
        }
        if description.kind == .File || description.kind == .Directory { return 0; }
        return knix_abi::ERR_INVAL;
    }
    if call == knix_abi::SYS_FTRUNCATE {
        let length = frame[2] as! i64;
        if length < 0 { return knix_abi::ERR_INVAL; }
        if description.kind != .HostRoFile { return knix_abi::ERR_INVAL; }
        if (description.status_flags & 3) == 0 { return knix_abi::ERR_INVAL; }
        let slot = description.resource;
        if slot < 0 || slot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[slot] < 0 { return knix_abi::ERR_BADF; }
        if knix_ro_mount_io::is_read_only(ro_mounts, ro_mounts.open_mounts[slot]) { return knix_abi::ERR_ROFS; }
        if ro_mounts.open_mounts[slot] == knix_ro_mount_io::MEMFD_MOUNT &&
           (length as u64) > knix_ro_mount_io::memfd_limit(ro_mounts) {
            return knix_abi::ERR_FBIG;
        }
        if (length as u64) > fs.fsize_limit {
            var cur_st = knix_linux_ro_mounts::HostStat {};
            if knix_ro_mount_io::refresh_stat(ro_mounts, slot, cur_st) == 0 && length > cur_st.size {
                fs.sigxfsz_hit = true;
                return knix_abi::ERR_FBIG;
            }
        }
        return knix_linux_ro_mounts::ftruncate_fd(ro_mounts.open_fds[slot], length) as i64;
    }
    if call == knix_abi::SYS_FADVISE64 {
        if knix_resources::is_pipe(description.kind) || description.kind == .UnixSocket || description.kind == .Stream ||
           description.kind == .Input { return knix_abi::ERR_SPIPE; }
        if (frame[3] as! i64) < 0 || (frame[4] & 0xffffffff) > 5 { return knix_abi::ERR_INVAL; }
        return 0;
    }
    if call == knix_abi::SYS_FALLOCATE {
        let mode = frame[2] & 0xffffffff;
        let off = frame[3] as! i64;
        let len = frame[4] as! i64;
        if off < 0 || len <= 0 || off > 0x7fffffffffffffff - len { return knix_abi::ERR_INVAL; }
        if (mode & ~1) != 0 { return knix_abi::ERR_OPNOTSUPP; }
        if knix_resources::is_pipe(description.kind) || description.kind == .UnixSocket || description.kind == .Stream ||
           description.kind == .Input { return knix_abi::ERR_SPIPE; }
        if description.kind == .Directory || description.kind == .HostRoDir { return knix_abi::ERR_NODEV; }
        if description.kind != .HostRoFile { return if description.kind == .File { knix_abi::ERR_BADF } else { knix_abi::ERR_NODEV }; }
        if (description.status_flags & 3) == 0 { return knix_abi::ERR_BADF; }
        let slot = description.resource;
        if slot < 0 || slot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[slot] < 0 { return knix_abi::ERR_BADF; }
        let m_idx = ro_mounts.open_mounts[slot];
        if knix_ro_mount_io::is_read_only(ro_mounts, m_idx) { return knix_abi::ERR_BADF; }
        let end_off = off + len;
        if m_idx == knix_ro_mount_io::MEMFD_MOUNT {
            let seals = knix_linux_ro_mounts::fcntl_cmd(ro_mounts.open_fds[slot], 1034, 0);
            if seals >= 0 && (seals & 4) != 0 { return knix_abi::ERR_PERM; }
            if (end_off as u64) > knix_ro_mount_io::memfd_limit(ro_mounts) { return knix_abi::ERR_FBIG; }
        }
        var cur_st = knix_linux_ro_mounts::HostStat {};
        if knix_ro_mount_io::refresh_stat(ro_mounts, slot, cur_st) < 0 { return knix_abi::ERR_IO; }
        if (mode & 1) == 0 && end_off > cur_st.size {
            if (end_off as u64) > fs.fsize_limit {
                fs.sigxfsz_hit = true;
                return knix_abi::ERR_FBIG;
            }
            return knix_linux_ro_mounts::ftruncate_fd(ro_mounts.open_fds[slot], end_off) as i64;
        }
        return 0;
    }
    if call == knix_abi::SYS_PREADV || call == knix_abi::SYS_PWRITEV ||
       call == knix_abi::SYS_PREADV2 || call == knix_abi::SYS_PWRITEV2 {
        return positional_vectors(pid, memory, files, ro_mounts, table, fs, fd, description, call, frame, buffer, output_left, deadline);
    }
    if call == knix_abi::SYS_FCHMOD {
        let mode = (frame[2] & 0x1ff) as u32;
        if description.kind == .HostRoFile || description.kind == .HostRoDir {
            let slot = description.resource;
            if slot < 0 || slot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[slot] == -1 { return knix_abi::ERR_BADF; }
            if knix_ro_mount_io::is_read_only(ro_mounts, ro_mounts.open_mounts[slot]) { return knix_abi::ERR_ROFS; }
            let eff_mode = if ro_mounts.open_mounts[slot] == knix_ro_mount_io::MEMFD_MOUNT { mode & 0x1b6 } else { mode };
            return knix_linux_ro_mounts::fchmod_fd(ro_mounts.open_fds[slot], eff_mode) as i64;
        }
        if description.kind == .File || description.kind == .Directory { return knix_abi::ERR_ROFS; }
        return knix_abi::ERR_INVAL;
    }
    if call == knix_abi::SYS_WRITE {
        if description.kind == .Stream {
            if frame[3] == 0 { return 0; }
            if output_left == 0 { return knix_abi::ERR_FBIG; }
            let count = min(frame[3], output_left);
            let result = write_stream(pid, memory, description.resource as i32, frame[2], count, buffer, deadline);
            if result > 0 { output_left -= result as u64; }
            return result;
        }
        if description.kind == .HostRoFile {
            return write_host_file(pid, memory, ro_mounts, table, fs, fd, description, frame[2], frame[3], 0, false, buffer);
        }
        if description.kind == .Character {
            return transfer_character(pid, memory, description, call, frame[2], frame[3], 0, buffer);
        }
        if description.kind == .PidFd || description.kind == .SignalFd || description.kind == .TimerFd { return knix_abi::ERR_INVAL; }
        return knix_abi::ERR_BADF;
    }
    if call == knix_abi::SYS_PWRITE64 {
        if description.kind == .HostRoFile {
            return write_host_file(pid, memory, ro_mounts, table, fs, fd, description, frame[2], frame[3], frame[4], true, buffer);
        }
        if description.kind == .Character {
            return transfer_character(pid, memory, description, call, frame[2], frame[3], frame[4], buffer);
        }
        if description.kind == .PidFd { return knix_abi::ERR_INVAL; }
        if description.kind == .SignalFd || description.kind == .TimerFd || description.kind == .EventCounter {
            return if (frame[4] >> 63) != 0 { knix_abi::ERR_INVAL } else { knix_abi::ERR_SPIPE };
        }
        if description.kind == .Stream || knix_resources::is_terminal(description.kind) { return knix_abi::ERR_SPIPE; }
        return knix_abi::ERR_BADF;
    }
    if call == knix_abi::SYS_WRITEV {
        if description.kind == .Stream {
            return write_vectors(pid, memory, description.resource as i32, frame[2], frame[3], buffer, output_left, deadline);
        }
        if description.kind == .HostRoFile {
            return write_host_vectors(pid, memory, ro_mounts, table, fs, fd, frame[2], frame[3], buffer);
        }
        if description.kind == .Character {
            return transfer_character(pid, memory, description, call, frame[2], frame[3], 0, buffer);
        }
        if description.kind == .PidFd || description.kind == .SignalFd || description.kind == .TimerFd { return knix_abi::ERR_INVAL; }
        return knix_abi::ERR_BADF;
    }
    if call == knix_abi::SYS_FSTAT {
        if description.kind == .HostRoFile || description.kind == .HostRoDir {
            return stat_host_slot(pid, memory, ro_mounts, description.resource, frame[2], buffer, machine);
        }
        return stat_file(pid, memory, files, description, frame[2], buffer, machine);
    }
    if call == knix_abi::SYS_FSTATFS {
        let stats = if description.kind == .HostRoFile || description.kind == .HostRoDir {
            let slot = description.resource;
            let m_idx = if slot >= 0 && slot < knix_resources::FD_LIMIT { ro_mounts.open_mounts[slot] } else { -1 };
            mount_filesystem(ro_mounts, m_idx)
        } else if description.kind == .DeviceDirectory || description.kind == .Character {
            if description.resource == PROC_FD_DIR || description.resource == PROC_DIR || description.resource == PROC_ROOT_DIR {
                knix_statfs::Statistics { magic: knix_statfs::PROC, block_size: knix_execution::PAGE_SIZE, name_limit: 255, flags: knix_statfs::VALID | knix_statfs::READ_ONLY }
            } else if description.kind == .DeviceDirectory && description.resource == knix_devices::PTS {
                devpts_filesystem()
            } else { device_filesystem() }
        } else if description.kind == .TerminalSlave && description.resource >= 0 {
            devpts_filesystem()
        } else if knix_resources::is_terminal(description.kind) {
            device_filesystem()
        } else if description.kind == .UnixSocket {
            knix_statfs::Statistics { magic: knix_statfs::SOCKFS }
        } else if description.kind == .PidFd {
            knix_statfs::Statistics { magic: knix_statfs::PIDFS }
        } else if knix_resources::is_anonymous(description.kind) {
            knix_statfs::Statistics { magic: knix_statfs::ANON_INODE_FS }
        } else if description.kind == .File || description.kind == .Directory {
            snapshot_filesystem(files)
        } else {
            knix_statfs::Statistics { magic: knix_statfs::PIPEFS }
        };
        return write_statfs(pid, memory, frame[2], buffer, stats);
    }
    if call == knix_abi::SYS_GETDENTS64 {
        let address = frame[2];
        let limit = min(frame[3] & 0xffffffff, buffer.len as u64) as i64;
        let writable = knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE);
        if description.kind == .HostRoDir {
            return read_host_directory(pid, ro_mounts, table, fd, description, address, buffer[..limit], writable);
        }
        if description.kind == .DeviceDirectory {
            return read_device_directory(pid, table, terminals, fd, description, address, buffer[..limit], writable);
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
        if call == knix_abi::SYS_LSEEK {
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
        if call == knix_abi::SYS_LSEEK {
            let origin = frame[3] & 0xffffffff;
            var size = ro_mounts.open_stats[slot].size;
            if origin == 2 {
                var st = knix_linux_ro_mounts::HostStat {};
                let st_rc = knix_ro_mount_io::refresh_stat(ro_mounts, slot, st);
                if st_rc < 0 { return st_rc as i64; }
                size = st.size;
            }
            return seek_file(table, fd, description.offset, size, frame[2], origin);
        }
        if (description.status_flags & 3) == 1 { return knix_abi::ERR_BADF; }
        if call == knix_abi::SYS_READV {
            return read_host_vectors(pid, memory, ro_mounts, table, fd, host_fd, frame[2], frame[3], buffer);
        }
        return read_host_file(pid, memory, table, fd, description, host_fd, frame[2], frame[3],
                              frame[4], call == knix_abi::SYS_PREAD64, buffer);
    }
    if description.kind == .DeviceDirectory {
        if call == knix_abi::SYS_LSEEK {
            let end_off = if description.resource == PROC_FD_DIR { 2 + table.allocation_limit }
                          else if description.resource == PROC_ROOT_DIR { 3 }
                          else if description.resource == PROC_DIR { 2 }
                          else if description.resource == knix_devices::PTS { 2 + knix_resources::FD_LIMIT }
                          else { 5 + knix_devices::MINORS.len };
            return seek_file(table, fd, description.offset, end_off, frame[2], frame[3] & 0xffffffff);
        }
        return knix_abi::ERR_ISDIR;
    }
    if description.kind == .Character {
        if call == knix_abi::SYS_LSEEK { return 0; }
        return transfer_character(pid, memory, description, call, frame[2], frame[3], frame[4], buffer);
    }
    if description.kind == .Directory {
        if call == knix_abi::SYS_LSEEK {
            return seek_file(table, fd, description.offset, knix_resources::directory_end(files),
                             frame[2], frame[3] & 0xffffffff);
        }
        return knix_abi::ERR_ISDIR;
    }
    if description.kind == .Input {
        if call == knix_abi::SYS_LSEEK || call == knix_abi::SYS_PREAD64 { return knix_abi::ERR_SPIPE; }
        if call == knix_abi::SYS_READV {
            return read_stdin_vectors(pid, memory, fs.stdin_data[..], table, fd, frame[2], frame[3]);
        }
        if call == knix_abi::SYS_READ {
            return read_stdin(pid, memory, fs.stdin_data[..], table, fd, description.offset, frame[2], frame[3]);
        }
        return knix_abi::ERR_BADF;
    }
    if description.kind == .PidFd {
        if call == knix_abi::SYS_LSEEK {
            return if (frame[3] & 0xffffffff) <= 4 { knix_abi::ERR_SPIPE } else { knix_abi::ERR_INVAL };
        }
        return knix_abi::ERR_INVAL;
    }
    if description.kind == .SignalFd || description.kind == .TimerFd || description.kind == .EventCounter {
        if call == knix_abi::SYS_LSEEK {
            return if (frame[3] & 0xffffffff) <= 4 { 0 } else { knix_abi::ERR_INVAL };
        }
        if call == knix_abi::SYS_PREAD64 {
            return if (frame[4] >> 63) != 0 { knix_abi::ERR_INVAL } else { knix_abi::ERR_SPIPE };
        }
        return knix_abi::ERR_INVAL;
    }
    if description.kind != .File {
        if call == knix_abi::SYS_LSEEK || call == knix_abi::SYS_PREAD64 {
            return knix_abi::ERR_SPIPE;
        }
        return knix_abi::ERR_BADF;
    }
    let id = knix_resources::FileId { description.resource };
    if call == knix_abi::SYS_LSEEK {
        return seek_file(table, fd, description.offset, knix_resources::file_size(files, id),
                         frame[2], frame[3] & 0xffffffff);
    }
    if call == knix_abi::SYS_READV {
        return read_virtual_vectors(pid, memory, files, table, fd, id, frame[2], frame[3]);
    }
    let count = min(frame[3], MAX_IO) as i64;
    var offset = description.offset;
    if call == knix_abi::SYS_PREAD64 {
        offset = frame[4];
        if offset > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
    }
    let data = knix_resources::file_bytes(files, id, offset, count);
    let transferred = write_memory(pid, memory, frame[2], data);
    if transferred > 0 && call == knix_abi::SYS_READ {
        knix_resources::seek(table, fd, description.offset + (transferred as u64));
    }
    return transferred;
}

// Regular files can serve database pages larger than the stream scratch buffer.
// Never request bytes outside the checked guest span, even for a huge count.
fn file_io_size(requested: u64, span: u64) -> u64
    ensures requested_bound: result <= requested
    ensures mapped_bound: result <= span
    ensures allocation_bound: result <= 2097152
    ensures complete: result == requested || result == span || result == 2097152
{
    let length = if requested < span { requested } else { span };
    return if length > 2097152 { 2097152 } else { length };
}

fn read_host_file(pid: i32, memory: const knix_execution::GuestMemory&, table: knix_resources::DescriptorTable&,
                  fd: knix_resources::GuestFd, description: knix_resources::OpenFileDescription, host_fd: i32,
                  buf_addr: u64, count_raw: u64, explicit_offset: u64, use_explicit: bool, buffer: u8[:]) -> i64 {
    var offset = description.offset;
    if use_explicit {
        offset = explicit_offset;
        if offset > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
    }
    if count_raw == 0 { return 0; }
    let span = knix_execution::accessible(memory, knix_execution::GuestAddress { buf_addr }, knix_execution::CAN_WRITE);
    if span == 0 { return knix_abi::ERR_FAULT; }
    let want = file_io_size(count_raw, span) as i64;
    var large: u8[>..] = [];
    if want > buffer.len { large.resize(want, 0); }
    let data = if want > buffer.len { large[..] } else { buffer[..want] };
    var got: i64 = 0;
    while true {
        got = knix_linux_ro_mounts::read_at(host_fd, data, offset as i64);
        if got != knix_abi::ERR_INTR { break; }
    }
    if got <= 0 { return got; }
    let transferred = write_memory(pid, memory, buf_addr, data[..got]);
    if transferred > 0 && !use_explicit {
        knix_resources::seek(table, fd, description.offset + (transferred as u64));
    }
    return transferred;
}

fn write_host_file(pid: i32, memory: const knix_execution::GuestMemory&, ro_mounts: const knix_ro_mount_io::HostMounts&,
                   table: knix_resources::DescriptorTable&, fs: ProcessFs&, fd: knix_resources::GuestFd,
                   description: knix_resources::OpenFileDescription, buf_addr: u64, count_raw: u64,
                   explicit_offset: u64, use_explicit: bool, buffer: u8[:], force_append: bool = false) -> i64 {
    if (description.status_flags & 3) == 0 { return knix_abi::ERR_BADF; }
    let slot = description.resource;
    if slot < 0 || slot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[slot] < 0 { return knix_abi::ERR_BADF; }
    if knix_ro_mount_io::is_read_only(ro_mounts, ro_mounts.open_mounts[slot]) { return knix_abi::ERR_BADF; }
    let host_fd = ro_mounts.open_fds[slot];
    var offset = description.offset;
    if use_explicit {
        if explicit_offset > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
        offset = explicit_offset;
    }
    if force_append || (description.status_flags & O_APPEND) != 0 {
        var st = knix_linux_ro_mounts::HostStat {};
        let st_rc = knix_ro_mount_io::refresh_stat(ro_mounts, slot, st);
        if st_rc < 0 { return st_rc as i64; }
        offset = if st.size > 0 { st.size as u64 } else { 0 };
    }
    if count_raw == 0 { return 0; }
    if offset >= fs.fsize_limit {
        fs.sigxfsz_hit = true;
        return knix_abi::ERR_FBIG;
    }
    let span = knix_execution::accessible(memory, knix_execution::GuestAddress { buf_addr }, knix_execution::CAN_READ);
    if span == 0 { return knix_abi::ERR_FAULT; }
    var want = file_io_size(count_raw, span) as i64;
    if (want as u64) > fs.fsize_limit - offset { want = (fs.fsize_limit - offset) as i64; }
    if ro_mounts.open_mounts[slot] == knix_ro_mount_io::MEMFD_MOUNT &&
       (offset >= knix_ro_mount_io::memfd_limit(ro_mounts) || (want as u64) > knix_ro_mount_io::memfd_limit(ro_mounts) - offset) {
        return knix_abi::ERR_FBIG;
    }
    var large: u8[>..] = [];
    if want > buffer.len { large.resize(want, 0); }
    let data = if want > buffer.len { large[..] } else { buffer[..want] };
    let copied = knix_memory::read(pid, buf_addr, data);
    if copied <= 0 { return knix_abi::ERR_FAULT; }
    var written: i64 = 0;
    while true {
        written = knix_linux_ro_mounts::write_at(host_fd, data[..copied], offset as i64);
        if written != knix_abi::ERR_INTR { break; }
    }
    if written > 0 && !use_explicit {
        knix_resources::seek(table, fd, offset + (written as u64));
    }
    return written;
}

fn positional_vectors(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
                      ro_mounts: const knix_ro_mount_io::HostMounts&, table: knix_resources::DescriptorTable&,
                      fs: ProcessFs&, fd: knix_resources::GuestFd, description: knix_resources::OpenFileDescription,
                      call: u64, frame: const u64[:], buffer: u8[:], output_left: u64&, deadline: i64) -> i64 {
    let is_write = call == knix_abi::SYS_PWRITEV || call == knix_abi::SYS_PWRITEV2;
    let is_v2 = call == knix_abi::SYS_PREADV2 || call == knix_abi::SYS_PWRITEV2;
    let rw_flags = if is_v2 { frame[6] & 0xffffffff } else { 0 };
    if (rw_flags & ~0x1f) != 0 { return knix_abi::ERR_OPNOTSUPP; }
    let off_signed = frame[4] as! i64;
    if (!is_v2 && off_signed < 0) || (is_v2 && off_signed < -1) { return knix_abi::ERR_INVAL; }
    let use_explicit = off_signed >= 0;
    let force_append = is_write && (rw_flags & 0x10) != 0;
    let iovcnt = (frame[3] & 0xffffffff) as! i32;
    if iovcnt < 0 || iovcnt > 1024 { return knix_abi::ERR_INVAL; }
    if use_explicit && (knix_resources::is_pipe(description.kind) || description.kind == .UnixSocket ||
                        description.kind == .Stream || description.kind == .Input ||
                        knix_resources::is_terminal(description.kind) ||
                        description.kind == .SignalFd || description.kind == .TimerFd || description.kind == .EventCounter) {
        return knix_abi::ERR_SPIPE;
    }
    if iovcnt == 0 { return 0; }
    var raw: u8[16384] = [0; 16384];
    let count = snapshot_file_vectors(pid, memory, frame[2], iovcnt as u64, raw[..]);
    if count <= 0 { return count; }
    var cur_off = if use_explicit { off_signed as u64 } else { description.offset };
    var total: i64 = 0;
    for i in count {
        let base = knix_elf::le64(raw[..], i * 16);
        let len = knix_elf::le64(raw[..], i * 16 + 8);
        if len == 0 { continue; }
        let cur_desc, cur_ok = knix_resources::describe(table, fd);
        if !cur_ok { return if total > 0 { total } else { knix_abi::ERR_BADF }; }
        var step: i64 = knix_abi::ERR_BADF;
        if is_write {
            if cur_desc.kind == .HostRoFile {
                step = write_host_file(pid, memory, ro_mounts, table, fs, fd, cur_desc, base, len, cur_off, use_explicit, buffer, force_append);
            } else if cur_desc.kind == .Stream && !use_explicit {
                if output_left == 0 { step = knix_abi::ERR_FBIG; }
                else {
                    let want = min(len, output_left);
                    step = write_stream(pid, memory, cur_desc.resource as i32, base, want, buffer, deadline);
                    if step > 0 { output_left -= step as u64; }
                }
            } else if cur_desc.kind == .Character {
                step = transfer_character(pid, memory, cur_desc, knix_abi::SYS_PWRITE64, base, len, cur_off, buffer);
            }
        } else {
            if cur_desc.kind == .HostRoFile {
                let slot = cur_desc.resource;
                if slot < 0 || slot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[slot] < 0 { step = knix_abi::ERR_BADF; }
                else if (cur_desc.status_flags & 3) == 1 { step = knix_abi::ERR_BADF; }
                else { step = read_host_file(pid, memory, table, fd, cur_desc, ro_mounts.open_fds[slot], base, len, cur_off, use_explicit, buffer); }
            } else if cur_desc.kind == .File {
                let id = knix_resources::FileId { cur_desc.resource };
                let count = min(len, MAX_IO) as i64;
                let data = knix_resources::file_bytes(files, id, if use_explicit { cur_off } else { cur_desc.offset }, count);
                step = write_memory(pid, memory, base, data);
                if step > 0 && !use_explicit { knix_resources::seek(table, fd, cur_desc.offset + (step as u64)); }
            } else if cur_desc.kind == .Character {
                step = transfer_character(pid, memory, cur_desc, knix_abi::SYS_PREAD64, base, len, cur_off, buffer);
            }
        }
        if step < 0 { return if total > 0 { total } else { step }; }
        total += step;
        if use_explicit { cur_off += step as u64; }
        if (step as u64) < len { break; }
    }
    return total;
}

fn path_escapes_beneath(path: const u8[:]) -> bool {
    if path.len > 0 && path[0] == 47 { return true; }
    var depth: i64 = 0;
    var i: i64 = 0;
    while i < path.len {
        while i < path.len && path[i] == 47 { i += 1; }
        let start = i;
        while i < path.len && path[i] != 47 { i += 1; }
        let seg = path[start..i];
        if seg.len == 0 || seg == "." { continue; }
        if seg == ".." {
            if depth == 0 { return true; }
            depth -= 1;
        } else {
            depth += 1;
        }
    }
    return false;
}

fn clamp_in_root(path: const u8[:], out: u8[>..]&) {
    out.clear();
    var seg_starts: i64[..64] = [];
    var seg_lens: i64[..64] = [];
    var i: i64 = 0;
    while i < path.len {
        while i < path.len && path[i] == 47 { i += 1; }
        let start = i;
        while i < path.len && path[i] != 47 { i += 1; }
        let seg = path[start..i];
        if seg.len == 0 || seg == "." { continue; }
        if seg == ".." {
            if seg_starts.len > 0 { seg_starts.pop(); seg_lens.pop(); }
        } else if seg_starts.len < 64 {
            seg_starts.push(start);
            seg_lens.push(seg.len);
        }
    }
    if seg_starts.len == 0 { out.push(46); return; }
    for idx in seg_starts.len {
        if idx > 0 { out.push(47); }
        out.append(path[seg_starts[idx]..seg_starts[idx] + seg_lens[idx]]);
    }
}

fn open_at2(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
            ro_mounts: knix_ro_mount_io::HostMounts&, table: knix_resources::DescriptorTable&,
            fs: const ProcessFs&, terminals: knix_terminals::Terminals&, caller: knix_execution::ProcessEntry&,
            sockets: const knix_unix_sockets::UnixSockets&,
            directory: u64, path_addr: u64, how_addr: u64, how_size: u64,
            buffer: u8[:], machine: u16) -> i64 {
    if how_size < 24 || how_size > 4096 { return knix_abi::ERR_INVAL; }
    if how_addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { how_addr }, knix_execution::CAN_READ) < how_size {
        return knix_abi::ERR_FAULT;
    }
    var how_raw: u8[24] = [0; 24];
    if knix_memory::read(pid, how_addr, how_raw[..]) != 24 { return knix_abi::ERR_FAULT; }
    if how_size > 24 {
        var extra: u8[64] = [0; 64];
        var off: u64 = 24;
        while off < how_size {
            let chunk = min(how_size - off, 64) as i64;
            if knix_memory::read(pid, how_addr + off, extra[..chunk]) != chunk { return knix_abi::ERR_FAULT; }
            for b in extra[..chunk] { if b != 0 { return knix_abi::ERR_2BIG; } }
            off += chunk as u64;
        }
    }
    let flags = knix_elf::le64(how_raw[..], 0);
    let mode = knix_elf::le64(how_raw[..], 8);
    let resolve = knix_elf::le64(how_raw[..], 16);
    if (resolve & ~0x3f) != 0 { return knix_abi::ERR_INVAL; }
    if (flags & 0x40) == 0 && mode != 0 { return knix_abi::ERR_INVAL; }
    if (mode & ~0xfff) != 0 { return knix_abi::ERR_INVAL; }
    if (resolve & 0x18) == 0x18 { return knix_abi::ERR_INVAL; } // RESOLVE_BENEATH | RESOLVE_IN_ROOT invalid together.
    let length = read_path(pid, memory, path_addr, buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    var path_copy: u8[>..] = [];
    path_copy.append(buffer[..length]);
    if (resolve & 0x08) != 0 && path_escapes_beneath(path_copy[..]) { return knix_abi::ERR_XDEV; }
    if (resolve & 0x10) != 0 {
        var clamped: u8[>..] = [];
        clamp_in_root(path_copy[..], clamped);
        path_copy.clear();
        path_copy.append(clamped[..]);
    }
    let base, _, berr = resolve_base_path(files, ro_mounts, table, fs, directory, path_copy[..]);
    if berr < 0 { return berr; }
    if (resolve & 0x02) != 0 {
        var pfd: i64 = -1;
        let pk = match_proc_path(base, path_copy[..], fs.self_pid, pfd);
        if pk == 3 || pk == 4 { return knix_abi::ERR_LOOP; }
    }
    var eff_flags = flags;
    if (resolve & 0x04) != 0 {
        eff_flags |= nofollow_flag(machine);
        // Reject any intermediate symlink component under host mounts.
        if knix_ro_mount_io::has_mounts(ro_mounts) && path_copy.len > 0 {
            var cur: i64 = 0;
            while cur < path_copy.len {
                while cur < path_copy.len && path_copy[cur] == 47 { cur += 1; }
                while cur < path_copy.len && path_copy[cur] != 47 { cur += 1; }
                if cur == 0 { continue; }
                var m_i: i64 = -1;
                var st = knix_linux_ro_mounts::HostStat {};
                var res_p: u8[>..] = [];
                if knix_ro_mount_io::stat_path(ro_mounts, base, path_copy[..cur], false, m_i, st, res_p) == 0 && (st.mode & 0xf000) == 0xa000 {
                    return knix_abi::ERR_LOOP;
                }
            }
        }
    }
    return open_at_path(files, ro_mounts, table, fs, terminals, caller, sockets, directory, path_copy[..], eff_flags, mode, machine);
}

fn open_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
           ro_mounts: knix_ro_mount_io::HostMounts&, table: knix_resources::DescriptorTable&,
           fs: const ProcessFs&, terminals: knix_terminals::Terminals&, caller: knix_execution::ProcessEntry&,
           sockets: const knix_unix_sockets::UnixSockets&,
           directory: u64, address: u64, flags: u64, mode_raw: u64,
           buffer: u8[:], machine: u16) -> i64 {
    let length = read_path(pid, memory, address, buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    return open_at_path(files, ro_mounts, table, fs, terminals, caller, sockets, directory, buffer[..length], flags, mode_raw, machine);
}

fn is_masked_krun_path(norm: const u8[:]) -> bool {
    return norm == "/run/krun" || (norm.len > 9 && norm[..10] == "/run/krun/");
}

fn open_at_path(files: const knix_resources::VirtualFiles&,
                ro_mounts: knix_ro_mount_io::HostMounts&, table: knix_resources::DescriptorTable&,
                fs: const ProcessFs&, terminals: knix_terminals::Terminals&, caller: knix_execution::ProcessEntry&,
                sockets: const knix_unix_sockets::UnixSockets&,
                directory: u64, path: const u8[:], flags: u64, mode_raw: u64,
                machine: u16) -> i64 {
    let is_path_only = (flags & O_PATH) != 0;
    let accmode = if is_path_only { 0 } else { flags & 3 };
    if !is_path_only && accmode == 3 { return knix_abi::ERR_INVAL; }
    let require_directory = directory_flag(machine);
    let nofollow = nofollow_flag(machine);
    let largefile: u64 = if machine == knix_elf::AARCH64 { 0x20000 } else { 0x8000 };
    let allowed = 0x3 | 0x40 | 0x80 | O_NOCTTY | 0x200 | O_APPEND | O_NONBLOCK | 0x1000 | 0x40000 | 0x100000 |
                  O_PATH | largefile | require_directory | nofollow | O_CLOEXEC;
    if (flags & ~allowed) != 0 { return knix_abi::ERR_INVAL; }
    let create = !is_path_only && (flags & 0x40) != 0;
    let excl = !is_path_only && (flags & 0x80) != 0;
    let trunc = !is_path_only && (flags & 0x200) != 0;
    let want_write = accmode != 0 || create || trunc;
    if create && (flags & require_directory) != 0 { return knix_abi::ERR_INVAL; }
    let cloexec = (flags & O_CLOEXEC) != 0;
    let status_flags = if is_path_only { O_PATH } else { flags & ~(O_CLOEXEC | O_NOCTTY | 0x40 | 0x80 | 0x200) };
    let eff_mode = ((mode_raw & 0x1ff) as u32) & ~fs.umask;

    if knix_ro_mount_io::has_mounts(ro_mounts) {
        let base, from_host, err = resolve_base_path(files, ro_mounts, table, fs, directory, path);
        if err < 0 { return err; }
        var norm_mask: u8[>..] = [];
        if knix_ro_mount_io::join_and_normalize(base, path, norm_mask) && is_masked_krun_path(norm_mask[..]) {
            return knix_abi::ERR_ACCES;
        }
        if sockets.bound_pathname_count > 0 && path.len > 0 {
            var norm_s: u8[>..] = [];
            if knix_ro_mount_io::join_and_normalize(base, path, norm_s) &&
               knix_unix_sockets::find_bound_pathname(sockets, norm_s[..]) >= 0 {
                if path[path.len - 1] == 47 || (flags & require_directory) != 0 { return knix_abi::ERR_NOTDIR; }
                if create && excl { return knix_abi::ERR_EXIST; }
                return knix_abi::ERR_NXIO;
            }
        }
        var host_fd: i32 = -1;
        var mount_idx: i64 = -1;
        var st = knix_linux_ro_mounts::HostStat {};
        var resolved: u8[>..] = [];
        let rc = knix_ro_mount_io::resolve_open(ro_mounts, base, path, (flags & nofollow) == 0,
                                                (flags & require_directory) != 0,
                                                host_fd, mount_idx, st, resolved,
                                                accmode, create, excl, trunc, eff_mode);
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
            if want_write { return knix_abi::ERR_ROFS; }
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
        let eff_base: const u8[:] = if resolved.len > 0 { "/" } else { base };
        let eff_path: const u8[:] = if resolved.len > 0 { resolved[..] } else { path };
        var dev_kind = knix_resources::ResourceKind.File;
        var dev_res: i64 = 0;
        if resolve_device_path(eff_base, eff_path, terminals, dev_kind, dev_res) {
            return open_device_entry(table, terminals, caller, dev_kind, dev_res, eff_path, flags, require_directory, create, excl, want_write, cloexec, status_flags);
        }
        var dev_fd: i64 = -1;
        if match_dev_fd_path(eff_base, eff_path, dev_fd) {
            if (flags & require_directory) != 0 { return knix_abi::ERR_NOTDIR; }
            if create && excl { return knix_abi::ERR_EXIST; }
            let dup_rc = knix_resources::duplicate(table, knix_resources::GuestFd { value: dev_fd }, 0, cloexec);
            if dup_rc == knix_resources::INVALID_FD { return knix_abi::ERR_NOENT; }
            return fd_result(dup_rc);
        }
        var proc_fd: i64 = -1;
        let proc_kind = match_proc_path(eff_base, eff_path, fs.self_pid, proc_fd);
        if proc_kind == 1 || proc_kind == 2 || proc_kind == 5 {
            if want_write { return knix_abi::ERR_ROFS; }
            let pres = if proc_kind == 2 { PROC_FD_DIR } else if proc_kind == 5 { PROC_ROOT_DIR } else { PROC_DIR };
            return fd_result(knix_resources::open_resource(table, .DeviceDirectory, pres, cloexec, status_flags));
        }
        if proc_kind == 4 {
            if (flags & require_directory) != 0 { return knix_abi::ERR_NOTDIR; }
            if create && excl { return knix_abi::ERR_EXIST; }
            let dup_rc = knix_resources::duplicate(table, knix_resources::GuestFd { value: proc_fd }, 0, cloexec);
            if dup_rc == knix_resources::INVALID_FD { return knix_abi::ERR_NOENT; }
            return fd_result(dup_rc);
        }
        if want_write { return knix_abi::ERR_ROFS; }
        if from_host {
            var normalized: u8[>..] = [];
            if !knix_ro_mount_io::join_and_normalize(base, path, normalized) { return knix_abi::ERR_NOENT; }
            let entry, vstatus = find_path(files, table, AT_FDCWD, normalized[..]);
            if vstatus < 0 { return vstatus; }
            if (flags & require_directory) != 0 && entry.kind != .Directory { return knix_abi::ERR_NOTDIR; }
            return fd_result(knix_resources::open_resource(table, entry.kind, entry.resource, cloexec, status_flags));
        }
    }

    let base_no_mount, _, err_no_mount = resolve_base_path(files, ro_mounts, table, fs, directory, path);
    if err_no_mount == 0 {
        var dev_kind = knix_resources::ResourceKind.File;
        var dev_res: i64 = 0;
        if resolve_device_path(base_no_mount, path, terminals, dev_kind, dev_res) {
            return open_device_entry(table, terminals, caller, dev_kind, dev_res, path, flags, require_directory, create, excl, want_write, cloexec, status_flags);
        }
        var dev_fd_nm: i64 = -1;
        if match_dev_fd_path(base_no_mount, path, dev_fd_nm) {
            if (flags & require_directory) != 0 { return knix_abi::ERR_NOTDIR; }
            if create && excl { return knix_abi::ERR_EXIST; }
            let dup_rc = knix_resources::duplicate(table, knix_resources::GuestFd { value: dev_fd_nm }, 0, cloexec);
            if dup_rc == knix_resources::INVALID_FD { return knix_abi::ERR_NOENT; }
            return fd_result(dup_rc);
        }
        var proc_fd: i64 = -1;
        let proc_kind = match_proc_path(base_no_mount, path, fs.self_pid, proc_fd);
        if proc_kind == 1 || proc_kind == 2 || proc_kind == 5 {
            if want_write { return knix_abi::ERR_ROFS; }
            let pres = if proc_kind == 2 { PROC_FD_DIR } else if proc_kind == 5 { PROC_ROOT_DIR } else { PROC_DIR };
            return fd_result(knix_resources::open_resource(table, .DeviceDirectory, pres, cloexec, status_flags));
        }
        if proc_kind == 4 {
            if (flags & require_directory) != 0 { return knix_abi::ERR_NOTDIR; }
            if create && excl { return knix_abi::ERR_EXIST; }
            let dup_rc = knix_resources::duplicate(table, knix_resources::GuestFd { value: proc_fd }, 0, cloexec);
            if dup_rc == knix_resources::INVALID_FD { return knix_abi::ERR_NOENT; }
            return fd_result(dup_rc);
        }
    }
    if want_write { return knix_abi::ERR_ROFS; }
    let entry, status = find_virtual_path(files, table, fs, directory, path);
    if status < 0 { return status; }
    if (flags & require_directory) != 0 && entry.kind != .Directory { return knix_abi::ERR_NOTDIR; }
    return fd_result(knix_resources::open_resource(table, entry.kind, entry.resource, cloexec, status_flags));
}

fn open_device_entry(table: knix_resources::DescriptorTable&, terminals: knix_terminals::Terminals&,
                     caller: knix_execution::ProcessEntry&, kind: knix_resources::ResourceKind, res: i64,
                     path: const u8[:], flags: u64, require_directory: u64, create: bool, excl: bool,
                     want_write: bool, cloexec: bool, status_flags: u64) -> i64 {
    if kind == .DeviceDirectory {
        if want_write { return knix_abi::ERR_ROFS; }
        return fd_result(knix_resources::open_resource(table, .DeviceDirectory, res, cloexec, status_flags));
    }
    if (flags & require_directory) != 0 || (path.len > 0 && path[path.len - 1] == 47) { return knix_abi::ERR_NOTDIR; }
    if create && excl { return knix_abi::ERR_EXIST; }
    if knix_resources::is_terminal(kind) {
        if res == knix_tty_abi::PTMX {
            let idx = knix_terminals::free_slot(terminals);
            if idx < 0 { return knix_abi::ERR_MFILE; }
            let fd = fd_result(knix_resources::open_resource(table, .TerminalMaster, idx, cloexec, status_flags));
            if fd >= 0 { knix_terminals::allocate(terminals, idx); }
            return fd;
        }
        var idx = res;
        if res == knix_tty_abi::CTTY {
            idx = caller.controlling_terminal;
            if idx < 0 { return knix_abi::ERR_NXIO; }
        }
        if idx < 0 || idx >= terminals.entries.len { return knix_abi::ERR_NOENT; }
        let tty: knix_terminals::Terminal& = terminals.entries[idx];
        if !tty.allocated || tty.hung_up { return knix_abi::ERR_NOENT; }
        if tty.locked { return knix_abi::ERR_IO; }
        let fd = fd_result(knix_resources::open_resource(table, .TerminalSlave, idx, cloexec, status_flags));
        if fd < 0 { return fd; }
        tty.had_slave = true;
        if res != knix_tty_abi::CTTY && (flags & knix_tty_abi::O_NOCTTY) == 0 && caller.sid == caller.pid &&
           tty.sid == 0 && caller.controlling_terminal < 0 {
            knix_terminals::attach(tty, caller.sid, caller.pgid);
            caller.controlling_terminal = idx;
        }
        return fd;
    }
    return fd_result(knix_resources::open_resource(table, .Character, res, cloexec, status_flags));
}

fn transfer_character_span(pid: i32, memory: const knix_execution::GuestMemory&, minor: i64,
                           writing: bool, address: u64, length: u64, buffer: u8[:]) -> i64 {
    if address >= knix_execution::USER_END || length > knix_execution::USER_END - address { return knix_abi::ERR_FAULT; }
    if writing {
        if minor == knix_devices::FULL { return knix_abi::ERR_NOSPC; }
        if length == 0 { return 0; }
        if minor == knix_devices::RANDOM || minor == knix_devices::URANDOM {
            let readable = knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ);
            if readable == 0 { return knix_abi::ERR_FAULT; }
            return min(readable, length) as i64;
        }
        return min(length, MAX_IO) as i64;
    }
    if minor == knix_devices::NULL || length == 0 { return 0; }
    if minor == knix_devices::RANDOM || minor == knix_devices::URANDOM {
        let write = fn[pid: i32](ptr: u64, bytes: const u8[:]) -> i64 {
            return knix_memory::write(pid, ptr, bytes);
        };
        return knix_random_calls::getrandom(memory, address, min(length, MAX_IO), 0, write);
    }
    let span = knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE);
    if span == 0 { return knix_abi::ERR_FAULT; }
    let want = min(min(length, MAX_IO), span) as i64;
    for i in want { buffer[i] = 0; }
    return write_memory(pid, memory, address, buffer[..want]);
}

fn transfer_character(pid: i32, memory: const knix_execution::GuestMemory&,
                      description: knix_resources::OpenFileDescription, call: u64,
                      address: u64, count: u64, offset: u64, buffer: u8[:]) -> i64 {
    let writing = call == knix_abi::SYS_WRITE || call == knix_abi::SYS_WRITEV || call == knix_abi::SYS_PWRITE64;
    let access = description.status_flags & 3;
    if (writing && access == 0) || (!writing && access == 1) { return knix_abi::ERR_BADF; }
    if (call == knix_abi::SYS_PREAD64 || call == knix_abi::SYS_PWRITE64) && offset > 0x7fffffffffffffff {
        return knix_abi::ERR_INVAL;
    }
    if call != knix_abi::SYS_WRITEV && call != knix_abi::SYS_READV {
        return transfer_character_span(pid, memory, description.resource, writing, address, count, buffer);
    }
    let iovcnt = count as! i64;
    if iovcnt < 0 || iovcnt > 1024 { return knix_abi::ERR_INVAL; }
    if iovcnt == 0 { return 0; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ) < ((iovcnt as u64) * 16) {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[16] = [0; 16];
    var total: i64 = 0;
    for i in iovcnt {
        if knix_memory::read(pid, address + (i as u64) * 16, raw[..]) != 16 {
            return if total == 0 { knix_abi::ERR_FAULT } else { total };
        }
        let base = knix_elf::le64(raw[..], 0);
        let len = knix_elf::le64(raw[..], 8);
        if len == 0 { continue; }
        let transferred = transfer_character_span(pid, memory, description.resource, writing, base, len, buffer);
        if transferred < 0 { return if total == 0 { transferred } else { total }; }
        total += transferred;
        if (transferred as u64) < len { break; }
    }
    return total;
}

fn read_device_directory(pid: i32, table: knix_resources::DescriptorTable&,
                         terminals: const knix_terminals::Terminals&, fd: knix_resources::GuestFd,
                         description: knix_resources::OpenFileDescription, address: u64,
                         buffer: u8[:], writable: u64) -> i64 {
    var offset = description.offset;
    var used: i64 = 0;
    if description.resource == PROC_FD_DIR || description.resource == knix_devices::PTS {
        let is_pts = description.resource == knix_devices::PTS;
        let total = (2 + (if is_pts { knix_resources::FD_LIMIT } else { table.allocation_limit })) as u64;
        while offset < total {
            var num_buf: u8[24] = [0; 24];
            var nlen: i64 = 1;
            var ino: u64 = knix_resources::inode(.DeviceDirectory, description.resource);
            var kind: u8 = 4;
            if offset == 0 {
                num_buf[0] = 46;
            } else if offset == 1 {
                num_buf[0] = 46;
                num_buf[1] = 46;
                nlen = 2;
                ino = knix_resources::inode(.DeviceDirectory, if is_pts { knix_devices::DEV } else { PROC_DIR });
            } else {
                let idx = (offset - 2) as i64;
                if is_pts {
                    if idx >= terminals.entries.len || !terminals.entries[idx].allocated || terminals.entries[idx].hung_up { offset += 1; continue; }
                    nlen = format_u64_dec(idx as u64, num_buf);
                    ino = knix_resources::inode(.TerminalSlave, idx);
                    kind = 2;
                } else {
                    let _, exists = knix_resources::describe(table, knix_resources::GuestFd { idx });
                    if !exists { offset += 1; continue; }
                    nlen = format_u64_dec(idx as u64, num_buf);
                    ino = knix_resources::inode(.DeviceDirectory, PROC_FD_DIR + 1 + idx);
                    kind = 10;
                }
            }
            let name = num_buf[..nlen];
            let size = knix_stat::directory_record_size(name);
            if size > buffer.len - used {
                if used == 0 { return knix_abi::ERR_INVAL; }
                break;
            }
            if ((used + size) as u64) > writable {
                if used == 0 { return knix_abi::ERR_FAULT; }
                break;
            }
            offset += 1;
            knix_stat::encode_typed_dirent64(buffer[used..used + size], ino, offset, kind, name);
            used += size;
        }
        if used == 0 { return 0; }
        if knix_memory::write(pid, address, buffer[..used]) != used { return knix_abi::ERR_FAULT; }
        knix_resources::seek(table, fd, offset);
        return used;
    }
    let total_entries = if description.resource == PROC_ROOT_DIR { 3 as u64 }
                        else if description.resource == PROC_DIR { 2 as u64 }
                        else { (5 + knix_devices::MINORS.len) as u64 };
    while offset < total_entries {
        var name: const u8[:] = ".";
        var ino: u64 = knix_resources::inode(.DeviceDirectory, knix_devices::DEV);
        var kind: u8 = 4;
        if offset == 1 {
            name = "..";
            ino = knix_resources::inode(.Directory, 0);
        } else if description.resource == PROC_ROOT_DIR && offset == 2 {
            name = "1";
            ino = knix_resources::inode(.DeviceDirectory, PROC_DIR + 10);
            kind = 4;
        } else if offset == 2 {
            name = "pts";
            ino = knix_resources::inode(.DeviceDirectory, knix_devices::PTS);
            kind = 4;
        } else if offset == 3 {
            name = "ptmx";
            ino = knix_resources::inode(.TerminalMaster, knix_tty_abi::PTMX);
            kind = 2;
        } else if offset == 4 {
            name = "tty";
            ino = knix_resources::inode(.TerminalSlave, knix_tty_abi::CTTY);
            kind = 2;
        } else if offset >= 5 {
            let minor = knix_devices::MINORS[(offset - 5) as i64];
            name = knix_devices::name(minor);
            ino = knix_resources::inode(.Character, minor);
            kind = 2;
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
        offset += 1;
        knix_stat::encode_typed_dirent64(buffer[used..used + size], ino, offset, kind, name);
        used += size;
    }
    if used == 0 { return 0; }
    if knix_memory::write(pid, address, buffer[..used]) != used { return knix_abi::ERR_FAULT; }
    knix_resources::seek(table, fd, offset);
    return used;
}

fn get_cwd(pid: i32, memory: const knix_execution::GuestMemory&, fs: const ProcessFs&,
           buf_addr: u64, capacity: u64) -> i64 {
    let cwd = current_cwd(fs);
    let need = (cwd.len + 1) as u64;
    if capacity < need { return knix_abi::ERR_RANGE; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { buf_addr }, knix_execution::CAN_WRITE) < need {
        return knix_abi::ERR_FAULT;
    }
    var tmp: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    for i in cwd.len { tmp[i] = cwd[i]; }
    tmp[cwd.len] = 0;
    let copied = knix_memory::write(pid, buf_addr, tmp[..cwd.len + 1]);
    return if copied == cwd.len + 1 { copied } else { knix_abi::ERR_FAULT };
}

fn chdir_path(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
              ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
              fs: ProcessFs&, terminals: const knix_terminals::Terminals&, path_addr: u64, buffer: u8[:]) -> i64 {
    let length = read_path(pid, memory, path_addr, buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    let path = buffer[..length];
    if path.len == 0 { return knix_abi::ERR_NOENT; }
    if knix_ro_mount_io::has_mounts(ro_mounts) {
        var host_fd: i32 = -1;
        var mount_idx: i64 = -1;
        var st = knix_linux_ro_mounts::HostStat {};
        var resolved: u8[>..] = [];
        let rc = knix_ro_mount_io::resolve_open(ro_mounts, current_cwd(fs), path, true, true,
                                                host_fd, mount_idx, st, resolved);
        if host_fd >= 0 { knix_linux_ro_mounts::close_fd(host_fd); }
        if rc == 0 || rc == knix_ro_mount_io::VIRTUAL_ANCESTOR {
            set_cwd(fs, resolved[..]);
            return 0;
        }
        if rc < 0 { return rc; }
    }
    var dev_kind = knix_resources::ResourceKind.File;
    var dev_res: i64 = 0;
    if resolve_device_path(current_cwd(fs), path, terminals, dev_kind, dev_res) {
        if dev_kind != .DeviceDirectory { return knix_abi::ERR_NOTDIR; }
        set_cwd(fs, if dev_res == knix_devices::PTS { "/dev/pts" } else { "/dev" });
        return 0;
    }
    var normalized: u8[>..] = [];
    if !knix_ro_mount_io::join_and_normalize(current_cwd(fs), path, normalized) { return knix_abi::ERR_NOENT; }
    let entry, status = find_path(files, table, AT_FDCWD, normalized[..]);
    if status < 0 { return status; }
    if entry.kind != .Directory { return knix_abi::ERR_NOTDIR; }
    set_cwd(fs, normalized[..]);
    return 0;
}

fn fchdir_fd(files: const knix_resources::VirtualFiles&, ro_mounts: const knix_ro_mount_io::HostMounts&,
             table: const knix_resources::DescriptorTable&, fs: ProcessFs&, fd: knix_resources::GuestFd) -> i64 {
    let desc, found = knix_resources::describe(table, fd);
    if !found { return knix_abi::ERR_BADF; }
    if desc.kind == .HostRoDir {
        set_cwd(fs, knix_ro_mount_io::slot_dir_path(ro_mounts, desc.resource));
        return 0;
    }
    if desc.kind == .DeviceDirectory {
        if desc.resource == knix_devices::PTS { set_cwd(fs, "/dev/pts"); }
        else if desc.resource == PROC_FD_DIR { set_cwd(fs, "/proc/self/fd"); }
        else if desc.resource == PROC_DIR { set_cwd(fs, "/proc/self"); }
        else if desc.resource == PROC_ROOT_DIR { set_cwd(fs, "/proc"); }
        else { set_cwd(fs, "/dev"); }
        return 0;
    }
    if desc.kind == .Directory {
        let dir_path = knix_resources::directory_path(files, knix_resources::DirectoryId { desc.resource });
        set_cwd(fs, if dir_path.len == 0 { "/" } else { dir_path });
        return 0;
    }
    return knix_abi::ERR_NOTDIR;
}

fn mkdir_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
            ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
            fs: const ProcessFs&, directory: u64, path_addr: u64, mode_raw: u64, buffer: u8[:]) -> i64 {
    let length = read_path(pid, memory, path_addr, buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    let path = buffer[..length];
    if path.len == 0 { return knix_abi::ERR_NOENT; }
    let base, _, err = resolve_base_path(files, ro_mounts, table, fs, directory, path);
    if err < 0 { return err; }
    var dir_fd: i32 = -1;
    var mount_idx: i64 = -1;
    var leaf: u8[>..] = [];
    var trailing = false;
    let rc = knix_ro_mount_io::resolve_parent_leaf(ro_mounts, base, path, dir_fd, mount_idx, leaf, trailing);
    if rc == 0 {
        defer knix_linux_ro_mounts::close_fd(dir_fd);
        if knix_ro_mount_io::is_read_only(ro_mounts, mount_idx) { return knix_abi::ERR_ROFS; }
        let mode = ((mode_raw & 0x1ff) as u32) & ~fs.umask;
        return knix_linux_ro_mounts::mkdirat_component(dir_fd, leaf[..], mode) as i64;
    }
    if rc == knix_ro_mount_io::SPECIAL_LEAF { return knix_abi::ERR_EXIST; }
    if rc == knix_ro_mount_io::VIRTUAL_ANCESTOR {
        var norm: u8[>..] = [];
        if knix_ro_mount_io::join_and_normalize(base, path, norm) {
            let m, rel = knix_ro_mounts::match_normalized(ro_mounts.mounts, norm[..]);
            if (m >= 0 && rel == norm.len) || knix_ro_mounts::is_ancestor_dir(ro_mounts.mounts, norm[..]) {
                return knix_abi::ERR_EXIST;
            }
            let _, vstatus = find_path(files, table, AT_FDCWD, norm[..]);
            if vstatus == 0 { return knix_abi::ERR_EXIST; }
        }
        return knix_abi::ERR_ROFS;
    }
    if rc < 0 { return rc; }
    return knix_abi::ERR_ROFS;
}

fn unlink_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
             ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
             fs: const ProcessFs&, sockets: knix_unix_sockets::UnixSockets&,
             directory: u64, path_addr: u64, flags: u64, buffer: u8[:]) -> i64 {
    if (flags & ~AT_REMOVEDIR) != 0 { return knix_abi::ERR_INVAL; }
    let remove_dir = (flags & AT_REMOVEDIR) != 0;
    let length = read_path(pid, memory, path_addr, buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    let path = buffer[..length];
    if path.len == 0 { return knix_abi::ERR_NOENT; }
    let base, _, err = resolve_base_path(files, ro_mounts, table, fs, directory, path);
    if err < 0 { return err; }
    if ro_mounts.ro_files.len > 0 {
        var norm_ro: u8[>..] = [];
        if knix_ro_mount_io::join_and_normalize(base, path, norm_ro) && knix_ro_mount_io::is_ro_file(ro_mounts, norm_ro[..]) {
            return knix_abi::ERR_ROFS;
        }
    }
    if sockets.bound_pathname_count > 0 {
        var norm_s: u8[>..] = [];
        if knix_ro_mount_io::join_and_normalize(base, path, norm_s) &&
           knix_unix_sockets::find_bound_pathname(sockets, norm_s[..]) >= 0 {
            if remove_dir || path[path.len - 1] == 47 { return knix_abi::ERR_NOTDIR; }
            knix_unix_sockets::unlink_pathname(sockets, norm_s[..]);
            return 0;
        }
    }
    var dir_fd: i32 = -1;
    var mount_idx: i64 = -1;
    var leaf: u8[>..] = [];
    var trailing = false;
    let rc = knix_ro_mount_io::resolve_parent_leaf(ro_mounts, base, path, dir_fd, mount_idx, leaf, trailing);
    if rc == 0 {
        defer knix_linux_ro_mounts::close_fd(dir_fd);
        if knix_ro_mount_io::is_read_only(ro_mounts, mount_idx) { return knix_abi::ERR_ROFS; }
        if !remove_dir && trailing {
            var st = knix_linux_ro_mounts::HostStat {};
            let st_rc = knix_linux_ro_mounts::fstatat_component(dir_fd, leaf[..], st);
            if st_rc < 0 { return st_rc as i64; }
            return if st.is_dir { knix_abi::ERR_ISDIR } else { knix_abi::ERR_NOTDIR };
        }
        return knix_linux_ro_mounts::unlinkat_component(dir_fd, leaf[..], flags) as i64;
    }
    if rc == knix_ro_mount_io::SPECIAL_LEAF {
        if !remove_dir { return knix_abi::ERR_ISDIR; }
        if leaf == "." { return knix_abi::ERR_INVAL; }
        if leaf == ".." { return knix_abi::ERR_NOTEMPTY; }
        return knix_abi::ERR_BUSY;
    }
    if rc < 0 { return rc; }
    return knix_abi::ERR_ROFS;
}

fn rename_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
             ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
             fs: const ProcessFs&, old_dir: u64, old_addr: u64, new_dir: u64, new_addr: u64,
             flags: u64, buffer: u8[:]) -> i64 {
    if (flags & ~3) != 0 || flags == 3 { return knix_abi::ERR_INVAL; }
    let old_len = read_path(pid, memory, old_addr, buffer[..knix_resources::MAX_PATH]);
    if old_len < 0 { return old_len; }
    let new_len = read_path(pid, memory, new_addr, buffer[knix_resources::MAX_PATH..2 * knix_resources::MAX_PATH]);
    if new_len < 0 { return new_len; }
    let old_path = buffer[..old_len];
    let new_path = buffer[knix_resources::MAX_PATH..knix_resources::MAX_PATH + new_len];
    if old_path.len == 0 || new_path.len == 0 { return knix_abi::ERR_NOENT; }
    let old_base, _, old_err = resolve_base_path(files, ro_mounts, table, fs, old_dir, old_path);
    if old_err < 0 { return old_err; }
    let new_base, _, new_err = resolve_base_path(files, ro_mounts, table, fs, new_dir, new_path);
    if new_err < 0 { return new_err; }
    if ro_mounts.ro_files.len > 0 {
        var norm_old: u8[>..] = [];
        var norm_new: u8[>..] = [];
        if (knix_ro_mount_io::join_and_normalize(old_base, old_path, norm_old) && knix_ro_mount_io::is_ro_file(ro_mounts, norm_old[..])) ||
           (knix_ro_mount_io::join_and_normalize(new_base, new_path, norm_new) && knix_ro_mount_io::is_ro_file(ro_mounts, norm_new[..])) {
            return knix_abi::ERR_ROFS;
        }
    }

    var old_fd: i32 = -1;
    var old_mount: i64 = -1;
    var old_leaf: u8[>..] = [];
    var old_trail = false;
    let old_rc = knix_ro_mount_io::resolve_parent_leaf(ro_mounts, old_base, old_path, old_fd, old_mount, old_leaf, old_trail);
    defer knix_linux_ro_mounts::close_fd(old_fd);
    if old_rc < 0 { return old_rc; }

    var new_fd: i32 = -1;
    var new_mount: i64 = -1;
    var new_leaf: u8[>..] = [];
    var new_trail = false;
    let new_rc = knix_ro_mount_io::resolve_parent_leaf(ro_mounts, new_base, new_path, new_fd, new_mount, new_leaf, new_trail);
    defer knix_linux_ro_mounts::close_fd(new_fd);
    if new_rc < 0 { return new_rc; }

    if old_rc == knix_ro_mount_io::SPECIAL_LEAF || new_rc == knix_ro_mount_io::SPECIAL_LEAF {
        return knix_abi::ERR_BUSY;
    }
    if old_rc != 0 || new_rc != 0 { return knix_abi::ERR_ROFS; }
    if old_mount != new_mount { return knix_abi::ERR_XDEV; }
    if knix_ro_mount_io::is_read_only(ro_mounts, old_mount) { return knix_abi::ERR_ROFS; }
    if old_trail || new_trail {
        var st = knix_linux_ro_mounts::HostStat {};
        let st_rc = knix_linux_ro_mounts::fstatat_component(old_fd, old_leaf[..], st);
        if st_rc < 0 { return st_rc as i64; }
        if !st.is_dir { return knix_abi::ERR_NOTDIR; }
    }
    return knix_linux_ro_mounts::renameat2_component(old_fd, old_leaf[..], new_fd, new_leaf[..], flags) as i64;
}

fn symlink_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
              ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
              fs: const ProcessFs&, target_addr: u64, new_dir: u64, link_addr: u64, buffer: u8[:]) -> i64 {
    let target_len = read_path(pid, memory, target_addr, buffer[..knix_resources::MAX_PATH]);
    if target_len < 0 { return target_len; }
    if target_len == 0 { return knix_abi::ERR_NOENT; }
    let link_len = read_path(pid, memory, link_addr, buffer[knix_resources::MAX_PATH..2 * knix_resources::MAX_PATH]);
    if link_len < 0 { return link_len; }
    let target = buffer[..target_len];
    let link_path = buffer[knix_resources::MAX_PATH..knix_resources::MAX_PATH + link_len];
    if link_path.len == 0 { return knix_abi::ERR_NOENT; }
    let base, _, err = resolve_base_path(files, ro_mounts, table, fs, new_dir, link_path);
    if err < 0 { return err; }
    var dir_fd: i32 = -1;
    var mount_idx: i64 = -1;
    var leaf: u8[>..] = [];
    var trailing = false;
    let rc = knix_ro_mount_io::resolve_parent_leaf(ro_mounts, base, link_path, dir_fd, mount_idx, leaf, trailing);
    if rc == 0 {
        defer knix_linux_ro_mounts::close_fd(dir_fd);
        if knix_ro_mount_io::is_read_only(ro_mounts, mount_idx) { return knix_abi::ERR_ROFS; }
        if trailing {
            var st = knix_linux_ro_mounts::HostStat {};
            let st_rc = knix_linux_ro_mounts::fstatat_component(dir_fd, leaf[..], st);
            return if st_rc < 0 { st_rc } else { knix_abi::ERR_EXIST };
        }
        return knix_linux_ro_mounts::symlinkat_component(target, dir_fd, leaf[..]) as i64;
    }
    if rc == knix_ro_mount_io::SPECIAL_LEAF { return knix_abi::ERR_EXIST; }
    if rc < 0 { return rc; }
    return knix_abi::ERR_ROFS;
}

fn link_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
           ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
           fs: const ProcessFs&, old_dir: u64, old_addr: u64, new_dir: u64, new_addr: u64,
           flags: u64, buffer: u8[:]) -> i64 {
    if (flags & ~AT_SYMLINK_FOLLOW) != 0 { return knix_abi::ERR_INVAL; }
    let old_len = read_path(pid, memory, old_addr, buffer[..knix_resources::MAX_PATH]);
    if old_len < 0 { return old_len; }
    let new_len = read_path(pid, memory, new_addr, buffer[knix_resources::MAX_PATH..2 * knix_resources::MAX_PATH]);
    if new_len < 0 { return new_len; }
    let old_path = buffer[..old_len];
    let new_path = buffer[knix_resources::MAX_PATH..knix_resources::MAX_PATH + new_len];
    if old_path.len == 0 || new_path.len == 0 { return knix_abi::ERR_NOENT; }
    let old_base, _, old_err = resolve_base_path(files, ro_mounts, table, fs, old_dir, old_path);
    if old_err < 0 { return old_err; }
    let new_base, _, new_err = resolve_base_path(files, ro_mounts, table, fs, new_dir, new_path);
    if new_err < 0 { return new_err; }

    var old_fd: i32 = -1;
    var old_mount: i64 = -1;
    var old_leaf: u8[>..] = [];
    var old_trail = false;
    var old_rc: i64 = 0;
    if (flags & AT_SYMLINK_FOLLOW) != 0 {
        var tgt_fd: i32 = -1;
        var tgt_mount: i64 = -1;
        var tgt_st = knix_linux_ro_mounts::HostStat {};
        var resolved_old: u8[>..] = [];
        old_rc = knix_ro_mount_io::resolve_open(ro_mounts, old_base, old_path, true, false,
                                                tgt_fd, tgt_mount, tgt_st, resolved_old);
        if tgt_fd >= 0 { knix_linux_ro_mounts::close_fd(tgt_fd); }
        if old_rc == 0 {
            old_rc = knix_ro_mount_io::resolve_parent_leaf(ro_mounts, "/", resolved_old[..], old_fd, old_mount, old_leaf, old_trail);
        }
    } else {
        old_rc = knix_ro_mount_io::resolve_parent_leaf(ro_mounts, old_base, old_path, old_fd, old_mount, old_leaf, old_trail);
    }
    defer knix_linux_ro_mounts::close_fd(old_fd);
    if old_rc < 0 { return old_rc; }

    var new_fd: i32 = -1;
    var new_mount: i64 = -1;
    var new_leaf: u8[>..] = [];
    var new_trail = false;
    let new_rc = knix_ro_mount_io::resolve_parent_leaf(ro_mounts, new_base, new_path, new_fd, new_mount, new_leaf, new_trail);
    defer knix_linux_ro_mounts::close_fd(new_fd);
    if new_rc < 0 { return new_rc; }

    if old_rc != 0 || new_rc != 0 { return knix_abi::ERR_ROFS; }
    if old_mount != new_mount { return knix_abi::ERR_XDEV; }
    if knix_ro_mount_io::is_read_only(ro_mounts, old_mount) { return knix_abi::ERR_ROFS; }
    if old_trail { return knix_abi::ERR_NOTDIR; }
    if new_trail {
        var st = knix_linux_ro_mounts::HostStat {};
        let st_rc = knix_linux_ro_mounts::fstatat_component(new_fd, new_leaf[..], st);
        return if st_rc < 0 { st_rc } else { knix_abi::ERR_EXIST };
    }
    return knix_linux_ro_mounts::linkat_component(old_fd, old_leaf[..], new_fd, new_leaf[..]) as i64;
}

fn truncate_path(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
                 ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
                 fs: ProcessFs&, path_addr: u64, length_raw: u64, buffer: u8[:]) -> i64 {
    let length = length_raw as! i64;
    if length < 0 { return knix_abi::ERR_INVAL; }
    let path_len = read_path(pid, memory, path_addr, buffer[..knix_resources::MAX_PATH]);
    if path_len < 0 { return path_len; }
    let path = buffer[..path_len];
    if path.len == 0 { return knix_abi::ERR_NOENT; }
    var host_fd: i32 = -1;
    var mount_idx: i64 = -1;
    var st = knix_linux_ro_mounts::HostStat {};
    var resolved: u8[>..] = [];
    let rc = knix_ro_mount_io::resolve_open(ro_mounts, current_cwd(fs), path, true, false,
                                            host_fd, mount_idx, st, resolved, 1, false, false, false, 0);
    if rc == 0 {
        defer knix_linux_ro_mounts::close_fd(host_fd);
        if (length as u64) > fs.fsize_limit && length > st.size {
            fs.sigxfsz_hit = true;
            return knix_abi::ERR_FBIG;
        }
        return knix_linux_ro_mounts::ftruncate_fd(host_fd, length) as i64;
    }
    if rc < 0 { return rc; }
    return knix_abi::ERR_ROFS;
}

fn chmod_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
            ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
            fs: const ProcessFs&, directory: u64, path_addr: u64, mode_raw: u64, flags: u64, buffer: u8[:]) -> i64 {
    if (flags & ~0x100) != 0 { return knix_abi::ERR_INVAL; }
    let mode = (mode_raw & 0x1ff) as u32;
    let length = read_path(pid, memory, path_addr, buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    let path = buffer[..length];
    if path.len == 0 { return knix_abi::ERR_NOENT; }
    let base, _, err = resolve_base_path(files, ro_mounts, table, fs, directory, path);
    if err < 0 { return err; }
    if (flags & 0x100) == 0 {
        var host_fd: i32 = -1;
        var mount_idx: i64 = -1;
        var st = knix_linux_ro_mounts::HostStat {};
        var resolved: u8[>..] = [];
        let rc = knix_ro_mount_io::resolve_open(ro_mounts, base, path, true, false,
                                                host_fd, mount_idx, st, resolved);
        if rc == 0 {
            defer knix_linux_ro_mounts::close_fd(host_fd);
            if knix_ro_mount_io::is_read_only(ro_mounts, mount_idx) { return knix_abi::ERR_ROFS; }
            return knix_linux_ro_mounts::fchmod_fd(host_fd, mode) as i64;
        }
        if rc < 0 && rc != knix_abi::ERR_ACCES { return rc; }
        if rc != knix_abi::ERR_ACCES { return knix_abi::ERR_ROFS; }
    }
    var dir_fd: i32 = -1;
    var mount_idx: i64 = -1;
    var leaf: u8[>..] = [];
    var trailing = false;
    let rc = knix_ro_mount_io::resolve_parent_leaf(ro_mounts, base, path, dir_fd, mount_idx, leaf, trailing);
    if rc == 0 {
        defer knix_linux_ro_mounts::close_fd(dir_fd);
        var st = knix_linux_ro_mounts::HostStat {};
        let st_rc = knix_linux_ro_mounts::fstatat_component(dir_fd, leaf[..], st);
        if st_rc < 0 { return st_rc as i64; }
        if st.is_link { return knix_abi::ERR_OPNOTSUPP; }
        if knix_ro_mount_io::is_read_only(ro_mounts, mount_idx) { return knix_abi::ERR_ROFS; }
        return knix_linux_ro_mounts::fchmodat_component(dir_fd, leaf[..], mode) as i64;
    }
    if rc < 0 { return rc; }
    return knix_abi::ERR_ROFS;
}

fn chown_permitted(creds: knix_policy::Credentials, uid_raw: u64, gid_raw: u64) -> i64 {
    let uid = (uid_raw & 0xffffffff) as u32;
    let gid = (gid_raw & 0xffffffff) as u32;
    let keep: u32 = 0xffffffff;
    if creds.user.effective == 0 ||
       ((uid == keep || uid == creds.user.effective) && (gid == keep || gid == creds.group.effective)) {
        return 0;
    }
    return knix_abi::ERR_PERM;
}

fn chown_fd(ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
            creds: knix_policy::Credentials, directory: u64, uid_raw: u64, gid_raw: u64) -> i64 {
    let desc, found = knix_resources::describe(table, knix_resources::GuestFd { (directory & 0xffffffff) as i64 });
    if !found { return knix_abi::ERR_BADF; }
    if desc.kind == .HostRoFile || desc.kind == .HostRoDir {
        let slot = desc.resource;
        if slot < 0 || slot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[slot] == -1 { return knix_abi::ERR_BADF; }
        if knix_ro_mount_io::is_read_only(ro_mounts, ro_mounts.open_mounts[slot]) { return knix_abi::ERR_ROFS; }
        return chown_permitted(creds, uid_raw, gid_raw);
    }
    return if desc.kind == .File || desc.kind == .Directory { knix_abi::ERR_ROFS } else { knix_abi::ERR_INVAL };
}

fn chown_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
            ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
            fs: const ProcessFs&, sockets: const knix_unix_sockets::UnixSockets&, creds: knix_policy::Credentials,
            directory: u64, path_addr: u64, uid_raw: u64, gid_raw: u64, flags: u64, by_fd: bool, buffer: u8[:]) -> i64 {
    if (flags & ~(knix_stat::AT_SYMLINK_NOFOLLOW | knix_stat::AT_EMPTY_PATH)) != 0 { return knix_abi::ERR_INVAL; }
    if by_fd { return chown_fd(ro_mounts, table, creds, directory, uid_raw, gid_raw); }
    let length = read_path(pid, memory, path_addr, buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    let path = buffer[..length];
    if path.len == 0 {
        if (flags & knix_stat::AT_EMPTY_PATH) != 0 {
            return chown_fd(ro_mounts, table, creds, directory, uid_raw, gid_raw);
        }
        return knix_abi::ERR_NOENT;
    }
    let base, _, err = resolve_base_path(files, ro_mounts, table, fs, directory, path);
    if err < 0 { return err; }
    if sockets.bound_pathname_count > 0 {
        var norm_s: u8[>..] = [];
        if knix_ro_mount_io::join_and_normalize(base, path, norm_s) &&
           knix_unix_sockets::find_bound_pathname(sockets, norm_s[..]) >= 0 {
            return chown_permitted(creds, uid_raw, gid_raw);
        }
    }
    var mount_idx: i64 = -1;
    var st = knix_linux_ro_mounts::HostStat {};
    var resolved: u8[>..] = [];
    let rc = knix_ro_mount_io::stat_path(ro_mounts, base, path, (flags & knix_stat::AT_SYMLINK_NOFOLLOW) == 0, mount_idx, st, resolved);
    if rc == 0 {
        if knix_ro_mount_io::is_read_only(ro_mounts, mount_idx) { return knix_abi::ERR_ROFS; }
        return chown_permitted(creds, uid_raw, gid_raw);
    }
    if rc < 0 { return rc; }
    return knix_abi::ERR_ROFS;
}

fn read_guest_offset(pid: i32, memory: const knix_execution::GuestMemory&, ptr: u64, out_off: u64&) -> i64 {
    if knix_execution::accessible(memory, knix_execution::GuestAddress { ptr }, knix_execution::CAN_WRITE) < 8 {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[8] = [0; 8];
    if knix_memory::read(pid, ptr, raw[..]) != 8 { return knix_abi::ERR_FAULT; }
    let val = knix_elf::le64(raw[..], 0);
    if val > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
    out_off = val;
    return 0;
}

fn write_guest_offset(pid: i32, memory: const knix_execution::GuestMemory&, ptr: u64, val: u64) -> i64 {
    var raw: u8[8] = [0; 8];
    knix_stat::put_field(raw[..], 0, val, 8);
    return if write_memory(pid, memory, ptr, raw[..]) == 8 { 0 } else { knix_abi::ERR_FAULT };
}

fn copy_between_fds(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
                    ro_mounts: const knix_ro_mount_io::HostMounts&, table: knix_resources::DescriptorTable&,
                    in_fd_raw: u64, in_off_ptr: u64, out_fd_raw: u64, out_off_ptr: u64,
                    count_raw: u64, is_sendfile: bool, buffer: u8[:], output_left: u64&, deadline: i64) -> i64 {
    let in_fd = knix_resources::GuestFd { (in_fd_raw & 0xffffffff) as i64 };
    let out_fd = knix_resources::GuestFd { (out_fd_raw & 0xffffffff) as i64 };
    let in_desc, in_ok = knix_resources::describe(table, in_fd);
    let out_desc, out_ok = knix_resources::describe(table, out_fd);
    if !in_ok || !out_ok { return knix_abi::ERR_BADF; }
    if (in_desc.status_flags & 3) == 1 { return knix_abi::ERR_BADF; }
    if (out_desc.status_flags & 3) == 0 && out_desc.kind != .Stream { return knix_abi::ERR_BADF; }
    if in_desc.kind != .File && in_desc.kind != .HostRoFile { return knix_abi::ERR_INVAL; }
    if !is_sendfile {
        if out_desc.kind != .HostRoFile {
            return if out_desc.kind == .File { knix_abi::ERR_BADF } else { knix_abi::ERR_INVAL };
        }
        if (out_desc.status_flags & O_APPEND) != 0 { return knix_abi::ERR_BADF; }
    } else if out_desc.kind != .HostRoFile && out_desc.kind != .Stream && out_desc.kind != .Character {
        return knix_abi::ERR_INVAL;
    }

    var in_off = in_desc.offset;
    if in_off_ptr != 0 {
        let rc = read_guest_offset(pid, memory, in_off_ptr, in_off);
        if rc < 0 { return rc; }
    }
    var out_off = out_desc.offset;
    if out_off_ptr != 0 {
        let rc = read_guest_offset(pid, memory, out_off_ptr, out_off);
        if rc < 0 { return rc; }
    }
    if out_desc.kind == .HostRoFile {
        let oslot = out_desc.resource;
        if oslot < 0 || oslot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[oslot] < 0 { return knix_abi::ERR_BADF; }
        if knix_ro_mount_io::is_read_only(ro_mounts, ro_mounts.open_mounts[oslot]) { return knix_abi::ERR_BADF; }
        if out_off_ptr == 0 && (out_desc.status_flags & O_APPEND) != 0 {
            var st = knix_linux_ro_mounts::HostStat {};
            let st_rc = knix_ro_mount_io::refresh_stat(ro_mounts, oslot, st);
            if st_rc < 0 { return st_rc as i64; }
            out_off = if st.size > 0 { st.size as u64 } else { 0 };
        }
    }
    let limit = min(count_raw, 1024 * 1024);
    var total: u64 = 0;
    while total < limit {
        var want = min(limit - total, buffer.len as u64) as i64;
        if out_desc.kind == .Stream {
            if output_left == 0 { return if total == 0 { knix_abi::ERR_FBIG } else { total as i64 }; }
            want = min(want as u64, output_left) as i64;
        }
        var got: i64 = 0;
        if in_desc.kind == .File {
            let chunk = knix_resources::file_bytes(files, knix_resources::FileId { in_desc.resource }, in_off, want);
            got = chunk.len;
            for i in got { buffer[i] = chunk[i]; }
        } else {
            let islot = in_desc.resource;
            if islot < 0 || islot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[islot] < 0 {
                return if total == 0 { knix_abi::ERR_BADF } else { total as i64 };
            }
            while true {
                got = knix_linux_ro_mounts::read_at(ro_mounts.open_fds[islot], buffer[..want], in_off as i64);
                if got != knix_abi::ERR_INTR { break; }
            }
            if got < 0 { return if total == 0 { got } else { total as i64 }; }
        }
        if got == 0 { break; }

        var written: i64 = 0;
        if out_desc.kind == .HostRoFile {
            if ro_mounts.open_mounts[out_desc.resource] == knix_ro_mount_io::MEMFD_MOUNT &&
               (out_off >= knix_ro_mount_io::memfd_limit(ro_mounts) || (got as u64) > knix_ro_mount_io::memfd_limit(ro_mounts) - out_off) {
                return if total == 0 { knix_abi::ERR_FBIG } else { total as i64 };
            }
            let host_fd = ro_mounts.open_fds[out_desc.resource];
            while true {
                written = knix_linux_ro_mounts::write_at(host_fd, buffer[..got], out_off as i64);
                if written != knix_abi::ERR_INTR { break; }
            }
            if written < 0 { return if total == 0 { written } else { total as i64 }; }
            out_off += written as u64;
        } else if out_desc.kind == .Stream {
            let sr = knix_linux_stream::relay(out_desc.resource as i32, buffer[..got], deadline);
            if sr < 0 { return if total == 0 { sr } else { total as i64 }; }
            written = sr;
            output_left -= written as u64;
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
        let rc = write_guest_offset(pid, memory, in_off_ptr, in_off);
        if rc < 0 { return rc; }
    } else {
        knix_resources::seek(table, in_fd, in_off);
    }
    if out_off_ptr != 0 {
        let rc = write_guest_offset(pid, memory, out_off_ptr, out_off);
        if rc < 0 { return rc; }
    } else if out_desc.kind == .HostRoFile {
        knix_resources::seek(table, out_fd, out_off);
    }
    return total as i64;
}

// shortcut: splice transfers immediately available pipe/file bytes and returns EAGAIN if pipe is empty/full; add pipe wait if blocking splice is needed.
fn handle_splice(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
                 ro_mounts: const knix_ro_mount_io::HostMounts&, table: knix_resources::DescriptorTable&,
                 fs: ProcessFs&, pipes: knix_pipes::Pipes&, frame: const u64[:], buffer: u8[:]) -> i64 {
    let flags = frame[6] & 0xffffffff;
    if (flags & ~0x0f) != 0 { return knix_abi::ERR_INVAL; }
    let in_fd = knix_resources::GuestFd { (frame[1] & 0xffffffff) as i64 };
    let out_fd = knix_resources::GuestFd { (frame[3] & 0xffffffff) as i64 };
    let in_off_ptr = frame[2];
    let out_off_ptr = frame[4];
    let count_raw = frame[5];
    let in_desc, in_ok = knix_resources::describe(table, in_fd);
    let out_desc, out_ok = knix_resources::describe(table, out_fd);
    if !in_ok || !out_ok || (in_desc.status_flags & O_PATH) != 0 || (out_desc.status_flags & O_PATH) != 0 {
        return knix_abi::ERR_BADF;
    }
    let in_pipe = in_desc.kind == .PipeRead;
    let out_pipe = out_desc.kind == .PipeWrite;
    if !in_pipe && !out_pipe { return knix_abi::ERR_INVAL; }
    if in_pipe && in_off_ptr != 0 { return knix_abi::ERR_SPIPE; }
    if out_pipe && out_off_ptr != 0 { return knix_abi::ERR_SPIPE; }
    if !in_pipe && (in_desc.status_flags & 3) == 1 { return knix_abi::ERR_BADF; }
    if !out_pipe && (out_desc.status_flags & 3) == 0 { return knix_abi::ERR_BADF; }
    if !out_pipe && (out_desc.status_flags & O_APPEND) != 0 { return knix_abi::ERR_INVAL; }
    if !in_pipe && in_desc.kind != .File && in_desc.kind != .HostRoFile { return knix_abi::ERR_INVAL; }
    if !out_pipe && out_desc.kind != .HostRoFile { return if out_desc.kind == .File { knix_abi::ERR_BADF } else { knix_abi::ERR_INVAL }; }
    if in_pipe && out_pipe && in_desc.resource == out_desc.resource { return knix_abi::ERR_INVAL; }
    if count_raw == 0 { return 0; }

    var in_off = in_desc.offset;
    if !in_pipe && in_off_ptr != 0 {
        let rc = read_guest_offset(pid, memory, in_off_ptr, in_off);
        if rc < 0 { return rc; }
    }
    var out_off = out_desc.offset;
    if !out_pipe && out_off_ptr != 0 {
        let rc = read_guest_offset(pid, memory, out_off_ptr, out_off);
        if rc < 0 { return rc; }
    }
    if out_pipe && !knix_pipes::has_end(table, out_desc.resource, .PipeRead) { return knix_abi::ERR_PIPE; }
    var cap = min(count_raw, min(MAX_IO, buffer.len as u64)) as i64;
    if in_pipe {
        let avail = knix_pipes::available(pipes, in_desc.resource);
        if avail == 0 {
            return if knix_pipes::has_writer(pipes, table, in_desc.resource) { knix_abi::ERR_AGAIN } else { 0 };
        }
        if avail < cap { cap = avail; }
    }
    if out_pipe {
        let space = knix_pipes::CAPACITY - knix_pipes::available(pipes, out_desc.resource);
        if space == 0 { return knix_abi::ERR_AGAIN; }
        if space < cap { cap = space; }
    }
    var got: i64 = 0;
    if in_pipe {
        if !knix_pipes::take(pipes, in_desc.resource, buffer[..cap]) { return knix_abi::ERR_AGAIN; }
        got = cap;
    } else if in_desc.kind == .File {
        let data = knix_resources::file_bytes(files, knix_resources::FileId { in_desc.resource }, in_off, cap);
        for i in data.len { buffer[i] = data[i]; }
        got = data.len;
    } else {
        let islot = in_desc.resource;
        if islot < 0 || islot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[islot] < 0 { return knix_abi::ERR_BADF; }
        while true {
            got = knix_linux_ro_mounts::read_at(ro_mounts.open_fds[islot], buffer[..cap], in_off as i64);
            if got != knix_abi::ERR_INTR { break; }
        }
        if got < 0 { return got; }
    }
    if got == 0 { return 0; }
    var written: i64 = 0;
    if out_pipe {
        if !knix_pipes::append(pipes, out_desc.resource, buffer[..got]) { return knix_abi::ERR_AGAIN; }
        written = got;
    } else {
        let oslot = out_desc.resource;
        if oslot < 0 || oslot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[oslot] < 0 { return knix_abi::ERR_BADF; }
        if knix_ro_mount_io::is_read_only(ro_mounts, ro_mounts.open_mounts[oslot]) { return knix_abi::ERR_BADF; }
        if out_off >= fs.fsize_limit {
            fs.sigxfsz_hit = true;
            return knix_abi::ERR_FBIG;
        }
        var want = got;
        if (want as u64) > fs.fsize_limit - out_off { want = (fs.fsize_limit - out_off) as i64; }
        if ro_mounts.open_mounts[oslot] == knix_ro_mount_io::MEMFD_MOUNT &&
           (out_off >= knix_ro_mount_io::memfd_limit(ro_mounts) || (want as u64) > knix_ro_mount_io::memfd_limit(ro_mounts) - out_off) {
            return knix_abi::ERR_FBIG;
        }
        while true {
            written = knix_linux_ro_mounts::write_at(ro_mounts.open_fds[oslot], buffer[..want], out_off as i64);
            if written != knix_abi::ERR_INTR { break; }
        }
        if written < 0 { return written; }
        out_off += written as u64;
    }
    if !in_pipe {
        in_off += written as u64;
        if in_off_ptr != 0 {
            let rc = write_guest_offset(pid, memory, in_off_ptr, in_off);
            if rc < 0 { return rc; }
        } else {
            knix_resources::seek(table, in_fd, in_off);
        }
    }
    if !out_pipe {
        if out_off_ptr != 0 {
            let rc = write_guest_offset(pid, memory, out_off_ptr, out_off);
            if rc < 0 { return rc; }
        } else {
            knix_resources::seek(table, out_fd, out_off);
        }
    }
    return written;
}

fn resolve_execveat_path(files: const knix_resources::VirtualFiles&, ro_mounts: const knix_ro_mount_io::HostMounts&,
                         table: const knix_resources::DescriptorTable&, fs: const ProcessFs&,
                         dirfd: u64, raw_path: const u8[:], flags: u64, out_path: u8[>..]&) -> i64 {
    out_path.clear();
    if (flags & ~0x1100) != 0 { return knix_abi::ERR_INVAL; }
    if (flags & 0x1000) != 0 && raw_path.len == 0 {
        let desc, found = knix_resources::describe(table, knix_resources::GuestFd { (dirfd & 0xffffffff) as i64 });
        if !found { return knix_abi::ERR_BADF; }
        if desc.kind == .File {
            let p = knix_resources::file_path(files, knix_resources::FileId { desc.resource });
            if p.len == 0 { return knix_abi::ERR_NOENT; }
            out_path.append(p);
            return 0;
        }
        if desc.kind == .HostRoFile {
            let slot = desc.resource;
            if slot < 0 || slot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[slot] < 0 { return knix_abi::ERR_BADF; }
            if !knix_ro_mount_io::is_read_only(ro_mounts, ro_mounts.open_mounts[slot]) { return knix_abi::ERR_ACCES; }
            let p = knix_ro_mount_io::slot_dir_path(ro_mounts, slot);
            if p.len == 0 { return knix_abi::ERR_ACCES; }
            out_path.append(p);
            return 0;
        }
        return knix_abi::ERR_ACCES;
    }
    if raw_path.len == 0 { return knix_abi::ERR_NOENT; }
    if raw_path[0] == 47 {
        out_path.append(raw_path);
        return 0;
    }
    let base, _, err = resolve_base_path(files, ro_mounts, table, fs, dirfd, raw_path);
    if err < 0 { return err; }
    if !knix_ro_mount_io::join_and_normalize(base, raw_path, out_path) { return knix_abi::ERR_NAMETOOLONG; }
    return 0;
}

fn create_memfd(pid: i32, memory: const knix_execution::GuestMemory&, ro_mounts: knix_ro_mount_io::HostMounts&,
                table: knix_resources::DescriptorTable&, name_addr: u64, flags: u64, buffer: u8[:]) -> i64 {
    if name_addr == 0 { return knix_abi::ERR_FAULT; }
    let name_len = read_path(pid, memory, name_addr, buffer[..250]);
    if name_len == knix_abi::ERR_NAMETOOLONG { return knix_abi::ERR_INVAL; }
    if name_len < 0 { return name_len; }
    if (flags & MFD_EXEC) != 0 { return knix_abi::ERR_PERM; }
    if (flags & ~(MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL)) != 0 { return knix_abi::ERR_INVAL; }
    let allow_sealing = (flags & (MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL)) != 0;
    let noexec_seal = (flags & MFD_NOEXEC_SEAL) != 0;
    let host_fd = knix_linux_ro_mounts::memfd_create(allow_sealing, noexec_seal);
    if host_fd < 0 { return host_fd as i64; }
    var st = knix_linux_ro_mounts::HostStat {};
    let st_rc = knix_linux_ro_mounts::fstat_fd(host_fd, st);
    if st_rc < 0 {
        knix_linux_ro_mounts::close_fd(host_fd);
        return st_rc as i64;
    }
    let slot = knix_ro_mount_io::alloc_slot(ro_mounts, host_fd, knix_ro_mount_io::MEMFD_MOUNT, st, "");
    if slot < 0 {
        knix_linux_ro_mounts::close_fd(host_fd);
        return knix_abi::ERR_MFILE;
    }
    let fd = knix_resources::open_resource(table, .HostRoFile, slot, (flags & MFD_CLOEXEC) != 0, 2);
    if fd < 0 {
        knix_ro_mount_io::release_slot(ro_mounts, slot);
        return fd_result(fd);
    }
    return fd;
}

fn utimens_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
              ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
              fs: const ProcessFs&, directory: u64, path_addr: u64, times_addr: u64, flags: u64,
              buffer: u8[:], time_format: i32) -> i64 {
    if (flags & ~0x100) != 0 { return knix_abi::ERR_INVAL; }
    var times_buf: u8[32] = [0; 32];
    let has_times = times_addr != 0;
    if has_times {
        if time_format == 2 {
            var ut_raw: u8[16] = [0; 16];
            if knix_execution::accessible(memory, knix_execution::GuestAddress { times_addr }, knix_execution::CAN_READ) < 16 {
                return knix_abi::ERR_FAULT;
            }
            if knix_memory::read(pid, times_addr, ut_raw[..]) != 16 { return knix_abi::ERR_FAULT; }
            let actime = knix_elf::le64(ut_raw[..], 0);
            let modtime = knix_elf::le64(ut_raw[..], 8);
            knix_stat::put_field(times_buf[..], 0, actime, 8);
            knix_stat::put_field(times_buf[..], 8, 0, 8);
            knix_stat::put_field(times_buf[..], 16, modtime, 8);
            knix_stat::put_field(times_buf[..], 24, 0, 8);
        } else {
            if knix_execution::accessible(memory, knix_execution::GuestAddress { times_addr }, knix_execution::CAN_READ) < 32 {
                return knix_abi::ERR_FAULT;
            }
            if knix_memory::read(pid, times_addr, times_buf[..]) != 32 { return knix_abi::ERR_FAULT; }
            if time_format == 1 {
                for k in 2 {
                    let usec = knix_elf::le64(times_buf[..], k * 16 + 8) as! i64;
                    if usec < 0 || usec >= 1_000_000 { return knix_abi::ERR_INVAL; }
                    knix_stat::put_field(times_buf[..], k * 16 + 8, (usec * 1000) as u64, 8);
                }
            }
        }
    }
    if path_addr == 0 {
        if flags != 0 { return knix_abi::ERR_INVAL; }
        let desc, found = knix_resources::describe(table, knix_resources::GuestFd { (directory & 0xffffffff) as i64 });
        if !found { return knix_abi::ERR_BADF; }
        if desc.kind == .HostRoFile || desc.kind == .HostRoDir {
            let slot = desc.resource;
            if slot < 0 || slot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[slot] < 0 { return knix_abi::ERR_BADF; }
            if knix_ro_mount_io::is_read_only(ro_mounts, ro_mounts.open_mounts[slot]) { return knix_abi::ERR_ROFS; }
            return knix_linux_ro_mounts::utimensat_fd(ro_mounts.open_fds[slot], has_times, times_buf[..]) as i64;
        }
        if desc.kind == .File || desc.kind == .Directory { return knix_abi::ERR_ROFS; }
        return knix_abi::ERR_INVAL;
    }
    let length = read_path(pid, memory, path_addr, buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    let path = buffer[..length];
    if path.len == 0 { return knix_abi::ERR_NOENT; }
    let base, _, err = resolve_base_path(files, ro_mounts, table, fs, directory, path);
    if err < 0 { return err; }
    if (flags & 0x100) != 0 {
        var dir_fd: i32 = -1;
        var mount_idx: i64 = -1;
        var leaf: u8[>..] = [];
        var trailing = false;
        let rc = knix_ro_mount_io::resolve_parent_leaf(ro_mounts, base, path, dir_fd, mount_idx, leaf, trailing);
        if rc == 0 {
            defer knix_linux_ro_mounts::close_fd(dir_fd);
            if knix_ro_mount_io::is_read_only(ro_mounts, mount_idx) { return knix_abi::ERR_ROFS; }
            return knix_linux_ro_mounts::utimensat_component(dir_fd, leaf[..], has_times, times_buf[..], true) as i64;
        }
        if rc < 0 { return rc; }
        return knix_abi::ERR_ROFS;
    }
    var host_fd: i32 = -1;
    var mount_idx: i64 = -1;
    var st = knix_linux_ro_mounts::HostStat {};
    var resolved: u8[>..] = [];
    let rc = knix_ro_mount_io::resolve_open(ro_mounts, base, path, true, false,
                                            host_fd, mount_idx, st, resolved);
    if rc == 0 {
        defer knix_linux_ro_mounts::close_fd(host_fd);
        if knix_ro_mount_io::is_read_only(ro_mounts, mount_idx) { return knix_abi::ERR_ROFS; }
        return knix_linux_ro_mounts::utimensat_fd(host_fd, has_times, times_buf[..]) as i64;
    }
    if rc == knix_abi::ERR_ACCES {
        var dir_fd: i32 = -1;
        var p_mount: i64 = -1;
        var leaf: u8[>..] = [];
        var trailing = false;
        let p_rc = knix_ro_mount_io::resolve_parent_leaf(ro_mounts, base, path, dir_fd, p_mount, leaf, trailing);
        if p_rc == 0 {
            defer knix_linux_ro_mounts::close_fd(dir_fd);
            var l_st = knix_linux_ro_mounts::HostStat {};
            let l_rc = knix_linux_ro_mounts::fstatat_component(dir_fd, leaf[..], l_st);
            if l_rc < 0 { return l_rc; }
            if !l_st.is_link {
                if knix_ro_mount_io::is_read_only(ro_mounts, p_mount) { return knix_abi::ERR_ROFS; }
                return knix_linux_ro_mounts::utimensat_component(dir_fd, leaf[..], has_times, times_buf[..], false) as i64;
            }
        }
    }
    if rc < 0 { return rc; }
    return knix_abi::ERR_ROFS;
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

fn host_slot_metadata(ro_mounts: const knix_ro_mount_io::HostMounts&, slot: i64,
                      out_meta: knix_resources::FileMetadata&) -> i64 {
    var st = knix_linux_ro_mounts::HostStat {};
    let rc = knix_ro_mount_io::refresh_stat(ro_mounts, slot, st);
    if rc < 0 { return rc as i64; }
    out_meta = knix_ro_mount_io::metadata(ro_mounts, ro_mounts.open_mounts[slot], st,
                                          knix_ro_mount_io::slot_dir_path(ro_mounts, slot));
    return 0;
}

fn stat_host_slot(pid: i32, memory: const knix_execution::GuestMemory&, ro_mounts: const knix_ro_mount_io::HostMounts&,
                  slot: i64, address: u64, buffer: u8[:], machine: u16) -> i64 {
    var meta = knix_resources::FileMetadata {};
    let rc = host_slot_metadata(ro_mounts, slot, meta);
    if rc < 0 { return rc; }
    return write_stat_metadata(pid, memory, meta, address, buffer, machine);
}

fn resolve_stat_meta(files: const knix_resources::VirtualFiles&, ro_mounts: const knix_ro_mount_io::HostMounts&,
                     table: const knix_resources::DescriptorTable&, fs: const ProcessFs&,
                     terminals: const knix_terminals::Terminals&,
                     sockets: const knix_unix_sockets::UnixSockets&,
                     directory: u64, path: const u8[:], flags: u64,
                     out_meta: knix_resources::FileMetadata&) -> i64 {
    var target_path = path;
    var target_flags = flags;
    if target_path.len == 0 && (target_flags & 0x1000) != 0 {
        let fd = directory & 0xffffffff;
        if fd != AT_FDCWD {
            let desc, found = knix_resources::describe(table, knix_resources::GuestFd { fd as i64 });
            if !found { return knix_abi::ERR_BADF; }
            if desc.kind == .HostRoFile || desc.kind == .HostRoDir {
                return host_slot_metadata(ro_mounts, desc.resource, out_meta);
            }
            out_meta = metadata(files, desc);
            return 0;
        }
        let cwd = current_cwd(fs);
        if cwd == "/" {
            out_meta = metadata(files, knix_resources::OpenFileDescription { kind: .Directory });
            return 0;
        }
        target_path = cwd;
        target_flags = 0;
    }
    if knix_ro_mount_io::has_mounts(ro_mounts) {
        let base, from_host, err = resolve_base_path(files, ro_mounts, table, fs, directory, target_path);
        if err < 0 { return err; }
        var norm_mask: u8[>..] = [];
        if knix_ro_mount_io::join_and_normalize(base, target_path, norm_mask) && is_masked_krun_path(norm_mask[..]) {
            return knix_abi::ERR_ACCES;
        }
        if sockets.bound_pathname_count > 0 && target_path.len > 0 {
            var norm_s: u8[>..] = [];
            if knix_ro_mount_io::join_and_normalize(base, target_path, norm_s) {
                let sid = knix_unix_sockets::find_bound_pathname(sockets, norm_s[..]);
                if sid >= 0 {
                    if target_path[target_path.len - 1] == 47 { return knix_abi::ERR_NOTDIR; }
                    out_meta = metadata(files, knix_resources::OpenFileDescription { kind: .UnixSocket, resource: sid });
                    return 0;
                }
            }
        }
        var mount_idx: i64 = -1;
        var st = knix_linux_ro_mounts::HostStat {};
        var resolved: u8[>..] = [];
        let follow = (target_flags & 0x100) == 0;
        let rc = knix_ro_mount_io::stat_path(ro_mounts, base, target_path, follow, mount_idx, st, resolved);
        if rc == 0 {
            out_meta = knix_ro_mount_io::metadata(ro_mounts, mount_idx, st, resolved[..]);
            return 0;
        }
        if rc == knix_ro_mount_io::VIRTUAL_ANCESTOR && resolved != "/" {
            let entry, vstatus = find_path(files, table, AT_FDCWD, resolved[..]);
            if vstatus == 0 {
                out_meta = metadata(files, knix_resources::OpenFileDescription { kind: entry.kind, resource: entry.resource });
                return 0;
            }
            out_meta = knix_ro_mount_io::metadata(ro_mounts, -1, knix_linux_ro_mounts::HostStat { is_dir: true }, resolved[..]);
            return 0;
        }
        if rc < 0 { return rc; }
        let eff_base: const u8[:] = if resolved.len > 0 { "/" } else { base };
        let eff_path: const u8[:] = if resolved.len > 0 { resolved[..] } else { target_path };
        var dev_kind = knix_resources::ResourceKind.File;
        var dev_res: i64 = 0;
        if resolve_device_path(eff_base, eff_path, terminals, dev_kind, dev_res) {
            if dev_kind != .DeviceDirectory && eff_path.len > 0 && eff_path[eff_path.len - 1] == 47 {
                return knix_abi::ERR_NOTDIR;
            }
            out_meta = metadata(files, knix_resources::OpenFileDescription { kind: dev_kind, resource: dev_res });
            return 0;
        }
        var dev_fd_s: i64 = -1;
        if match_dev_fd_path(eff_base, eff_path, dev_fd_s) {
            let desc_s, exists_s = knix_resources::describe(table, knix_resources::GuestFd { value: dev_fd_s });
            if !exists_s { return knix_abi::ERR_NOENT; }
            out_meta = metadata(files, desc_s);
            return 0;
        }
        var proc_fd: i64 = -1;
        let proc_kind = match_proc_path(eff_base, eff_path, fs.self_pid, proc_fd);
        if proc_kind != 0 {
            if proc_kind == 1 || proc_kind == 2 || proc_kind == 5 {
                let pres = if proc_kind == 2 { PROC_FD_DIR } else if proc_kind == 5 { PROC_ROOT_DIR } else { PROC_DIR };
                out_meta = knix_resources::FileMetadata { inode: knix_resources::inode(.DeviceDirectory, pres), mode: 0x416d };
                return 0;
            }
            if proc_kind == 3 {
                if (target_flags & 0x100) != 0 {
                    out_meta = knix_resources::FileMetadata { inode: 0x60000001, size: fs.exe_path.len as u64, mode: 0xa1ff };
                    return 0;
                }
                if fs.exe_path.len == 0 { return knix_abi::ERR_NOENT; }
                var em_idx: i64 = -1;
                var est = knix_linux_ro_mounts::HostStat {};
                var eres: u8[>..] = [];
                if knix_ro_mount_io::stat_path(ro_mounts, "/", fs.exe_path[..], true, em_idx, est, eres) == 0 {
                    out_meta = knix_ro_mount_io::metadata(ro_mounts, em_idx, est, eres[..]);
                    return 0;
                }
                out_meta = knix_resources::FileMetadata { inode: 0x60000001, mode: 0x816d };
                return 0;
            }
            let _, exists = knix_resources::describe(table, knix_resources::GuestFd { proc_fd });
            if !exists { return knix_abi::ERR_NOENT; }
            out_meta = knix_resources::FileMetadata { inode: 0x60000100 + (proc_fd as u64), mode: 0xa1ff };
            return 0;
        }
        if from_host {
            var normalized: u8[>..] = [];
            if !knix_ro_mount_io::join_and_normalize(base, target_path, normalized) { return knix_abi::ERR_NOENT; }
            let entry, vstatus = find_path(files, table, AT_FDCWD, normalized[..]);
            if vstatus < 0 { return vstatus; }
            out_meta = metadata(files, knix_resources::OpenFileDescription { kind: entry.kind, resource: entry.resource });
            return 0;
        }
    }
    let base_dev, _, err_dev = resolve_base_path(files, ro_mounts, table, fs, directory, target_path);
    if err_dev == 0 {
        var dev_kind = knix_resources::ResourceKind.File;
        var dev_res: i64 = 0;
        if resolve_device_path(base_dev, target_path, terminals, dev_kind, dev_res) {
            if dev_kind != .DeviceDirectory && target_path.len > 0 && target_path[target_path.len - 1] == 47 {
                return knix_abi::ERR_NOTDIR;
            }
            out_meta = metadata(files, knix_resources::OpenFileDescription { kind: dev_kind, resource: dev_res });
            return 0;
        }
        var proc_fd: i64 = -1;
        let proc_kind = match_proc_path(base_dev, target_path, fs.self_pid, proc_fd);
        if proc_kind != 0 {
            if proc_kind == 1 || proc_kind == 2 || proc_kind == 5 {
                let pres = if proc_kind == 2 { PROC_FD_DIR } else if proc_kind == 5 { PROC_ROOT_DIR } else { PROC_DIR };
                out_meta = knix_resources::FileMetadata { inode: knix_resources::inode(.DeviceDirectory, pres), mode: 0x416d };
                return 0;
            }
            if proc_kind == 3 {
                out_meta = knix_resources::FileMetadata { inode: 0x60000001, size: fs.exe_path.len as u64, mode: if (target_flags & 0x100) != 0 { 0xa1ff } else { 0x816d } };
                return 0;
            }
            let _, exists = knix_resources::describe(table, knix_resources::GuestFd { proc_fd });
            if !exists { return knix_abi::ERR_NOENT; }
            out_meta = knix_resources::FileMetadata { inode: 0x60000100 + (proc_fd as u64), mode: 0xa1ff };
            return 0;
        }
    }
    let entry, status = find_virtual_path(files, table, fs, directory, target_path);
    if status < 0 { return status; }
    out_meta = metadata(files, knix_resources::OpenFileDescription { kind: entry.kind, resource: entry.resource });
    return 0;
}

fn stat_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
           ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
           fs: const ProcessFs&, terminals: const knix_terminals::Terminals&,
           sockets: const knix_unix_sockets::UnixSockets&,
           directory: u64, path_addr: u64, stat_addr: u64, flags: u64,
           buffer: u8[:], machine: u16) -> i64 {
    if (flags & ~FSTATAT_FLAGS) != 0 { return knix_abi::ERR_INVAL; }
    let length = read_path(pid, memory, path_addr, buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    var meta = knix_resources::FileMetadata {};
    let rc = resolve_stat_meta(files, ro_mounts, table, fs, terminals, sockets, directory, buffer[..length], flags, meta);
    if rc < 0 { return rc; }
    return write_stat_metadata(pid, memory, meta, stat_addr, buffer, machine);
}

fn statx_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
            ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
            fs: const ProcessFs&, terminals: const knix_terminals::Terminals&,
            sockets: const knix_unix_sockets::UnixSockets&,
            directory: u64, path_addr: u64, flags: u64, mask: u64,
            statx_addr: u64, buffer: u8[:]) -> i64 {
    let allowed = knix_stat::AT_EMPTY_PATH | knix_stat::AT_SYMLINK_NOFOLLOW |
                  knix_stat::AT_NO_AUTOMOUNT | knix_stat::AT_STATX_SYNC;
    if (mask & knix_stat::STATX_RESERVED) != 0 || (flags & ~allowed) != 0 { return knix_abi::ERR_INVAL; }
    let length = read_path(pid, memory, path_addr, buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    var meta = knix_resources::FileMetadata {};
    let rc = resolve_stat_meta(files, ro_mounts, table, fs, terminals, sockets, directory, buffer[..length], flags & FSTATAT_FLAGS, meta);
    if rc < 0 { return rc; }
    let data = buffer[..knix_stat::STATX_BYTES];
    if knix_execution::accessible(memory, knix_execution::GuestAddress { statx_addr },
                                   knix_execution::CAN_WRITE) < (data.len as u64) {
        return knix_abi::ERR_FAULT;
    }
    knix_stat::encode_statx(data, meta);
    return if write_memory(pid, memory, statx_addr, data) == data.len { 0 } else { knix_abi::ERR_FAULT };
}

fn access_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
             ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
             fs: const ProcessFs&, terminals: const knix_terminals::Terminals&,
             sockets: const knix_unix_sockets::UnixSockets&,
             directory: u64, path_addr: u64, mode: u64, flags: u64, buffer: u8[:]) -> i64 {
    if mode > 7 || (flags & ~0x300) != 0 { return knix_abi::ERR_INVAL; }
    let length = read_path(pid, memory, path_addr, buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    let path = buffer[..length];
    if knix_ro_mount_io::has_mounts(ro_mounts) {
        let base, from_host, err = resolve_base_path(files, ro_mounts, table, fs, directory, path);
        if err < 0 { return err; }
        if sockets.bound_pathname_count > 0 && path.len > 0 {
            var norm_s: u8[>..] = [];
            if knix_ro_mount_io::join_and_normalize(base, path, norm_s) &&
               knix_unix_sockets::find_bound_pathname(sockets, norm_s[..]) >= 0 {
                if path[path.len - 1] == 47 { return knix_abi::ERR_NOTDIR; }
                return if (mode & 1) != 0 { knix_abi::ERR_ACCES } else { 0 };
            }
        }
        var mount_idx: i64 = -1;
        var st = knix_linux_ro_mounts::HostStat {};
        var resolved: u8[>..] = [];
        let rc = knix_ro_mount_io::stat_path(ro_mounts, base, path, (flags & 0x100) == 0, mount_idx, st, resolved);
        if rc == 0 && !knix_ro_mount_io::is_read_only(ro_mounts, mount_idx) {
            if (mode & 2) != 0 && (st.mode & 0x92) == 0 { return knix_abi::ERR_ACCES; }
            if (mode & 4) != 0 && (st.mode & 0x124) == 0 { return knix_abi::ERR_ACCES; }
            if (mode & 1) != 0 && (!st.is_dir || (st.mode & 0x49) == 0) { return knix_abi::ERR_ACCES; }
            return 0;
        }
        if rc == 0 || rc == knix_ro_mount_io::VIRTUAL_ANCESTOR {
            if (mode & 2) != 0 { return knix_abi::ERR_ROFS; }
            if (mode & 1) != 0 && rc == 0 && !st.is_dir && (st.mode & 0x49) == 0 { return knix_abi::ERR_ACCES; }
            return 0;
        }
        if rc < 0 { return rc; }
        var dev_kind = knix_resources::ResourceKind.File;
        var dev_res: i64 = 0;
        if resolve_device_path(base, path, terminals, dev_kind, dev_res) {
            if dev_kind == .DeviceDirectory { return if (mode & 2) != 0 { knix_abi::ERR_ROFS } else { 0 }; }
            if path.len > 0 && path[path.len - 1] == 47 { return knix_abi::ERR_NOTDIR; }
            return if (mode & 1) != 0 { knix_abi::ERR_ACCES } else { 0 };
        }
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
    let base_dev, _, err_dev = resolve_base_path(files, ro_mounts, table, fs, directory, path);
    if err_dev == 0 {
        var dev_kind = knix_resources::ResourceKind.File;
        var dev_res: i64 = 0;
        if resolve_device_path(base_dev, path, terminals, dev_kind, dev_res) {
            if dev_kind == .DeviceDirectory { return if (mode & 2) != 0 { knix_abi::ERR_ROFS } else { 0 }; }
            if path.len > 0 && path[path.len - 1] == 47 { return knix_abi::ERR_NOTDIR; }
            return if (mode & 1) != 0 { knix_abi::ERR_ACCES } else { 0 };
        }
    }
    let entry, status = find_virtual_path(files, table, fs, directory, path);
    if status < 0 { return status; }
    if (mode & 2) != 0 { return knix_abi::ERR_ROFS; }
    if (mode & 1) != 0 && entry.kind != .Directory { return knix_abi::ERR_ACCES; }
    return 0;
}

fn readlink_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
               ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
               fs: const ProcessFs&, directory: u64, path_addr: u64, out_addr: u64, bufsiz: u64, buffer: u8[:]) -> i64 {
    let cap = bufsiz as! i64;
    if cap <= 0 { return knix_abi::ERR_INVAL; }
    let length = read_path(pid, memory, path_addr, buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    let path = buffer[..length];
    let pbase, _, perr = resolve_base_path(files, ro_mounts, table, fs, directory, path);
    if perr == 0 {
        var proc_fd: i64 = -1;
        let proc_kind = match_proc_path(pbase, path, fs.self_pid, proc_fd);
        if proc_kind == 3 {
            if fs.exe_path.len == 0 { return knix_abi::ERR_NOENT; }
            let want = min(fs.exe_path.len, cap);
            let copied = write_memory(pid, memory, out_addr, fs.exe_path[..want]);
            return if copied == want { want } else { knix_abi::ERR_FAULT };
        }
        if proc_kind == 4 {
            var link_out: u8[>..] = [];
            if !proc_fd_target(files, ro_mounts, table, proc_fd, link_out) { return knix_abi::ERR_NOENT; }
            let want = min(link_out.len, cap);
            let copied = write_memory(pid, memory, out_addr, link_out[..want]);
            return if copied == want { want } else { knix_abi::ERR_FAULT };
        }
        if proc_kind == 1 || proc_kind == 2 { return knix_abi::ERR_INVAL; }
    }
    if knix_ro_mount_io::has_mounts(ro_mounts) {
        let base, _, err = resolve_base_path(files, ro_mounts, table, fs, directory, path);
        if err < 0 { return err; }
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
    let _, status = find_virtual_path(files, table, fs, directory, path);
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
            var name: u8[..256] = [];
            var ino: u64 = 0;
            var next: u64 = offset;
            if offset == 0 {
                name.append(".");
                ino = knix_ro_mount_io::ancestor_inode(dir_path);
                next = 1;
            } else if offset == 1 {
                name.append("..");
                ino = knix_ro_mount_io::ancestor_inode("/");
                next = 2;
            } else {
                let child, nxt = knix_ro_mounts::next_child_component(ro_mounts.mounts, dir_path, (offset - 2) as i64);
                if child.len == 0 { break; }
                name.append(child);
                ino = knix_ro_mount_io::ancestor_inode(child);
                next = (nxt + 2) as u64;
            }
            let size = knix_stat::directory_record_size(name[..]);
            if size > buffer.len - used {
                if used == 0 { return knix_abi::ERR_INVAL; }
                break;
            }
            if ((used + size) as u64) > writable {
                if used == 0 { return knix_abi::ERR_FAULT; }
                break;
            }
            knix_stat::encode_dirent64(buffer[used..used + size], ino, next, true, name[..]);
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
    // Snapshot all descriptors before the first write. A later invalid length
    // must not leave an earlier span visible on stdout or stderr.
    var raw: u8[16384] = [0; 16384];
    let bytes = table_bytes as i64;
    if knix_memory::read(pid, iov_addr, raw[..bytes]) != bytes { return knix_abi::ERR_FAULT; }
    for i in count {
        if knix_elf::le64(raw[..bytes], i * 16 + 8) > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
    }
    var total: i64 = 0;
    for i in count {
        let base = knix_elf::le64(raw[..bytes], i * 16);
        let len = knix_elf::le64(raw[..bytes], i * 16 + 8);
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

// A read can overwrite its own descriptor table. Capture every entry and
// reject negative lengths before changing any data or file position.
fn snapshot_file_vectors(pid: i32, memory: const knix_execution::GuestMemory&, iov_addr: u64,
                         iovcnt_raw: u64, raw: u8[:]) -> i64 {
    if iovcnt_raw > 1024 { return knix_abi::ERR_INVAL; }
    if iovcnt_raw == 0 { return 0; }
    let count = iovcnt_raw as i64;
    let bytes = count * 16;
    if knix_execution::accessible(memory, knix_execution::GuestAddress { iov_addr }, knix_execution::CAN_READ) < (bytes as u64) {
        return knix_abi::ERR_FAULT;
    }
    if knix_memory::read(pid, iov_addr, raw[..bytes]) != bytes { return knix_abi::ERR_FAULT; }
    for i in count {
        if knix_elf::le64(raw[..bytes], i * 16 + 8) > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
    }
    return count;
}

fn write_host_vectors(pid: i32, memory: const knix_execution::GuestMemory&, ro_mounts: const knix_ro_mount_io::HostMounts&,
                      table: knix_resources::DescriptorTable&, fs: ProcessFs&, fd: knix_resources::GuestFd,
                      iov_addr: u64, iovcnt_raw: u64, buffer: u8[:]) -> i64 {
    var raw: u8[16384] = [0; 16384];
    let count = snapshot_file_vectors(pid, memory, iov_addr, iovcnt_raw, raw[..]);
    if count <= 0 { return count; }
    var total: i64 = 0;
    for i in count {
        let base = knix_elf::le64(raw[..], i * 16);
        let len = knix_elf::le64(raw[..], i * 16 + 8);
        if len == 0 { continue; }
        let desc, ok = knix_resources::describe(table, fd);
        if !ok { return if total == 0 { knix_abi::ERR_BADF } else { total }; }
        let written = write_host_file(pid, memory, ro_mounts, table, fs, fd, desc, base, len, 0, false, buffer);
        if written < 0 { return if total == 0 { written } else { total }; }
        total += written;
        if (written as u64) < len { break; }
    }
    return total;
}

fn read_host_vectors(pid: i32, memory: const knix_execution::GuestMemory&, ro_mounts: const knix_ro_mount_io::HostMounts&,
                     table: knix_resources::DescriptorTable&, fd: knix_resources::GuestFd, host_fd: i32,
                     iov_addr: u64, iovcnt_raw: u64, buffer: u8[:]) -> i64 {
    var raw: u8[16384] = [0; 16384];
    let count = snapshot_file_vectors(pid, memory, iov_addr, iovcnt_raw, raw[..]);
    if count <= 0 { return count; }
    var total: i64 = 0;
    for i in count {
        let base = knix_elf::le64(raw[..], i * 16);
        let len = knix_elf::le64(raw[..], i * 16 + 8);
        if len == 0 { continue; }
        let desc, ok = knix_resources::describe(table, fd);
        if !ok { return if total == 0 { knix_abi::ERR_BADF } else { total }; }
        let got = read_host_file(pid, memory, table, fd, desc, host_fd, base, len, 0, false, buffer);
        if got < 0 { return if total == 0 { got } else { total }; }
        total += got;
        if (got as u64) < len { break; }
    }
    return total;
}

fn read_virtual_vectors(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
                        table: knix_resources::DescriptorTable&, fd: knix_resources::GuestFd, id: knix_resources::FileId,
                        iov_addr: u64, iovcnt_raw: u64) -> i64 {
    var raw: u8[16384] = [0; 16384];
    let count = snapshot_file_vectors(pid, memory, iov_addr, iovcnt_raw, raw[..]);
    if count <= 0 { return count; }
    var total: i64 = 0;
    for i in count {
        let base = knix_elf::le64(raw[..], i * 16);
        let len = knix_elf::le64(raw[..], i * 16 + 8);
        if len == 0 { continue; }
        let desc, ok = knix_resources::describe(table, fd);
        if !ok { return if total == 0 { knix_abi::ERR_BADF } else { total }; }
        let chunk = min(len, MAX_IO) as i64;
        let data = knix_resources::file_bytes(files, id, desc.offset, chunk);
        let got = write_memory(pid, memory, base, data);
        if got < 0 { return if total == 0 { got } else { total }; }
        if got > 0 { knix_resources::seek(table, fd, desc.offset + (got as u64)); }
        total += got;
        if (got as u64) < len { break; }
    }
    return total;
}

fn read_stdin(pid: i32, memory: const knix_execution::GuestMemory&, data: const u8[:],
              table: knix_resources::DescriptorTable&, fd: knix_resources::GuestFd,
              offset: u64, buf_addr: u64, count_raw: u64) -> i64 {
    if count_raw == 0 || offset >= (data.len as u64) { return 0; }
    let start = offset as i64;
    let chunk = min(min(count_raw, MAX_IO) as i64, data.len - start);
    let transferred = write_memory(pid, memory, buf_addr, data[start..start + chunk]);
    if transferred > 0 { knix_resources::seek(table, fd, offset + (transferred as u64)); }
    return transferred;
}

fn read_stdin_vectors(pid: i32, memory: const knix_execution::GuestMemory&, data: const u8[:],
                      table: knix_resources::DescriptorTable&, fd: knix_resources::GuestFd,
                      iov_addr: u64, iovcnt_raw: u64) -> i64 {
    var raw: u8[16384] = [0; 16384];
    let count = snapshot_file_vectors(pid, memory, iov_addr, iovcnt_raw, raw[..]);
    if count <= 0 { return count; }
    var total: i64 = 0;
    for i in count {
        let base = knix_elf::le64(raw[..], i * 16);
        let len = knix_elf::le64(raw[..], i * 16 + 8);
        if len == 0 { continue; }
        let desc, ok = knix_resources::describe(table, fd);
        if !ok { return if total == 0 { knix_abi::ERR_BADF } else { total }; }
        let got = read_stdin(pid, memory, data, table, fd, desc.offset, base, len);
        if got < 0 { return if total == 0 { got } else { total }; }
        total += got;
        if (got as u64) < len { break; }
    }
    return total;
}
