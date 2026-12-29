import std;
import application.file_calls;
import application.windows_code;
import application.windows_devices;
import application.windows_paths;
import application.windows_io;
import application.windows_metadata;
import application.windows_parity;
import application.windows_shared_memory;
import application.windows_sockets;
import application.windows_terminals;
import application.windows_workspace_files;
import application.windows_xattrs;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.process_group;
import domain.resources.descriptor_table;
import domain.resources.device_nodes;
import domain.resources.pipes;
import domain.resources.ro_mounts;
import domain.resources.terminals;
import domain.resources.unix_sockets;
import domain.resources.virtual_files;
import domain.resources.workspace;
import platform.windows_api;
import platform.windows_workspace_transport;
import shim.elf64;
import shim.linux_stat;
import shim.linux_x86_64.syscall;
import shim.linux_x86_64.terminal;
import shim.linux_x86_64.workspace;
import shim.x86_64.code_map;

namespace knix_windows_files;
namespace paths = knix_windows_paths;
namespace workspace = knix_workspace_files;

let MAX_IO: u64 = 65536;
let F_DUPFD: u64 = 0;
let F_GETFD: u64 = 1;
let F_SETFD: u64 = 2;
let F_GETFL: u64 = 3;
let F_SETFL: u64 = 4;
let F_DUPFD_CLOEXEC: u64 = 1030;
let F_GETPIPE_SZ: u64 = 1032;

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
        } else { depth += 1; }
    }
    return false;
}

fn clamp_in_root(path: const u8[:], out: u8[knix_resources::MAX_PATH]&) -> i64 {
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
    if seg_starts.len == 0 { out[0] = 46; return 1; }
    var pos: i64 = 0;
    for idx in seg_starts.len {
        if idx > 0 && pos < out.len { out[pos] = 47; pos += 1; }
        let s = seg_starts[idx];
        let l = seg_lens[idx];
        for j in l {
            if pos < out.len { out[pos] = path[s + j]; pos += 1; }
        }
    }
    return pos;
}

fn open_at2(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, files: const knix_resources::VirtualFiles&,
            table: knix_resources::DescriptorTable&, terminals: knix_terminals::Terminals&,
            sockets: const knix_unix_sockets::UnixSockets&,
            caller: knix_execution::ProcessEntry&, mount: workspace::Mount&, cwd: knix_resources::PathEntry, mask: u32,
            directory: u64, path_addr: u64, how_addr: u64, how_size: u64) -> i64 {
    if how_size < 24 || how_size > 4096 { return knix_abi::ERR_INVAL; }
    if how_addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { how_addr }, knix_execution::CAN_READ) < how_size {
        return knix_abi::ERR_FAULT;
    }
    var how_raw: u8[24] = [0; 24];
    knix_windows_code::read(code, how_addr, how_raw[..]);
    if how_size > 24 {
        var extra: u8[64] = [0; 64];
        var off: u64 = 24;
        while off < how_size {
            let chunk = min(how_size - off, 64) as i64;
            knix_windows_code::read(code, how_addr + off, extra[..chunk]);
            for b in extra[..chunk] { if b != 0 { return knix_abi::ERR_2BIG; } }
            off += chunk as u64;
        }
    }
    let flags = knix_elf::le64(how_raw[..], 0);
    let mode = knix_elf::le64(how_raw[..], 8);
    let resolve = knix_elf::le64(how_raw[..], 16);
    if (resolve & ~0x3f) != 0 { return knix_abi::ERR_INVAL; }
    if (flags & knix_workspace_abi::O_CREAT) == 0 && mode != 0 { return knix_abi::ERR_INVAL; }
    if (mode & ~0xfff) != 0 { return knix_abi::ERR_INVAL; }
    if (resolve & 0x18) == 0x18 { return knix_abi::ERR_INVAL; }
    var buffer: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    var length = paths::read_path(memory, code, path_addr, buffer[..]);
    if length < 0 { return length; }
    if (resolve & 0x08) != 0 && path_escapes_beneath(buffer[..length]) { return knix_abi::ERR_XDEV; }
    if (resolve & 0x10) != 0 {
        var clamped: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
        let clen = clamp_in_root(buffer[..length], clamped);
        for i in clen { buffer[i] = clamped[i]; }
        length = clen;
    }
    if (resolve & 0x02) != 0 {
        var pfd: i64 = -1;
        let pk = knix_windows_paths::match_proc_special(buffer[..length], caller.pid, pfd);
        if pk == 3 || pk == 4 { return knix_abi::ERR_LOOP; }
    }
    var eff_flags = flags;
    if (resolve & 0x04) != 0 {
        eff_flags |= knix_workspace_abi::O_NOFOLLOW;
        var cur: i64 = 0;
        while cur < length {
            while cur < length && buffer[cur] == 47 { cur += 1; }
            while cur < length && buffer[cur] != 47 { cur += 1; }
            if cur == 0 { continue; }
            let loc, prob = paths::locate(files, mount, table, cwd, directory, buffer[..], cur, .Preserve);
            if prob == 0 {
                defer workspace::close_directory(mount, loc.owned);
                if loc.entry.kind == .WorkspaceDirectory {
                    let st = workspace::stat(mount, loc.entry.resource as u64, buffer[loc.start..loc.end], loc.start < loc.end, false);
                    if st.result == 0 && (st.attributes & knix_workspace_transport::SYMBOLIC_LINK) != 0 { return knix_abi::ERR_LOOP; }
                }
            }
        }
    }
    return open_at_bytes(files, table, terminals, sockets, caller, mount, cwd, directory,
                         buffer[..], length, eff_flags, mode & 0xfff & ~(mask as u64));
}

fn open_at(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, files: const knix_resources::VirtualFiles&,
           table: knix_resources::DescriptorTable&, terminals: knix_terminals::Terminals&,
           sockets: const knix_unix_sockets::UnixSockets&,
           caller: knix_execution::ProcessEntry&, mount: workspace::Mount&, cwd: knix_resources::PathEntry,
           directory: u64, address: u64, argument: u64, mode: u64) -> i64 {
    var buffer: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let length = paths::read_path(memory, code, address, buffer[..]);
    if length < 0 { return length; }
    return open_at_bytes(files, table, terminals, sockets, caller, mount, cwd, directory, buffer[..], length, argument, mode);
}

fn open_at_bytes(files: const knix_resources::VirtualFiles&,
                 table: knix_resources::DescriptorTable&, terminals: knix_terminals::Terminals&,
                 sockets: const knix_unix_sockets::UnixSockets&,
                 caller: knix_execution::ProcessEntry&, mount: workspace::Mount&, cwd: knix_resources::PathEntry,
                 directory: u64, buffer: u8[:], length: i64, argument: u64, mode: u64) -> i64 {
    let path_only = (argument & knix_workspace_abi::O_PATH) != 0;
    let flags_in = if path_only { argument & knix_workspace_abi::PATH_FLAGS } else { argument & 0xffffffff };
    let exclusive = (flags_in & (knix_workspace_abi::O_CREAT | knix_workspace_abi::O_EXCL)) ==
                    (knix_workspace_abi::O_CREAT | knix_workspace_abi::O_EXCL);
    let nofollow = (flags_in & knix_workspace_abi::O_NOFOLLOW) != 0;
    let trailing = length > 0 && buffer[length - 1] == 47;
    let policy: paths::FinalComponent = if exclusive { .Preserve } else if nofollow { .FollowIfDirectory } else { .Follow };
    let location, problem = paths::locate(files, mount, table, cwd, directory, buffer[..], length, policy);
    if problem < 0 { return problem; }
    defer workspace::close_directory(mount, location.owned);
    if trailing && (flags_in & knix_workspace_abi::O_CREAT) != 0 { return knix_abi::ERR_ISDIR; }
    let entry = location.entry;
    let require_directory = knix_io::directory_flag(knix_elf::X86_64);
    let requested = flags_in | (if location.require_directory { require_directory } else { 0 });
    if knix_resources::is_terminal(entry.kind) {
        if path_only { return knix_abi::ERR_OPNOTSUPP; }
        return knix_windows_terminals::open_device(terminals, table, caller, entry.resource, requested);
    }
    let flags = requested & ~knix_tty_abi::O_NOCTTY;
    if entry.kind == .WorkspaceDirectory {
        let leaf = buffer[location.start..location.end];
        if sockets.bound_pathname_count > 0 && leaf.len > 0 {
            var canon: u8[>..] = [];
            if knix_windows_sockets::canonical_workspace_path(mount, entry.resource as u64, leaf, canon) &&
               knix_unix_sockets::find_bound_pathname(sockets, canon[..]) >= 0 {
                if location.require_directory || (flags & require_directory) != 0 { return knix_abi::ERR_NOTDIR; }
                if exclusive { return knix_abi::ERR_EXIST; }
                return knix_abi::ERR_NXIO;
            }
        }
        return workspace::open_file(mount, table, entry.resource as u64, leaf, flags, mode);
    }
    if !path_only {
        if entry.kind == .Character { return knix_windows_devices::open_node(table, entry.resource, flags); }
        let access = knix_io::readonly_flags(flags & ~(require_directory | knix_io::O_NONBLOCK | knix_workspace_abi::O_NOFOLLOW), knix_elf::X86_64);
        if access < 0 { return access; }
    }
    if entry.resource < 0 { return knix_abi::ERR_NOENT; }
    if (flags & require_directory) != 0 && !paths::is_directory(entry.kind) { return knix_abi::ERR_NOTDIR; }
    return knix_io::fd_result(knix_resources::open_resource(table, entry.kind, entry.resource,
                                                            (flags & knix_io::O_CLOEXEC) != 0, flags & ~knix_io::O_CLOEXEC));
}

fn getcwd(memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
          mount: const workspace::Mount&, cwd: knix_resources::PathEntry, address: u64, capacity: u64) -> i64 {
    var buffer: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    var length: i64 = 0;
    if cwd.kind == .WorkspaceDirectory {
        length = workspace::guest_path(mount, cwd.resource as u64, buffer[..]);
        if length < 0 { return length; }
    } else {
        let name = if cwd.kind == .DeviceDirectory { paths::device_path(cwd) }
                   else if cwd.kind == .HostRoDir { paths::ancestor_path(mount, cwd.resource) }
                   else { knix_resources::directory_path(files, knix_resources::DirectoryId { cwd.resource }) };
        for byte, index in name { buffer[index] = byte; }
        length = name.len;
        if length == 0 {
            buffer[0] = 47;
            length = 1;
        }
    }
    if capacity < (length + 1) as u64 { return knix_abi::ERR_RANGE; }
    let copied = copy_read(memory, address, buffer[..length + 1]);
    return if copied == length + 1 { copied } else { knix_abi::ERR_FAULT };
}

fn copy_read(memory: const knix_execution::GuestMemory&, address: u64, data: const u8[:]) -> i64 {
    if data.len == 0 { return 0; }
    let writable = knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE);
    let copied = min(writable, data.len as u64);
    if copied == 0 { return knix_abi::ERR_FAULT; }
    knix_win::copy_native_bytes(address, data[0], copied);
    return copied as i64;
}

fn symlink_at(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
              files: const knix_resources::VirtualFiles&, mount: const workspace::Mount&, table: const knix_resources::DescriptorTable&,
              cwd: knix_resources::PathEntry, address: u64, directory: u64, link: u64) -> i64 {
    var target: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let target_size = paths::read_path(memory, code, address, target[..]);
    if target_size < 0 { return target_size; }
    if target_size == 0 { return knix_abi::ERR_NOENT; }
    var path: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let length = paths::read_path(memory, code, link, path[..]);
    if length < 0 { return length; }
    let location, problem = paths::locate(files, mount, table, cwd, directory, path[..], length, .Preserve);
    if problem < 0 { return problem; }
    defer workspace::close_directory(mount, location.owned);
    if location.entry.kind != .WorkspaceDirectory { return knix_abi::ERR_ROFS; }
    let token = location.entry.resource as u64;
    let leaf = path[location.start..location.end];
    if location.require_directory {
        let about = workspace::stat(mount, token, leaf, true, false);
        return if about.result < 0 { about.result } else { knix_abi::ERR_EXIST };
    }
    return workspace::path_change(mount, knix_workspace_transport::SYMLINK, token, leaf, 0, other: target[..target_size]);
}

fn readlink_at(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
               files: const knix_resources::VirtualFiles&, mount: const workspace::Mount&, table: const knix_resources::DescriptorTable&,
               cwd: knix_resources::PathEntry, directory: u64, address: u64, output: u64, capacity: u64) -> i64 {
    let size = (capacity & 0xffffffff) as! i32;
    if size <= 0 { return knix_abi::ERR_INVAL; }
    var path: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let length = paths::read_path(memory, code, address, path[..]);
    if length < 0 { return length; }
    var target: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    var found: i64 = 0;
    if length == 0 {
        let fd = directory & 0xffffffff;
        if fd == knix_io::AT_FDCWD { return knix_abi::ERR_NOENT; }
        let file, exists = knix_resources::describe(table, knix_resources::GuestFd { fd as i64 });
        if !exists { return knix_abi::ERR_BADF; }
        if !workspace::mounted(file.kind) { return knix_abi::ERR_NOENT; }
        found = workspace::read_link(mount, file.resource as u64, "", target[..], by_path: false);
    } else {
        let location, problem = paths::locate(files, mount, table, cwd, directory, path[..], length, .FollowIfDirectory);
        if problem < 0 { return problem; }
        defer workspace::close_directory(mount, location.owned);
        if location.entry.resource < 0 { return knix_abi::ERR_NOENT; }
        if location.entry.kind != .WorkspaceDirectory { return knix_abi::ERR_INVAL; }
        found = workspace::read_link(mount, location.entry.resource as u64, path[location.start..location.end],
                                     target[..], location.require_directory);
    }
    if found < 0 { return found; }
    let count = min(size as i64, found);
    return if copy_read(memory, output, target[..count]) == count { count } else { knix_abi::ERR_FAULT };
}

fn link_at(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
           files: const knix_resources::VirtualFiles&, mount: const workspace::Mount&, table: const knix_resources::DescriptorTable&,
           cwd: knix_resources::PathEntry, old_dir: u64, old_address: u64, new_dir: u64, new_address: u64, flags: u64) -> i64 {
    let follow: u64 = 0x400;
    if (flags & ~(follow | knix_stat::AT_EMPTY_PATH)) != 0 { return knix_abi::ERR_INVAL; }
    var old_path: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let length = paths::read_path(memory, code, old_address, old_path[..]);
    if length < 0 { return length; }
    var source = paths::Location {};
    defer workspace::close_directory(mount, source.owned);
    var options: u64 = 0;
    if length == 0 {
        if (flags & knix_stat::AT_EMPTY_PATH) == 0 || mount.identity.uid != 0 { return knix_abi::ERR_NOENT; }
        let dir = old_dir & 0xffffffff;
        if dir == knix_io::AT_FDCWD {
            source.entry = cwd;
            options = knix_workspace_transport::LOOKUP_PATH;
        } else {
            let file, found = knix_resources::describe(table, knix_resources::GuestFd { dir as i64 });
            if !found { return knix_abi::ERR_BADF; }
            source.entry = knix_resources::PathEntry { file.kind, file.resource };
        }
    } else {
        let policy: paths::FinalComponent = if (flags & follow) != 0 { .Follow } else { .Preserve };
        let resolved, problem = paths::locate(files, mount, table, cwd, old_dir, old_path[..], length, policy);
        if problem < 0 { return problem; }
        source = resolved;
        options = knix_workspace_transport::LOOKUP_PATH;
        if source.require_directory { options |= knix_workspace_transport::REQUIRE_DIRECTORY; }
    }
    if source.entry.resource < 0 { return knix_abi::ERR_NOENT; }
    var new_path: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let size = paths::read_path(memory, code, new_address, new_path[..]);
    if size < 0 { return size; }
    let target, problem = paths::locate(files, mount, table, cwd, new_dir, new_path[..], size, .Preserve);
    if problem < 0 { return problem; }
    defer workspace::close_directory(mount, target.owned);
    let mounted = workspace::mounted(source.entry.kind);
    if mounted != (target.entry.kind == .WorkspaceDirectory) { return knix_abi::ERR_XDEV; }
    if !mounted { return knix_abi::ERR_ROFS; }
    if target.require_directory { options |= knix_workspace_transport::LINK_DESTINATION_SLASH; }
    return workspace::path_change(mount, knix_workspace_transport::LINK, source.entry.resource as u64,
                                  old_path[source.start..source.end], options, target.entry.resource as u64,
                                  new_path[target.start..target.end]);
}

fn descriptor_control(table: knix_resources::DescriptorTable&, fd: knix_resources::GuestFd,
                      description: knix_resources::OpenFileDescription, command: u64, argument: u64) -> i64 {
    if command == F_GETFD { return if knix_resources::get_close_on_exec(table, fd) { 1 } else { 0 }; }
    if command == F_SETFD {
        knix_resources::set_close_on_exec(table, fd, (argument & 1) != 0);
        return 0;
    }
    if command == F_GETFL { return description.status_flags as i64; }
    if (description.status_flags & knix_workspace_abi::O_PATH) != 0 &&
       command != F_DUPFD && command != F_DUPFD_CLOEXEC { return knix_abi::ERR_BADF; }
    if (workspace::mounted(description.kind) || description.kind == .Character || description.kind == .MemFd ||
        (knix_resources::is_anonymous(description.kind) && description.kind != .EventPoll)) && command == F_SETFL {
        let mutable = knix_workspace_abi::O_APPEND | knix_io::O_NONBLOCK;
        let flags = (description.status_flags & ~mutable) | (argument & mutable);
        knix_resources::set_status_flags(table, fd, flags);
        return 0;
    }
    if knix_resources::is_pipe(description.kind) || knix_resources::is_terminal(description.kind) ||
       description.kind == .UnixSocket || description.kind == .NetSocket {
        if command == F_GETPIPE_SZ && knix_resources::is_pipe(description.kind) { return knix_pipes::CAPACITY; }
        if command == F_SETFL {
            let mutable = if description.kind == .UnixSocket { knix_io::O_NONBLOCK | 0x2000 } else { knix_io::O_NONBLOCK };
            // musl adds O_LARGEFILE to F_SETFL, including on sockets.
            // Linux ignores it and the access mode for status updates.
            if (argument & 0xffffffff & ~(mutable | knix_workspace_abi::O_LARGEFILE | 3)) != 0 {
                return knix_abi::ERR_INVAL;
            }
            let flags = (description.status_flags & ~mutable) | (argument & mutable);
            knix_resources::set_status_flags(table, fd, flags);
            return 0;
        }
    }
    if command == F_DUPFD || command == F_DUPFD_CLOEXEC {
        let minimum = (argument & 0xffffffff) as i64;
        if minimum >= table.allocation_limit { return knix_abi::ERR_INVAL; }
        return knix_io::fd_result(knix_resources::duplicate(table, fd, minimum, command == F_DUPFD_CLOEXEC));
    }
    return knix_abi::ERR_INVAL;
}

fn synthetic_entries(entry: knix_resources::PathEntry) -> i64 {
    if entry.kind == .DeviceDirectory {
        return if entry.resource == knix_devices::DEV { 3 + knix_devices::MINORS.len } else { 1 + knix_resources::FD_LIMIT };
    }
    if entry.kind == .HostRoDir { return 0; }
    return if entry.resource == 0 { 2 } else { 0 };
}

fn device_member(terminals: const knix_terminals::Terminals&, directory: i64, index: i64, digits: u8[:]) -> const u8[:] {
    if index == 0 { return "ptmx"; }
    if directory == knix_devices::DEV {
        if index == 1 { return "pts"; }
        if index == 2 { return "tty"; }
        return knix_devices::name(knix_devices::MINORS[index - 3]);
    }
    let number = index - 1;
    if number < 0 || number >= terminals.entries.len { return ""; }
    let tty: const knix_terminals::Terminal& = terminals.entries[number];
    if !tty.allocated || tty.hung_up { return ""; }
    var start = digits.len - 1;
    var remaining = number;
    digits[start] = 48 + (remaining % 10) as u8;
    remaining /= 10;
    while remaining > 0 {
        start -= 1;
        digits[start] = 48 + (remaining % 10) as u8;
        remaining /= 10;
    }
    return digits[start..];
}

fn read_directory(memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
                  mount: const workspace::Mount&, terminals: const knix_terminals::Terminals&,
                  table: knix_resources::DescriptorTable&, fd: knix_resources::GuestFd,
                  description: knix_resources::OpenFileDescription, address: u64, length: u64) -> i64 {
    if !paths::is_directory(description.kind) { return knix_abi::ERR_NOTDIR; }
    let directory = knix_resources::PathEntry { description.kind, description.resource };
    let snapshot = if directory.kind == .DeviceDirectory { paths::snapshot_device_directory(files, directory) }
                   else if directory.kind == .HostRoDir { -1 }
                   else { directory.resource };
    let first_snapshot = (synthetic_entries(directory) + 2) as u64;
    let first_ro_mount = first_snapshot + (knix_resources::directory_end(files) as u64);
    let mounted = workspace::has_workspace(mount);
    let dir_vpath = if directory.kind == .DeviceDirectory { paths::device_path(directory) }
                    else if directory.kind == .HostRoDir { paths::ancestor_path(mount, directory.resource) }
                    else if directory.kind == .Directory {
                        let p = knix_resources::directory_path(files, knix_resources::DirectoryId { directory.resource });
                        if p.len == 0 { "/" } else { p }
                    } else { "" };
    let writable = knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE);
    let capacity = min(length, MAX_IO);
    var offset = description.offset;
    var used: u64 = 0;
    var record: u8[knix_resources::MAX_PATH + 24] = [0; knix_resources::MAX_PATH + 24];
    var digits: u8[4] = [0; 4];
    while true {
        var next = offset + 1;
        var entry = directory;
        var name: u8[..knix_resources::MAX_PATH] = [];
        if offset == 0 { name.append("."); }
        else if offset == 1 {
            name.append("..");
            entry = paths::virtual_parent(files, mount, directory);
        } else if offset < first_snapshot {
            let index = (offset - 2) as i64;
            if directory.kind == .DeviceDirectory { name.append(device_member(terminals, directory.resource, index, digits[..])); }
            else { name.append(if index == 0 { "dev" } else if mounted { knix_workspace::MOUNT } else { "" }); }
            if name.len != 0 { entry = paths::builtin(directory, name[..], mounted); }
        } else if offset < first_ro_mount {
            if snapshot < 0 {
                if mount.ro_mounts.records.len == 0 { break; }
                offset = first_ro_mount;
                continue;
            }
            let member, component, cookie =
                knix_resources::next_entry(files, knix_resources::DirectoryId { snapshot }, offset - first_snapshot + 2);
            if member.resource < 0 {
                if mount.ro_mounts.records.len == 0 || dir_vpath.len == 0 { break; }
                offset = first_ro_mount;
                continue;
            }
            next = cookie - 2 + first_snapshot;
            if paths::builtin(directory, component, mounted).kind == .File {
                entry = member;
                name.append(component);
            }
        } else {
            if mount.ro_mounts.records.len == 0 || dir_vpath.len == 0 { break; }
            let m_child, nxt = knix_ro_mounts::next_child_component(mount.ro_mounts, dir_vpath, (offset - first_ro_mount) as i64);
            if m_child.len == 0 { break; }
            next = first_ro_mount + (nxt as u64);
            if (snapshot < 0 || knix_resources::child_entry(files, knix_resources::DirectoryId { snapshot }, m_child).resource < 0) &&
               paths::builtin(directory, m_child, mounted).kind == .File {
                entry = paths::mount_child(files, mount, directory, m_child);
                name.append(m_child);
            }
        }
        if name.len == 0 {
            offset = next;
            continue;
        }
        let size = knix_stat::directory_record_size(name[..]) as u64;
        if size > capacity - used { return if used == 0 { knix_abi::ERR_INVAL } else { used as i64 }; }
        if size > writable - used { return if used == 0 { knix_abi::ERR_FAULT } else { used as i64 }; }
        var inode = knix_resources::inode(entry.kind, entry.resource);
        if entry.kind == .WorkspaceDirectory {
            let about = workspace::stat(mount, entry.resource as u64, "", true, true);
            if about.result < 0 { return if used == 0 { about.result } else { used as i64 }; }
            inode = about.inode;
        }
        let kind: u8 = if paths::is_directory(entry.kind) { 4 }
                       else if entry.kind == .Character || knix_resources::is_terminal(entry.kind) { 2 } else { 8 };
        knix_stat::encode_typed_dirent64(record[..(size as i64)], inode, next, kind, name[..]);
        knix_win::copy_native_bytes(address + used, record[0], size);
        used += size;
        offset = next;
        knix_resources::seek(table, fd, offset);
    }
    knix_resources::seek(table, fd, offset);
    return used as i64;
}

fn change_at(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
             files: const knix_resources::VirtualFiles&, mount: const workspace::Mount&, table: const knix_resources::DescriptorTable&,
             sockets: knix_unix_sockets::UnixSockets&,
             cwd: knix_resources::PathEntry, operation: u64, directory: u64, address: u64,
             flags: u64, target_directory: u64 = 0, target_address: u64 = 0, mode: u64 = 0) -> i64 {
    var path: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let length = paths::read_path(memory, code, address, path[..]);
    if length < 0 { return length; }
    let source_dot = knix_workspace::ends_in_dot(path[..length]);
    let source, problem = paths::locate(files, mount, table, cwd, directory, path[..], length, .Preserve);
    if problem < 0 { return problem; }
    defer workspace::close_directory(mount, source.owned);
    let mounted = source.entry.kind == .WorkspaceDirectory;
    let token = source.entry.resource as u64;
    let relative = path[source.start..source.end];
    if operation != knix_workspace_transport::RENAME {
        if !mounted { return knix_abi::ERR_ROFS; }
        if source_dot { return knix_abi::ERR_INVAL; }
        if operation == knix_workspace_transport::UNLINK && flags == 0 && !source.require_directory &&
           sockets.bound_pathname_count > 0 && relative.len > 0 && !workspace::is_ro_token(mount, token) {
            var canon: u8[>..] = [];
            if knix_windows_sockets::canonical_workspace_path(mount, token, relative, canon) &&
               knix_unix_sockets::unlink_pathname(sockets, canon[..]) {
                return 0;
            }
        }
        if operation == knix_workspace_transport::UNLINK && flags == 0 && source.require_directory {
            let stat = workspace::stat(mount, token, relative, true, true);
            return if stat.result < 0 { stat.result } else { knix_abi::ERR_ISDIR };
        }
        return workspace::path_change(mount, operation, token, relative, flags, mode: mode);
    }
    var target: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let size = paths::read_path(memory, code, target_address, target[..]);
    if size < 0 { return size; }
    let target_dot = knix_workspace::ends_in_dot(target[..size]);
    let destination, error = paths::locate(files, mount, table, cwd, target_directory, target[..], size, .Preserve);
    if error < 0 { return error; }
    defer workspace::close_directory(mount, destination.owned);
    if mounted != (destination.entry.kind == .WorkspaceDirectory) { return knix_abi::ERR_XDEV; }
    if !mounted { return knix_abi::ERR_ROFS; }
    if source_dot || target_dot { return knix_abi::ERR_INVAL; }
    let require_directory = source.require_directory || destination.require_directory;
    let options = flags | (if require_directory { knix_workspace_transport::RENAME_DIRECTORY } else { 0 });
    return workspace::path_change(mount, operation, token, relative, options,
                                  destination.entry.resource as u64, target[destination.start..destination.end]);
}

fn dispatch(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, files: const knix_resources::VirtualFiles&,
             input: const u8[:], table: knix_resources::DescriptorTable&, pipes: knix_pipes::Pipes&,
             terminals: knix_terminals::Terminals&, sockets: knix_unix_sockets::UnixSockets&,
             caller: knix_execution::ProcessEntry&,
             mount: workspace::Mount&, memfds: knix_windows_parity::MemFds&,
             backings: const knix_windows_shared_memory::Backings&,
             cwd: knix_resources::PathEntry&, mask: u32&, operation: u64,
             arg0: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i64 {
    if operation == knix_abi::SYS_OPEN {
        return open_at(memory, code, files, table, terminals, sockets, caller, mount, cwd, knix_io::AT_FDCWD, arg0, arg1,
                       arg2 & 0xfff & ~(mask as u64));
    }
    if operation == knix_abi::SYS_CREAT {
        return open_at(memory, code, files, table, terminals, sockets, caller, mount, cwd, knix_io::AT_FDCWD, arg0, 0x241,
                       arg1 & 0xfff & ~(mask as u64));
    }
    if operation == knix_abi::SYS_OPENAT {
        return open_at(memory, code, files, table, terminals, sockets, caller, mount, cwd, arg0, arg1, arg2, arg3 & 0xfff & ~(mask as u64));
    }
    if operation == knix_abi::SYS_OPENAT2 {
        return open_at2(memory, code, files, table, terminals, sockets, caller, mount, cwd, mask, arg0, arg1, arg2, arg3);
    }
    if operation == knix_abi::SYS_SYNC { return 0; }
    if operation == knix_abi::SYS_SYNCFS {
        let _, ok = knix_resources::describe(table, knix_resources::GuestFd { (arg0 & 0xffffffff) as i64 });
        return if ok { 0 } else { knix_abi::ERR_BADF };
    }
    if operation == knix_abi::SYS_UMASK {
        let previous = mask;
        mask = (arg0 & 0x1ff) as u32;
        return previous;
    }
    if operation == knix_abi::SYS_TRUNCATE {
        if arg1 > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
        var path: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
        let length = paths::read_path(memory, code, arg0, path[..]);
        if length < 0 { return length; }
        let location, problem = paths::locate(files, mount, table, cwd, knix_io::AT_FDCWD, path[..], length);
        if problem < 0 { return problem; }
        defer workspace::close_directory(mount, location.owned);
        let entry = location.entry;
        if entry.kind == .WorkspaceDirectory {
            return workspace::query(mount, knix_workspace_transport::TRUNCATE_PATH, entry.resource as u64,
                                    path[location.start..location.end], true, location.require_directory,
                                    arg1, caller.limits.file_size.soft).result;
        }
        if entry.kind == .File { return if entry.resource < 0 { knix_abi::ERR_NOENT } else { knix_abi::ERR_ROFS }; }
        return if paths::is_directory(entry.kind) { knix_abi::ERR_ISDIR } else { knix_abi::ERR_INVAL };
    }
    if operation == knix_abi::SYS_SYMLINK || operation == knix_abi::SYS_SYMLINKAT {
        let at = operation == knix_abi::SYS_SYMLINKAT;
        return symlink_at(memory, code, files, mount, table, cwd, arg0, if at { arg1 } else { knix_io::AT_FDCWD },
                          if at { arg2 } else { arg1 });
    }
    if operation == knix_abi::SYS_READLINK || operation == knix_abi::SYS_READLINKAT {
        let at = operation == knix_abi::SYS_READLINKAT;
        return readlink_at(memory, code, files, mount, table, cwd, if at { arg0 } else { knix_io::AT_FDCWD },
                           if at { arg1 } else { arg0 }, if at { arg2 } else { arg1 }, if at { arg3 } else { arg2 });
    }
    if operation == knix_abi::SYS_LINK || operation == knix_abi::SYS_LINKAT {
        if operation == knix_abi::SYS_LINK {
            return link_at(memory, code, files, mount, table, cwd, knix_io::AT_FDCWD, arg0, knix_io::AT_FDCWD, arg1, 0);
        }
        return link_at(memory, code, files, mount, table, cwd, arg0, arg1, arg2, arg3, arg4 & 0xffffffff);
    }
    if knix_windows_file_status::accepts(operation) {
        return knix_windows_file_status::dispatch(memory, code, files, table, terminals, sockets, mount, memfds, cwd, operation, arg0, arg1, arg2, arg3, arg4);
    }
    if knix_windows_xattr_calls::accepts(operation) {
        return knix_windows_xattr_calls::dispatch(memory, code, files, table, terminals, mount, cwd,
                                                 operation, arg0, arg1, arg2, arg3, arg4, arg5);
    }
    if operation == knix_abi::SYS_MKDIR || operation == knix_abi::SYS_MKDIRAT {
        let at = operation == knix_abi::SYS_MKDIRAT;
        return change_at(memory, code, files, mount, table, sockets, cwd, knix_workspace_transport::MKDIR, if at { arg0 } else { knix_io::AT_FDCWD },
                         if at { arg1 } else { arg0 }, 0, mode: (if at { arg2 } else { arg1 }) & 0x3ff & ~(mask as u64));
    }
    if operation == knix_abi::SYS_UNLINK || operation == knix_abi::SYS_RMDIR || operation == knix_abi::SYS_UNLINKAT {
        let at = operation == knix_abi::SYS_UNLINKAT;
        let flags = if at { arg2 & 0xffffffff } else if operation == knix_abi::SYS_RMDIR { 0x200 } else { 0 };
        if (flags & ~0x200) != 0 { return knix_abi::ERR_INVAL; }
        return change_at(memory, code, files, mount, table, sockets, cwd, knix_workspace_transport::UNLINK, if at { arg0 } else { knix_io::AT_FDCWD },
                         if at { arg1 } else { arg0 }, flags >> 9);
    }
    if operation == knix_abi::SYS_RENAME {
        return change_at(memory, code, files, mount, table, sockets, cwd, knix_workspace_transport::RENAME, knix_io::AT_FDCWD, arg0, 0, knix_io::AT_FDCWD, arg1);
    }
    if operation == knix_abi::SYS_RENAMEAT || operation == knix_abi::SYS_RENAMEAT2 {
        let flags = if operation == knix_abi::SYS_RENAMEAT2 { arg4 & 0xffffffff } else { 0 };
        if flags > 1 { return knix_abi::ERR_INVAL; }
        return change_at(memory, code, files, mount, table, sockets, cwd, knix_workspace_transport::RENAME, arg0, arg1, flags, arg2, arg3);
    }
    if operation == knix_abi::SYS_PIPE || operation == knix_abi::SYS_PIPE2 {
        let flags = if operation == knix_abi::SYS_PIPE2 { arg1 & 0xffffffff } else { 0 };
        return knix_windows_io::create(memory, table, pipes, arg0, flags);
    }
    if operation == knix_abi::SYS_GETCWD { return getcwd(memory, files, mount, cwd, arg0, arg1); }
    if operation == knix_abi::SYS_CHDIR {
        var path: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
        let size = paths::read_path(memory, code, arg0, path[..]);
        if size < 0 { return size; }
        let location, problem = paths::locate(files, mount, table, cwd, knix_io::AT_FDCWD, path[..], size);
        if problem < 0 { return problem; }
        defer workspace::close_directory(mount, location.owned);
        if location.entry.kind == .File && location.entry.resource < 0 { return knix_abi::ERR_NOENT; }
        return paths::change_directory(mount, cwd, location.entry, path[location.start..location.end]);
    }
    if operation == knix_abi::SYS_FCHDIR {
        let entry, problem = paths::directory_fd(table, arg0);
        return if problem < 0 { problem } else { paths::change_directory(mount, cwd, entry) };
    }

    let fd = knix_resources::GuestFd { (arg0 & 0xffffffff) as i64 };
    if operation == knix_abi::SYS_CLOSE {
        return if knix_resources::close_descriptor(table, fd) { 0 } else { knix_abi::ERR_BADF };
    }
    if operation == knix_abi::SYS_CLOSE_RANGE {
        let first = arg0 & 0xffffffff;
        let last = arg1 & 0xffffffff;
        let flags = arg2 & 0xffffffff;
        if first > last || (flags & ~6) != 0 { return knix_abi::ERR_INVAL; }
        let limit = min(last, (knix_resources::FD_LIMIT - 1) as u64);
        let cloexec_only = (flags & 4) != 0;
        var cur = first;
        while cur <= limit {
            let gfd = knix_resources::GuestFd { cur as i64 };
            if cloexec_only {
                knix_resources::set_close_on_exec(table, gfd, true);
            } else {
                knix_resources::close_descriptor(table, gfd);
            }
            cur += 1;
        }
        return 0;
    }
    if operation == knix_abi::SYS_DUP { return knix_io::fd_result(knix_resources::duplicate(table, fd)); }
    if operation == knix_abi::SYS_DUP2 || operation == knix_abi::SYS_DUP3 {
        let target = knix_resources::GuestFd { (arg1 & 0xffffffff) as i64 };
        let flags = if operation == knix_abi::SYS_DUP3 { arg2 & 0xffffffff } else { 0 };
        if operation == knix_abi::SYS_DUP3 && (fd.value == target.value || (flags & ~knix_io::O_CLOEXEC) != 0) {
            return knix_abi::ERR_INVAL;
        }
        return knix_io::fd_result(knix_resources::duplicate_to(table, fd, target, flags != 0));
    }
    let data_io = operation == knix_abi::SYS_READ || operation == knix_abi::SYS_PREAD64 ||
                  operation == knix_abi::SYS_PWRITE64 || operation == knix_abi::SYS_READV;
    let control = operation == knix_abi::SYS_LSEEK || operation == knix_abi::SYS_SYNC_FILE_RANGE ||
                  operation == knix_abi::SYS_FSYNC || operation == knix_abi::SYS_FDATASYNC ||
                  operation == knix_abi::SYS_FTRUNCATE || operation == knix_abi::SYS_GETDENTS64;
    if !data_io && !control && operation != knix_abi::SYS_FCNTL { return knix_abi::ERR_NOSYS; }
    let description, found = knix_resources::describe(table, fd);
    if !found { return knix_abi::ERR_BADF; }
    if operation == knix_abi::SYS_FCNTL { return descriptor_control(table, fd, description, arg1 & 0xffffffff, arg2); }
    if (description.status_flags & knix_workspace_abi::O_PATH) != 0 { return knix_abi::ERR_BADF; }
    if operation == knix_abi::SYS_SYNC_FILE_RANGE {
        let flags = arg3 & 0xffffffff;
        if (flags & ~7) != 0 || arg1 > 0x7fffffffffffffff || arg2 > 0x7fffffffffffffff - arg1 {
            return knix_abi::ERR_INVAL;
        }
        // The broker has a whole-file flush primitive. It also drains dirty
        // shared mappings. Snapshot and memory files have no disk writeback.
        if description.kind == .File || description.kind == .MemFd { return 0; }
        if description.kind != .WorkspaceFile { return knix_abi::ERR_SPIPE; }
        if flags == 0 { return 0; }
        return workspace::control(mount, memory, table, fd, description, knix_abi::SYS_FDATASYNC,
                                  0, 0, caller.limits.file_size.soft);
    }
    if description.kind == .UnixSocket {
        if operation == knix_abi::SYS_LSEEK || operation == knix_abi::SYS_PREAD64 || operation == knix_abi::SYS_PWRITE64 {
            return knix_abi::ERR_SPIPE;
        }
        if operation == knix_abi::SYS_GETDENTS64 { return knix_abi::ERR_NOTDIR; }
        return knix_abi::ERR_INVAL;
    }
    if description.kind == .PidFd {
        if operation == knix_abi::SYS_LSEEK { return if (arg2 & 0xffffffff) <= 4 { knix_abi::ERR_SPIPE } else { knix_abi::ERR_INVAL }; }
        if operation == knix_abi::SYS_GETDENTS64 { return knix_abi::ERR_NOTDIR; }
        return knix_abi::ERR_INVAL;
    }
    if knix_resources::is_anonymous(description.kind) && description.kind != .EventPoll {
        if operation == knix_abi::SYS_LSEEK { return if (arg2 & 0xffffffff) <= 4 { 0 } else { knix_abi::ERR_INVAL }; }
        if operation == knix_abi::SYS_PREAD64 || operation == knix_abi::SYS_PWRITE64 {
            return if (arg3 >> 63) != 0 { knix_abi::ERR_INVAL } else { knix_abi::ERR_SPIPE };
        }
        if operation == knix_abi::SYS_GETDENTS64 { return knix_abi::ERR_NOTDIR; }
        return knix_abi::ERR_INVAL;
    }
    if description.kind == .MemFd {
        if data_io {
            return knix_windows_parity::memfd_transfer(memfds, backings, memory, code, table, fd, description,
                                                       operation, arg1, arg2, arg3, caller.limits.file_size.soft);
        }
        return knix_windows_parity::memfd_control(memfds, backings, table, fd, description, operation,
                                                  arg1, arg2, caller.limits.file_size.soft);
    }
    if knix_workspace_files::mounted(description.kind) {
        if data_io {
            return knix_workspace_files::transfer(memory, code, mount, table, fd, description, operation, arg1, arg2, arg3,
                                                 caller.limits.file_size.soft);
        }
        return knix_workspace_files::control(mount, memory, table, fd, description, operation, arg1, arg2, caller.limits.file_size.soft);
    }
    if description.kind == .Character {
        if data_io { return knix_windows_devices::transfer(memory, code, description, operation, arg1, arg2, arg3); }
        if operation == knix_abi::SYS_LSEEK { return if (arg2 & 0xffffffff) <= 2 { 0 } else { knix_abi::ERR_INVAL }; }
    }
    if operation == knix_abi::SYS_PWRITE64 || operation == knix_abi::SYS_FTRUNCATE { return knix_abi::ERR_BADF; }
    if operation == knix_abi::SYS_FSYNC || operation == knix_abi::SYS_FDATASYNC {
        return if description.kind == .File { 0 } else { knix_abi::ERR_INVAL };
    }
    if operation == knix_abi::SYS_READV { return knix_abi::ERR_NOSYS; }
    if operation == knix_abi::SYS_GETDENTS64 {
        return read_directory(memory, files, mount, terminals, table, fd, description, arg1, arg2 & 0xffffffff);
    }
    if description.kind == .EventPoll { return knix_abi::ERR_INVAL; }
    if knix_resources::is_pipe(description.kind) || knix_resources::is_terminal(description.kind) {
        return if operation == knix_abi::SYS_READ { knix_abi::ERR_BADF } else { knix_abi::ERR_SPIPE };
    }
    if description.kind == .Stream {
        return if operation == knix_abi::SYS_READ { knix_abi::ERR_BADF } else { knix_abi::ERR_SPIPE };
    }
    if description.kind == .Input {
        if operation != knix_abi::SYS_READ { return knix_abi::ERR_SPIPE; }
        let start = min(description.offset, input.len as u64) as i64;
        let length = min(min(arg2, MAX_IO), (input.len - start) as u64) as i64;
        let copied = copy_read(memory, arg1, input[start..start + length]);
        if copied > 0 { knix_resources::seek(table, fd, description.offset + (copied as u64)); }
        return copied;
    }
    if description.kind == .Directory || description.kind == .DeviceDirectory || description.kind == .HostRoDir {
        if operation == knix_abi::SYS_LSEEK {
            let extra = synthetic_entries(knix_resources::PathEntry { description.kind, description.resource }) + mount.ro_mounts.records.len;
            return knix_io::seek_file(table, fd, description.offset, knix_resources::directory_end(files) + extra, arg1, arg2 & 0xffffffff);
        }
        return knix_abi::ERR_ISDIR;
    }
    let id = knix_resources::FileId { description.resource };
    if operation == knix_abi::SYS_LSEEK {
        return knix_io::seek_file(table, fd, description.offset, knix_resources::file_size(files, id), arg1, arg2 & 0xffffffff);
    }
    let offset = if operation == knix_abi::SYS_READ { description.offset } else { arg3 };
    if offset > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
    let result = copy_read(memory, arg1, knix_resources::file_bytes(files, id, offset, min(arg2, MAX_IO) as i64));
    if operation == knix_abi::SYS_READ && result > 0 { knix_resources::seek(table, fd, offset + (result as u64)); }
    return result;
}
