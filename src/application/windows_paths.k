import std;
import application.file_calls;
import application.windows_code;
import application.windows_terminals;
import application.windows_workspace_files;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import domain.resources.device_nodes;
import domain.resources.ro_mounts;
import domain.resources.virtual_files;
import domain.resources.workspace;
import platform.windows_workspace_transport;
import shim.linux_x86_64.syscall;
import shim.linux_x86_64.terminal;
import shim.x86_64.code_map;

namespace knix_windows_paths;
namespace workspace = knix_workspace_files;

enum FinalComponent { Follow, FollowIfDirectory, Preserve }

struct Location {
    entry: knix_resources::PathEntry = knix_resources::PathEntry {},
    owned: u64 = 0,
    start: i64 = 0,
    end: i64 = 0,
    require_directory: bool = false,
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

fn read_path(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, address: u64, buffer: u8[:]) -> i64 {
    let span = knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ);
    let length = min(span, buffer.len as u64);
    if length == 0 { return knix_abi::ERR_FAULT; }
    knix_windows_code::read(code, address, buffer[..(length as i64)]);
    for i in length as i64 {
        if buffer[i] == 0 { return i; }
    }
    return if length == (buffer.len as u64) { knix_abi::ERR_NAMETOOLONG } else { knix_abi::ERR_FAULT };
}

fn root() -> knix_resources::PathEntry { return knix_resources::PathEntry { .Directory, 0 }; }

fn is_directory(kind: knix_resources::ResourceKind) -> bool {
    return kind == .Directory || kind == .DeviceDirectory || kind == .WorkspaceDirectory || kind == .HostRoDir;
}

fn ancestor_path(mount: const workspace::Mount&, resource: i64) -> const u8[:] {
    let m = resource / knix_resources::MAX_PATH;
    let len = resource % knix_resources::MAX_PATH;
    return knix_ro_mounts::mount_path(mount.ro_mounts, m)[..len];
}

fn find_ancestor_resource(mounts: const knix_ro_mounts::RoMounts&, prefix: const u8[:]) -> i64 {
    for i in mounts.records.len {
        if knix_resources::descendant(knix_ro_mounts::mount_path(mounts, i), prefix) {
            return i * knix_resources::MAX_PATH + prefix.len;
        }
    }
    return -1;
}

fn directory_fd(table: const knix_resources::DescriptorTable&, fd: u64) -> knix_resources::PathEntry, i64 {
    let about, found = knix_resources::describe(table, knix_resources::GuestFd { (fd & 0xffffffff) as i64 });
    if !found { return root(), knix_abi::ERR_BADF; }
    if !is_directory(about.kind) { return root(), knix_abi::ERR_NOTDIR; }
    return knix_resources::PathEntry { about.kind, about.resource }, 0;
}

fn device_path(entry: knix_resources::PathEntry) -> const u8[:] {
    return if entry.resource == knix_devices::DEV { "/dev" } else { "/dev/pts" };
}

fn snapshot_device_directory(files: const knix_resources::VirtualFiles&, entry: knix_resources::PathEntry) -> i64 {
    let snapshot, status = knix_resources::resolve_path(files, knix_resources::DirectoryId {}, device_path(entry));
    return if status == .Found && snapshot.kind == .Directory { snapshot.resource } else { -1 };
}

fn builtin(entry: knix_resources::PathEntry, name: const u8[:], mounted: bool) -> knix_resources::PathEntry {
    if entry.kind == .Directory && entry.resource == 0 {
        if name == "dev" { return knix_resources::PathEntry { .DeviceDirectory, knix_devices::DEV }; }
        if mounted && name == knix_workspace::MOUNT { return knix_resources::PathEntry { .WorkspaceDirectory, 0 }; }
    }
    if entry.kind == .DeviceDirectory {
        if name == "ptmx" { return knix_resources::PathEntry { .TerminalMaster, knix_tty_abi::PTMX }; }
        if entry.resource == knix_devices::DEV {
            if name == "pts" { return knix_resources::PathEntry { .DeviceDirectory, knix_devices::PTS }; }
            if name == "tty" { return knix_resources::PathEntry { .TerminalSlave, knix_tty_abi::CTTY }; }
            let minor = knix_devices::find(name);
            if minor >= 0 { return knix_resources::PathEntry { .Character, minor }; }
        } else {
            let index = knix_windows_terminals::slave_number(name);
            if index >= 0 { return knix_resources::PathEntry { .TerminalSlave, index }; }
        }
    }
    return knix_resources::PathEntry {};
}

fn virtual_dir_path(files: const knix_resources::VirtualFiles&, mount: const workspace::Mount&,
                    entry: knix_resources::PathEntry) -> const u8[:] {
    if entry.kind == .DeviceDirectory { return device_path(entry); }
    if entry.kind == .HostRoDir { return ancestor_path(mount, entry.resource); }
    return knix_resources::directory_path(files, knix_resources::DirectoryId { entry.resource });
}

fn mount_child(files: const knix_resources::VirtualFiles&, mount: const workspace::Mount&,
               entry: knix_resources::PathEntry, name: const u8[:]) -> knix_resources::PathEntry {
    if mount.ro_mounts.records.len == 0 || (entry.kind != .Directory && entry.kind != .HostRoDir && entry.kind != .DeviceDirectory) {
        return knix_resources::PathEntry {};
    }
    let prefix = virtual_dir_path(files, mount, entry);
    var full: u8[>..] = [];
    full.append(prefix);
    full.push(47);
    full.append(name);
    let m_idx, rel_start = knix_ro_mounts::match_normalized(mount.ro_mounts, full[..]);
    if m_idx >= 0 && rel_start == full.len {
        return knix_resources::PathEntry { .WorkspaceDirectory, (knix_workspace_transport::RO_TOKEN_BASE + (m_idx as u64)) as i64 };
    }
    let anc = find_ancestor_resource(mount.ro_mounts, full[..]);
    if anc >= 0 {
        if entry.kind == .Directory {
            let existing = knix_resources::child_entry(files, knix_resources::DirectoryId { entry.resource }, name);
            if existing.resource >= 0 { return existing; }
        }
        return knix_resources::PathEntry { .HostRoDir, anc };
    }
    return knix_resources::PathEntry {};
}

fn child(files: const knix_resources::VirtualFiles&, mount: const workspace::Mount&,
         entry: knix_resources::PathEntry, name: const u8[:]) -> knix_resources::PathEntry {
    let special = builtin(entry, name, workspace::has_workspace(mount));
    if special.kind != .File { return special; }
    let ro_entry = mount_child(files, mount, entry, name);
    if ro_entry.kind != .File || ro_entry.resource >= 0 { return ro_entry; }
    if entry.kind == .HostRoDir { return knix_resources::PathEntry {}; }
    let directory = if entry.kind == .DeviceDirectory { snapshot_device_directory(files, entry) } else { entry.resource };
    if directory < 0 { return knix_resources::PathEntry {}; }
    return knix_resources::child_entry(files, knix_resources::DirectoryId { directory }, name);
}

fn virtual_parent_of_path(files: const knix_resources::VirtualFiles&, mount: const workspace::Mount&,
                          path: const u8[:]) -> knix_resources::PathEntry {
    var end = path.len;
    while end > 0 && path[end - 1] != 47 { end -= 1; }
    if end <= 1 { return root(); }
    let prefix = path[..end - 1];
    if prefix == "/dev" { return knix_resources::PathEntry { .DeviceDirectory, knix_devices::DEV }; }
    let existing, status = knix_resources::resolve_path(files, knix_resources::DirectoryId {}, prefix);
    if status == .Found && existing.kind == .Directory { return existing; }
    let anc = find_ancestor_resource(mount.ro_mounts, prefix);
    if anc >= 0 { return knix_resources::PathEntry { .HostRoDir, anc }; }
    return root();
}

fn virtual_parent(files: const knix_resources::VirtualFiles&, mount: const workspace::Mount&,
                  entry: knix_resources::PathEntry) -> knix_resources::PathEntry {
    if entry.kind == .HostRoDir { return virtual_parent_of_path(files, mount, ancestor_path(mount, entry.resource)); }
    if entry.kind == .DeviceDirectory {
        return if entry.resource == knix_devices::DEV { root() }
               else { knix_resources::PathEntry { .DeviceDirectory, knix_devices::DEV } };
    }
    let directory = knix_resources::parent_directory(files, knix_resources::DirectoryId { entry.resource });
    let path = knix_resources::directory_path(files, directory);
    if path == "/dev" { return knix_resources::PathEntry { .DeviceDirectory, knix_devices::DEV }; }
    if path == "/dev/pts" { return knix_resources::PathEntry { .DeviceDirectory, knix_devices::PTS }; }
    return knix_resources::PathEntry { .Directory, directory.value };
}

fn workspace_parent(files: const knix_resources::VirtualFiles&, mount: const workspace::Mount&,
                    token: u64) -> knix_resources::PathEntry, i64 {
    let reply = workspace::parent_directory(mount, token);
    if reply.result < 0 { return root(), reply.result; }
    if (reply.attributes & knix_workspace_transport::DIRECTORY) == 0 {
        if reply.links > 0 {
            let m_idx = (reply.links - 1) as i64;
            if m_idx >= 0 && m_idx < mount.ro_mounts.records.len {
                return virtual_parent_of_path(files, mount, knix_ro_mounts::mount_path(mount.ro_mounts, m_idx)), 0;
            }
        }
        return root(), 0;
    }
    return knix_resources::PathEntry { .WorkspaceDirectory, reply.result }, 0;
}

fn locate(files: const knix_resources::VirtualFiles&, mount: const workspace::Mount&, table: const knix_resources::DescriptorTable&,
          cwd: knix_resources::PathEntry, dirfd: u64, path: u8[:], length: i64,
          policy: FinalComponent = .Follow) -> Location, i64 {
    if length == 0 { return Location {}, knix_abi::ERR_NOENT; }
    var entry = root();
    if path[0] != 47 {
        if (dirfd & 0xffffffff) == knix_io::AT_FDCWD { entry = cwd; }
        else {
            let base, problem = directory_fd(table, dirfd);
            if problem < 0 { return Location {}, problem; }
            entry = base;
        }
    }
    var owned: u64 = 0;
    var transferred = false;
    defer { if !transferred { workspace::close_directory(mount, owned); } }
    var target: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    var remaining = knix_workspace::SYMLINK_LIMIT;
    var size = length;
    var start: i64 = 0;
    while start < size {
        while start < size && path[start] == 47 { start += 1; }
        if start == size { break; }
        let at = start;
        var end = start;
        while end < size && path[end] != 47 { end += 1; }
        start = end;
        let name = path[at..end];
        if name == "." {
            if entry.kind == .WorkspaceDirectory {
                let result = workspace::query(mount, knix_workspace_transport::ACCESS, entry.resource as u64, "", true, true, 1);
                if result.result < 0 { return Location {}, result.result; }
            }
            continue;
        }
        var next = knix_resources::PathEntry {};
        var temporary: u64 = 0;
        if name == ".." {
            if entry.kind == .WorkspaceDirectory {
                let parent, problem = workspace_parent(files, mount, entry.resource as u64);
                if problem < 0 { return Location {}, problem; }
                next = parent;
                if next.kind == .WorkspaceDirectory && (next.resource as u64) >= knix_workspace_transport::DYNAMIC_TOKEN_BASE {
                    temporary = next.resource as u64;
                }
            } else { next = virtual_parent(files, mount, entry); }
        } else if entry.kind == .WorkspaceDirectory {
            var tail = end;
            while tail < size && path[tail] == 47 { tail += 1; }
            let final = tail == size;
            let require_directory = end != size;
            let token = if final { 0 } else { workspace::open_directory(mount, entry.resource as u64, name) };
            let follow = if final { policy == .Follow || (policy == .FollowIfDirectory && require_directory) }
                         else { token == knix_abi::ERR_NOTDIR };
            if follow {
                let found = workspace::read_link(mount, entry.resource as u64, name, target[..]);
                if found > 0 {
                    if remaining == 0 { return Location {}, knix_abi::ERR_LOOP; }
                    if found + size - end >= path.len { return Location {}, knix_abi::ERR_NAMETOOLONG; }
                    remaining -= 1;
                    if target[0] == 47 {
                        workspace::close_directory(mount, owned);
                        owned = 0;
                        entry = root();
                    }
                    for i in size - end { target[found + i] = path[end + i]; }
                    size = found + size - end;
                    for i in size { path[i] = target[i]; }
                    start = 0;
                    continue;
                }
                if found != knix_abi::ERR_INVAL && found != knix_abi::ERR_NOENT {
                    return Location {}, found;
                }
            }
            if final {
                transferred = true;
                return Location { entry, owned, at, end, require_directory }, 0;
            }
            if token < 0 { return Location {}, token; }
            next = knix_resources::PathEntry { .WorkspaceDirectory, token };
            temporary = token as u64;
        } else {
            next = child(files, mount, entry, name);
            if next.kind == .File && next.resource < 0 && end != size { return Location {}, knix_abi::ERR_NOENT; }
            if end != size && !is_directory(next.kind) { return Location {}, knix_abi::ERR_NOTDIR; }
        }
        workspace::close_directory(mount, owned);
        owned = temporary;
        entry = next;
    }
    transferred = true;
    return Location { entry, owned, size, size }, 0;
}

fn change_directory(mount: workspace::Mount&, cwd: knix_resources::PathEntry&, entry: knix_resources::PathEntry,
                    name: const u8[:] = "") -> i64 {
    if !is_directory(entry.kind) { return knix_abi::ERR_NOTDIR; }
    var next = entry;
    if entry.kind == .WorkspaceDirectory && ((entry.resource as u64) >= knix_workspace_transport::DYNAMIC_TOKEN_BASE || name.len != 0) {
        let token = workspace::open_directory(mount, entry.resource as u64, name, true);
        if token < 0 { return token; }
        if !workspace::hold_directory(mount, token as u64) {
            workspace::close_directory(mount, token as u64);
            return knix_abi::ERR_MFILE;
        }
        next.resource = token;
    }
    if cwd.kind == .WorkspaceDirectory { workspace::release_directory(mount, cwd.resource as u64); }
    cwd = next;
    return 0;
}
