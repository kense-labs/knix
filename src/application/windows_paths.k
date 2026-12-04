import std;
import application.file_calls;
import application.windows_code;
import application.windows_terminals;
import application.windows_workspace_files;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import domain.resources.device_nodes;
import domain.resources.virtual_files;
import domain.resources.workspace;
import platform.windows_workspace_transport;
import shim.linux_x86_64.syscall;
import shim.linux_x86_64.terminal;
import shim.x86_64.code_map;

namespace knix_windows_paths;
namespace workspace = knix_workspace_files;

struct Location {
    entry: knix_resources::PathEntry = knix_resources::PathEntry {},
    owned: u64 = 0,
    start: i64 = 0,
    end: i64 = 0,
    require_directory: bool = false,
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
    return kind == .Directory || kind == .DeviceDirectory || kind == .WorkspaceDirectory;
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

fn child(files: const knix_resources::VirtualFiles&, entry: knix_resources::PathEntry, name: const u8[:],
         mounted: bool) -> knix_resources::PathEntry {
    let special = builtin(entry, name, mounted);
    if special.kind != .File { return special; }
    let directory = if entry.kind == .DeviceDirectory { snapshot_device_directory(files, entry) } else { entry.resource };
    if directory < 0 { return knix_resources::PathEntry {}; }
    return knix_resources::child_entry(files, knix_resources::DirectoryId { directory }, name);
}

fn virtual_parent(files: const knix_resources::VirtualFiles&, entry: knix_resources::PathEntry) -> knix_resources::PathEntry {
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

fn workspace_parent(mount: const workspace::Mount&, token: u64) -> knix_resources::PathEntry, i64 {
    let reply = workspace::parent_directory(mount, token);
    if reply.result < 0 { return root(), reply.result; }
    if (reply.attributes & knix_workspace_transport::DIRECTORY) == 0 { return root(), 0; }
    return knix_resources::PathEntry { .WorkspaceDirectory, reply.result }, 0;
}

fn locate(files: const knix_resources::VirtualFiles&, mount: const workspace::Mount&, table: const knix_resources::DescriptorTable&,
          cwd: knix_resources::PathEntry, dirfd: u64, path: const u8[:]) -> Location, i64 {
    if path.len == 0 { return Location {}, knix_abi::ERR_NOENT; }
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
    var start: i64 = 0;
    for end in path.len + 1 {
        if end < path.len && path[end] != 47 { continue; }
        let name = path[start..end];
        let at = start;
        start = end + 1;
        if name.len == 0 { continue; }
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
                let parent, problem = workspace_parent(mount, entry.resource as u64);
                if problem < 0 { return Location {}, problem; }
                next = parent;
                if next.kind == .WorkspaceDirectory { temporary = next.resource as u64; }
            } else { next = virtual_parent(files, entry); }
        } else if entry.kind == .WorkspaceDirectory {
            var tail = end;
            while tail < path.len && path[tail] == 47 { tail += 1; }
            if tail == path.len {
                transferred = true;
                return Location { entry, owned, at, end, end != path.len }, 0;
            }
            let token = workspace::open_directory(mount, entry.resource as u64, name);
            if token < 0 { return Location {}, token; }
            next = knix_resources::PathEntry { .WorkspaceDirectory, token };
            temporary = token as u64;
        } else {
            next = child(files, entry, name, workspace::installed(mount));
            if next.kind == .File && next.resource < 0 && end != path.len { return Location {}, knix_abi::ERR_NOENT; }
            if end != path.len && !is_directory(next.kind) { return Location {}, knix_abi::ERR_NOTDIR; }
        }
        workspace::close_directory(mount, owned);
        owned = temporary;
        entry = next;
    }
    transferred = true;
    return Location { entry, owned, path.len, path.len }, 0;
}

fn change_directory(mount: workspace::Mount&, cwd: knix_resources::PathEntry&, entry: knix_resources::PathEntry,
                    name: const u8[:] = "") -> i64 {
    if !is_directory(entry.kind) { return knix_abi::ERR_NOTDIR; }
    var next = entry;
    if entry.kind == .WorkspaceDirectory && (entry.resource != 0 || name.len != 0) {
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
