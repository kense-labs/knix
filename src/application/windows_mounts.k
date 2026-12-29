import std;
import application.windows_workspace_files;
import domain.resources.descriptor_table;
import domain.resources.device_nodes;
import domain.resources.ro_mounts;
import domain.resources.virtual_files;
import platform.windows_workspace_transport;
import shim.linux_stat;
import shim.linux_x86_64.terminal;

namespace knix_windows_mounts;
namespace protocol = knix_workspace_transport;

let ROOT_DEVICE: u64 = 0;
let DEV_DEVICE: u64 = 1;
let PTS_DEVICE: u64 = 2;
let PROC_DEVICE: u64 = 3;
let WORK_ID: u64 = 5;

struct Entry {
    id: u64 = 0,
    parent: u64 = 0,
    device: u64 = 0,
    path: const u8[:] = "",
    kind: const u8[:] = "",
    source: const u8[:] = "",
    options: const u8[:] = "",
    superblock: const u8[:] = "",
}

fn device(files: const knix_resources::VirtualFiles&, entry: knix_resources::PathEntry) -> u64 {
    if entry.kind == .DeviceDirectory { return if entry.resource == knix_devices::PTS { PTS_DEVICE } else { DEV_DEVICE }; }
    if knix_resources::is_terminal(entry.kind) { return if entry.resource == knix_tty_abi::CTTY { DEV_DEVICE } else { PTS_DEVICE }; }
    if entry.kind == .Character { return DEV_DEVICE; }
    if !knix_resources::has_runtime_files(files) { return ROOT_DEVICE; }
    let path = if entry.kind == .Directory { knix_resources::directory_path(files, knix_resources::DirectoryId { entry.resource }) }
               else if entry.kind == .File && entry.resource >= 0 { knix_resources::file_path(files, knix_resources::FileId { entry.resource }) }
               else { "" };
    return if path == "/proc" || knix_resources::descendant(path, "/proc") { PROC_DEVICE } else { ROOT_DEVICE };
}

fn append(mountinfo: u8[>..]&, mounts: u8[>..]&, entry: Entry) {
    let major = knix_stat::device_major(entry.device);
    let minor = knix_stat::device_minor(entry.device);
    mountinfo.append(str(entry.id, " ", entry.parent, " ", major, ":", minor, " / ", entry.path, " ", entry.options,
                         " - ", entry.kind, " ", entry.source, " ", entry.superblock, "\n"));
    mounts.append(str(entry.source, " ", entry.path, " ", entry.kind, " ", entry.options, " 0 0\n"));
}

fn install(files: knix_resources::VirtualFiles&, mount: const knix_workspace_files::Mount&) {
    var mountinfo: u8[>..] = [];
    var mounts: u8[>..] = [];
    append(mountinfo, mounts, Entry { 1, 1, ROOT_DEVICE, "/", "ramfs", "snapshot", "ro,nosuid,nodev", "ro" });
    append(mountinfo, mounts, Entry { 2, 1, DEV_DEVICE, "/dev", "tmpfs", "tmpfs", "ro,nosuid,noexec", "ro" });
    append(mountinfo, mounts, Entry { 3, 2, PTS_DEVICE, "/dev/pts", "devpts", "devpts", "ro,nosuid,noexec", "ro" });
    append(mountinfo, mounts, Entry { 4, 1, PROC_DEVICE, "/proc", "proc", "proc", "ro,nosuid,nodev,noexec", "ro" });
    if knix_workspace_files::has_workspace(mount) {
        let volume, status = knix_workspace_files::volume(mount, 0, "", true, true);
        let kind = if volume.kind == protocol::VOLUME_NTFS { "ntfs" } else if volume.kind == protocol::VOLUME_FAT { "vfat" }
                   else if volume.kind == protocol::VOLUME_EXFAT { "exfat" } else { "none" };
        let id = if status == 0 { volume.identity } else { knix_workspace_files::stat(mount, 0, "", true, true).device };
        let options = if volume.read_only { "ro,nosuid,nodev,noexec" } else { "rw,nosuid,nodev,noexec" };
        append(mountinfo, mounts, Entry { WORK_ID, 1, id, "/work", kind, "workspace", options, if volume.read_only { "ro" } else { "rw" } });
    }
    for i in mount.ro_mounts.records.len {
        let token = protocol::RO_TOKEN_BASE + (i as u64);
        let volume, status = knix_workspace_files::volume(mount, token, "", true, true);
        let kind = if volume.kind == protocol::VOLUME_NTFS { "ntfs" } else if volume.kind == protocol::VOLUME_FAT { "vfat" }
                   else if volume.kind == protocol::VOLUME_EXFAT { "exfat" } else { "none" };
        let id = if status == 0 { volume.identity } else { knix_workspace_files::stat(mount, token, "", true, true).device };
        let mpath = knix_ro_mounts::mount_path(mount.ro_mounts, i);
        let named_rw = !mount.ro_mounts.records[i].read_only;
        let writable = named_rw && status == 0 && !volume.read_only;
        let options = if writable { "rw,nosuid,nodev,noexec" } else if named_rw { "ro,nosuid,nodev,noexec" } else { "ro,nosuid,nodev" };
        append(mountinfo, mounts, Entry { WORK_ID + 1 + (i as u64), if mpath == "/dev/shm" { 2 } else { 1 },
               id, mpath, kind, if named_rw { "rw-dir" } else { "ro-dir" }, options, if writable { "rw" } else { "ro" } });
    }
    // This launch snapshot describes the guest identity only.
    let uid = mount.identity.uid;
    let gid = mount.identity.gid;
    knix_resources::add_runtime_file(files, "/proc/self/status",
        str("Name:\tkrun-job\nUid:\t", uid, "\t", uid, "\t", uid, "\t", uid,
            "\nGid:\t", gid, "\t", gid, "\t", gid, "\t", gid, "\n"));
    knix_resources::add_runtime_file(files, "/proc/self/mountinfo", mountinfo[..]);
    knix_resources::add_runtime_file(files, "/proc/self/mounts", mounts[..]);
    knix_resources::add_runtime_file(files, "/proc/mounts", mounts[..]);
}
