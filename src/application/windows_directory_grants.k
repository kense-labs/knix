import domain.resources.ro_mounts;
import domain.resources.virtual_files;
import domain.resources.workspace;
import platform.windows_workspace_transport;

namespace knix_windows_grants;

// Both CLI and worker requests share the same normalization, conflict checks
// and order. Keep the original host paths out of the worker's mount list.
fn prepare(mounts: knix_ro_mounts::RoMounts&, dirs: u8[:][>..]&, ro: u8[:][:], rw: u8[:][:],
           legacy_work: bool, writable: u64&) -> bool {
    writable = 0;
    if ro.len % 2 != 0 || rw.len % 2 != 0 ||
       ro.len + rw.len > 2 * knix_workspace_transport::MAX_RO_ROOTS { return false; }
    for i in (ro.len + rw.len) / 2 {
        let read_only = 2 * i < ro.len;
        let pairs = if read_only { ro } else { rw };
        let offset = if read_only { 2 * i } else { 2 * i - ro.len };
        let guest = pairs[offset];
        let host = pairs[offset + 1];
        if host.len == 0 || guest == "/" { return false; }
        for byte in host { if byte == 0 { return false; } }
        if knix_ro_mounts::add_mount(mounts, guest, read_only) != i { return false; }
        let path = knix_ro_mounts::mount_path(mounts, i);
        if path == "/dev" || (knix_resources::descendant(path, "/dev") && path != "/dev/shm") ||
           path == "/proc" || knix_resources::descendant(path, "/proc") ||
           (legacy_work && knix_workspace::mount_member(path) >= 0) { return false; }
        if !read_only { writable |= (1 as u64) << i; }
        let record = mounts.records[i];
        dirs.push(mounts.names[record.path_start..record.path_limit]);
        dirs.push(host);
    }
    return true;
}

// Map the CLI's input filename back to the mounted Linux name. This only
// affects argv[0] and the initial /proc/self/exe, never host file selection.
// Respect CLI order when the host has aliases, e.g. /usr/lib also
// mounted as /lib. Programs use the first guest prefix to locate resources.
fn guest_executable(host: const u8[:], dirs: const u8[:][:], out: u8[>..]&) {
    out.clear();
    for i in dirs.len / 2 {
        let root = dirs[2 * i + 1];
        var n = root.len;
        while n > 0 && (root[n - 1] == 92 || root[n - 1] == 47) { n -= 1; }
        if n == 0 || host.len <= n + 1 || (host[n] != 92 && host[n] != 47) { continue; }
        var matches = true;
        for j in n {
            if host[j] == root[j] { continue; }
            if (host[j] != 47 && host[j] != 92) || (root[j] != 47 && root[j] != 92) {
                matches = false;
                break;
            }
        }
        if !matches { continue; }
        var path: u8[>..] = [];
        path.append(dirs[2 * i]);
        for b in host[n..] { path.push(if b == 92 { 47 } else { b }); }
        var normalized: u8[>..] = [];
        if !knix_ro_mounts::normalize_absolute(path[..], normalized) || path[..] != normalized[..] { continue; }
        out.append(path[..]);
        return;
    }
    out.append(host);
}
