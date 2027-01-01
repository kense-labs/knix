import std;
import domain.policy.identity;
import domain.resources.descriptor_table;
import domain.resources.device_nodes;
import domain.resources.file_locks;
import domain.resources.file_metadata;
import domain.resources.ro_mounts;
import domain.resources.virtual_files;
import platform.linux_ro_mounts;
import shim.linux_x86_64.syscall;

namespace knix_ro_mount_io;

let NOT_MOUNTED: i64 = 1;
let VIRTUAL_ANCESTOR: i64 = 2;
let SPECIAL_LEAF: i64 = 3;
let SYMLINK_LIMIT: i64 = 40;
let VIRTUAL_FD: i32 = -2;
let MEMFD_MOUNT: i64 = -2;
let MEMFD_MIN_BYTES: u64 = 1024 * 1024;
let MEMFD_DEFAULT_BYTES: u64 = 16 * 1024 * 1024;
let MEMFD_HARD_CAP_BYTES: u64 = 128 * 1024 * 1024;

root struct HostMounts {
    mounts: knix_ro_mounts::RoMounts = knix_ro_mounts::RoMounts {},
    root_fds: i32[knix_ro_mounts::MAX_RO_MOUNTS] = [-1; knix_ro_mounts::MAX_RO_MOUNTS],
    open_fds: i32[knix_resources::FD_LIMIT] = [-1; knix_resources::FD_LIMIT],
    open_mounts: i64[knix_resources::FD_LIMIT] = [-1; knix_resources::FD_LIMIT],
    open_stats: knix_linux_ro_mounts::HostStat[knix_resources::FD_LIMIT] =
        [knix_linux_ro_mounts::HostStat {}; knix_resources::FD_LIMIT],
    dir_path_starts: i64[knix_resources::FD_LIMIT] = [0; knix_resources::FD_LIMIT],
    dir_path_limits: i64[knix_resources::FD_LIMIT] = [0; knix_resources::FD_LIMIT],
    locks: knix_file_locks::FileLockTable = knix_file_locks::FileLockTable {},
    open_dir_count: i64 = 0,
    owner_uid: u32 = knix_policy::GUEST_UID,
    owner_gid: u32 = knix_policy::GUEST_GID,
    memfd_limit_bytes: u64 = MEMFD_DEFAULT_BYTES,
    dir_paths: u8[>..] = [],
    ro_files: u8[>..] = [],
    root_reserved: u8[>..] = [],
}

fn set_memfd_budget(host: HostMounts&, mem_limit_bytes: u64) {
    if mem_limit_bytes == 0 { host.memfd_limit_bytes = MEMFD_DEFAULT_BYTES; return; }
    let eighth = mem_limit_bytes / 8;
    let floored = if eighth < MEMFD_MIN_BYTES { MEMFD_MIN_BYTES } else { eighth };
    let capped = if floored > MEMFD_HARD_CAP_BYTES { MEMFD_HARD_CAP_BYTES } else { floored };
    host.memfd_limit_bytes = if capped > mem_limit_bytes { mem_limit_bytes } else { capped };
}

fn memfd_limit(host: const HostMounts&) -> u64 {
    return if host.memfd_limit_bytes > 0 { host.memfd_limit_bytes } else { MEMFD_DEFAULT_BYTES };
}

fn path_within_mount(path: const u8[:], mount_root: const u8[:]) -> bool {
    if mount_root.len == 0 || path.len < mount_root.len { return false; }
    if path[..mount_root.len] != mount_root { return false; }
    if mount_root == "/" { return true; }
    return path.len == mount_root.len || path[mount_root.len] == 47;
}

fn is_virtual_guest_device(path: const u8[:]) -> bool {
    if path == "/dev/null" || path == "/dev/zero" || path == "/dev/full" ||
       path == "/dev/random" || path == "/dev/urandom" || path == "/dev/tty" ||
       path == "/dev/stdin" || path == "/dev/stdout" || path == "/dev/stderr" {
        return true;
    }
    if path.len > 8 && path[..8] == "/dev/fd/" { return true; }
    if path.len > 14 && path[..14] == "/proc/self/fd/" { return true; }
    return false;
}

fn is_ro_file(host: const HostMounts&, guest_path: const u8[:]) -> bool {
    if host.ro_files.len == 0 || guest_path.len == 0 { return false; }
    var pos: i64 = 0;
    while pos < host.ro_files.len {
        var end = pos;
        while end < host.ro_files.len && host.ro_files[end] != 10 { end += 1; }
        let entry = host.ro_files[pos..end];
        if entry.len > 0 && entry == guest_path { return true; }
        pos = end + 1;
    }
    return false;
}

fn has_mounts(host: const HostMounts&) -> bool {
    return host.mounts.records.len > 0;
}

fn is_read_only(host: const HostMounts&, mount_idx: i64) -> bool {
    if mount_idx == MEMFD_MOUNT { return false; }
    return mount_idx < 0 || mount_idx >= host.mounts.records.len || host.mounts.records[mount_idx].read_only;
}

fn refresh_stat(host: const HostMounts&, slot: i64, out: knix_linux_ro_mounts::HostStat&) -> i32 {
    if slot < 0 || slot >= knix_resources::FD_LIMIT || host.open_fds[slot] == -1 { return knix_abi::ERR_BADF as i32; }
    let fd = host.open_fds[slot];
    if fd < 0 || is_read_only(host, host.open_mounts[slot]) {
        out = host.open_stats[slot];
        return 0;
    }
    return knix_linux_ro_mounts::fstat_fd(fd, out);
}

fn add(host: HostMounts&, files: const knix_resources::VirtualFiles&, guest_dir: const u8[:], host_dir: const u8[:],
       read_only: bool = true) -> bool {
    if guest_dir.len == 0 || guest_dir[0] != 47 || host_dir.len == 0 { return false; }
    var normalized: u8[>..] = [];
    let layer = !read_only && guest_dir == "/";
    if layer { normalized.push(47); }
    else if !knix_ro_mounts::normalize_mount_path(guest_dir, normalized) { return false; }
    // Ensure mount does not collide with any existing --ro file grant.
    for i in files.records.len {
        let existing = knix_resources::file_path(files, knix_resources::FileId { i });
        if existing == normalized || knix_resources::descendant(existing, normalized) ||
           knix_resources::descendant(normalized, existing) {
            return false;
        }
    }
    let fd = knix_linux_ro_mounts::open_root(host_dir);
    if fd < 0 { return false; }
    let idx = knix_ro_mounts::add_mount(host.mounts, guest_dir, read_only, true);
    if idx < 0 {
        knix_linux_ro_mounts::close_fd(fd);
        return false;
    }
    if !read_only { knix_linux_ro_mounts::clear_host_umask(); }
    host.root_fds[idx] = fd;
    if layer {
        for i in files.records.len {
            knix_ro_mounts::reserve_root_child(host.root_reserved, knix_resources::file_path(files, knix_resources::FileId { i }));
        }
    } else { knix_ro_mounts::reserve_root_child(host.root_reserved,normalized[..]); }
    return true;
}

fn lock_workspace(host: const HostMounts&, exclusive: bool) -> bool {
    for i in host.mounts.records.len {
        if !is_read_only(host, i) {
            return knix_linux_ro_mounts::lock_workspace(host.root_fds[i], exclusive);
        }
    }
    return false;
}

fn close_all(host: HostMounts&) {
    for i in knix_resources::FD_LIMIT {
        if host.open_fds[i] >= 0 {
            knix_linux_ro_mounts::close_fd(host.open_fds[i]);
        }
        host.open_fds[i] = -1;
        host.open_mounts[i] = -1;
    }
    host.open_dir_count = 0;
    host.dir_paths.clear();
    host.locks = knix_file_locks::FileLockTable {};
    for i in knix_ro_mounts::MAX_RO_MOUNTS {
        if host.root_fds[i] >= 0 {
            knix_linux_ro_mounts::close_fd(host.root_fds[i]);
            host.root_fds[i] = -1;
        }
    }
}

fn alloc_slot(host: HostMounts&, fd: i32, mount_idx: i64, stat: knix_linux_ro_mounts::HostStat,
              guest_path: const u8[:]) -> i64 {
    for i in knix_resources::FD_LIMIT {
        if host.open_fds[i] == -1 {
            attach_slot(host, i, fd, mount_idx, stat, guest_path);
            return i;
        }
    }
    return -1;
}

fn attach_slot(host: HostMounts&, slot: i64, fd: i32, mount_idx: i64, stat: knix_linux_ro_mounts::HostStat,
               guest_path: const u8[:]) {
    if slot < 0 || slot >= knix_resources::FD_LIMIT { return; }
    if host.open_fds[slot] != -1 { release_slot(host, slot); }
    host.open_fds[slot] = fd;
    host.open_mounts[slot] = mount_idx;
    host.open_stats[slot] = stat;
    if stat.is_dir {
        let start = host.dir_paths.len;
        host.dir_paths.append(guest_path);
        host.dir_path_starts[slot] = start;
        host.dir_path_limits[slot] = host.dir_paths.len;
        host.open_dir_count += 1;
    } else {
        host.dir_path_starts[slot] = 0;
        host.dir_path_limits[slot] = 0;
    }
}

fn release_slot(host: HostMounts&, slot: i64) {
    if slot < 0 || slot >= knix_resources::FD_LIMIT { return; }
    if host.open_fds[slot] != -1 {
        if host.open_fds[slot] >= 0 { knix_linux_ro_mounts::close_fd(host.open_fds[slot]); }
        if host.open_stats[slot].is_dir && host.open_dir_count > 0 {
            host.open_dir_count -= 1;
            if host.open_dir_count == 0 { host.dir_paths.clear(); }
        }
        host.open_fds[slot] = -1;
        host.open_mounts[slot] = -1;
        host.open_stats[slot] = knix_linux_ro_mounts::HostStat {};
        host.dir_path_starts[slot] = 0;
        host.dir_path_limits[slot] = 0;
    }
}

fn slot_dir_path(host: const HostMounts&, slot: i64) -> const u8[:] {
    if slot < 0 || slot >= knix_resources::FD_LIMIT { return "/"; }
    let start = host.dir_path_starts[slot];
    let limit = host.dir_path_limits[slot];
    if limit <= start { return "/"; }
    return host.dir_paths[start..limit];
}

fn join_and_normalize(base_path: const u8[:], raw_path: const u8[:], out: u8[>..]&) -> bool {
    if raw_path.len == 0 { return false; }
    if raw_path[0] == 47 { return knix_ro_mounts::normalize_absolute(raw_path, out); }
    var combined: u8[>..] = [];
    if base_path.len == 0 || base_path[0] != 47 { combined.push(47); }
    else { combined.append(base_path); }
    if combined[combined.len - 1] != 47 { combined.push(47); }
    combined.append(raw_path);
    return knix_ro_mounts::normalize_absolute(combined[..], out);
}

fn pop_component(path: u8[>..]&) {
    var cut = path.len;
    while cut > 0 && path[cut - 1] != 47 { cut -= 1; }
    if cut > 0 { cut -= 1; }
    path.resize(cut, 0);
}

fn reopen_mount_path(host: const HostMounts&, resolved: const u8[:], out_fd: i32&, out_mount: i64&) -> i64 {
    out_fd = -1;
    out_mount = -1;
    let check = if resolved.len == 0 { "/" } else { resolved };
    var mount_idx, rel_start = knix_ro_mounts::match_normalized(host.mounts, check);
    if mount_idx < 0 && check.len > 1 && host.mounts.root_layer >= 0 {
        var end: i64 = 1;
        while end < check.len && check[end] != 47 { end += 1; }
        if knix_ro_mounts::layer_child(host.root_reserved[..],check[1..end]) {
            mount_idx = host.mounts.root_layer; rel_start = 1;
        }
    }
    if mount_idx < 0 { return 0; }
    var cur_fd = knix_linux_ro_mounts::reopen_dir(host.root_fds[mount_idx]);
    if cur_fd < 0 { return cur_fd; }
    let rel = check[rel_start..];
    var start: i64 = 0;
    while start < rel.len {
        var end = start;
        while end < rel.len && rel[end] != 47 { end += 1; }
        let next_fd = knix_linux_ro_mounts::open_component(cur_fd, rel[start..end], true);
        knix_linux_ro_mounts::close_fd(cur_fd);
        if next_fd < 0 { return next_fd; }
        cur_fd = next_fd;
        start = if end == rel.len { rel.len } else { end + 1 };
    }
    out_fd = cur_fd;
    out_mount = mount_idx;
    return 0;
}

// Resolve a path against mounted host directories component-by-component (POSIX VFS semantics:
// "missing/../top" returns -ENOENT, symlinks re-resolve inside virtual "/" with zero host escape).
// Returns 0 on success (out_fd owned by caller), NOT_MOUNTED if outside all mounts,
// VIRTUAL_ANCESTOR if it is a synthesized parent directory of a mount, or negative Linux errno.
fn resolve_open(host: const HostMounts&, base_path: const u8[:], raw_path: const u8[:],
                follow_final: bool, require_dir: bool,
                out_fd: i32&, out_mount: i64&, out_stat: knix_linux_ro_mounts::HostStat&,
                out_guest_path: u8[>..]&,
                accmode: u64 = 0, create: bool = false, excl: bool = false,
                trunc: bool = false, mode: u32 = 0) -> i64 {
    out_fd = -1;
    out_mount = -1;
    out_stat = knix_linux_ro_mounts::HostStat {};
    if !has_mounts(host) { return NOT_MOUNTED; }
    if raw_path.len == 0 || raw_path.len >= knix_resources::MAX_PATH { return knix_abi::ERR_NOENT; }
    let want_write = accmode != 0 || create || trunc;
    var work: u8[>..] = [];
    if raw_path[0] == 47 {
        work.append(raw_path);
    } else {
        if base_path.len == 0 || base_path[0] != 47 { work.push(47); }
        else { work.append(base_path); }
        if work[work.len - 1] != 47 { work.push(47); }
        work.append(raw_path);
    }
    if work.len >= knix_resources::MAX_PATH { return knix_abi::ERR_NAMETOOLONG; }
    for b in work { if b == 0 { return knix_abi::ERR_NOENT; } }
    var trailing_slash = work.len > 0 && work[work.len - 1] == 47;
    var hops: i64 = 0;

    while true {
        var resolved: u8[>..] = [];
        var cur_fd: i32 = -1;
        var cur_mount: i64 = -1;
        var restarted = false;
        var pos: i64 = 0;

        while pos < work.len {
            while pos < work.len && work[pos] == 47 { pos += 1; }
            if pos >= work.len { break; }
            let start = pos;
            while pos < work.len && work[pos] != 47 { pos += 1; }
            let comp = work[start..pos];
            var tail = pos;
            while tail < work.len && work[tail] == 47 { tail += 1; }
            let is_last = tail >= work.len;
            if comp == "." { continue; }
            if comp == ".." {
                if cur_fd >= 0 {
                    knix_linux_ro_mounts::close_fd(cur_fd);
                    cur_fd = -1;
                    cur_mount = -1;
                }
                pop_component(resolved);
                let rc = reopen_mount_path(host, resolved[..], cur_fd, cur_mount);
                if rc < 0 { return rc; }
                continue;
            }
            if cur_fd < 0 && resolved.len == 0 && host.mounts.root_layer >= 0 &&
               knix_ro_mounts::layer_child(host.root_reserved[..],comp) {
                cur_mount = host.mounts.root_layer;
                cur_fd = knix_linux_ro_mounts::reopen_dir(host.root_fds[cur_mount]);
                if cur_fd < 0 { return cur_fd; }
            }
            if cur_fd < 0 && resolved[..] == "/dev" && host.mounts.root_layer >= 0 &&
               comp != "shm" && comp != "pts" && comp != "ptmx" && comp != "tty" &&
               comp != "stdin" && comp != "stdout" && comp != "stderr" && comp != "fd" &&
               knix_devices::find(comp) < 0 {
                let dev_fd = knix_linux_ro_mounts::open_component(host.root_fds[host.mounts.root_layer], "dev", true);
                if dev_fd >= 0 {
                    cur_mount = host.mounts.root_layer;
                    cur_fd = dev_fd;
                }
            }
            if cur_fd >= 0 {
                if resolved.len + 1 + comp.len >= knix_resources::MAX_PATH {
                    knix_linux_ro_mounts::close_fd(cur_fd);
                    return knix_abi::ERR_NAMETOOLONG;
                }
                var cand_path: u8[>..] = [];
                cand_path.append(resolved[..]);
                cand_path.push(47);
                cand_path.append(comp);
                let sub_idx, sub_rel = knix_ro_mounts::match_normalized(host.mounts, cand_path[..]);
                if sub_idx >= 0 && sub_idx != cur_mount && sub_rel == cand_path.len {
                    knix_linux_ro_mounts::close_fd(cur_fd);
                    let dup_fd = knix_linux_ro_mounts::reopen_dir(host.root_fds[sub_idx]);
                    if dup_fd < 0 { return dup_fd; }
                    cur_fd = dup_fd;
                    cur_mount = sub_idx;
                    resolved.push(47);
                    resolved.append(comp);
                    continue;
                }
                let need_dir = !is_last || require_dir || trailing_slash;
                let final_write = is_last && want_write;
                let ro_mount = is_read_only(host, cur_mount);
                if final_write && !ro_mount && host.ro_files.len > 0 {
                    if is_ro_file(host, cand_path[..]) {
                        knix_linux_ro_mounts::close_fd(cur_fd);
                        return knix_abi::ERR_ROFS;
                    }
                }
                if final_write && !ro_mount && trailing_slash {
                    knix_linux_ro_mounts::close_fd(cur_fd);
                    return knix_abi::ERR_ISDIR;
                }
                // Preserve writes to pre-created termination logs without
                // passing O_CREAT through the virtual /dev fallback.
                let allow_create = knix_ro_mounts::allow_leaf_creation(create,
                    cur_mount == host.mounts.root_layer, resolved[..] == "/dev");
                if final_write && create && !allow_create && excl {
                    var existing = knix_linux_ro_mounts::HostStat {};
                    let found = knix_linux_ro_mounts::fstatat_component(cur_fd, comp, existing);
                    knix_linux_ro_mounts::close_fd(cur_fd);
                    return if found == 0 { knix_abi::ERR_EXIST } else { knix_abi::ERR_ROFS };
                }
                let next_fd = if final_write && !ro_mount {
                    knix_linux_ro_mounts::open_component_rw(cur_fd, comp, accmode, allow_create, excl, trunc, need_dir, mode)
                } else {
                    knix_linux_ro_mounts::open_component(cur_fd, comp, need_dir)
                };
                if next_fd < 0 {
                    if (next_fd == knix_abi::ERR_NOENT ||
                        next_fd == knix_linux_ro_mounts::ERR_LOOP ||
                        next_fd == knix_linux_ro_mounts::ERR_NOTDIR) && !is_last &&
                       knix_ro_mounts::is_ancestor_dir(host.mounts, cand_path[..]) {
                        knix_linux_ro_mounts::close_fd(cur_fd);
                        cur_fd = -1;
                        cur_mount = -1;
                        resolved.push(47);
                        resolved.append(comp);
                        continue;
                    }
                    let maybe_link = next_fd == knix_linux_ro_mounts::ERR_LOOP ||
                                     next_fd == knix_linux_ro_mounts::ERR_NOTDIR;
                    let can_follow = !is_last || (follow_final && !(create && excl));
                    if maybe_link && can_follow {
                        var target: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
                        let link_len = knix_linux_ro_mounts::readlink_component(cur_fd, comp, target[..]);
                        if link_len == target.len {
                            knix_linux_ro_mounts::close_fd(cur_fd);
                            return knix_abi::ERR_NAMETOOLONG;
                        }
                        if link_len > 0 {
                            if !ro_mount {
                                var norm_t: u8[>..] = [];
                                let base_t: const u8[:] = if target[0] == 47 { "/" } else if resolved.len == 0 { "/" } else { resolved[..] };
                                let mpath = knix_ro_mounts::mount_path(host.mounts, cur_mount);
                                if !join_and_normalize(base_t, target[..link_len], norm_t) ||
                                   (!path_within_mount(norm_t[..], mpath) && !is_virtual_guest_device(norm_t[..])) {
                                    knix_linux_ro_mounts::close_fd(cur_fd);
                                    return knix_abi::ERR_ACCES;
                                }
                            }
                            knix_linux_ro_mounts::close_fd(cur_fd);
                            cur_fd = -1;
                            hops += 1;
                            if hops > SYMLINK_LIMIT { return knix_abi::ERR_LOOP; }
                            var next_work: u8[>..] = [];
                            if target[0] == 47 {
                                next_work.append(target[..link_len]);
                            } else {
                                if resolved.len == 0 { next_work.push(47); }
                                else { next_work.append(resolved[..]); next_work.push(47); }
                                next_work.append(target[..link_len]);
                            }
                            if pos < work.len { next_work.append(work[pos..]); }
                            if next_work.len >= knix_resources::MAX_PATH { return knix_abi::ERR_NAMETOOLONG; }
                            work.clear();
                            work.append(next_work[..]);
                            trailing_slash = work.len > 0 && work[work.len - 1] == 47;
                            restarted = true;
                            break;
                        }
                    }
                    knix_linux_ro_mounts::close_fd(cur_fd);
                    if final_write && ro_mount { return knix_abi::ERR_ROFS; }
                    return next_fd;
                }
                knix_linux_ro_mounts::close_fd(cur_fd);
                if final_write && ro_mount {
                    knix_linux_ro_mounts::close_fd(next_fd);
                    return knix_abi::ERR_ROFS;
                }
                cur_fd = next_fd;
                resolved.push(47);
                resolved.append(comp);
            } else {
                if resolved.len + 1 + comp.len >= knix_resources::MAX_PATH { return knix_abi::ERR_NAMETOOLONG; }
                resolved.push(47);
                resolved.append(comp);
                let mount_idx, rel_start = knix_ro_mounts::match_normalized(host.mounts, resolved[..]);
                if mount_idx >= 0 && rel_start == resolved.len {
                    let dup_fd = knix_linux_ro_mounts::reopen_dir(host.root_fds[mount_idx]);
                    if dup_fd < 0 { return dup_fd; }
                    cur_fd = dup_fd;
                    cur_mount = mount_idx;
                } else if !knix_ro_mounts::is_ancestor_dir(host.mounts, resolved[..]) {
                    out_guest_path.clear();
                    out_guest_path.append(resolved[..]);
                    if pos < work.len { out_guest_path.append(work[pos..]); }
                    return NOT_MOUNTED;
                }
            }
        }
        if restarted { continue; }
        if cur_fd < 0 {
            let final_path = if resolved.len == 0 { "/" } else { resolved[..] };
            if knix_ro_mounts::is_ancestor_dir(host.mounts, final_path) {
                out_guest_path.clear();
                out_guest_path.append(final_path);
                return VIRTUAL_ANCESTOR;
            }
            out_guest_path.clear();
            out_guest_path.append(final_path);
            return NOT_MOUNTED;
        }
        var st = knix_linux_ro_mounts::HostStat {};
        let st_rc = knix_linux_ro_mounts::fstat_fd(cur_fd, st);
        if st_rc < 0 {
            knix_linux_ro_mounts::close_fd(cur_fd);
            return st_rc;
        }
        if !st.is_reg && !st.is_dir {
            knix_linux_ro_mounts::close_fd(cur_fd);
            return knix_abi::ERR_ACCES;
        }
        if want_write {
            if is_read_only(host, cur_mount) {
                knix_linux_ro_mounts::close_fd(cur_fd);
                return knix_abi::ERR_ROFS;
            }
            if st.is_dir {
                knix_linux_ro_mounts::close_fd(cur_fd);
                return if create && excl { knix_abi::ERR_EXIST } else { knix_abi::ERR_ISDIR };
            }
        }
        if (require_dir || trailing_slash) && !st.is_dir {
            knix_linux_ro_mounts::close_fd(cur_fd);
            return knix_abi::ERR_NOTDIR;
        }
        out_fd = cur_fd;
        out_mount = cur_mount;
        out_stat = st;
        out_guest_path.clear();
        if resolved.len == 0 { out_guest_path.push(47); }
        else { out_guest_path.append(resolved[..]); }
        return 0;
    }
    return knix_abi::ERR_LOOP;
}

// Resolve the parent directory of a mutating path operation without following the final leaf.
// Trailing slashes are stripped and reported in out_trailing_slash.
// Returns 0 (out_dir_fd owned by caller), VIRTUAL_ANCESTOR, NOT_MOUNTED, SPECIAL_LEAF (leaf is "/"/"."/".."), or errno.
fn resolve_parent_leaf(host: const HostMounts&, base_path: const u8[:], raw_path: const u8[:],
                       out_dir_fd: i32&, out_mount: i64&, out_leaf: u8[>..]&,
                       out_trailing_slash: bool&) -> i64 {
    var parent_path: u8[>..] = [];
    return resolve_parent_leaf_path(host, base_path, raw_path, out_dir_fd, out_mount, out_leaf, out_trailing_slash, parent_path);
}

fn resolve_parent_leaf_path(host: const HostMounts&, base_path: const u8[:], raw_path: const u8[:],
                            out_dir_fd: i32&, out_mount: i64&, out_leaf: u8[>..]&,
                            out_trailing_slash: bool&, out_parent_path: u8[>..]&) -> i64 {
    out_dir_fd = -1;
    out_mount = -1;
    out_leaf.clear();
    out_parent_path.clear();
    out_trailing_slash = false;
    if !has_mounts(host) { return NOT_MOUNTED; }
    if raw_path.len == 0 { return knix_abi::ERR_NOENT; }
    if raw_path.len >= knix_resources::MAX_PATH { return knix_abi::ERR_NAMETOOLONG; }
    var full: u8[>..] = [];
    if raw_path[0] == 47 {
        full.append(raw_path);
    } else {
        if base_path.len == 0 || base_path[0] != 47 { full.push(47); }
        else { full.append(base_path); }
        if full[full.len - 1] != 47 { full.push(47); }
        full.append(raw_path);
    }
    if full.len >= knix_resources::MAX_PATH { return knix_abi::ERR_NAMETOOLONG; }
    for b in full { if b == 0 { return knix_abi::ERR_NOENT; } }
    var end = full.len;
    while end > 1 && full[end - 1] == 47 {
        out_trailing_slash = true;
        end -= 1;
    }
    if end == 1 && full[0] == 47 {
        out_leaf.push(47);
        return SPECIAL_LEAF;
    }
    var split = end;
    while split > 0 && full[split - 1] != 47 { split -= 1; }
    let leaf = full[split..end];
    if leaf == "." || leaf == ".." {
        if split > 1 {
            var p_fd: i32 = -1;
            var p_m: i64 = -1;
            var p_st = knix_linux_ro_mounts::HostStat {};
            var p_res: u8[>..] = [];
            let p_rc = resolve_open(host, "/", full[..split - 1], true, true, p_fd, p_m, p_st, p_res);
            if p_fd >= 0 { knix_linux_ro_mounts::close_fd(p_fd); }
            if p_rc < 0 { return p_rc; }
        }
        out_leaf.append(leaf);
        return SPECIAL_LEAF;
    }
    var parent: u8[>..] = [];
    if split <= 1 { parent.push(47); }
    else { parent.append(full[..split - 1]); }
    var st = knix_linux_ro_mounts::HostStat {};
    let rc = resolve_open(host, "/", parent[..], true, true, out_dir_fd, out_mount, st, out_parent_path);
    if rc == VIRTUAL_ANCESTOR && out_parent_path == "/" && host.mounts.root_layer >= 0 &&
       knix_ro_mounts::layer_child(host.root_reserved[..],leaf) {
        out_mount = host.mounts.root_layer;
        out_dir_fd = knix_linux_ro_mounts::reopen_dir(host.root_fds[out_mount]);
        if out_dir_fd < 0 { return out_dir_fd; }
        out_leaf.append(leaf);
        return 0;
    }
    if rc == VIRTUAL_ANCESTOR && out_parent_path == "/dev" && host.mounts.root_layer >= 0 &&
       leaf != "shm" && leaf != "pts" && leaf != "ptmx" && leaf != "tty" &&
       knix_devices::find(leaf) < 0 {
        let dev_fd = knix_linux_ro_mounts::open_component(host.root_fds[host.mounts.root_layer], "dev", true);
        if dev_fd >= 0 {
            var existing = knix_linux_ro_mounts::HostStat {};
            if knix_linux_ro_mounts::fstatat_component(dev_fd, leaf, existing) != 0 || !existing.is_reg {
                knix_linux_ro_mounts::close_fd(dev_fd);
                return knix_abi::ERR_ROFS;
            }
            out_mount = host.mounts.root_layer;
            out_dir_fd = dev_fd;
            out_leaf.append(leaf);
            return 0;
        }
    }
    // The device and virtual file resolvers also need the final component.
    if rc == 0 || rc == VIRTUAL_ANCESTOR || rc == NOT_MOUNTED {
        out_leaf.append(leaf);
    }
    return rc;
}

fn split_parent_leaf(base_path: const u8[:], raw_path: const u8[:], parent_out: u8[>..]&, leaf_out: u8[>..]&) -> bool {
    parent_out.clear();
    leaf_out.clear();
    if raw_path.len == 0 || raw_path[raw_path.len - 1] == 47 { return false; }
    var full: u8[>..] = [];
    if raw_path[0] == 47 {
        full.append(raw_path);
    } else {
        if base_path.len == 0 || base_path[0] != 47 { full.push(47); }
        else { full.append(base_path); }
        if full[full.len - 1] != 47 { full.push(47); }
        full.append(raw_path);
    }
    var split = full.len;
    while split > 0 && full[split - 1] != 47 { split -= 1; }
    let leaf = full[split..];
    if leaf.len == 0 || leaf == "." || leaf == ".." { return false; }
    if split <= 1 { parent_out.push(47); }
    else { parent_out.append(full[..split - 1]); }
    leaf_out.append(leaf);
    return true;
}

fn readlink_path(host: const HostMounts&, base_path: const u8[:], raw_path: const u8[:], out: u8[:]) -> i64, bool {
    if !has_mounts(host) { return 0, false; }
    var parent: u8[>..] = [];
    var leaf: u8[>..] = [];
    if !split_parent_leaf(base_path, raw_path, parent, leaf) {
        var fd: i32 = -1;
        var m: i64 = -1;
        var st = knix_linux_ro_mounts::HostStat {};
        var resolved: u8[>..] = [];
        let rc = resolve_open(host, base_path, raw_path, true, false, fd, m, st, resolved);
        if fd >= 0 { knix_linux_ro_mounts::close_fd(fd); }
        if rc == NOT_MOUNTED { return 0, false; }
        if rc < 0 { return rc, true; }
        return knix_abi::ERR_INVAL, true;
    }
    var dir_fd: i32 = -1;
    var resolved_mount: i64 = -1;
    var st = knix_linux_ro_mounts::HostStat {};
    var resolved_path: u8[>..] = [];
    let status = resolve_open(host, "/", parent[..], true, true, dir_fd, resolved_mount, st, resolved_path);
    if status == NOT_MOUNTED { return 0, false; }
    if status == VIRTUAL_ANCESTOR {
        var full: u8[>..] = [];
        if resolved_path != "/" { full.append(resolved_path[..]); }
        full.push(47);
        full.append(leaf[..]);
        let m, _ = knix_ro_mounts::match_normalized(host.mounts, full[..]);
        if m >= 0 || knix_ro_mounts::is_ancestor_dir(host.mounts, full[..]) { return knix_abi::ERR_INVAL, true; }
        return 0, false;
    }
    if status < 0 { return status, true; }
    defer knix_linux_ro_mounts::close_fd(dir_fd);
    return knix_linux_ro_mounts::readlink_component(dir_fd, leaf[..], out), true;
}

fn read_whole_file(host: const HostMounts&, guest_path: const u8[:], limit: i64, out: u8[>..]&) -> bool {
    out.clear();
    if !has_mounts(host) { return false; }
    var fd: i32 = -1;
    var mount_idx: i64 = -1;
    var st = knix_linux_ro_mounts::HostStat {};
    var resolved: u8[>..] = [];
    if resolve_open(host, "/", guest_path, true, false, fd, mount_idx, st, resolved) != 0 { return false; }
    defer knix_linux_ro_mounts::close_fd(fd);
    if !is_read_only(host, mount_idx) { return false; }
    if !st.is_reg || st.size < 0 || st.size > limit { return false; }
    out.resize(st.size, 0);
    var offset: i64 = 0;
    while offset < st.size {
        let got = knix_linux_ro_mounts::read_at(fd, out[offset..st.size], offset);
        if got == -4 { continue; }
        if got <= 0 { out.clear(); return false; }
        offset += got;
    }
    return true;
}

fn stat_path(host: const HostMounts&, base_path: const u8[:], raw_path: const u8[:],
             follow_final: bool, out_mount: i64&, out_stat: knix_linux_ro_mounts::HostStat&,
             out_guest_path: u8[>..]&) -> i64 {
    out_mount = -1;
    out_stat = knix_linux_ro_mounts::HostStat {};
    if !has_mounts(host) { return NOT_MOUNTED; }
    if raw_path.len == 0 { return knix_abi::ERR_NOENT; }
    var cur_base: u8[>..] = [];
    cur_base.append(base_path);
    var cur_path: u8[>..] = [];
    cur_path.append(raw_path);
    var hops: i64 = 0;

    while hops <= SYMLINK_LIMIT {
        var dir_fd: i32 = -1;
        var parent_mount: i64 = -1;
        var leaf: u8[>..] = [];
        var trailing = false;
        var resolved_parent: u8[>..] = [];
        let p_rc = resolve_parent_leaf_path(host, cur_base[..], cur_path[..], dir_fd, parent_mount,
                                            leaf, trailing, resolved_parent);
        if p_rc == SPECIAL_LEAF {
            var fd: i32 = -1;
            let rc = resolve_open(host, cur_base[..], cur_path[..], true, false, fd, out_mount, out_stat, out_guest_path);
            if fd >= 0 { knix_linux_ro_mounts::close_fd(fd); }
            return rc;
        }
        if p_rc == VIRTUAL_ANCESTOR {
            var full: u8[>..] = [];
            if resolved_parent != "/" { full.append(resolved_parent[..]); }
            full.push(47);
            full.append(leaf[..]);
            let m, rel_start = knix_ro_mounts::match_normalized(host.mounts, full[..]);
            if m >= 0 && rel_start == full.len {
                let rc = knix_linux_ro_mounts::fstat_fd(host.root_fds[m], out_stat);
                if rc < 0 { return rc; }
                out_mount = m;
                out_guest_path.clear();
                out_guest_path.append(full[..]);
                return 0;
            }
            if knix_ro_mounts::is_ancestor_dir(host.mounts, full[..]) {
                out_guest_path.clear();
                out_guest_path.append(full[..]);
                return VIRTUAL_ANCESTOR;
            }
            out_guest_path.clear();
            out_guest_path.append(full[..]);
            return NOT_MOUNTED;
        }
        if p_rc == NOT_MOUNTED {
            out_guest_path.clear();
            if resolved_parent.len > 0 && resolved_parent != "/" { out_guest_path.append(resolved_parent[..]); }
            if leaf.len > 0 { out_guest_path.push(47); out_guest_path.append(leaf[..]); }
            if trailing { out_guest_path.push(47); }
            return NOT_MOUNTED;
        }
        if p_rc != 0 { return p_rc; }
        let rc = knix_linux_ro_mounts::fstatat_component(dir_fd, leaf[..], out_stat);
        if rc == 0 && out_stat.is_link && (follow_final || trailing) {
            var target: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
            let link_len = knix_linux_ro_mounts::readlink_component(dir_fd, leaf[..], target[..]);
            knix_linux_ro_mounts::close_fd(dir_fd);
            if link_len == target.len { return knix_abi::ERR_NAMETOOLONG; }
            if link_len <= 0 { return if link_len < 0 { link_len } else { knix_abi::ERR_NOENT }; }
            if !is_read_only(host, parent_mount) {
                var norm_t: u8[>..] = [];
                let base_t: const u8[:] = if target[0] == 47 { "/" } else { resolved_parent[..] };
                let mpath = knix_ro_mounts::mount_path(host.mounts, parent_mount);
                if !join_and_normalize(base_t, target[..link_len], norm_t) ||
                   (!path_within_mount(norm_t[..], mpath) && !is_virtual_guest_device(norm_t[..])) {
                    return knix_abi::ERR_ACCES;
                }
            }
            hops += 1;
            if hops > SYMLINK_LIMIT { return knix_abi::ERR_LOOP; }
            var next_path: u8[>..] = [];
            if target[0] == 47 {
                next_path.append(target[..link_len]);
            } else {
                if resolved_parent != "/" { next_path.append(resolved_parent[..]); }
                next_path.push(47);
                next_path.append(target[..link_len]);
            }
            if trailing { next_path.push(47); }
            if next_path.len >= knix_resources::MAX_PATH { return knix_abi::ERR_NAMETOOLONG; }
            cur_base.clear();
            cur_base.push(47);
            cur_path.clear();
            cur_path.append(next_path[..]);
            continue;
        }
        knix_linux_ro_mounts::close_fd(dir_fd);
        if rc < 0 { return rc; }
        if !out_stat.is_reg && !out_stat.is_dir && !out_stat.is_link { return knix_abi::ERR_ACCES; }
        if trailing && !out_stat.is_dir { return knix_abi::ERR_NOTDIR; }
        out_mount = parent_mount;
        out_guest_path.clear();
        if resolved_parent != "/" { out_guest_path.append(resolved_parent[..]); }
        out_guest_path.push(47);
        out_guest_path.append(leaf[..]);
        return 0;
    }
    return knix_abi::ERR_LOOP;
}

fn encode_inode(mount_idx: i64, host_ino: u64) -> u64 {
    return 0x500000000 + (((mount_idx as u64) & 0xff) << 40) + (host_ino & 0xffffffffff);
}

fn lock_file_key(host: const HostMounts&, desc: knix_resources::OpenFileDescription) -> knix_file_locks::LockFileKey {
    var file_key = desc.identity;
    if desc.kind == .HostRoFile || desc.kind == .HostRoDir {
        var st = knix_linux_ro_mounts::HostStat {};
        if refresh_stat(host, desc.resource, st) == 0 {
            let m = host.open_mounts[desc.resource];
            file_key = if m == MEMFD_MOUNT { 0x5fe000000 + (st.inode & 0xffffffff) }
                       else if m >= 0 { encode_inode(m, st.inode) }
                       else { ancestor_inode(slot_dir_path(host, desc.resource)) };
        }
    } else if desc.kind == .File || desc.kind == .Directory {
        file_key = desc.resource as u64;
    }
    return knix_file_locks::LockFileKey { kind: desc.kind, id: file_key };
}

fn lock_file_size(host: const HostMounts&, files: const knix_resources::VirtualFiles&,
                  desc: knix_resources::OpenFileDescription) -> i64 {
    if desc.kind == .HostRoFile || desc.kind == .HostRoDir {
        var st = knix_linux_ro_mounts::HostStat {};
        if refresh_stat(host, desc.resource, st) == 0 && st.size > 0 { return st.size; }
        return 0;
    }
    if desc.kind == .File {
        return knix_resources::file_size(files, knix_resources::FileId { desc.resource }) as i64;
    }
    return 0;
}

fn ancestor_inode(path: const u8[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for byte in path { h = (h ^ byte) * 1099511628211; }
    return 0x5ff000000 + (h & 0xffffffff);
}

fn rewrite_dirent_inodes(mount_idx: i64, data: u8[:]) {
    var pos: i64 = 0;
    while pos + 18 <= data.len {
        let reclen = data[pos + 16] | ((data[pos + 17] as i64) << 8);
        if reclen < 19 || pos + reclen > data.len { break; }
        var raw_ino: u64 = 0;
        for b in 8 { raw_ino |= (data[pos + b] as u64) << ((b * 8) as u64); }
        let ino = encode_inode(mount_idx, raw_ino);
        for b in 8 { data[pos + b] = ((ino >> ((b * 8) as u64)) & 0xff) as u8; }
        pos += reclen;
    }
}

fn metadata(host: const HostMounts&, mount_idx: i64, st: knix_linux_ro_mounts::HostStat,
            guest_path: const u8[:] = "") -> knix_resources::FileMetadata {
    if mount_idx == MEMFD_MOUNT {
        let size = if st.size > 0 { st.size as u64 } else { 0 };
        return knix_resources::FileMetadata {
            device: 1,
            inode: 0x5fe000000 + (st.inode & 0xffffffff),
            size: size,
            blocks: (size + 511) / 512,
            mode: 0x8000 | (st.mode & 0x1b6),
            links: if st.nlink > 0 { st.nlink } else { 1 },
            uid: host.owner_uid,
            gid: host.owner_gid,
            accessed: knix_resources::FileTime { st.atime_sec, st.atime_nsec },
            modified: knix_resources::FileTime { st.mtime_sec, st.mtime_nsec },
            changed: knix_resources::FileTime { st.ctime_sec, st.ctime_nsec },
            file_times: true,
        };
    }
    if mount_idx < 0 {
        return knix_resources::FileMetadata { inode: ancestor_inode(guest_path), mode: 0x416d };
    }
    let ino = encode_inode(mount_idx, st.inode);
    let dev = (mount_idx + 2) as u64;
    let ro = is_read_only(host, mount_idx);
    let owner_uid: u32 = if ro { 0 } else { host.owner_uid };
    let owner_gid: u32 = if ro { 0 } else { host.owner_gid };
    let links = if st.nlink > 0 { st.nlink } else { 1 };
    let accessed = knix_resources::FileTime { st.atime_sec, st.atime_nsec };
    let modified = knix_resources::FileTime { st.mtime_sec, st.mtime_nsec };
    let changed = knix_resources::FileTime { st.ctime_sec, st.ctime_nsec };
    if st.is_dir {
        let mode = if ro { 0x416d } else { 0x4000 | (st.mode & 0x1ff) };
        return knix_resources::FileMetadata {
            device: dev, inode: ino, mode: mode, links: links, uid: owner_uid, gid: owner_gid,
            accessed: accessed, modified: modified, changed: changed, file_times: true,
        };
    }
    let size = if st.size > 0 { st.size as u64 } else { 0 };
    if st.is_link {
        return knix_resources::FileMetadata {
            device: dev, inode: ino, mode: 0xa1ff, size: size, links: links, uid: owner_uid, gid: owner_gid,
            accessed: accessed, modified: modified, changed: changed, file_times: true,
        };
    }
    let mode = 0x8000 | (st.mode & 0x1ff);
    return knix_resources::FileMetadata {
        device: dev,
        inode: ino,
        size: size,
        blocks: (size + 511) / 512,
        mode: mode,
        links: links,
        uid: owner_uid,
        gid: owner_gid,
        accessed: accessed,
        modified: modified,
        changed: changed,
        file_times: true,
    };
}
