import application.pod_net;
import application.darwin_domains;
import std;
import os;
import domain.policy.credentials;
import domain.resources.event_counters;
import domain.resources.event_polls;
import domain.policy.user_namespace;
import domain.policy.net_policy;
import domain.policy.ssh_agent;
import domain.resources.virtual_files;
import domain.resources.ro_mounts;
import platform.darwin_runtime;

namespace knix_darwin_fs;

let MAX_MOUNTS: i64 = 32;
let MAX_FDS: i64 = 256;
let MAX_PATH_LEN: i64 = 512;
let MAX_VTEXT_LEN: i64 = 512;
let MAX_DOMAINS: i64 = 32;
let MAX_DOMAIN_LEN: i64 = 128;

enum FdKind {
    Free,
    StdOut,
    StdErr,
    StdInSnapshot,
    StdInHost,
    SnapshotFile,
    HostFile,
    HostDir,
    DevNull,
    DevZero,
    DevFull,
    Video,
    DevRandom,
    VirtualText,
    Pipe,
    Socket,
    SshAgentProxy,
    Epoll,
    Counter,
    Notify,
    Memfd,
}

struct FixedStr {
    len: i64 = 0,
    bytes: u8[MAX_PATH_LEN] = [0; MAX_PATH_LEN],
}

fn fstr_set(dst: FixedStr&, s: const u8[:]) {
    let n = min(s.len, MAX_PATH_LEN);
    dst.len = n;
    for i in n { dst.bytes[i] = s[i]; }
}

fn fstr_view(s: const FixedStr&) -> const u8[:] {
    return s.bytes[..s.len];
}

struct MountEntry {
    video_input: bool = false,
    video_dev: i32 = 0,
    video_ino: u64 = 0,
    active: bool = false,
    read_only: bool = true,
    guest_prefix: FixedStr = FixedStr {},
    host_root: FixedStr = FixedStr {},
    root_fd: i32 = -1,
}

struct Capture {
    generation: u64 = 0,
    buffers: u32 = 0,
    queued: u32 = 0,
    sequence: u64 = 0,
    next: u32 = 0,
    partial: u64 = 0,
}

struct FdEntry {
    capture: Capture = Capture {},
    kind: FdKind = .Free,
    host_fd: i32 = -1,
    // Owned with host_fd: a pod port lease or the private netlink writer.
    socket_aux: i32 = -1,
    nl_port: u32 = 0,
    nl_groups: u32 = 0,
    dir_ptr: u64 = 0,
    pending_dirent: u64 = 0,
    snap_id: i64 = -1,
    offset: u64 = 0,
    flags: u64 = 0,
    cloexec: bool = false,
    read_only: bool = false,
    namespace_owner: i32 = 0,
    namespace_depth: u32 = 0,
    guest_path: FixedStr = FixedStr {},
    deleted_len: i64 = 0,
    vtext: FixedStr = FixedStr {},
    event_root: i64 = -1,
    notify_writer: i32 = -1,
    notify_overflow: bool = false,
    counter: knix_event_counters::Counter = knix_event_counters::Counter {},
    local_pair: bool = false,
    peer: u8[20] = [0;20],
    passcred: bool = false,
    sock_domain: i32 = 0,
    sock_type: i32 = 0,
    sock_proto: i32 = 0,
    sock_dns_peer: bool = false,
    ssh_connected: bool = false,
    ssh_broken: bool = false,
    memfd_id: i32 = -1,
}

struct NetConfig {
    pod: knix_pod_net::Scope = knix_pod_net::Scope {},
    mode: knix_net_policy::NetworkMode = .Offline,
    block_private: bool = false,
    domains: knix_darwin_domains::Snapshot = knix_darwin_domains::Snapshot {},
    ssh_agent_enabled: bool = false,
    ssh_agent_endpoint: FixedStr = FixedStr {},
}

struct InFlight {
    ack: i32 = -1,
    socket: i32 = -1,
}

let WATCHES: i64 = 256;
let MAX_MEMFDS: i64 = 32;
let MAX_MEMFD_BYTES: i64 = 8 * 1024 * 1024;
let MAX_MEMFD_POOL: i64 = 32 * 1024 * 1024;
struct MemfdSlot {
    active: bool = false,
    refs: i32 = 0,
    off: i64 = 0,
    len: i64 = 0,
    cap: i64 = 0,
}
struct FileWatch {
    owner: i64 = -1,
    wd: u32 = 0,
    mask: u32 = 0,
    dir: bool = false,
    path: FixedStr = FixedStr {},
}

root struct DarwinFs {
    video_generation: u64 = 0,
    watches: FileWatch[>..] = [],
    next_watch: u32 = 1,
    move_cookie: u32 = 0,
    pending_rights: InFlight[>..] = [],
    runtime_mount: i64 = -1,
    polls: knix_event_polls::EventPolls = knix_event_polls::EventPolls {},
    empty_root: bool = false,
    scope: knix_user_ns::Scope = knix_user_ns::Scope {},
    root_reserved: u8[>..] = [],
    mounts: MountEntry[MAX_MOUNTS] = [MountEntry {}; MAX_MOUNTS],
    mount_count: i64 = 0,
    fds: FdEntry[MAX_FDS] = [FdEntry {}; MAX_FDS],
    cwd: FixedStr = FixedStr {},
    umask: u32 = 0x12,
    output_used: u64 = 0,
    output_limit: u64 = 4 * 1024 * 1024,
    stdin_bytes: u8[>..] = [],
    has_stdin: bool = false,
    exe_path: FixedStr = FixedStr {},
    net: NetConfig = NetConfig {},
    ssh_active_conns: i64 = 0,
    ssh_rx: u8[>..] = [],
    ssh_rx_pos: i64 = 0,
    ssh_tx: u8[>..] = [],
    ssh_tx_pos: i64 = 0,
    memfd_slots: MemfdSlot[MAX_MEMFDS] = [MemfdSlot {}; MAX_MEMFDS],
    memfd_pool: u8[>..] = [],
}

fn shared_range(offset: u64, length: u64, size: u64) -> bool
    requires length > 0
    ensures inside: result == (offset < size && length <= size - offset)
{
    if offset >= size { return false; }
    return length <= size - offset;
}

// Back shared memory only inside the session's writable runtime grant.
// Never use the guest's display name as a pathname. Unlink before exposure.
fn anonymous_file(fs: const DarwinFs&) -> i32 {
    let index = fs.runtime_mount;
    if index < 0 || index >= fs.mount_count || fs.mounts[index].read_only { return -1; }
    var salt: u8[16] = [0;16];
    if knix_darwin_rt::sys_getentropy(salt[0],16) != 0 { return -1; }
    var name: u8[>..] = [];
    name.append(".knix-shm-");
    let digits = "0123456789abcdef";
    for byte in salt {
        name.push(digits[byte >> 4]);
        name.push(digits[byte & 15]);
    }
    name.push(0);
    let root = fs.mounts[index].root_fd;
    let flags = knix_darwin_rt::D_O_RDWR | knix_darwin_rt::D_O_CREAT | knix_darwin_rt::D_O_EXCL |
                knix_darwin_rt::D_O_CLOEXEC | knix_darwin_rt::D_O_NOFOLLOW;
    let fd = knix_darwin_rt::knix_darwin_openat(root,name[0],flags,0x180);
    if fd < 0 { return -1; }
    if knix_darwin_rt::sys_unlinkat(root,name[0],0) != 0 {
        let _ = knix_darwin_rt::sys_close(fd);
        return -1;
    }
    return fd;
}

fn memfd_alloc(fs: DarwinFs&) -> i32 {
    for i in MAX_MEMFDS {
        if !fs.memfd_slots[i].active {
            fs.memfd_slots[i] = MemfdSlot { active: true, refs: 1, off: 0, len: 0, cap: 0 };
            return i as i32;
        }
    }
    return -1;
}

fn memfd_retain(fs: DarwinFs&, id: i32) {
    if id >= 0 && (id as i64) < MAX_MEMFDS && fs.memfd_slots[id].active {
        fs.memfd_slots[id].refs += 1;
    }
}

fn memfd_release(fs: DarwinFs&, id: i32) {
    if id < 0 || (id as i64) >= MAX_MEMFDS || !fs.memfd_slots[id].active { return; }
    fs.memfd_slots[id].refs -= 1;
    if fs.memfd_slots[id].refs <= 0 {
        fs.memfd_slots[id] = MemfdSlot {};
        var any = false;
        for i in MAX_MEMFDS { if fs.memfd_slots[i].active { any = true; break; } }
        if !any { fs.memfd_pool.clear(); }
    }
}

fn memfd_resize(fs: DarwinFs&, id: i32, new_len: i64) -> bool {
    if id < 0 || (id as i64) >= MAX_MEMFDS || !fs.memfd_slots[id].active { return false; }
    if new_len < 0 || new_len > MAX_MEMFD_BYTES { return false; }
    let s: MemfdSlot& = fs.memfd_slots[id];
    if new_len <= s.cap {
        if new_len > s.len {
            for i in (new_len - s.len) { fs.memfd_pool[s.off + s.len + i] = 0; }
        }
        s.len = new_len;
        return true;
    }
    var ncap: i64 = if s.cap > 0 { s.cap * 2 } else { 4096 };
    while ncap < new_len { ncap *= 2; }
    if ncap > MAX_MEMFD_BYTES { ncap = MAX_MEMFD_BYTES; }
    if fs.memfd_pool.len + ncap > MAX_MEMFD_POOL { return false; }
    let noff = fs.memfd_pool.len;
    fs.memfd_pool.resize(noff + ncap, 0);
    for i in s.len { fs.memfd_pool[noff + i] = fs.memfd_pool[s.off + i]; }
    s.off = noff;
    s.cap = ncap;
    s.len = new_len;
    return true;
}

fn parse_net_mode(m: const u8[:], cfg: NetConfig&) -> bool {
    cfg.pod = knix_pod_net::Scope {};
    if knix_pod_net::parse(m,cfg.pod) { cfg.mode = .Loopback; return true; }
    if m == "offline" { cfg.mode = .Offline; return true; }
    if m == "loopback" { cfg.mode = .Loopback; return true; }
    if m == "online" { cfg.mode = .Online; return true; }
    return false;
}

fn resolve_ssh_agent_env(spec: const u8[:], out: FixedStr&) -> bool {
    out = FixedStr {};
    if !knix_ssh_agent::validate_endpoint(spec, false) { return false; }
    if spec == "auto" {
        var env_sock: u8[>..] = [];
        if !env("SSH_AUTH_SOCK", env_sock) || env_sock.len == 0 || !knix_ssh_agent::validate_endpoint(env_sock[..], false) {
            return false;
        }
        fstr_set(out, env_sock[..]);
        return true;
    }
    fstr_set(out, spec);
    return true;
}

fn cstr(s: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append(s);
    out.push(0);
}

fn read_guest_cstr(addr: u64, out: u8[>..]&, max_len: i64 = 4096) -> bool {
    out.clear();
    if addr == 0 { return false; }
    var chunk: u8[64] = [0; 64];
    var off: u64 = 0;
    while (off as i64) < max_len {
        let remaining = knix_darwin_rt::PAGE_SIZE - ((addr + off) & (knix_darwin_rt::PAGE_SIZE - 1));
        let take = min(remaining, min(64, max_len - (off as i64)) as u64);
        let _ = knix_darwin_rt::knix_darwin_read_mem(chunk[0], addr + off, take);
        for i in take as i64 {
            if chunk[i] == 0 { return true; }
            out.push(chunk[i]);
        }
        off += take;
    }
    return false;
}

fn normalize_guest_path(base: const u8[:], raw: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if raw.len == 0 { return false; }
    var combined: u8[>..] = [];
    if raw[0] == 47 {
        combined.append(raw);
    } else {
        if base.len == 0 { combined.push(47); } else { combined.append(base); }
        if combined.len == 0 || combined[combined.len - 1] != 47 { combined.push(47); }
        combined.append(raw);
    }
    var seg_starts: i64[>..] = [];
    var seg_lens: i64[>..] = [];
    var i: i64 = 0;
    while i < combined.len {
        while i < combined.len && combined[i] == 47 { i += 1; }
        let start = i;
        while i < combined.len && combined[i] != 47 { i += 1; }
        let slen = i - start;
        if slen == 0 { break; }
        if slen == 1 && combined[start] == 46 { continue; }
        if slen == 2 && combined[start] == 46 && combined[start + 1] == 46 {
            if seg_starts.len > 0 {
                seg_starts.pop();
                seg_lens.pop();
            }
            continue;
        }
        seg_starts.push(start);
        seg_lens.push(slen);
    }
    if seg_starts.len == 0 {
        out.push(47);
        return true;
    }
    for k in seg_starts.len {
        out.push(47);
        let s = seg_starts[k];
        let l = seg_lens[k];
        out.append(combined[s..(s + l)]);
    }
    return true;
}

fn add_mount(fs: DarwinFs&, guest_dir: const u8[:], host_dir: const u8[:], read_only: bool) -> bool {
    if fs.mount_count >= MAX_MOUNTS || host_dir.len == 0 || host_dir.len > MAX_PATH_LEN { return false; }
    var norm: u8[>..] = [];
    if !normalize_guest_path("/", guest_dir, norm) || norm.len > MAX_PATH_LEN { return false; }
    for i in fs.mount_count {
        if fstr_view(fs.mounts[i].guest_prefix) == norm[..] { return false; }
    }
    var host_c: u8[>..] = [];
    cstr(host_dir, host_c);
    let fd = knix_darwin_rt::knix_darwin_openat(knix_darwin_rt::AT_FDCWD, host_c[0],
        knix_darwin_rt::D_O_RDONLY | knix_darwin_rt::D_O_DIRECTORY | knix_darwin_rt::D_O_CLOEXEC, 0);
    if fd < 0 { return false; }
    let idx = fs.mount_count;
    fs.mounts[idx] = MountEntry { active: true, read_only: read_only, root_fd: fd };
    // Recognize only a host-provided FIFO. Keep its backing directory
    // out of the guest filesystem and pin its identity across opens.
    if read_only && norm[..] == "/mnt/video-input" {
        let name = "frames.i420\x00";
        var stat = knix_darwin_rt::DarwinStat {};
        if knix_darwin_rt::sys_fstatat(fd,name[0],stat,knix_darwin_rt::AT_SYMLINK_NOFOLLOW)==0 &&
           (stat.mode&0xf000)==0x1000 {
            fs.mounts[idx].video_input = true;
            fs.mounts[idx].video_dev = stat.dev;
            fs.mounts[idx].video_ino = stat.ino;
        }
    }
    fstr_set(fs.mounts[idx].guest_prefix, norm[..]);
    fstr_set(fs.mounts[idx].host_root, host_dir);
    knix_ro_mounts::reserve_root_child(fs.root_reserved,norm[..]);
    fs.mount_count += 1;
    return true;
}

fn lock_first_rw(fs: const DarwinFs&, exclusive: bool) -> bool {
    for i in fs.mount_count {
        if fs.mounts[i].active && !fs.mounts[i].read_only {
            let op = (if exclusive { knix_darwin_rt::D_LOCK_EX } else { knix_darwin_rt::D_LOCK_SH }) |
                     knix_darwin_rt::D_LOCK_NB;
            return knix_darwin_rt::sys_flock(fs.mounts[i].root_fd, op) == 0;
        }
    }
    return true;
}

// Report the mounted Linux name to programs that locate sibling resources
// via /proc/self/exe. Nested mounts take precedence over their parents.
fn set_executable(fs: DarwinFs&, path: const u8[:], prefer_layout: bool = false) {
    fstr_set(fs.exe_path,path);
    var longest: i64 = 0;
    var matched = false;
    for i in fs.mount_count {
        let root = fstr_view(fs.mounts[i].host_root);
        if path.len <= root.len || path[root.len] != 47 || path[..root.len] != root { continue; }
        let guest = fstr_view(fs.mounts[i].guest_prefix);
        var name: u8[>..] = [];
        if guest != "/" { name.append(guest); }
        name.append(path[root.len..]);
        var norm: u8[>..] = [];
        // A merged /usr installation also grants /usr/lib as /lib. Keep
        // the actual installation prefix for resource lookup via argv[0].
        let exact = prefer_layout && path.len >= name.len && path[path.len-name.len..] == name[..];
        if matched {
            if !exact || name.len <= fstr_view(fs.exe_path).len { continue; }
        } else if !exact && root.len <= longest { continue; }
        if name.len <= MAX_PATH_LEN && normalize_guest_path("/",name[..],norm) && norm[..] == name[..] {
            matched = exact;
            fstr_set(fs.exe_path,name[..]);
            longest = root.len;
        }
    }
}

fn reap_rights(fs: DarwinFs&, all: bool) {
    if fs.pending_rights.len == 0 { return; }
    var keep: i64 = 0;
    for i in fs.pending_rights.len {
        let item = fs.pending_rights[i];
        var p = knix_darwin_rt::DarwinPollFd {fd:item.ack,events:1};
        if !all && knix_darwin_rt::sys_poll(p,1,0) <= 0 {
            fs.pending_rights[keep] = item;
            keep += 1;
        } else {
            let _ = knix_darwin_rt::sys_close(item.socket);
            let _ = knix_darwin_rt::sys_close(item.ack);
        }
    }
    fs.pending_rights.resize(keep,InFlight {});
}

fn close_all_mounts(fs: DarwinFs&) {
    reap_rights(fs,true);
    for i in fs.mount_count {
        if fs.mounts[i].active && fs.mounts[i].root_fd >= 0 {
            let _ = knix_darwin_rt::sys_close(fs.mounts[i].root_fd);
            fs.mounts[i].root_fd = -1;
            fs.mounts[i].active = false;
        }
    }
    for i in MAX_FDS {
        if fs.fds[i].kind == .HostDir && fs.fds[i].dir_ptr != 0 {
            let _ = knix_darwin_rt::sys_closedir(fs.fds[i].dir_ptr);
            fs.fds[i].dir_ptr = 0;
        }
        if fs.fds[i].kind == .Notify && fs.fds[i].event_root == i {
            let _ = knix_darwin_rt::sys_close(fs.fds[i].notify_writer);
        }
        if fs.fds[i].host_fd >= 0 &&
                  (fs.fds[i].kind == .HostDir || fs.fds[i].kind == .HostFile || fs.fds[i].kind == .Pipe ||
                   fs.fds[i].kind == .Memfd || fs.fds[i].kind == .Notify || fs.fds[i].kind == .Socket || fs.fds[i].kind == .SshAgentProxy) {
            let _ = knix_darwin_rt::sys_close(fs.fds[i].host_fd);
            fs.fds[i].host_fd = -1;
            if fs.fds[i].socket_aux >= 0 {
                let _ = knix_darwin_rt::sys_close(fs.fds[i].socket_aux);
                fs.fds[i].socket_aux = -1;
            }
        }
    }
}

fn resolve_mount(fs: const DarwinFs&, norm: const u8[:], rel_out: u8[>..]&) -> i64 {
    var best: i64 = -1;
    var best_len: i64 = -1;
    for i in fs.mount_count {
        if !fs.mounts[i].active { continue; }
        let pref = fstr_view(fs.mounts[i].guest_prefix);
        var matched = false;
        if pref == "/" {
            var end: i64 = 1;
            while end < norm.len && norm[end] != 47 { end += 1; }
            matched = norm == "/" || (norm.len > 1 && knix_ro_mounts::layer_child(fs.root_reserved[..],norm[1..end]));
        } else if norm.len == pref.len && norm == pref {
            matched = true;
        } else if norm.len > pref.len && norm[..pref.len] == pref && norm[pref.len] == 47 {
            matched = true;
        }
        if matched && pref.len > best_len {
            best = i;
            best_len = pref.len;
        }
    }
    rel_out.clear();
    if best < 0 || fs.mounts[best].video_input { return -1; }
    let pref = fstr_view(fs.mounts[best].guest_prefix);
    if pref == "/" {
        if norm.len <= 1 { rel_out.push(46); } else { rel_out.append(norm[1..]); }
    } else if norm.len == pref.len {
        rel_out.push(46);
    } else {
        rel_out.append(norm[(pref.len + 1)..]);
    }
    return best;
}

// Keep an unlinked name for procfs only. A detached directory must no
// longer serve as a base for resolving paths into a replacement directory.
fn detach_name(entry: FdEntry&) {
    entry.deleted_len = entry.guest_path.len;
    entry.guest_path.len = 0;
}

fn host_name(fd: i32, buf: u8[:]) -> i64 {
    if buf.len < 1024 || knix_darwin_rt::knix_darwin_fcntl_buffer(fd,knix_darwin_rt::D_F_GETPATH,buf[0]) != 0 { return -1; }
    for i in buf.len { if buf[i] == 0 { return i; } }
    return -1;
}

fn same_file(root: i32, relative: const u8[:], held: const knix_darwin_rt::DarwinStat&) -> bool {
    var path: u8[>..] = [];
    cstr(relative,path);
    var named = knix_darwin_rt::DarwinStat {};
    return knix_darwin_rt::sys_fstatat(root,path[0],named,knix_darwin_rt::AT_SYMLINK_NOFOLLOW) == 0 &&
           named.dev == held.dev && named.ino == held.ino;
}

// Another process may have published a new file at the original name.
// Recover only the suffix inside the original mount, and verify it still
// resolves to this descriptor before publishing a guest path.
fn descriptor_link(fs: DarwinFs&, fd: i64, out: u8[>..]&) -> bool {
    let entry: FdEntry& = fs.fds[fd];
    if entry.kind != .HostFile && entry.kind != .HostDir { return false; }
    var held = knix_darwin_rt::DarwinStat {};
    if entry.deleted_len == 0 {
        if entry.guest_path.len == 0 || knix_darwin_rt::sys_fstat(entry.host_fd,held) != 0 { return false; }
        if held.nlink == 0 { detach_name(entry); }
    }
    if entry.deleted_len > 0 {
        out.append(entry.guest_path.bytes[..entry.deleted_len]);
        out.append(" (deleted)");
        return true;
    }
    var rel: u8[>..] = [];
    let index = resolve_mount(fs,fstr_view(entry.guest_path),rel);
    if index < 0 { return false; }
    let root = fs.mounts[index].root_fd;
    if same_file(root,rel[..],held) {
        out.append(fstr_view(entry.guest_path));
        return true;
    }
    var parent: u8[1024] = [0;1024];
    var child: u8[1024] = [0;1024];
    let prefix = host_name(root,parent[..]);
    let length = host_name(entry.host_fd,child[..]);
    if prefix <= 0 || length <= prefix+1 || child[prefix] != 47 || child[..prefix] != parent[..prefix] { return false; }
    let mount = fstr_view(fs.mounts[index].guest_prefix);
    var name: u8[>..] = [];
    if mount != "/" { name.append(mount); }
    name.append(child[prefix..length]);
    var norm: u8[>..] = [];
    if name.len > MAX_PATH_LEN || !normalize_guest_path("/",name[..],norm) || norm[..] != name[..] ||
       resolve_mount(fs,name[..],rel) != index || !same_file(root,rel[..],held) { return false; }
    fstr_set(entry.guest_path,name[..]);
    out.append(name[..]);
    return true;
}

fn is_virtual_ancestor(fs: const DarwinFs&, norm: const u8[:]) -> bool {
    if norm == "/" || norm == "/dev" || norm == "/proc" || norm == "/proc/self" ||
       norm == "/proc/self/fd" || norm == "/etc" || norm == "/run" {
        return true;
    }
    if fs.net.ssh_agent_enabled && fs.net.mode == .Online && norm == "/run/krun-agent" {
        return true;
    }
    for i in fs.mount_count {
        if !fs.mounts[i].active { continue; }
        let pref = fstr_view(fs.mounts[i].guest_prefix);
        if pref.len > norm.len && pref[..norm.len] == norm && pref[norm.len] == 47 {
            return true;
        }
    }
    return false;
}

// Resolve links in the guest namespace. An absolute target such as
// /bin/busybox refers to a guest mount even when the host has a /bin.
fn follow_mount(fs: const DarwinFs&, path: const u8[:], rel: u8[>..]&) -> i64 {
    var norm: u8[>..] = [];
    norm.append(path);
    var c: u8[>..] = [];
    var target: u8[4096] = [0;4096];
    for hop in 41 {
        let m = resolve_mount(fs,norm[..],rel);
        if m < 0 { return -1; }
        c.clear();
        cstr(rel[..],c);
        let n = knix_darwin_rt::sys_readlinkat(fs.mounts[m].root_fd,c[0],target[0],4096);
        if n < 0 { return m; }
        if n == 0 || n >= 4096 || hop == 40 { return -1; }
        var split = norm.len;
        while split > 0 && norm[split-1] != 47 { split -= 1; }
        var next: u8[>..] = [];
        if !normalize_guest_path(norm[..split],target[..n],next) { return -1; }
        norm.clear();
        norm.append(next[..]);
    }
    return -1;
}

fn read_mount_whole_file(fs: const DarwinFs&, guest_path: const u8[:], limit: i64, out: u8[>..]&) -> bool {
    var norm: u8[>..] = [];
    if !normalize_guest_path("/", guest_path, norm) { return false; }
    var rel: u8[>..] = [];
    let midx = follow_mount(fs, norm[..], rel);
    if midx < 0 { return false; }
    var rel_c: u8[>..] = [];
    cstr(rel[..], rel_c);
    let fd = knix_darwin_rt::knix_darwin_openat(fs.mounts[midx].root_fd, rel_c[0],
        knix_darwin_rt::D_O_RDONLY | knix_darwin_rt::D_O_CLOEXEC | knix_darwin_rt::D_O_NOFOLLOW_ANY, 0);
    if fd < 0 { return false; }
    defer knix_darwin_rt::sys_close(fd);
    var st = knix_darwin_rt::DarwinStat {};
    if knix_darwin_rt::sys_fstat(fd, st) != 0 || (st.mode & 0xf000) != 0x8000 ||
       st.size < 0 || st.size > limit { return false; }
    out.resize(st.size, 0);
    var off: i64 = 0;
    while off < st.size {
        let got = knix_darwin_rt::sys_pread(fd, out[off], (st.size - off) as u64, off);
        if got <= 0 { return false; }
        off += got;
    }
    return true;
}

fn init_stdio(fs: DarwinFs&, has_stdin: bool, stdin_bytes: const u8[:], output_limit: u64) {
    fs.output_used = 0;
    fs.output_limit = output_limit;
    fs.has_stdin = has_stdin;
    fs.stdin_bytes.clear();
    if has_stdin {
        fs.stdin_bytes.append(stdin_bytes);
        fs.fds[0] = FdEntry { kind: .StdInSnapshot, offset: 0 };
    } else {
        fs.fds[0] = FdEntry { kind: .StdInHost, host_fd: 0 };
    }
    fs.fds[1] = FdEntry { kind: .StdOut, host_fd: 1 };
    fs.fds[2] = FdEntry { kind: .StdErr, host_fd: 2 };
}

fn alloc_fd(fs: const DarwinFs&, min_fd: i64 = 0) -> i64 {
    var i = if min_fd < 0 { 0 } else { min_fd };
    while i < MAX_FDS {
        if fs.fds[i].kind == .Free { return i; }
        i += 1;
    }
    return -1;
}

fn linux_to_darwin_oflags(lflags: u64) -> i32 {
    let acc = (lflags & 3) as i32;
    var d: i32 = acc;
    if (lflags & 0x40) != 0 { d |= knix_darwin_rt::D_O_CREAT; }
    if (lflags & 0x80) != 0 { d |= knix_darwin_rt::D_O_EXCL; }
    if (lflags & 0x200) != 0 { d |= knix_darwin_rt::D_O_TRUNC; }
    if (lflags & 0x400) != 0 { d |= knix_darwin_rt::D_O_APPEND; }
    if (lflags & 0x800) != 0 { d |= knix_darwin_rt::D_O_NONBLOCK; }
    if (lflags & 0x4000) != 0 { d |= knix_darwin_rt::D_O_DIRECTORY; }
    if (lflags & 0x8000) != 0 { d |= knix_darwin_rt::D_O_NOFOLLOW; }
    d |= knix_darwin_rt::D_O_CLOEXEC;
    return d;
}

fn put_le16(b: u8[:], off: i64, v: u64) {
    b[off] = (v & 0xff) as u8;
    b[off + 1] = ((v >> 8) & 0xff) as u8;
}

fn put_le32(b: u8[:], off: i64, v: u64) {
    for i in 4 { b[off + i] = ((v >> (i * 8)) & 0xff) as u8; }
}

fn put_le64(b: u8[:], off: i64, v: u64) {
    for i in 8 { b[off + i] = ((v >> (i * 8)) & 0xff) as u8; }
}

fn write_linux_stat(dst_addr: u64, st: const knix_darwin_rt::DarwinStat&, uid: u32, gid: u32) -> i64 {
    var raw: u8[128] = [0; 128];
    put_le64(raw[..], 0, st.dev as! u64);
    put_le64(raw[..], 8, st.ino);
    put_le32(raw[..], 16, st.mode);
    put_le32(raw[..], 20, st.nlink);
    put_le32(raw[..], 24, uid);
    put_le32(raw[..], 28, gid);
    put_le64(raw[..], 32, st.rdev as! u64);
    put_le64(raw[..], 48, st.size as! u64);
    put_le32(raw[..], 56, if st.blksize > 0 { st.blksize as u64 } else { 4096 });
    put_le64(raw[..], 64, st.blocks as! u64);
    put_le64(raw[..], 72, st.atime_sec as! u64);
    put_le64(raw[..], 80, st.atime_nsec as! u64);
    put_le64(raw[..], 88, st.mtime_sec as! u64);
    put_le64(raw[..], 96, st.mtime_nsec as! u64);
    put_le64(raw[..], 104, st.ctime_sec as! u64);
    put_le64(raw[..], 112, st.ctime_nsec as! u64);
    let _ = knix_darwin_rt::knix_darwin_write_mem(dst_addr, raw[0], 128);
    return 0;
}

fn write_linux_statx(dst_addr: u64, st: const knix_darwin_rt::DarwinStat&, uid: u32, gid: u32) -> i64 {
    var raw: u8[256] = [0; 256];
    put_le32(raw[..], 0, 0x7ff);
    put_le32(raw[..], 4, if st.blksize > 0 { st.blksize as u64 } else { 4096 });
    put_le32(raw[..], 16, st.nlink);
    put_le32(raw[..], 20, uid);
    put_le32(raw[..], 24, gid);
    put_le16(raw[..], 28, st.mode);
    put_le64(raw[..], 32, st.ino);
    put_le64(raw[..], 40, st.size as! u64);
    put_le64(raw[..], 48, st.blocks as! u64);
    put_le64(raw[..], 64, st.atime_sec as! u64);
    put_le32(raw[..], 72, st.atime_nsec as! u64);
    put_le64(raw[..], 96, st.ctime_sec as! u64);
    put_le32(raw[..], 104, st.ctime_nsec as! u64);
    put_le64(raw[..], 112, st.mtime_sec as! u64);
    put_le32(raw[..], 120, st.mtime_nsec as! u64);
    let _ = knix_darwin_rt::knix_darwin_write_mem(dst_addr, raw[0], 256);
    return 0;
}

fn synthetic_stat(mode: u16, size: i64, ino: u64) -> knix_darwin_rt::DarwinStat {
    return knix_darwin_rt::DarwinStat {
        dev: 1,
        mode: mode,
        nlink: if (mode & 0xf000) == 0x4000 { 2 } else { 1 },
        ino: ino,
        size: size,
        blocks: (size + 511) / 512,
        blksize: 4096,
    };
}

fn ssh_agent_process_tx(fs: DarwinFs&, fd_idx: i64) {
    let e: FdEntry& = fs.fds[fd_idx];
    while !e.ssh_broken && fs.ssh_tx.len - fs.ssh_tx_pos >= 4 {
        let p = fs.ssh_tx_pos;
        let msg_len, ok = knix_ssh_agent::parse_frame_header(fs.ssh_tx[p], fs.ssh_tx[p + 1], fs.ssh_tx[p + 2], fs.ssh_tx[p + 3]);
        if !ok {
            e.ssh_broken = true;
            if e.host_fd >= 0 { let _ = knix_darwin_rt::sys_close(e.host_fd); e.host_fd = -1; }
            return;
        }
        let total = 4 + (msg_len as i64);
        if fs.ssh_tx.len - p < total { return; }
        let opcode = fs.ssh_tx[p + 4];
        let dec = knix_ssh_agent::classify_client_message(msg_len, opcode);
        if dec == .ProtocolError {
            e.ssh_broken = true;
            if e.host_fd >= 0 { let _ = knix_darwin_rt::sys_close(e.host_fd); e.host_fd = -1; }
            return;
        }
        if dec == .RejectFailure {
            fs.ssh_rx.push(0); fs.ssh_rx.push(0); fs.ssh_rx.push(0); fs.ssh_rx.push(1);
            fs.ssh_rx.push(knix_ssh_agent::SSH_AGENT_FAILURE);
            fs.ssh_tx_pos += total;
            continue;
        }
        if !e.ssh_connected {
            let ep = fstr_view(fs.net.ssh_agent_endpoint);
            if ep.len == 0 || ep.len >= 104 {
                fs.ssh_rx.push(0); fs.ssh_rx.push(0); fs.ssh_rx.push(0); fs.ssh_rx.push(1);
                fs.ssh_rx.push(knix_ssh_agent::SSH_AGENT_FAILURE);
                fs.ssh_tx_pos += total;
                continue;
            }
            let hfd = knix_darwin_rt::sys_socket(knix_darwin_rt::D_AF_UNIX, knix_darwin_rt::D_SOCK_STREAM, 0);
            if hfd < 0 {
                fs.ssh_rx.push(0); fs.ssh_rx.push(0); fs.ssh_rx.push(0); fs.ssh_rx.push(1);
                fs.ssh_rx.push(knix_ssh_agent::SSH_AGENT_FAILURE);
                fs.ssh_tx_pos += total;
                continue;
            }
            var sun: u8[106] = [0; 106];
            let slen = 2 + ep.len + 1;
            sun[0] = slen as u8;
            sun[1] = knix_darwin_rt::D_AF_UNIX as u8;
            for k in ep.len { sun[2 + k] = ep[k]; }
            if knix_darwin_rt::sys_connect(hfd, sun[0], slen as u32) != 0 {
                let _ = knix_darwin_rt::sys_close(hfd);
                fs.ssh_rx.push(0); fs.ssh_rx.push(0); fs.ssh_rx.push(0); fs.ssh_rx.push(1);
                fs.ssh_rx.push(knix_ssh_agent::SSH_AGENT_FAILURE);
                fs.ssh_tx_pos += total;
                continue;
            }
            e.host_fd = hfd;
            e.ssh_connected = true;
        }
        var sent: i64 = 0;
        var write_ok = true;
        while sent < total {
            let n = knix_darwin_rt::sys_write(e.host_fd, fs.ssh_tx[p + sent], (total - sent) as u64);
            if n <= 0 { write_ok = false; break; }
            sent += n;
        }
        fs.ssh_tx_pos += total;
        if !write_ok { e.ssh_broken = true; return; }
        var rhdr: u8[4] = [0; 4];
        var rgot: i64 = 0;
        while rgot < 4 {
            let n = knix_darwin_rt::sys_read(e.host_fd, rhdr[rgot], (4 - rgot) as u64);
            if n <= 0 { e.ssh_broken = true; return; }
            rgot += n;
        }
        let rlen, rok = knix_ssh_agent::parse_frame_header(rhdr[0], rhdr[1], rhdr[2], rhdr[3]);
        if !rok { e.ssh_broken = true; return; }
        for k in 4 { fs.ssh_rx.push(rhdr[k]); }
        var rbuf: u8[4096] = [0; 4096];
        var rem = rlen as i64;
        while rem > 0 {
            let want = min(rem, 4096) as u64;
            let n = knix_darwin_rt::sys_read(e.host_fd, rbuf[0], want);
            if n <= 0 { e.ssh_broken = true; return; }
            fs.ssh_rx.append(rbuf[..n]);
            rem -= n;
        }
    }
    if fs.ssh_tx_pos > 0 && fs.ssh_tx_pos == fs.ssh_tx.len {
        fs.ssh_tx.clear();
        fs.ssh_tx_pos = 0;
    }
}
