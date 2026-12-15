import application.pod_net;
import std;
import os;
import domain.policy.credentials;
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
    DevRandom,
    VirtualText,
    Pipe,
    Socket,
    SshAgentProxy,
    Epoll,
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
    active: bool = false,
    read_only: bool = true,
    guest_prefix: FixedStr = FixedStr {},
    host_root: FixedStr = FixedStr {},
    root_fd: i32 = -1,
}

struct Watch {
    owner: i64 = 0,
    target: i64 = 0,
    fd: i64 = -1,
    live_fd: i64 = -1,
    mask: u32 = 0,
    data: u64 = 0,
    disabled: bool = false,
}

struct FdEntry {
    description: i64 = 0,
    kind: FdKind = .Free,
    host_fd: i32 = -1,
    port_lock: i32 = -1,
    dir_ptr: u64 = 0,
    snap_id: i64 = -1,
    offset: u64 = 0,
    flags: u64 = 0,
    cloexec: bool = false,
    read_only: bool = false,
    guest_path: FixedStr = FixedStr {},
    vtext: FixedStr = FixedStr {},
    sock_domain: i32 = 0,
    sock_type: i32 = 0,
    sock_proto: i32 = 0,
    sock_dns_peer: bool = false,
    ssh_connected: bool = false,
    ssh_broken: bool = false,
}

struct NetConfig {
    pod: knix_pod_net::Scope = knix_pod_net::Scope {},
    mode: knix_net_policy::NetworkMode = .Offline,
    block_private: bool = false,
    allow_count: i64 = 0,
    deny_count: i64 = 0,
    ssh_agent_enabled: bool = false,
    ssh_agent_endpoint: FixedStr = FixedStr {},
}

root struct DarwinFs {
    root_reserved: u8[>..] = [],
    mounts: MountEntry[MAX_MOUNTS] = [MountEntry {}; MAX_MOUNTS],
    mount_count: i64 = 0,
    serial: i64 = 0,
    watches: Watch[256] = [Watch {};256],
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
        let take = min(64, max_len - (off as i64)) as u64;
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

fn close_all_mounts(fs: DarwinFs&) {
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
        } else if fs.fds[i].host_fd >= 0 &&
                  (fs.fds[i].kind == .HostFile || fs.fds[i].kind == .Pipe ||
                   fs.fds[i].kind == .Socket || fs.fds[i].kind == .SshAgentProxy) {
            let _ = knix_darwin_rt::sys_close(fs.fds[i].host_fd);
            fs.fds[i].host_fd = -1;
            if fs.fds[i].port_lock >= 0 {
                let _ = knix_darwin_rt::sys_close(fs.fds[i].port_lock);
                fs.fds[i].port_lock = -1;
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
    if best < 0 { return -1; }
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

fn read_mount_whole_file(fs: const DarwinFs&, guest_path: const u8[:], limit: i64, out: u8[>..]&) -> bool {
    var norm: u8[>..] = [];
    if !normalize_guest_path("/", guest_path, norm) { return false; }
    var rel: u8[>..] = [];
    let midx = resolve_mount(fs, norm[..], rel);
    if midx < 0 { return false; }
    var rel_c: u8[>..] = [];
    cstr(rel[..], rel_c);
    let fd = knix_darwin_rt::knix_darwin_openat(fs.mounts[midx].root_fd, rel_c[0],
        knix_darwin_rt::D_O_RDONLY | knix_darwin_rt::D_O_CLOEXEC, 0);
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
