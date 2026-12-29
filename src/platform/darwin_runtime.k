import std;
import os;

namespace knix_darwin_rt;

// Exact macOS ARM64 ABI constants (verified against Darwin SDK headers).
let PAGE_SIZE: u64 = 16384;
let PROT_NONE: i32 = 0;
let PROT_READ: i32 = 1;
let PROT_WRITE: i32 = 2;
let PROT_EXEC: i32 = 4;

let MAP_SHARED: i32 = 0x1;
let MAP_PRIVATE: i32 = 0x2;
let MAP_FIXED: i32 = 0x10;
let MAP_ANON: i32 = 0x1000;
let MAP_FAILED: u64 = 0xffffffffffffffff;

let AT_FDCWD: i32 = -2;
let AT_SYMLINK_NOFOLLOW: i32 = 0x20;
let AT_REMOVEDIR: i32 = 0x80;

// Darwin O_* flags
let D_O_RDONLY: i32 = 0x0;
let D_O_WRONLY: i32 = 0x1;
let D_O_RDWR: i32 = 0x2;
let D_O_NONBLOCK: i32 = 0x4;
let D_O_APPEND: i32 = 0x8;
let D_O_NOFOLLOW_ANY: i32 = 0x20000000;
let D_O_NOFOLLOW: i32 = 0x100;
let D_O_CREAT: i32 = 0x200;
let D_O_TRUNC: i32 = 0x400;
let D_O_EXCL: i32 = 0x800;
let D_O_DIRECTORY: i32 = 0x100000;
let D_O_CLOEXEC: i32 = 0x1000000;

// Darwin signals & sigaction
let D_SIGILL: i32 = 4;
let D_SIGTRAP: i32 = 5;
let D_SIGFPE: i32 = 8;
let D_SIGBUS: i32 = 10;
let D_SIGSEGV: i32 = 11;
let D_SIGPIPE: i32 = 13;
let D_SIGALRM: i32 = 14;
let D_SA_ONSTACK: i32 = 0x1;
let D_SA_SIGINFO: i32 = 0x40;

// Darwin socket constants
let D_AF_UNIX: i32 = 1;
let D_AF_INET: i32 = 2;
let D_AF_INET6: i32 = 30;
let D_SOCK_STREAM: i32 = 1;
let D_SOCK_DGRAM: i32 = 2;
let D_SOL_SOCKET: i32 = 0xffff;
let D_SO_REUSEADDR: i32 = 0x4;
let D_SO_KEEPALIVE: i32 = 0x8;
let D_SO_SNDBUF: i32 = 0x1001;
let D_SO_RCVBUF: i32 = 0x1002;
let D_SO_ERROR: i32 = 0x1007;
let D_IPPROTO_TCP: i32 = 6;
let D_TCP_NODELAY: i32 = 1;

// Darwin flock & fcntl
let D_LOCK_SH: i32 = 1;
let D_LOCK_EX: i32 = 2;
let D_LOCK_NB: i32 = 4;
let D_LOCK_UN: i32 = 8;
let D_F_DUPFD: i32 = 0;
let D_F_GETFD: i32 = 1;
let D_F_SETFD: i32 = 2;
let D_F_GETFL: i32 = 3;
let D_F_SETFL: i32 = 4;
let D_F_GETPATH: i32 = 50;
let D_F_DUPFD_CLOEXEC: i32 = 67;

// Darwin clocks
let D_CLOCK_REALTIME: i32 = 0;
let D_CLOCK_MONOTONIC: i32 = 6;

// Exact 1504-byte guest register context shared with knix-darwin-abi.S.
struct DarwinRegs {
    x: u64[31] = [0; 31],
    sp: u64 = 0,
    pc: u64 = 0,
    tpidr: u64 = 0,
    nzcv: u64 = 0,
    trap_kind: u64 = 0,
    fault_addr: u64 = 0,
    pad_align: u64 = 0,
    q: u64[64] = [0; 64],
    wide: u64[9] = [0; 9],
    maps: u64[387] = [0; 387],
    tails: u64[2310] = [0; 2310],
    segment_maps: u64 = 0,
    segment_count: u64 = 0,
    libraries: u64[128] = [0; 128],
    library_bases: u64[128] = [0; 128],
    library_lengths: u64[128] = [0; 128],
    pending_start: u64 = 0,
    pending_end: u64 = 0,
}

// Exact 144-byte Darwin arm64 struct stat.
struct DarwinStat {
    dev: i32 = 0,
    mode: u16 = 0,
    nlink: u16 = 0,
    ino: u64 = 0,
    uid: u32 = 0,
    gid: u32 = 0,
    rdev: i32 = 0,
    pad0: u32 = 0,
    atime_sec: i64 = 0,
    atime_nsec: i64 = 0,
    mtime_sec: i64 = 0,
    mtime_nsec: i64 = 0,
    ctime_sec: i64 = 0,
    ctime_nsec: i64 = 0,
    birthtime_sec: i64 = 0,
    birthtime_nsec: i64 = 0,
    size: i64 = 0,
    blocks: i64 = 0,
    blksize: i32 = 0,
    flags: u32 = 0,
    gen: u32 = 0,
    lspare: i32 = 0,
    qspare0: i64 = 0,
    qspare1: i64 = 0,
}

struct DarwinSigAction {
    handler: u64 = 0,
    mask: u32 = 0,
    flags: i32 = 0,
}

struct DarwinStackT {
    ss_sp: u64 = 0,
    ss_size: u64 = 0,
    ss_flags: i32 = 0,
    pad0: i32 = 0,
}

struct DarwinTimespec {
    sec: i64 = 0,
    nsec: i64 = 0,
}

struct DarwinPollFd {
    fd: i32 = 0,
    events: i16 = 0,
    revents: i16 = 0,
}

// Assembly gate stubs from scripts/darwin_abi.k
extern fn knix_darwin_errno() -> i32;
extern fn knix_darwin_openat(dirfd: i32, path: const u8&, flags: i32, mode: u32) -> i32;
extern fn knix_darwin_fcntl_buffer(fd: i32, cmd: i32, buffer: u8&) -> i32;
extern fn knix_darwin_fcntl_lock(fd: i32, cmd: i32, lock: u8&) -> i32;
extern fn knix_darwin_fcntl_arg(fd: i32, cmd: i32, arg: i64) -> i32;
extern fn knix_darwin_ioctl_arg(fd: i32, req: u64, arg: u64) -> i32;
extern fn knix_darwin_read_mem(dst: u8&, src_addr: u64, len: u64) -> u64;
extern fn knix_darwin_write_mem(dst_addr: u64, src: const u8&, len: u64) -> u64;
extern fn knix_darwin_zero_mem(dst_addr: u64, len: u64) -> u64;
extern fn knix_darwin_fast_syscall_addr() -> u64;
extern fn knix_darwin_sigtrap_handler_addr() -> u64;
extern fn knix_darwin_fault_handler_addr() -> u64;
extern fn knix_darwin_resume(regs: DarwinRegs&) -> i64;

// Direct libSystem C ABI bindings (via zero-overhead 1-insn jump stubs in darwin_abi.S)
extern fn sys_mmap(addr: u64, len: u64, prot: i32, flags: i32, fd: i32, off: i64) -> u64 = "knix_darwin_mmap";
extern fn sys_mprotect(addr: u64, len: u64, prot: i32) -> i32 = "knix_darwin_mprotect";
extern fn sys_mincore(addr: u64, len: u64, vector: u8&) -> i32 = "knix_darwin_mincore";
extern fn sys_munmap(addr: u64, len: u64) -> i32 = "knix_darwin_munmap";
extern fn sys_icache_invalidate(addr: u64, len: u64) = "knix_darwin_sys_icache_invalidate";
extern fn sys_sigaction(sig: i32, act: const DarwinSigAction&, old: u64) -> i32 = "knix_darwin_sigaction";
extern fn sys_sigaltstack(ss: const DarwinStackT&, old: u64) -> i32 = "knix_darwin_sigaltstack";
extern fn sys_sandbox_init(profile: const u8&, flags: u64, errbuf: u64&) -> i32 = "knix_darwin_sandbox_init";
extern fn sys_sandbox_free_error(errbuf: u64) = "knix_darwin_sandbox_free_error";
extern fn sys_realpath(path: const u8&, resolved: u8&) -> u64 = "knix_darwin_realpath";

extern fn sys_sysctlbyname(name: const u8&, value: u64&, size: u64&, new_value: u64, new_len: u64) -> i32 = "knix_darwin_sysctlbyname";

// These Darwin counters are little-endian uint32_t or uint64_t. Never pass
// a guest-supplied name or pointer to sysctlbyname.
fn host_counter(key: const u8[:]) -> u64 {
    var name: u8[64] = [0;64];
    if key.len >= name.len { return 0; }
    for i in key.len { name[i] = key[i]; }
    var value: u64 = 0;
    var size: u64 = 8;
    if sys_sysctlbyname(name[0],value,size,0,0) != 0 || (size != 4 && size != 8) { return 0; }
    return value;
}

fn online_cpus() -> i64 {
    return max(1,host_counter("hw.logicalcpu") as i64);
}

extern fn sys_close(fd: i32) -> i32 = "knix_darwin_close";
// Kernel copyout reports EFAULT for read-only user buffers instead of
// turning a failing guest query into a synchronous host memcpy fault.
extern fn copyin_write(fd: i32, src: u64, count: u64) -> i64 = "knix_darwin_copyin_write";
fn checked_copyin(src: u64, bytes: u8[:]) -> bool {
    if bytes.len <= 0 || bytes.len > 512 { return false; }
    var fds: i32[2] = [-1,-1];
    if sys_pipe(fds) != 0 { return false; }
    defer { for fd in fds { let _ = sys_close(fd); } }
    let size = bytes.len as u64;
    return copyin_write(fds[1],src,size) == bytes.len && sys_read(fds[0],bytes[0],size) == bytes.len;
}
extern fn copyout_read(fd: i32, dst: u64, count: u64) -> i64 = "knix_darwin_copyout_read";
fn checked_copyout(dst: u64, bytes: const u8[:]) -> bool {
    if bytes.len <= 0 || bytes.len > 512 { return false; }
    var fds: i32[2] = [-1,-1];
    if sys_pipe(fds) != 0 { return false; }
    defer { for fd in fds { let _ = sys_close(fd); } }
    let size = bytes.len as u64;
    return sys_write(fds[1],bytes[0],size) == bytes.len && copyout_read(fds[0],dst,size) == bytes.len;
}

extern fn sys_read(fd: i32, buf: u8&, count: u64) -> i64 = "knix_darwin_read";
extern fn sys_write(fd: i32, buf: const u8&, count: u64) -> i64 = "knix_darwin_write";
extern fn sys_pread(fd: i32, buf: u8&, count: u64, off: i64) -> i64 = "knix_darwin_pread";
extern fn sys_pwrite(fd: i32, buf: const u8&, count: u64, off: i64) -> i64 = "knix_darwin_pwrite";
extern fn sys_lseek(fd: i32, off: i64, whence: i32) -> i64 = "knix_darwin_lseek";
extern fn sys_fstat(fd: i32, st: DarwinStat&) -> i32 = "knix_darwin_fstat_full";
extern fn sys_fstatat(dirfd: i32, path: const u8&, st: DarwinStat&, flags: i32) -> i32 = "knix_darwin_fstatat";
extern fn sys_ftruncate(fd: i32, len: i64) -> i32 = "knix_darwin_ftruncate";
extern fn sys_unlinkat(dirfd: i32, path: const u8&, flags: i32) -> i32 = "knix_darwin_unlinkat";
extern fn sys_mkdirat(dirfd: i32, path: const u8&, mode: u32) -> i32 = "knix_darwin_mkdirat";
extern fn sys_renameat(oldfd: i32, oldp: const u8&, newfd: i32, newp: const u8&) -> i32 = "knix_darwin_renameat";
extern fn sys_symlinkat(target: const u8&, newfd: i32, linkp: const u8&) -> i32 = "knix_darwin_symlinkat";
extern fn sys_linkat(oldfd: i32, oldp: const u8&, newfd: i32, newp: const u8&, flags: i32) -> i32 = "knix_darwin_linkat";
extern fn sys_readlinkat(dirfd: i32, path: const u8&, buf: u8&, bufsiz: u64) -> i64 = "knix_darwin_readlinkat";
extern fn sys_fchmod(fd: i32, mode: u32) -> i32 = "knix_darwin_fchmod";
extern fn sys_fchmodat(dirfd: i32, path: const u8&, mode: u32, flags: i32) -> i32 = "knix_darwin_fchmodat";
extern fn sys_fsync(fd: i32) -> i32 = "knix_darwin_fsync";
extern fn sys_flock(fd: i32, op: i32) -> i32 = "knix_darwin_flock";
extern fn sys_dup(fd: i32) -> i32 = "knix_darwin_dup";
extern fn sys_dup2(oldfd: i32, newfd: i32) -> i32 = "knix_darwin_dup2";
extern fn sys_pipe(fds: i32[2]&) -> i32 = "knix_darwin_pipe";
extern fn sys_fdopendir(fd: i32) -> u64 = "knix_darwin_fdopendir";
extern fn sys_readdir(dirp: u64) -> u64 = "knix_darwin_readdir";
extern fn sys_closedir(dirp: u64) -> i32 = "knix_darwin_closedir";

extern fn sys_fork() -> i32 = "knix_darwin_fork";
extern fn sys_fast_exit(code: i32) = "knix_darwin_fast_exit";
extern fn sys_waitpid(pid: i32, status: i32&, options: i32) -> i32 = "knix_darwin_waitpid";
extern fn sys_tcgetattr(fd: i32, buf: u8&) -> i32 = "knix_darwin_tcgetattr";
extern fn sys_tcsetattr(fd: i32, how: i32, buf: u8&) -> i32 = "knix_darwin_tcsetattr";
extern fn sys_tcgetpgrp(fd: i32) -> i32 = "knix_darwin_tcgetpgrp";
extern fn sys_tcsetpgrp(fd: i32, group: i32) -> i32 = "knix_darwin_tcsetpgrp";
extern fn sys_getsid(pid: i32) -> i32 = "knix_darwin_getsid";
extern fn sys_getpgrp() -> i32 = "knix_darwin_getpgrp";
extern fn sys_setpgid(pid: i32, group: i32) -> i32 = "knix_darwin_setpgid";
extern fn sys_sigprocmask(how: i32, mask: u32&, old: u32&) -> i32 = "knix_darwin_sigprocmask";
extern fn sys_kill(pid: i32, sig: i32) -> i32 = "knix_darwin_kill";
extern fn sys_geteuid() -> u32 = "knix_darwin_geteuid";
extern fn sys_getppid() -> i32 = "knix_darwin_getppid";
extern fn sys_getpid() -> i32 = "knix_darwin_getpid";
extern fn task_audit(token: u8&, count: u32&) -> i32 = "knix_darwin_task_audit";
extern fn sys_alarm(secs: u32) -> u32 = "knix_darwin_alarm";
extern fn sys_clock_gettime(clk: i32, ts: DarwinTimespec&) -> i32 = "knix_darwin_clock_gettime";
extern fn sys_nanosleep(req: const DarwinTimespec&, rem: u64) -> i32 = "knix_darwin_nanosleep";
extern fn sys_getentropy(buf: u8&, len: u64) -> i32 = "knix_darwin_getentropy";

extern fn sys_inet_pton(family: i32, text: u8&, address: u8&) -> i32 = "knix_darwin_inet_pton";
extern fn sys_socket(domain: i32, stype: i32, proto: i32) -> i32 = "knix_darwin_socket";
extern fn sys_socketpair(domain: i32, stype: i32, proto: i32, sv: i32[2]&) -> i32 = "knix_darwin_socketpair";
extern fn sys_bind(fd: i32, addr: const u8&, len: u32) -> i32 = "knix_darwin_bind";
extern fn sys_listen(fd: i32, backlog: i32) -> i32 = "knix_darwin_listen";
extern fn sys_accept(fd: i32, addr: u8&, len: u32&) -> i32 = "knix_darwin_accept";
extern fn sys_connect(fd: i32, addr: const u8&, len: u32) -> i32 = "knix_darwin_connect";
extern fn sys_getsockname(fd: i32, addr: u8&, len: u32&) -> i32 = "knix_darwin_getsockname";
extern fn sys_getpeername(fd: i32, addr: u8&, len: u32&) -> i32 = "knix_darwin_getpeername";
// An aligned Darwin ancillary buffer. Only the platform adapter constructs
// native msghdr and iovec pointers.
struct DarwinControl {
    len: u32 = 0,
    flags: u32 = 0,
    bytes: u8[1024] = [0;1024],
}
extern fn unix_msg(fd: i32, data: u8&, len: u64, flags: i32, control: DarwinControl&, send: i32) -> i64 = "knix_darwin_unix_msg";
extern fn sys_send(fd: i32, buf: const u8&, len: u64, flags: i32) -> i64 = "knix_darwin_send";
extern fn sys_recv(fd: i32, buf: u8&, len: u64, flags: i32) -> i64 = "knix_darwin_recv";
extern fn sys_sendto(fd: i32, buf: const u8&, len: u64, flags: i32, addr: const u8&, alen: u32) -> i64 = "knix_darwin_sendto";
extern fn sys_recvfrom(fd: i32, buf: u8&, len: u64, flags: i32, addr: u8&, alen: u32&) -> i64 = "knix_darwin_recvfrom";
extern fn sys_shutdown(fd: i32, how: i32) -> i32 = "knix_darwin_shutdown";
extern fn sys_setsockopt(fd: i32, level: i32, opt: i32, val: const u8&, len: u32) -> i32 = "knix_darwin_setsockopt";
extern fn sys_getsockopt(fd: i32, level: i32, opt: i32, val: u8&, len: u32&) -> i32 = "knix_darwin_getsockopt";
extern fn sys_poll(fds: DarwinPollFd&, nfds: u32, timeout_ms: i32) -> i32 = "knix_darwin_poll";

// Translate Darwin errno to Linux AArch64 negative errno.
fn darwin_to_linux_errno(e: i32) -> i64 {
    if e <= 0 { return 0; }
    // 1..34 mostly match POSIX/Linux except EAGAIN=35 (Linux 11), EDEADLK=11 (Linux 35).
    if e == 35 { return -11; }  // EAGAIN / EWOULDBLOCK
    if e == 11 { return -35; }  // EDEADLK
    if e < 35 { return -(e as i64); }
    if e == 36 { return -115; } // EINPROGRESS
    if e == 37 { return -114; } // EALREADY
    if e == 38 { return -88; }  // ENOTSOCK
    if e == 39 { return -89; }  // EDESTADDRREQ
    if e == 40 { return -90; }  // EMSGSIZE
    if e == 41 { return -91; }  // EPROTOTYPE
    if e == 42 { return -92; }  // ENOPROTOOPT
    if e == 43 { return -93; }  // EPROTONOSUPPORT
    if e == 44 { return -94; }  // ESOCKTNOSUPPORT
    if e == 45 { return -95; }  // EOPNOTSUPP
    if e == 47 { return -97; }  // EAFNOSUPPORT
    if e == 48 { return -98; }  // EADDRINUSE
    if e == 49 { return -99; }  // EADDRNOTAVAIL
    if e == 50 { return -100; } // ENETDOWN
    if e == 51 { return -101; } // ENETUNREACH
    if e == 53 { return -103; } // ECONNABORTED
    if e == 54 { return -104; } // ECONNRESET
    if e == 55 { return -105; } // ENOBUFS
    if e == 56 { return -106; } // EISCONN
    if e == 57 { return -107; } // ENOTCONN
    if e == 60 { return -110; } // ETIMEDOUT
    if e == 61 { return -111; } // ECONNREFUSED
    if e == 62 { return -40; }  // ELOOP
    if e == 63 { return -36; }  // ENAMETOOLONG
    if e == 64 { return -112; } // EHOSTDOWN
    if e == 65 { return -113; } // EHOSTUNREACH
    if e == 66 { return -39; }  // ENOTEMPTY
    if e == 78 { return -38; }  // ENOSYS
    return -5; // EIO fallback
}

fn last_linux_errno() -> i64 {
    return darwin_to_linux_errno(knix_darwin_errno());
}

fn monotonic_ms() -> i64 {
    var ts = DarwinTimespec {};
    if sys_clock_gettime(D_CLOCK_MONOTONIC, ts) != 0 { return -1; }
    return ts.sec * 1000 + ts.nsec / 1000000;
}

fn canonical_path(path: const u8[:], out: u8[>..]&) -> bool {
    if path.len == 0 || path.len >= 1020 { return false; }
    var cpath: u8[1024] = [0; 1024];
    for i in path.len { cpath[i] = path[i]; }
    cpath[path.len] = 0;
    var resolved: u8[1024] = [0; 1024];
    if sys_realpath(cpath[0], resolved[0]) == 0 { return false; }
    out.clear();
    var i: i64 = 0;
    while i < 1024 && resolved[i] != 0 {
        out.push(resolved[i]);
        i += 1;
    }
    return out.len > 0;
}

fn append_sb_escaped(dst: u8[>..]&, s: const u8[:]) {
    for i in s.len {
        let b = s[i];
        if b == 34 || b == 92 { dst.push(92); }
        dst.push(b);
    }
}

// Parse positive TCP port 1..65535 from strict ASCII decimal.
fn parse_seatbelt_port(s: const u8[:]) -> i32, bool {
    if s.len == 0 || s.len > 5 { return 0, false; }
    var v: i32 = 0;
    for i in s.len {
        let c = s[i];
        if c < 48 || c > 57 { return 0, false; }
        v = v * 10 + (c - 48);
    }
    if v < 1 || v > 65535 { return 0, false; }
    return v, true;
}

// Apply macOS Seatbelt deny-default MAC profile allowing ONLY explicitly granted
// canonical host paths, network mode, and optional literal SSH agent socket.
fn apply_seatbelt(ro_dirs: const u8[:][:], rw_dirs: const u8[:][:], net_mode: i32, ssh_sock: const u8[:], pod_dir: const u8[:], runtime: const u8[:] = "", block_private: bool = true) -> bool {
    var prof: u8[>..] = [];
    prof.append("(version 1)(deny default)");
    prof.append("(allow process-fork)(allow signal (target self))(allow signal (target same-sandbox))");
    prof.append("(allow sysctl-read)(allow file-read-metadata)");
    prof.append("(allow file-read* file-write* (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/random\") (literal \"/dev/urandom\") (literal \"/dev/tty\"))");
    // ioctl only for the inherited controlling slave of this private session.
    // Never derive a terminal path or request number from guest input.
    if sys_getsid(0) == sys_getpid() && sys_tcgetpgrp(0) == sys_getpid() {
        var tty: u8[1024] = [0;1024];
        if knix_darwin_fcntl_buffer(0,D_F_GETPATH,tty[0]) == 0 && tty[..9] == "/dev/ttys" {
            var end: i64 = 9;
            while end < 1024 && tty[end] >= 48 && tty[end] <= 57
                invariant 9 <= end && end <= 1024
            { end++; }
            if end > 9 && end < 1024 && tty[end] == 0 {
                prof.append("(allow file-ioctl (literal \"");
                prof.append(tty[..end]);
                prof.append("\"))");
            }
        }
    }
    var canon: u8[>..] = [];
    for p in ro_dirs {
        if canonical_path(p, canon) {
            prof.append("(allow file-read* (subpath \"");
            append_sb_escaped(prof, canon[..]);
            prof.append("\"))");
        }
    }
    for p in rw_dirs {
        if canonical_path(p, canon) {
            prof.append("(allow file-read* file-write* (subpath \"");
            append_sb_escaped(prof, canon[..]);
            prof.append("\"))");
        }
    }
    // An explicit private XDG runtime volume can host guest-local Unix
    // sockets. No IP, generic workspace or global temporary path grant.
    if runtime.len > 0 {
        if !canonical_path(runtime,canon) || canon.len <= 1 { return false; }
        var name: u8[>..] = [];
        name.append(canon[..]); name.push(0);
        var meta = DarwinStat {};
        if sys_fstatat(AT_FDCWD,name[0],meta,AT_SYMLINK_NOFOLLOW) != 0 ||
           meta.uid != sys_geteuid() || (meta.mode&0xf1ff) != 0x41c0 { return false; }
        prof.append("(allow network-bind network-inbound network-outbound (subpath \"");
        append_sb_escaped(prof,canon[..]);
        prof.append("\"))");
    }
    if pod_dir.len > 0 {
        if !canonical_path(pod_dir,canon) { return false; }
        prof.append("(allow file-read* file-write* network-bind network-inbound network-outbound (subpath \"");
        append_sb_escaped(prof,canon[..]);
        prof.append("\"))");
        if canon.len < 41 { return false; }
        prof.append("(allow file-read-metadata network-outbound (subpath \"");
        append_sb_escaped(prof,canon[..canon.len-41]);
        prof.append("\"))");
    } else if net_mode == 1 {
        // Loopback only
        prof.append("(allow network-bind (local ip \"localhost:*\"))");
        prof.append("(allow network-inbound (local ip \"localhost:*\"))");
        prof.append("(allow network-outbound (remote ip \"localhost:*\"))");
    } else if net_mode == 2 {
        // When an out-of-process host L7 egress proxy port is pinned via KNIX_DARWIN_EGRESS_PROXY_PORT,
        // lock Seatbelt outbound IP strictly to localhost:<port> so in-process guest code cannot bypass it.
        var proxy_env: u8[>..] = [];
        if env("KNIX_DARWIN_EGRESS_PROXY_PORT", proxy_env) && proxy_env.len > 0 {
            let pport, pok = parse_seatbelt_port(proxy_env[..]);
            if !pok { return false; }
            prof.append("(allow network-outbound (remote ip \"localhost:");
            prof.append(str(pport)[..]);
            prof.append("\"))");
        } else {
            // Online (K NetPolicy enforces block-private, DNS firewall & domain rules;
            // Seatbelt additionally blocks DoT :853 in kernel. Note: SBPL remote ip only accepts * or localhost;
            // for kernel-enforced private-IP isolation on Darwin, route through KNIX_DARWIN_EGRESS_PROXY_PORT).
            prof.append("(allow network-outbound (remote ip \"*:*\"))");
            prof.append("(allow network-bind (local ip \"*:*\"))");
            prof.append("(allow network-inbound (local ip \"*:*\"))");
            if block_private {
                prof.append("(deny network-outbound (remote ip \"*:853\"))");
            }
        }
    }
    if ssh_sock.len > 0 {
        if canonical_path(ssh_sock, canon) {
            prof.append("(allow network-outbound (literal \"");
            append_sb_escaped(prof, canon[..]);
            prof.append("\"))");
        } else {
            prof.append("(allow network-outbound (literal \"");
            append_sb_escaped(prof, ssh_sock);
            prof.append("\"))");
        }
    }
    prof.push(0);
    var err_ptr: u64 = 0;
    let rc = sys_sandbox_init(prof[0], 0, err_ptr);
    if err_ptr != 0 { sys_sandbox_free_error(err_ptr); }
    return rc == 0;
}

// Install SIGTRAP (brk #0x4b00 syscall gate) & fault handlers on an alternate signal stack.
fn install_signal_gates(alt_stack_addr: u64, alt_stack_size: u64) -> bool {
    var ss = DarwinStackT { ss_sp: alt_stack_addr, ss_size: alt_stack_size, ss_flags: 0 };
    if sys_sigaltstack(ss, 0) != 0 { return false; }
    var act = DarwinSigAction {
        handler: knix_darwin_sigtrap_handler_addr(),
        mask: 0,
        flags: D_SA_SIGINFO | D_SA_ONSTACK,
    };
    if sys_sigaction(D_SIGTRAP, act, 0) != 0 { return false; }
    var fault = DarwinSigAction {
        handler: knix_darwin_fault_handler_addr(),
        mask: 0,
        flags: D_SA_SIGINFO | D_SA_ONSTACK,
    };
    let _ = sys_sigaction(D_SIGSEGV, fault, 0);
    let _ = sys_sigaction(D_SIGBUS, fault, 0);
    let _ = sys_sigaction(D_SIGILL, fault, 0);
    let _ = sys_sigaction(D_SIGFPE, fault, 0);
    // Ignore SIGPIPE so socket/pipe writes return -EPIPE cleanly to guest.
    var ign = DarwinSigAction { handler: 1, mask: 0, flags: 0 };
    let _ = sys_sigaction(D_SIGPIPE, ign, 0);
    return true;
}

// Emit a 16-byte AArch64 absolute jump stub at `stub_va` (writable) targeting `_knix_darwin_fast_syscall`.
//   ldr x16, .+8  (0x58000050)
//   br  x16       (0xd61f0200)
//   .quad _knix_darwin_fast_syscall
fn write_fast_syscall_stub(stub_va: u64) {
    let target = knix_darwin_fast_syscall_addr();
    var bytes: u8[16] = [
        0x50, 0x00, 0x00, 0x58,
        0x00, 0x02, 0x1f, 0xd6,
        (target & 0xff) as u8,
        ((target >> 8) & 0xff) as u8,
        ((target >> 16) & 0xff) as u8,
        ((target >> 24) & 0xff) as u8,
        ((target >> 32) & 0xff) as u8,
        ((target >> 40) & 0xff) as u8,
        ((target >> 48) & 0xff) as u8,
        ((target >> 56) & 0xff) as u8,
    ];
    let _ = knix_darwin_write_mem(stub_va, bytes[0], 16);
    // Linux arm64 rt_sigreturn veneer, mov x8,#139 followed by the
    // regular knix syscall gate. No raw host syscall instruction.
    var restorer: u8[8] = [0x68,0x11,0x80,0xd2,0,0x60,0x29,0xd4];
    let _ = knix_darwin_write_mem(stub_va+16,restorer[0],8);
}
