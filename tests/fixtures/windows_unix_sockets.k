import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_aarch64.syscall;
import knix_core.shim.linux_statfs;
import knix_core.shim.linux_x86_64.readiness;
import knix_core.shim.linux_x86_64.syscall;

let AF_UNIX: u64 = 1;
let AF_INET: u64 = 2;
let SOCK_STREAM: u64 = 1;
let SOCK_DGRAM: u64 = 2;
let SOCK_SEQPACKET: u64 = 5;
let SOCK_NONBLOCK: u64 = 0x800;
let SOCK_CLOEXEC: u64 = 0x80000;

let SOL_SOCKET: u64 = 1;
let SO_TYPE: u64 = 3;
let SO_PASSCRED: u64 = 16;
let SO_PEERCRED: u64 = 17;
let SO_PROTOCOL: u64 = 38;
let SO_DOMAIN: u64 = 39;

let MSG_PEEK: u64 = 0x02;
let MSG_TRUNC: u64 = 0x20;
let MSG_NOSIGNAL: u64 = 0x4000;
let MSG_CMSG_CLOEXEC: u64 = 0x40000000;

let SHUT_WR: u64 = 1;
let FIONREAD: u64 = 0x541b;
let S_IFMT: u64 = 0xf000;
let S_IFSOCK: u64 = 0xc000;

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0, f: u64 = 0) -> i64 {
    if knix_linux_kernel::machine() == knix_linux_kernel::AARCH64 {
        if number == knix_abi::SYS_FORK {
            return knix_linux_kernel::knix_linux_syscall(knix_arm64::number(knix_abi::SYS_CLONE) as u32, 17, 0, 0, 0, 0, 0);
        }
        return knix_linux_kernel::knix_linux_syscall(knix_arm64::number(number) as! u32, a, b, c, d, e, f);
    }
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, f);
}

fn child_exit(ok: bool) -> i32 {
    call(knix_abi::SYS_EXIT_GROUP, if ok { 0 } else { 1 });
    return 199;
}

fn waited(child: i64) -> bool {
    if child < 0 { return false; }
    var status: u32[1] = [0xffffffff];
    return call(knix_abi::SYS_WAIT4, child as u64, address(bytes_of(status))) == child && status[0] == 0;
}

fn fill_abstract(sa: u8[:], tag: u8, pid: i64) -> u64 {
    for i in sa.len { sa[i] = 0; }
    sa[0] = 1;
    sa[1] = 0;
    sa[2] = 0;
    sa[3] = 107; // 'k'
    sa[4] = 110; // 'n'
    sa[5] = 120; // 'x'
    sa[6] = tag;
    for i in 8 {
        let nib = ((pid >> (i * 4)) & 15) as u8;
        sa[7 + i] = if nib < 10 { 48 + nib } else { 87 + nib };
    }
    return 15;
}

fn fill_pathname(sa: u8[:], path: const u8[:]) -> u64 {
    for i in sa.len { sa[i] = 0; }
    sa[0] = 1;
    sa[1] = 0;
    for b, i in path { sa[2 + i] = b; }
    return (2 + path.len + 1) as u64;
}

fn check_stream_pair() -> i32 {
    var sv: i32[2] = [-1, -1];
    if call(knix_abi::SYS_SOCKETPAIR, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, address(bytes_of(sv))) != 0 {
        return 100;
    }
    let a = sv[0] as u64;
    let b = sv[1] as u64;
    if call(knix_abi::SYS_FCNTL, a, 1) != 1 || call(knix_abi::SYS_FCNTL, b, 1) != 1 ||
       call(knix_abi::SYS_FCNTL, a, 3) != 0x802 { return 101; }

    var st: u64[18] = [0; 18];
    var sfs: u64[16] = [0; 16];
    if call(knix_abi::SYS_FSTAT, a, address(bytes_of(st))) != 0 || ((st[3] & S_IFMT) != S_IFSOCK) ||
       call(knix_abi::SYS_FSTATFS, a, address(bytes_of(sfs))) != 0 || sfs[0] != knix_statfs::SOCKFS ||
       call(knix_abi::SYS_LSEEK, a, 0, 0) != knix_abi::ERR_SPIPE { return 102; }

    var opt: i32[3] = [0; 3];
    var olen: u32[1] = [4];
    if call(knix_abi::SYS_GETSOCKOPT, a, SOL_SOCKET, SO_DOMAIN, address(bytes_of(opt)), address(bytes_of(olen))) != 0 ||
       opt[0] != 1 { return 103; }
    olen[0] = 4;
    if call(knix_abi::SYS_GETSOCKOPT, a, SOL_SOCKET, SO_TYPE, address(bytes_of(opt)), address(bytes_of(olen))) != 0 ||
       opt[0] != 1 { return 104; }
    olen[0] = 4;
    if call(knix_abi::SYS_GETSOCKOPT, a, SOL_SOCKET, SO_PROTOCOL, address(bytes_of(opt)), address(bytes_of(olen))) != 0 ||
       opt[0] != 0 { return 105; }
    olen[0] = 12;
    let self_pid = call(knix_abi::SYS_GETPID) as i32;
    if call(knix_abi::SYS_GETSOCKOPT, a, SOL_SOCKET, SO_PEERCRED, address(bytes_of(opt)), address(bytes_of(olen))) != 0 ||
       olen[0] != 12 || opt[0] != self_pid { return 106; }

    var buf: u8[32] = [0; 32];
    if call(knix_abi::SYS_READ, b, address(buf[..]), 8) != knix_abi::ERR_AGAIN { return 107; }

    let msg: const u8[:] = "hello-unix";
    if call(knix_abi::SYS_WRITE, a, address(msg), msg.len as u64) != msg.len { return 108; }
    var avail: i32[1] = [0];
    if call(knix_abi::SYS_IOCTL, b, FIONREAD, address(bytes_of(avail))) != 0 || avail[0] != (msg.len as i32) { return 109; }
    if call(knix_abi::SYS_RECVFROM, b, address(buf[..]), 5, MSG_PEEK, 0, 0) != 5 || buf[..5] != "hello" { return 110; }
    if call(knix_abi::SYS_READ, b, address(buf[..]), 32) != msg.len || buf[..msg.len] != msg { return 111; }

    // Scatter/gather readv/writev
    let p1: const u8[:] = "ab";
    let p2: const u8[:] = "cdef";
    let wiov: u64[4] = [address(p1), 2, address(p2), 4];
    if call(knix_abi::SYS_WRITEV, a, address(bytes_of(wiov)), 2) != 6 { return 112; }
    var r1: u8[3] = [0; 3];
    var r2: u8[3] = [0; 3];
    let riov: u64[4] = [address(r1[..]), 3, address(r2[..]), 3];
    if call(knix_abi::SYS_READV, b, address(bytes_of(riov)), 2) != 6 || r1[..] != "abc" || r2[..] != "def" { return 113; }

    // Poll + epoll + EPOLLET + EPOLLRDHUP + shutdown
    let epfd = call(knix_abi::SYS_EPOLL_CREATE1, SOCK_CLOEXEC);
    if epfd < 0 { return 114; }
    let ev_in: u32[3] = [knix_ready_abi::EPOLL_EDGE | knix_ready_abi::POLLIN | knix_ready_abi::POLLRDHUP, 0x11223344, 0];
    if call(knix_abi::SYS_EPOLL_CTL, epfd as u64, knix_ready_abi::EPOLL_CTL_ADD, b, address(bytes_of(ev_in))) != 0 { return 115; }
    var ev_out: u32[3] = [0; 3];
    if call(knix_abi::SYS_EPOLL_WAIT, epfd as u64, address(bytes_of(ev_out)), 1, 0) != 0 { return 116; }
    if call(knix_abi::SYS_SHUTDOWN, a, SHUT_WR) != 0 { return 117; }
    if call(knix_abi::SYS_EPOLL_WAIT, epfd as u64, address(bytes_of(ev_out)), 1, 0) != 1 ||
       (ev_out[0] & knix_ready_abi::POLLRDHUP) == 0 || ev_out[1] != 0x11223344 { return 118; }
    if call(knix_abi::SYS_READ, b, address(buf[..]), 8) != 0 { return 119; }
    if call(knix_abi::SYS_SENDTO, a, address(p1), 2, MSG_NOSIGNAL, 0, 0) != knix_abi::ERR_PIPE { return 120; }
    if call(knix_abi::SYS_CLOSE, epfd as u64) != 0 || call(knix_abi::SYS_CLOSE, a) != 0 || call(knix_abi::SYS_CLOSE, b) != 0 {
        return 121;
    }
    return 0;
}

fn check_abstract_fork() -> i32 {
    let srv = call(knix_abi::SYS_SOCKET, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if srv < 0 { return 130; }
    var sa: u8[32] = [0; 32];
    let self_pid = call(knix_abi::SYS_GETPID);
    let salen = fill_abstract(sa[..], 97, self_pid);
    if call(knix_abi::SYS_BIND, srv as u64, address(sa[..]), salen) != 0 ||
       call(knix_abi::SYS_LISTEN, srv as u64, 4) != 0 { return 131; }
    var got_sa: u8[32] = [0; 32];
    var got_len: u32[1] = [32];
    if call(knix_abi::SYS_GETSOCKNAME, srv as u64, address(got_sa[..]), address(bytes_of(got_len))) != 0 ||
       got_len[0] != (salen as u32) || got_sa[..15] != sa[..15] { return 132; }

    // Force the first message to arrive before accept().
    var ready: i32[2] = [-1, -1];
    if call(knix_abi::SYS_PIPE2, address(bytes_of(ready)), SOCK_CLOEXEC) != 0 { return 139; }
    // Connect from an inherited socket. Its creator is not the peer.
    let cli = call(knix_abi::SYS_SOCKET, AF_UNIX, SOCK_STREAM, 0);
    if cli < 0 { return 138; }
    let one: i32[1] = [1];
    if call(knix_abi::SYS_SETSOCKOPT, srv as u64, SOL_SOCKET, SO_PASSCRED, address(bytes_of(one)), 4) != 0 { return 138; }
    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        call(knix_abi::SYS_CLOSE, srv as u64);
        if call(knix_abi::SYS_CONNECT, cli as u64, address(sa[..]), salen) != 0 { return child_exit(false); }
        var peer_sa: u8[32] = [0; 32];
        var peer_len: u32[1] = [32];
        if call(knix_abi::SYS_GETPEERNAME, cli as u64, address(peer_sa[..]), address(bytes_of(peer_len))) != 0 ||
           peer_len[0] != (salen as u32) || peer_sa[..15] != sa[..15] { return child_exit(false); }
        let ping: const u8[:] = "ping";
        if call(knix_abi::SYS_WRITE, cli as u64, address(ping), 4) != 4 { return child_exit(false); }
        call(knix_abi::SYS_CLOSE, ready[0] as u64);
        if call(knix_abi::SYS_WRITE, ready[1] as u64, address(ping), 1) != 1 { return child_exit(false); }
        call(knix_abi::SYS_CLOSE, ready[1] as u64);
        var rep: u8[4] = [0; 4];
        if call(knix_abi::SYS_READ, cli as u64, address(rep[..]), 4) != 4 || rep[..] != "pong" { return child_exit(false); }
        call(knix_abi::SYS_CLOSE, cli as u64);
        return child_exit(true);
    }
    if child < 0 { return 133; }
    call(knix_abi::SYS_CLOSE, cli as u64);
    call(knix_abi::SYS_CLOSE, ready[1] as u64);
    var signal: u8[1] = [0];
    if call(knix_abi::SYS_READ, ready[0] as u64, address(signal[..]), 1) != 1 { return 139; }
    call(knix_abi::SYS_CLOSE, ready[0] as u64);
    let acc = call(knix_abi::SYS_ACCEPT4, srv as u64, 0, 0, SOCK_CLOEXEC);
    if acc < 0 || call(knix_abi::SYS_FCNTL, acc as u64, 1) != 1 { return 134; }
    var cred: i32[3] = [0; 3];
    var clen: u32[1] = [12];
    if call(knix_abi::SYS_GETSOCKOPT, acc as u64, SOL_SOCKET, SO_PEERCRED, address(bytes_of(cred)), address(bytes_of(clen))) != 0 ||
       cred[0] != (child as i32) { return 135; }
    var req: u8[4] = [0; 4];
    let pong: const u8[:] = "pong";
    let iov: u64[2] = [address(req[..]), 4];
    var control: u32[8] = [0; 8];
    var hdr: u64[7] = [0, 0, address(bytes_of(iov)), 1, address(bytes_of(control)), 32, 0];
    if call(knix_abi::SYS_RECVMSG, acc as u64, address(bytes_of(hdr)), 0) != 4 || req[..] != "ping" ||
       hdr[5] != 32 || control[0] != 28 || control[2] != 1 || control[3] != 2 || control[4] != (child as u32) ||
       control[5] != (cred[1] as u32) || control[6] != (cred[2] as u32) ||
       call(knix_abi::SYS_WRITE, acc as u64, address(pong), 4) != 4 { return 136; }
    call(knix_abi::SYS_CLOSE, acc as u64);
    call(knix_abi::SYS_CLOSE, srv as u64);
    return if waited(child) { 0 } else { 137 };
}

fn check_scm_rights_and_creds() -> i32 {
    var sv: i32[2] = [-1, -1];
    var pp: i32[2] = [-1, -1];
    if call(knix_abi::SYS_SOCKETPAIR, AF_UNIX, SOCK_STREAM, 0, address(bytes_of(sv))) != 0 ||
       call(knix_abi::SYS_PIPE2, address(bytes_of(pp)), SOCK_CLOEXEC) != 0 { return 140; }
    let one: i32[1] = [1];
    if call(knix_abi::SYS_SETSOCKOPT, sv[1] as u64, SOL_SOCKET, SO_PASSCRED, address(bytes_of(one)), 4) != 0 { return 141; }
    let payload: const u8[:] = "rights-ok";
    if call(knix_abi::SYS_WRITE, pp[1] as u64, address(payload), payload.len as u64) != payload.len { return 142; }
    call(knix_abi::SYS_CLOSE, pp[1] as u64);

    let parent_pid = call(knix_abi::SYS_GETPID) as i32;
    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        call(knix_abi::SYS_CLOSE, sv[0] as u64);
        call(knix_abi::SYS_CLOSE, pp[0] as u64);
        var data: u8[4] = [0; 4];
        let iov: u64[2] = [address(data[..]), 4];
        var cbuf: u64[16] = [0; 16];
        var hdr: u64[7] = [0, 0, address(bytes_of(iov)), 1, address(bytes_of(cbuf)), 128, 0];
        let n = call(knix_abi::SYS_RECVMSG, sv[1] as u64, address(bytes_of(hdr)), MSG_CMSG_CLOEXEC);
        if n != 1 || data[0] != 88 { return child_exit(false); }
        let clen = hdr[5] as i64;
        let cbytes = bytes_of(cbuf);
        var got_fd: i32 = -1;
        var got_cred_pid: i32 = -1;
        var off: i64 = 0;
        while off + 16 <= clen {
            let item_len = cbytes[off] | ((cbytes[off + 1] as u64) << 8) |
                           ((cbytes[off + 2] as u64) << 16) | ((cbytes[off + 3] as u64) << 24);
            let lvl = cbytes[off + 8] as i32;
            let typ = cbytes[off + 12] as i32;
            if lvl == 1 && typ == 1 && item_len >= 20 {
                got_fd = (cbytes[off + 16] | ((cbytes[off + 17] as u32) << 8) |
                          ((cbytes[off + 18] as u32) << 16) | ((cbytes[off + 19] as u32) << 24)) as! i32;
            } else if lvl == 1 && typ == 2 && item_len >= 28 {
                got_cred_pid = (cbytes[off + 16] | ((cbytes[off + 17] as u32) << 8) |
                                ((cbytes[off + 18] as u32) << 16) | ((cbytes[off + 19] as u32) << 24)) as! i32;
            }
            if item_len < 16 { break; }
            off += ((item_len + 7) & ~7) as i64;
        }
        if got_fd < 0 || got_cred_pid != parent_pid || call(knix_abi::SYS_FCNTL, got_fd as u64, 1) != 1 {
            return child_exit(false);
        }
        var pbuf: u8[16] = [0; 16];
        let pr = call(knix_abi::SYS_READ, got_fd as u64, address(pbuf[..]), 16);
        call(knix_abi::SYS_CLOSE, got_fd as u64);
        if pr != payload.len || pbuf[..payload.len] != payload { return child_exit(false); }
        let ack: const u8[:] = "ack";
        if call(knix_abi::SYS_WRITE, sv[1] as u64, address(ack), 3) != 3 { return child_exit(false); }
        call(knix_abi::SYS_CLOSE, sv[1] as u64);
        return child_exit(true);
    }
    if child < 0 { return 143; }
    call(knix_abi::SYS_CLOSE, sv[1] as u64);
    let marker: u8[1] = [88];
    let iov: u64[2] = [address(marker[..]), 1];
    var cbuf: u32[6] = [20, 0, 1, 1, pp[0] as u32, 0];
    let hdr: u64[7] = [0, 0, address(bytes_of(iov)), 1, address(bytes_of(cbuf)), 24, 0];
    if call(knix_abi::SYS_SENDMSG, sv[0] as u64, address(bytes_of(hdr)), 0) != 1 { return 144; }
    call(knix_abi::SYS_CLOSE, pp[0] as u64);
    var ack: u8[4] = [0; 4];
    if call(knix_abi::SYS_READ, sv[0] as u64, address(ack[..]), 4) != 3 || ack[..3] != "ack" { return 145; }
    call(knix_abi::SYS_CLOSE, sv[0] as u64);
    return if waited(child) { 0 } else { 146 };
}

fn check_dgram_and_seqpacket() -> i32 {
    let srv = call(knix_abi::SYS_SOCKET, AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    let cli = call(knix_abi::SYS_SOCKET, AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if srv < 0 || cli < 0 { return 150; }
    var sa: u8[32] = [0; 32];
    let salen = fill_abstract(sa[..], 100, call(knix_abi::SYS_GETPID));
    if call(knix_abi::SYS_BIND, srv as u64, address(sa[..]), salen) != 0 { return 151; }
    // Autobind client via addrlen=2
    let auto_sa: u8[2] = [1, 0];
    if call(knix_abi::SYS_BIND, cli as u64, address(auto_sa[..]), 2) != 0 { return 152; }
    let m1: const u8[:] = "first-dgram";
    let m2: const u8[:] = "second";
    if call(knix_abi::SYS_SENDTO, cli as u64, address(m1), m1.len as u64, 0, address(sa[..]), salen) != m1.len ||
       call(knix_abi::SYS_SENDTO, cli as u64, address(m2), m2.len as u64, 0, address(sa[..]), salen) != m2.len {
        return 153;
    }
    var buf: u8[16] = [0; 16];
    var from_sa: u8[32] = [0; 32];
    var from_len: u32[1] = [32];
    if call(knix_abi::SYS_RECVFROM, srv as u64, address(buf[..]), 5, MSG_TRUNC, address(from_sa[..]), address(bytes_of(from_len))) != m1.len ||
       buf[..5] != "first" || from_len[0] <= 2 { return 154; }
    if call(knix_abi::SYS_RECVFROM, srv as u64, address(buf[..]), 16, 0, 0, 0) != m2.len || buf[..m2.len] != m2 {
        return 155;
    }
    call(knix_abi::SYS_CLOSE, srv as u64);
    call(knix_abi::SYS_CLOSE, cli as u64);

    // SOCK_SEQPACKET
    var sv: i32[2] = [-1, -1];
    if call(knix_abi::SYS_SOCKETPAIR, AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0, address(bytes_of(sv))) != 0 { return 156; }
    if call(knix_abi::SYS_WRITE, sv[0] as u64, address(m1), 5) != 5 ||
       call(knix_abi::SYS_WRITE, sv[0] as u64, address(m2), 6) != 6 { return 157; }
    if call(knix_abi::SYS_READ, sv[1] as u64, address(buf[..]), 16) != 5 || buf[..5] != "first" ||
       call(knix_abi::SYS_READ, sv[1] as u64, address(buf[..]), 16) != 6 || buf[..6] != "second" { return 158; }
    call(knix_abi::SYS_CLOSE, sv[0] as u64);
    if call(knix_abi::SYS_READ, sv[1] as u64, address(buf[..]), 16) != 0 { return 159; }
    call(knix_abi::SYS_CLOSE, sv[1] as u64);

    // clock_getres
    var ts: i64[2] = [-1, -1];
    if call(knix_abi::SYS_CLOCK_GETRES, 1, address(bytes_of(ts))) != 0 || ts[0] < 0 || (ts[0] == 0 && ts[1] <= 0) {
        return 160;
    }
    return 0;
}

fn check_workspace_and_policy() -> i32 {
    // Non-AF_UNIX must be rejected with EAFNOSUPPORT.
    var sv: i32[2] = [-1, -1];
    if call(knix_abi::SYS_SOCKET, AF_INET, SOCK_STREAM, 0) != knix_abi::ERR_AFNOSUPPORT ||
       call(knix_abi::SYS_SOCKETPAIR, AF_INET, SOCK_STREAM, 0, address(bytes_of(sv))) != knix_abi::ERR_AFNOSUPPORT {
        return 170;
    }
    // Binding on read-only root must fail with EROFS.
    let s = call(knix_abi::SYS_SOCKET, AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if s < 0 { return 171; }
    var bad_sa: u8[64] = [0; 64];
    let bad_len = fill_pathname(bad_sa[..], "/nope.sock");
    if call(knix_abi::SYS_BIND, s as u64, address(bad_sa[..]), bad_len) != knix_abi::ERR_ROFS { return 172; }

    // Pathname socket under /work.
    let path: const u8[:] = "/work/srv.sock";
    let path_z: const u8[:] = "/work/srv.sock\0";
    var sa: u8[64] = [0; 64];
    let salen = fill_pathname(sa[..], path);
    if call(knix_abi::SYS_BIND, s as u64, address(sa[..]), salen) != 0 ||
       call(knix_abi::SYS_LISTEN, s as u64, 4) != 0 { return 173; }
    var st: u64[18] = [0; 18];
    if call(knix_abi::SYS_STAT, address(path_z), address(bytes_of(st))) != 0 || (st[3] & S_IFMT) != S_IFSOCK ||
       call(knix_abi::SYS_ACCESS, address(path_z), 6) != 0 ||
       call(knix_abi::SYS_OPENAT, 0xffffff9c, address(path_z), 0, 0) != knix_abi::ERR_NXIO { return 174; }

    let c = call(knix_abi::SYS_SOCKET, AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if c < 0 || call(knix_abi::SYS_CONNECT, c as u64, address(sa[..]), salen) != 0 { return 175; }
    let acc = call(knix_abi::SYS_ACCEPT, s as u64, 0, 0);
    if acc < 0 { return 176; }
    let hi: const u8[:] = "path-ok";
    var got: u8[16] = [0; 16];
    if call(knix_abi::SYS_WRITE, c as u64, address(hi), hi.len as u64) != hi.len ||
       call(knix_abi::SYS_READ, acc as u64, address(got[..]), 16) != hi.len || got[..hi.len] != hi { return 177; }
    call(knix_abi::SYS_CLOSE, acc as u64);
    call(knix_abi::SYS_CLOSE, c as u64);
    call(knix_abi::SYS_CLOSE, s as u64);

    // Stale pathname socket persists after close() until unlink().
    if call(knix_abi::SYS_STAT, address(path_z), address(bytes_of(st))) != 0 || (st[3] & S_IFMT) != S_IFSOCK { return 178; }
    let s2 = call(knix_abi::SYS_SOCKET, AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if s2 < 0 || call(knix_abi::SYS_CONNECT, s2 as u64, address(sa[..]), salen) != knix_abi::ERR_CONNREFUSED ||
       call(knix_abi::SYS_BIND, s2 as u64, address(sa[..]), salen) != knix_abi::ERR_ADDRINUSE { return 179; }
    if call(knix_abi::SYS_UNLINK, address(path_z)) != 0 ||
       call(knix_abi::SYS_STAT, address(path_z), address(bytes_of(st))) != knix_abi::ERR_NOENT ||
       call(knix_abi::SYS_BIND, s2 as u64, address(sa[..]), salen) != 0 ||
       call(knix_abi::SYS_UNLINK, address(path_z)) != 0 { return 180; }
    call(knix_abi::SYS_CLOSE, s2 as u64);
    return 0;
}

export fn knix_fixture_main(argc: i32) -> i32 {
    if argc == 3 { return check_abstract_fork(); }
    if argc >= 2 { return check_workspace_and_policy(); }
    var rc = check_stream_pair();
    if rc != 0 { return rc; }
    rc = check_abstract_fork();
    if rc != 0 { return rc; }
    rc = check_scm_rights_and_creds();
    if rc != 0 { return rc; }
    return check_dgram_and_seqpacket();
}
