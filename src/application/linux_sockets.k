import std;
import os;
import application.guest_io;
import application.guest_memory;
import application.ro_mount_io;
import domain.execution.address_space;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import domain.policy.credentials;
import domain.resources.descriptor_table;
import domain.resources.unix_sockets;
import platform.linux_ro_mounts;
import platform.linux_signal;
import shim.elf64;
import shim.linux_stat;
import shim.linux_x86_64.syscall;

namespace knix_linux_sockets;

let WAIT: i64 = -4096;
let SIGPIPE: i32 = 13;
let MAX_IOV: i64 = 1024;
let IOV_SIZE: i64 = 16;
let MAX_RW_COUNT: u64 = 0x7ffff000;
let MAX_CONTROL: i64 = 4096;

let SOL_SOCKET: u64 = 1;
let SO_REUSEADDR: u64 = 2;
let SO_TYPE: u64 = 3;
let SO_ERROR: u64 = 4;
let SO_SNDBUF: u64 = 7;
let SO_RCVBUF: u64 = 8;
let SO_KEEPALIVE: u64 = 9;
let SO_LINGER: u64 = 13;
let SO_PASSCRED: u64 = 16;
let SO_PEERCRED: u64 = 17;
let SO_RCVTIMEO: u64 = 20;
let SO_SNDTIMEO: u64 = 21;
let SO_ACCEPTCONN: u64 = 30;
let SO_PROTOCOL: u64 = 38;
let SO_DOMAIN: u64 = 39;

let MSG_PEEK: u64 = 0x02;
let MSG_CTRUNC: u32 = 0x08;
let MSG_TRUNC: u64 = 0x20;
let MSG_DONTWAIT: u64 = 0x40;
let MSG_WAITALL: u64 = 0x100;
let MSG_NOSIGNAL: u64 = 0x4000;
let MSG_CMSG_CLOEXEC: u64 = 0x40000000;

let SCM_RIGHTS: i32 = 1;
let SCM_CREDENTIALS: i32 = 2;

let FIONREAD: u64 = 0x541b;

struct SocketSpan {
    address: u64 = 0,
    size: u64 = 0,
}

enum WaitOp { None, Accept, Connect, Recv, Send }

struct SocketWait {
    op: WaitOp = .None,
    proc_idx: i64 = 0,
    thread_slot: i64 = 0,
    description: i64 = -1,
    syscall_op: u64 = 0,
    address: u64 = 0,
    length: u64 = 0,
    completed: i64 = 0,
    vector_count: i64 = 0,
    msg_flags: u64 = 0,
    accept_flags: u64 = 0,
    addr_ptr: u64 = 0,
    addrlen_ptr: u64 = 0,
    msghdr_ptr: u64 = 0,
    msg_namelen: i64 = 0,
    control_ptr: u64 = 0,
    control_len: i64 = 0,
    has_dest: bool = false,
    dest: knix_unix_sockets::UnixAddress = knix_unix_sockets::UnixAddress {},
    rights_count: i64 = 0,
    rights: i64[knix_unix_sockets::MAX_RIGHTS] = [-1; knix_unix_sockets::MAX_RIGHTS],
    is_vec: bool = false,
    is_msg: bool = false,
    is_recvfrom: bool = false,
    deadline_ns: i64 = 0,
}

root struct SocketRuntime {
    waits: SocketWait[>..] = [],
    vectors: SocketSpan[>..] = [],
    reply_restart: u64[knix_execution::THREAD_LIMIT] = [0; knix_execution::THREAD_LIMIT],
    active_waits: i64 = 0,
}

fn has_waits(rt: const SocketRuntime&) -> bool { return rt.active_waits > 0; }

fn next_wakeup_ns(rt: const SocketRuntime&, now_ns: i64) -> i64 {
    if rt.active_waits == 0 { return 0; }
    var best: i64 = 0;
    for i in rt.waits.len {
        if rt.waits[i].op != .None && rt.waits[i].deadline_ns > 0 {
            let rem = max(1, rt.waits[i].deadline_ns - now_ns);
            if best == 0 || rem < best { best = rem; }
        }
    }
    return best;
}

fn alloc_wait(rt: SocketRuntime&, preferred: i64) -> i64 {
    if preferred >= 0 && preferred < rt.waits.len && rt.waits[preferred].op == .None { return preferred; }
    for i in rt.waits.len {
        if rt.waits[i].op == .None { return i; }
    }
    if rt.waits.len < knix_execution::THREAD_LIMIT {
        rt.waits.push(SocketWait {});
        return rt.waits.len - 1;
    }
    return -1;
}

fn is_socket_call(call: u64) -> bool {
    return call == knix_abi::SYS_SOCKET || call == knix_abi::SYS_SOCKETPAIR ||
           call == knix_abi::SYS_BIND || call == knix_abi::SYS_LISTEN ||
           call == knix_abi::SYS_ACCEPT || call == knix_abi::SYS_ACCEPT4 ||
           call == knix_abi::SYS_CONNECT || call == knix_abi::SYS_GETSOCKNAME ||
           call == knix_abi::SYS_GETPEERNAME || call == knix_abi::SYS_SENDTO ||
           call == knix_abi::SYS_RECVFROM || call == knix_abi::SYS_SENDMSG ||
           call == knix_abi::SYS_SENDMMSG ||
           call == knix_abi::SYS_RECVMSG || call == knix_abi::SYS_SHUTDOWN ||
           call == knix_abi::SYS_SETSOCKOPT || call == knix_abi::SYS_GETSOCKOPT;
}

fn socket_io_endpoint(table: const knix_resources::DescriptorTable&, call: u64, fd_raw: u64) -> i64 {
    if call != knix_abi::SYS_READ && call != knix_abi::SYS_READV &&
       call != knix_abi::SYS_WRITE && call != knix_abi::SYS_WRITEV { return -1; }
    let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { (fd_raw & 0xffffffff) as i64 });
    if desc_idx < 0 { return -1; }
    return if table.descriptions[desc_idx].kind == .UnixSocket { desc_idx } else { -1 };
}

fn fionread_ioctl(pid: i32, memory: const knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
                  sockets: const knix_unix_sockets::UnixSockets&, fd_raw: u64, arg_addr: u64) -> i64, bool {
    let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { (fd_raw & 0xffffffff) as i64 });
    if desc_idx < 0 { return knix_abi::ERR_BADF, true; }
    if table.descriptions[desc_idx].kind != .UnixSocket { return 0, false; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { arg_addr }, knix_execution::CAN_WRITE) < 4 {
        return knix_abi::ERR_FAULT, true;
    }
    let sid = table.descriptions[desc_idx].resource;
    var avail: i64 = 0;
    if knix_unix_sockets::valid_id(sockets, sid) {
        let s: const knix_unix_sockets::UnixSocket& = sockets.entries[sid];
        if s.kind == .Stream {
            avail = s.rx_size;
        } else {
            let msg, ok = knix_unix_sockets::msg_peek(sockets, sid);
            avail = if ok { msg.payload_len } else { 0 };
        }
    }
    var raw: u8[4] = [0; 4];
    knix_stat::put_field(raw[..], 0, avail as u64, 4);
    return if knix_memory::write(pid, arg_addr, raw[..]) == 4 { 0 } else { knix_abi::ERR_FAULT }, true;
}

fn require_socket(table: const knix_resources::DescriptorTable&, fd_raw: u64) -> i64, i64 {
    let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { (fd_raw & 0xffffffff) as i64 });
    if desc_idx < 0 { return -1, knix_abi::ERR_BADF; }
    if table.descriptions[desc_idx].kind != .UnixSocket { return -1, knix_abi::ERR_NOTSOCK; }
    return desc_idx, 0;
}

fn parse_socket_type(raw_type: u64, out_kind: knix_unix_sockets::SocketType&,
                     out_nonblock: bool&, out_cloexec: bool&) -> i64 {
    let flags = raw_type & ~0xf;
    if (flags & ~(knix_unix_sockets::SOCK_NONBLOCK | knix_unix_sockets::SOCK_CLOEXEC)) != 0 {
        return knix_abi::ERR_INVAL;
    }
    out_nonblock = (flags & knix_unix_sockets::SOCK_NONBLOCK) != 0;
    out_cloexec = (flags & knix_unix_sockets::SOCK_CLOEXEC) != 0;
    let base = raw_type & 0xf;
    if base == knix_unix_sockets::SOCK_STREAM { out_kind = .Stream; return 0; }
    if base == knix_unix_sockets::SOCK_DGRAM { out_kind = .Datagram; return 0; }
    if base == knix_unix_sockets::SOCK_SEQPACKET { out_kind = .SeqPacket; return 0; }
    if base == 0 { return knix_abi::ERR_INVAL; }
    return knix_abi::ERR_SOCKTNOSUPPORT;
}

fn type_code(kind: knix_unix_sockets::SocketType) -> u64 {
    if kind == .Datagram { return knix_unix_sockets::SOCK_DGRAM; }
    if kind == .SeqPacket { return knix_unix_sockets::SOCK_SEQPACKET; }
    return knix_unix_sockets::SOCK_STREAM;
}

fn create_socket(table: knix_resources::DescriptorTable&, sockets: knix_unix_sockets::UnixSockets&,
                 creds: knix_policy::Credentials, vpid: i32, domain: u64, raw_type: u64, proto: u64) -> i64 {
    if (domain & 0xffffffff) == 16 { return knix_abi::ERR_PERM; }
    if (domain & 0xffffffff) != knix_unix_sockets::AF_UNIX { return knix_abi::ERR_AFNOSUPPORT; }
    var kind = knix_unix_sockets::SocketType.Stream;
    var nonblock = false;
    var cloexec = false;
    let trc = parse_socket_type(raw_type & 0xffffffff, kind, nonblock, cloexec);
    if trc < 0 { return trc; }
    if (proto & 0xffffffff) != 0 { return knix_abi::ERR_PROTONOSUPPORT; }
    let sid = knix_unix_sockets::alloc_socket(sockets, kind, vpid, creds.user.effective, creds.group.effective);
    if sid < 0 { return knix_abi::ERR_MFILE; }
    let status: u64 = 2 | (if nonblock { knix_io::O_NONBLOCK } else { 0 });
    let fd = knix_resources::open_resource(table, .UnixSocket, sid, cloexec, status);
    if fd < 0 {
        var dummy: i64[>..] = [];
        knix_unix_sockets::close_socket(sockets, sid, dummy);
        return knix_io::fd_result(fd);
    }
    return fd;
}

fn create_socketpair(pid: i32, memory: const knix_execution::GuestMemory&, table: knix_resources::DescriptorTable&,
                     sockets: knix_unix_sockets::UnixSockets&, creds: knix_policy::Credentials, vpid: i32,
                     domain: u64, raw_type: u64, proto: u64, sv_addr: u64) -> i64 {
    if (domain & 0xffffffff) != knix_unix_sockets::AF_UNIX { return knix_abi::ERR_AFNOSUPPORT; }
    var kind = knix_unix_sockets::SocketType.Stream;
    var nonblock = false;
    var cloexec = false;
    let trc = parse_socket_type(raw_type & 0xffffffff, kind, nonblock, cloexec);
    if trc < 0 { return trc; }
    if (proto & 0xffffffff) != 0 { return knix_abi::ERR_PROTONOSUPPORT; }
    if sv_addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { sv_addr }, knix_execution::CAN_WRITE) < 8 {
        return knix_abi::ERR_FAULT;
    }
    let s0 = knix_unix_sockets::alloc_socket(sockets, kind, vpid, creds.user.effective, creds.group.effective);
    if s0 < 0 { return knix_abi::ERR_MFILE; }
    let s1 = knix_unix_sockets::alloc_socket(sockets, kind, vpid, creds.user.effective, creds.group.effective);
    if s1 < 0 {
        var dummy: i64[>..] = [];
        knix_unix_sockets::close_socket(sockets, s0, dummy);
        return knix_abi::ERR_MFILE;
    }
    knix_unix_sockets::connect_pair(sockets, s0, s1);
    let status: u64 = 2 | (if nonblock { knix_io::O_NONBLOCK } else { 0 });
    let fd0 = knix_resources::open_resource(table, .UnixSocket, s0, cloexec, status);
    if fd0 < 0 {
        var dummy: i64[>..] = [];
        knix_unix_sockets::close_socket(sockets, s0, dummy);
        knix_unix_sockets::close_socket(sockets, s1, dummy);
        return knix_io::fd_result(fd0);
    }
    let fd1 = knix_resources::open_resource(table, .UnixSocket, s1, cloexec, status);
    if fd1 < 0 {
        knix_resources::close_descriptor(table, knix_resources::GuestFd { fd0 });
        var dummy: i64[>..] = [];
        knix_unix_sockets::close_socket(sockets, s0, dummy);
        knix_unix_sockets::close_socket(sockets, s1, dummy);
        return knix_io::fd_result(fd1);
    }
    var raw: u8[8] = [0; 8];
    knix_stat::put_field(raw[..], 0, fd0 as u64, 4);
    knix_stat::put_field(raw[..], 4, fd1 as u64, 4);
    if knix_memory::write(pid, sv_addr, raw[..]) != 8 {
        knix_resources::close_descriptor(table, knix_resources::GuestFd { fd0 });
        knix_resources::close_descriptor(table, knix_resources::GuestFd { fd1 });
        var dummy: i64[>..] = [];
        knix_unix_sockets::close_socket(sockets, s0, dummy);
        knix_unix_sockets::close_socket(sockets, s1, dummy);
        return knix_abi::ERR_FAULT;
    }
    return 0;
}

fn decode_sockaddr(pid: i32, memory: const knix_execution::GuestMemory&, fs: const knix_io::ProcessFs&,
                   addr_ptr: u64, addrlen_raw: u64, for_bind: bool, allow_unspec: bool,
                   out: knix_unix_sockets::UnixAddress&, is_unspec: bool&) -> i64 {
    is_unspec = false;
    out = knix_unix_sockets::UnixAddress {};
    let len_u = addrlen_raw & 0xffffffff;
    if len_u < 2 || len_u > 110 { return knix_abi::ERR_INVAL; }
    let len = len_u as i64;
    if addr_ptr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { addr_ptr }, knix_execution::CAN_READ) < len_u {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[110] = [0; 110];
    if knix_memory::read(pid, addr_ptr, raw[..len]) != len { return knix_abi::ERR_FAULT; }
    let family = knix_elf::le16(raw[..len], 0);
    if allow_unspec && family == knix_unix_sockets::AF_UNSPEC {
        is_unspec = true;
        return 0;
    }
    if family != knix_unix_sockets::AF_UNIX {
        return if for_bind { knix_abi::ERR_INVAL } else { knix_abi::ERR_AFNOSUPPORT };
    }
    if len == 2 {
        return if for_bind { 0 } else { knix_abi::ERR_INVAL };
    }
    if raw[2] == 0 {
        out.kind = .Abstract;
        out.len = len - 3;
        for i in out.len { out.bytes[i] = raw[3 + i]; }
        return 0;
    }
    var end = 2;
    while end < len && raw[end] != 0 { end += 1; }
    let plen = end - 2;
    if plen == 0 { return knix_abi::ERR_INVAL; }
    var normalized: u8[>..] = [];
    if !knix_ro_mount_io::join_and_normalize(knix_io::current_cwd(fs), raw[2..end], normalized) {
        return knix_abi::ERR_NOENT;
    }
    if normalized.len >= knix_unix_sockets::MAX_ADDR_LEN { return knix_abi::ERR_NAMETOOLONG; }
    out = knix_unix_sockets::make_pathname(normalized[..]);
    return 0;
}

fn encode_sockaddr(pid: i32, memory: const knix_execution::GuestMemory&, addr: const knix_unix_sockets::UnixAddress&,
                   addr_ptr: u64, addrlen_ptr: u64) -> i64 {
    if addrlen_ptr == 0 ||
       knix_execution::accessible(memory, knix_execution::GuestAddress { addrlen_ptr }, knix_execution::CAN_WRITE) < 4 {
        return knix_abi::ERR_FAULT;
    }
    var len_raw: u8[4] = [0; 4];
    if knix_memory::read(pid, addrlen_ptr, len_raw[..]) != 4 { return knix_abi::ERR_FAULT; }
    let cap = knix_elf::le32(len_raw[..], 0) as! i32;
    if cap < 0 { return knix_abi::ERR_INVAL; }
    var raw: u8[110] = [0; 110];
    raw[0] = 1;
    raw[1] = 0;
    var full_len: i64 = 2;
    if addr.kind == .Abstract {
        raw[2] = 0;
        for i in addr.len { raw[3 + i] = addr.bytes[i]; }
        full_len = 3 + addr.len;
    } else if addr.kind == .Pathname {
        for i in addr.len { raw[2 + i] = addr.bytes[i]; }
        raw[2 + addr.len] = 0;
        full_len = 2 + addr.len + 1;
    }
    let copy_len = min(cap as i64, full_len);
    if copy_len > 0 {
        if addr_ptr == 0 ||
           knix_execution::accessible(memory, knix_execution::GuestAddress { addr_ptr }, knix_execution::CAN_WRITE) < (copy_len as u64) {
            return knix_abi::ERR_FAULT;
        }
        if knix_memory::write(pid, addr_ptr, raw[..copy_len]) != copy_len { return knix_abi::ERR_FAULT; }
    }
    knix_stat::put_field(len_raw[..], 0, full_len as u64, 4);
    return if knix_memory::write(pid, addrlen_ptr, len_raw[..]) == 4 { 0 } else { knix_abi::ERR_FAULT };
}

fn encode_sockaddr_direct(pid: i32, memory: const knix_execution::GuestMemory&, addr: const knix_unix_sockets::UnixAddress&,
                          addr_ptr: u64, cap: i64, out_len: i64&) -> i64 {
    var raw: u8[110] = [0; 110];
    raw[0] = 1;
    raw[1] = 0;
    var full_len: i64 = 2;
    if addr.kind == .Abstract {
        raw[2] = 0;
        for i in addr.len { raw[3 + i] = addr.bytes[i]; }
        full_len = 3 + addr.len;
    } else if addr.kind == .Pathname {
        for i in addr.len { raw[2 + i] = addr.bytes[i]; }
        raw[2 + addr.len] = 0;
        full_len = 2 + addr.len + 1;
    }
    out_len = full_len;
    let copy_len = min(cap, full_len);
    if copy_len > 0 {
        if addr_ptr == 0 ||
           knix_execution::accessible(memory, knix_execution::GuestAddress { addr_ptr }, knix_execution::CAN_WRITE) < (copy_len as u64) {
            return knix_abi::ERR_FAULT;
        }
        if knix_memory::write(pid, addr_ptr, raw[..copy_len]) != copy_len { return knix_abi::ERR_FAULT; }
    }
    return 0;
}

fn handle_bind(pid: i32, memory: const knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
               ro_mounts: const knix_ro_mount_io::HostMounts&, fs: const knix_io::ProcessFs&,
               sockets: knix_unix_sockets::UnixSockets&, fd_raw: u64, addr_ptr: u64, addrlen: u64) -> i64 {
    let desc_idx, err = require_socket(table, fd_raw);
    if err < 0 { return err; }
    let sid = table.descriptions[desc_idx].resource;
    var addr = knix_unix_sockets::UnixAddress {};
    var is_unspec = false;
    let drc = decode_sockaddr(pid, memory, fs, addr_ptr, addrlen, true, false, addr, is_unspec);
    if drc < 0 { return drc; }
    if addr.kind == .Pathname {
        var dir_fd: i32 = -1;
        var mount_idx: i64 = -1;
        var leaf: u8[>..] = [];
        var trailing = false;
        let rc = knix_ro_mount_io::resolve_parent_leaf(ro_mounts, "/", addr.bytes[..addr.len], dir_fd, mount_idx, leaf, trailing);
        if rc < 0 { return rc; }
        if rc != 0 { return knix_abi::ERR_ROFS; }
        defer knix_linux_ro_mounts::close_fd(dir_fd);
        if knix_ro_mount_io::is_read_only(ro_mounts, mount_idx) { return knix_abi::ERR_ROFS; }
        if trailing { return knix_abi::ERR_INVAL; }
        var st = knix_linux_ro_mounts::HostStat {};
        if knix_linux_ro_mounts::fstatat_component(dir_fd, leaf[..], st) == 0 {
            return knix_abi::ERR_ADDRINUSE;
        }
    }
    return knix_unix_sockets::bind_socket(sockets, sid, addr);
}

fn lookup_target(ro_mounts: const knix_ro_mount_io::HostMounts&, sockets: const knix_unix_sockets::UnixSockets&,
                 addr: const knix_unix_sockets::UnixAddress&) -> i64, i64 {
    let tid = knix_unix_sockets::find_bound(sockets, addr);
    if tid >= 0 { return tid, 0; }
    if tid == -2 { return -1, knix_abi::ERR_CONNREFUSED; }
    if addr.kind == .Pathname {
        var m_idx: i64 = -1;
        var st = knix_linux_ro_mounts::HostStat {};
        var resolved: u8[>..] = [];
        let rc = knix_ro_mount_io::stat_path(ro_mounts, "/", addr.bytes[..addr.len], true, m_idx, st, resolved);
        if rc == 0 { return -1, knix_abi::ERR_CONNREFUSED; }
        if rc < 0 && rc != knix_abi::ERR_NOENT { return -1, rc; }
        return -1, knix_abi::ERR_NOENT;
    }
    return -1, knix_abi::ERR_CONNREFUSED;
}

fn load_iov(pid: i32, memory: const knix_execution::GuestMemory&, iov_addr: u64, count: u64,
            spans: SocketSpan[>..]&) -> i64 {
    if count > (MAX_IOV as u64) { return knix_abi::ERR_INVAL; }
    if count == 0 { return 0; }
    let bytes = (count as i64) * IOV_SIZE;
    if knix_execution::accessible(memory, knix_execution::GuestAddress { iov_addr }, knix_execution::CAN_READ) < (bytes as u64) {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[>..] = [];
    raw.resize(bytes, 0);
    if knix_memory::read(pid, iov_addr, raw[..]) != bytes { return knix_abi::ERR_FAULT; }
    for i in count as i64 {
        let off = i * IOV_SIZE;
        let size = knix_elf::le64(raw[..], off + 8);
        if size > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
        spans.push(SocketSpan { knix_elf::le64(raw[..], off), size });
    }
    return 0;
}

fn save_spans(rt: SocketRuntime&, slot: i64, spans: const SocketSpan[:]) -> u64 {
    var total: u64 = 0;
    for s in spans { total = min(MAX_RW_COUNT, total + min(s.size, MAX_RW_COUNT)); }
    if spans.len == 0 { return 0; }
    let begin = slot * MAX_IOV;
    let end = begin + spans.len;
    if rt.vectors.len < end { rt.vectors.resize(end, SocketSpan {}); }
    for s, idx in spans { rt.vectors[begin + idx] = s; }
    return total;
}

fn copy_from_guest_spans(pid: i32, memory: const knix_execution::GuestMemory&,
                         spans: const SocketSpan[:], offset: u64, out: u8[:]) -> i64, bool {
    var used: i64 = 0;
    var skip = offset;
    var fault = false;
    for span in spans {
        if used == out.len { break; }
        if skip >= span.size { skip -= span.size; continue; }
        let size = min(span.size - skip, (out.len - used) as u64);
        if span.address >= knix_execution::USER_END || skip >= knix_execution::USER_END - span.address {
            fault = true;
            break;
        }
        let src = span.address + skip;
        skip = 0;
        let readable = knix_execution::accessible(memory, knix_execution::GuestAddress { src }, knix_execution::CAN_READ);
        let count = min(size, readable) as i64;
        if count > 0 {
            let got = knix_memory::read(pid, src, out[used..used + count]);
            if got <= 0 { fault = true; break; }
            used += got;
            if (got as u64) < size { fault = true; break; }
        } else {
            fault = true;
            break;
        }
    }
    return used, fault;
}

fn write_to_guest_spans(pid: i32, memory: const knix_execution::GuestMemory&,
                        spans: const SocketSpan[:], offset: u64, bytes: const u8[:]) -> i64 {
    var written: i64 = 0;
    var skip = offset;
    for span in spans {
        if written == bytes.len { break; }
        if skip >= span.size { skip -= span.size; continue; }
        if span.size == 0 { continue; }
        if span.address >= knix_execution::USER_END || skip >= knix_execution::USER_END - span.address { break; }
        let dst = span.address + skip;
        let want = min(span.size - skip, (bytes.len - written) as u64);
        skip = 0;
        let avail = knix_execution::accessible(memory, knix_execution::GuestAddress { dst }, knix_execution::CAN_WRITE);
        let count = min(want, avail) as i64;
        if count <= 0 { break; }
        let put = knix_memory::write(pid, dst, bytes[written..written + count]);
        if put <= 0 { break; }
        written += put;
        if (put as u64) < want { break; }
    }
    return written;
}

fn release_wait_rights(wait: SocketWait&, table: knix_resources::DescriptorTable&,
                       ro_mounts: knix_ro_mount_io::HostMounts&, sockets: knix_unix_sockets::UnixSockets&) {
    for i in wait.rights_count {
        let idx = wait.rights[i];
        if idx >= 0 {
            let prev = table.descriptions[idx];
            knix_resources::release_description(table, idx);
            if prev.references == 1 { knix_io::release_description_resource(ro_mounts, table, sockets, prev); }
            wait.rights[i] = -1;
        }
    }
    wait.rights_count = 0;
}

fn finish_wait(rt: SocketRuntime&, slot: i64, table: knix_resources::DescriptorTable&,
               ro_mounts: knix_ro_mount_io::HostMounts&, sockets: knix_unix_sockets::UnixSockets&) {
    if rt.waits[slot].op == .None { return; }
    release_wait_rights(rt.waits[slot], table, ro_mounts, sockets);
    let desc_idx = rt.waits[slot].description;
    if desc_idx >= 0 {
        let prev = table.descriptions[desc_idx];
        knix_resources::release_description(table, desc_idx);
        if prev.references == 1 { knix_io::release_description_resource(ro_mounts, table, sockets, prev); }
    }
    rt.waits[slot] = SocketWait {};
    rt.active_waits -= 1;
}

fn parse_send_control(pid: i32, memory: const knix_execution::GuestMemory&,
                      table: knix_resources::DescriptorTable&, ro_mounts: knix_ro_mount_io::HostMounts&,
                      sockets: knix_unix_sockets::UnixSockets&, ctrl_ptr: u64, ctrl_len: u64,
                      wait: SocketWait&) -> i64 {
    if ctrl_len == 0 { return 0; }
    if ctrl_len > (MAX_CONTROL as u64) { return knix_abi::ERR_INVAL; }
    let clen = ctrl_len as i64;
    if ctrl_ptr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { ctrl_ptr }, knix_execution::CAN_READ) < ctrl_len {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[>..] = [];
    raw.resize(clen, 0);
    if knix_memory::read(pid, ctrl_ptr, raw[..]) != clen { return knix_abi::ERR_FAULT; }
    var off: i64 = 0;
    while off + 16 <= clen {
        let cmsg_len = knix_elf::le64(raw[..], off);
        if cmsg_len < 16 || cmsg_len > ((clen - off) as u64) {
            release_wait_rights(wait, table, ro_mounts, sockets);
            return knix_abi::ERR_INVAL;
        }
        let level = knix_elf::le32(raw[..], off + 8) as u64;
        let ctype = knix_elf::le32(raw[..], off + 12) as! i32;
        if level == SOL_SOCKET && ctype == SCM_RIGHTS {
            let nfds = ((cmsg_len - 16) / 4) as i64;
            if wait.rights_count + nfds > knix_unix_sockets::MAX_RIGHTS {
                release_wait_rights(wait, table, ro_mounts, sockets);
                return knix_abi::ERR_INVAL;
            }
            for i in nfds {
                let fd_num = knix_elf::le32(raw[..], off + 16 + i * 4) as! i32;
                let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { fd_num });
                if desc_idx < 0 {
                    release_wait_rights(wait, table, ro_mounts, sockets);
                    return knix_abi::ERR_BADF;
                }
                knix_resources::retain_description(table, desc_idx);
                wait.rights[wait.rights_count] = desc_idx;
                wait.rights_count += 1;
            }
        } else if level == SOL_SOCKET && ctype == SCM_CREDENTIALS {
            if cmsg_len < 28 {
                release_wait_rights(wait, table, ro_mounts, sockets);
                return knix_abi::ERR_INVAL;
            }
        } else {
            release_wait_rights(wait, table, ro_mounts, sockets);
            return knix_abi::ERR_INVAL;
        }
        let step = ((cmsg_len + 7) & ~7) as i64;
        if step <= 0 { break; }
        off += step;
    }
    return 0;
}

fn deliver_recv_control(pid: i32, memory: const knix_execution::GuestMemory&,
                        table: knix_resources::DescriptorTable&, ro_mounts: knix_ro_mount_io::HostMounts&,
                        sockets: knix_unix_sockets::UnixSockets&,
                        req: const SocketWait&, passcred: bool, msg: knix_unix_sockets::QueuedMessage,
                        has_msg: bool, peek: bool, out_flags: u32&) -> i64 {
    var ctrl_used: i64 = 0;
    var out: u8[>..] = [];
    let cap = min(req.control_len, MAX_CONTROL);
    if cap > 0 { out.resize(cap, 0); }

    if passcred && has_msg {
        if cap - ctrl_used >= 28 {
            knix_stat::put_field(out[..], ctrl_used + 0, 28, 8);
            knix_stat::put_field(out[..], ctrl_used + 8, SOL_SOCKET, 4);
            knix_stat::put_field(out[..], ctrl_used + 12, SCM_CREDENTIALS as! u64, 4);
            knix_stat::put_field(out[..], ctrl_used + 16, msg.sender_pid as! u64, 4);
            knix_stat::put_field(out[..], ctrl_used + 20, msg.sender_uid, 4);
            knix_stat::put_field(out[..], ctrl_used + 24, msg.sender_gid, 4);
            ctrl_used += min(32, cap - ctrl_used);
        } else {
            out_flags |= MSG_CTRUNC;
        }
    }

    var installed_fds: i64[knix_unix_sockets::MAX_RIGHTS] = [-1; knix_unix_sockets::MAX_RIGHTS];
    var installed: i64 = 0;
    if has_msg && msg.rights_count > 0 {
        let cloexec = (req.msg_flags & MSG_CMSG_CLOEXEC) != 0;
        let max_fit = if cap - ctrl_used >= 20 { (cap - ctrl_used - 16) / 4 } else { 0 };
        let want = min(msg.rights_count, max_fit);
        for i in want {
            let new_fd = knix_resources::duplicate_description(table, msg.rights[i], 0, cloexec);
            if new_fd < 0 { break; }
            installed_fds[installed] = new_fd;
            installed += 1;
        }
        if installed < msg.rights_count { out_flags |= MSG_CTRUNC; }
        if installed > 0 {
            let cmsg_len = 16 + installed * 4;
            knix_stat::put_field(out[..], ctrl_used + 0, cmsg_len as u64, 8);
            knix_stat::put_field(out[..], ctrl_used + 8, SOL_SOCKET, 4);
            knix_stat::put_field(out[..], ctrl_used + 12, SCM_RIGHTS as! u64, 4);
            for i in installed {
                knix_stat::put_field(out[..], ctrl_used + 16 + i * 4, installed_fds[i] as u64, 4);
            }
            let padded = (cmsg_len + 7) & ~7;
            ctrl_used += min(padded, cap - ctrl_used);
        }
    }

    if ctrl_used > 0 {
        if req.control_ptr == 0 ||
           knix_execution::accessible(memory, knix_execution::GuestAddress { req.control_ptr }, knix_execution::CAN_WRITE) < (ctrl_used as u64) ||
           knix_memory::write(pid, req.control_ptr, out[..ctrl_used]) != ctrl_used {
            for i in installed {
                let _, rel = knix_resources::close_and_release(table, knix_resources::GuestFd { installed_fds[i] });
                if rel.references == 1 { knix_io::release_description_resource(ro_mounts, table, sockets, rel); }
            }
            return knix_abi::ERR_FAULT;
        }
    }

    var meta: u8[12] = [0; 12];
    knix_stat::put_field(meta[..], 0, ctrl_used as u64, 8);
    knix_stat::put_field(meta[..], 8, out_flags, 4);
    if knix_memory::write(pid, req.msghdr_ptr + 40, meta[..]) != 12 {
        for i in installed {
            let _, rel = knix_resources::close_and_release(table, knix_resources::GuestFd { installed_fds[i] });
            if rel.references == 1 { knix_io::release_description_resource(ro_mounts, table, sockets, rel); }
        }
        return knix_abi::ERR_FAULT;
    }

    if !peek && has_msg && msg.rights_count > 0 {
        for i in msg.rights_count {
            let idx = msg.rights[i];
            if idx >= 0 {
                let prev = table.descriptions[idx];
                knix_resources::release_description(table, idx);
                if prev.references == 1 { knix_io::release_description_resource(ro_mounts, table, sockets, prev); }
            }
        }
    }
    return 0;
}

fn try_wait(pid: i32, group_pid: i32, slot: i64, memory: const knix_execution::GuestMemory&,
            table: knix_resources::DescriptorTable&, ro_mounts: knix_ro_mount_io::HostMounts&,
            sockets: knix_unix_sockets::UnixSockets&, rt: SocketRuntime&, creds: knix_policy::Credentials,
            vpid: i32) -> i64 {
    let req: SocketWait& = rt.waits[slot];
    let file = table.descriptions[req.description];
    let sid = file.resource;
    if !knix_unix_sockets::valid_id(sockets, sid) { return knix_abi::ERR_BADF; }
    let nonblock = (file.status_flags & knix_io::O_NONBLOCK) != 0 || (req.msg_flags & MSG_DONTWAIT) != 0;

    if req.op == .Accept {
        if sockets.entries[sid].state != .Listening { return knix_abi::ERR_INVAL; }
        let srv_id = knix_unix_sockets::peek_accept(sockets, sid);
        if srv_id < 0 { return if nonblock { knix_abi::ERR_AGAIN } else { WAIT }; }
        let cloexec = (req.accept_flags & knix_unix_sockets::SOCK_CLOEXEC) != 0;
        let nb = (req.accept_flags & knix_unix_sockets::SOCK_NONBLOCK) != 0;
        let status: u64 = 2 | (if nb { knix_io::O_NONBLOCK } else { 0 });
        let new_fd = knix_resources::open_resource(table, .UnixSocket, srv_id, cloexec, status);
        if new_fd < 0 { return knix_io::fd_result(new_fd); }
        if req.addr_ptr != 0 {
            let cli_id = sockets.entries[srv_id].peer;
            let cli_addr = if knix_unix_sockets::valid_id(sockets, cli_id) { sockets.entries[cli_id].addr }
                           else { knix_unix_sockets::UnixAddress {} };
            let erc = encode_sockaddr(pid, memory, cli_addr, req.addr_ptr, req.addrlen_ptr);
            if erc < 0 {
                knix_resources::close_descriptor(table, knix_resources::GuestFd { new_fd });
                return erc;
            }
        }
        knix_unix_sockets::pop_accept(sockets, sid);
        return new_fd;
    }

    if req.op == .Connect {
        let tid, lerr = lookup_target(ro_mounts, sockets, req.dest);
        if lerr < 0 { return lerr; }
        if sockets.entries[tid].kind != sockets.entries[sid].kind { return knix_abi::ERR_PROTOTYPE; }
        if sockets.entries[tid].state != .Listening { return knix_abi::ERR_CONNREFUSED; }
        if !knix_unix_sockets::can_accept_connect(sockets, tid) {
            return if nonblock { knix_abi::ERR_AGAIN } else { WAIT };
        }
        let srv_id = knix_unix_sockets::alloc_socket(sockets, sockets.entries[sid].kind,
                                                     sockets.entries[tid].owner_pid,
                                                     sockets.entries[tid].owner_uid, sockets.entries[tid].owner_gid);
        if srv_id < 0 { return knix_abi::ERR_NOBUFS; }
        knix_unix_sockets::enqueue_accept(sockets, tid, sid, srv_id, vpid, creds.user.effective, creds.group.effective);
        return 0;
    }

    let single: SocketSpan[1] = [SocketSpan { req.address, req.length }];
    let begin = slot * MAX_IOV;
    let spans: const SocketSpan[:] = if req.is_vec { rt.vectors[begin..begin + req.vector_count] } else { single[..] };
    let kind = sockets.entries[sid].kind;

    if req.op == .Send {
        let nosig = (req.msg_flags & MSG_NOSIGNAL) != 0;
        if kind == .Stream {
            if sockets.entries[sid].state != .Connected && !sockets.entries[sid].peer_closed {
                return knix_abi::ERR_NOTCONN;
            }
            let peer = sockets.entries[sid].peer;
            let broken = sockets.entries[sid].shut_wr || sockets.entries[sid].peer_closed ||
                         !knix_unix_sockets::valid_id(sockets, peer) || sockets.entries[peer].shut_rd;
            if broken {
                if !nosig { knix_linux_signal::send(group_pid, pid, SIGPIPE); }
                return if req.completed == 0 { knix_abi::ERR_PIPE } else { req.completed };
            }
            if req.length == 0 {
                if req.rights_count == 0 { return 0; }
                return knix_abi::ERR_INVAL;
            }
            let remaining = req.length - (req.completed as u64);
            let room = knix_unix_sockets::rx_room(sockets, peer) as u64;
            let need_msg = req.completed == 0 && (req.rights_count > 0 || knix_unix_sockets::capture_credentials(sockets, sid, peer));
            if room == 0 || (need_msg && !knix_unix_sockets::msg_can_push(sockets, peer)) {
                if !nonblock { return WAIT; }
                return if req.completed == 0 { knix_abi::ERR_AGAIN } else { req.completed };
            }
            let chunk = min(room, remaining) as i64;
            var tmp: u8[>..] = [];
            tmp.resize(chunk, 0);
            let used, fault = copy_from_guest_spans(pid, memory, spans, req.completed as u64, tmp[..]);
            if fault && req.completed + used == 0 { return knix_abi::ERR_FAULT; }
            if used > 0 {
                let start_off = sockets.entries[peer].rx_total_written;
                if !knix_unix_sockets::rx_append(sockets, peer, tmp[..used]) { return knix_abi::ERR_IO; }
                if need_msg {
                    var qm = knix_unix_sockets::QueuedMessage {
                        stream_start: start_off,
                        payload_len: used,
                        sender: sockets.entries[sid].addr,
                        rights_count: req.rights_count,
                        sender_pid: vpid,
                        sender_uid: creds.user.real,
                        sender_gid: creds.group.real,
                    };
                    for i in req.rights_count {
                        qm.rights[i] = req.rights[i];
                        req.rights[i] = -1;
                    }
                    req.rights_count = 0;
                    knix_unix_sockets::msg_push(sockets, peer, qm);
                }
                req.completed += used;
            }
            if !fault && !nonblock && (req.completed as u64) < req.length { return WAIT; }
            return req.completed;
        }

        // SOCK_DGRAM or SOCK_SEQPACKET
        var target_id: i64 = -1;
        if kind == .SeqPacket {
            if sockets.entries[sid].state != .Connected && !sockets.entries[sid].peer_closed {
                return knix_abi::ERR_NOTCONN;
            }
            target_id = sockets.entries[sid].peer;
            if sockets.entries[sid].shut_wr || sockets.entries[sid].peer_closed ||
               !knix_unix_sockets::valid_id(sockets, target_id) || sockets.entries[target_id].shut_rd {
                if !nosig { knix_linux_signal::send(group_pid, pid, SIGPIPE); }
                return knix_abi::ERR_PIPE;
            }
        } else {
            if sockets.entries[sid].shut_wr {
                if !nosig { knix_linux_signal::send(group_pid, pid, SIGPIPE); }
                return knix_abi::ERR_PIPE;
            }
            if req.has_dest {
                if sockets.entries[sid].peer >= 0 { return knix_abi::ERR_ISCONN; }
                let tid, lerr = lookup_target(ro_mounts, sockets, req.dest);
                if lerr < 0 { return lerr; }
                if sockets.entries[tid].kind != .Datagram { return knix_abi::ERR_PROTOTYPE; }
                target_id = tid;
            } else {
                if sockets.entries[sid].peer_closed { return knix_abi::ERR_CONNREFUSED; }
                if sockets.entries[sid].peer < 0 { return knix_abi::ERR_DESTADDRREQ; }
                target_id = sockets.entries[sid].peer;
                if !knix_unix_sockets::valid_id(sockets, target_id) { return knix_abi::ERR_CONNREFUSED; }
            }
            if sockets.entries[target_id].shut_rd { return knix_abi::ERR_CONNREFUSED; }
        }
        if req.length > (knix_unix_sockets::BUFFER_CAPACITY as u64) { return knix_abi::ERR_MSGSIZE; }
        let need = req.length as i64;
        if !knix_unix_sockets::msg_can_push(sockets, target_id) || knix_unix_sockets::rx_room(sockets, target_id) < need {
            return if nonblock { knix_abi::ERR_AGAIN } else { WAIT };
        }
        var tmp: u8[>..] = [];
        if need > 0 {
            tmp.resize(need, 0);
            let used, fault = copy_from_guest_spans(pid, memory, spans, 0, tmp[..]);
            if fault || used != need { return knix_abi::ERR_FAULT; }
            if !knix_unix_sockets::rx_append(sockets, target_id, tmp[..]) { return knix_abi::ERR_IO; }
        }
        var qm = knix_unix_sockets::QueuedMessage {
            payload_len: need,
            sender: sockets.entries[sid].addr,
            rights_count: req.rights_count,
            sender_pid: vpid,
            sender_uid: creds.user.real,
            sender_gid: creds.group.real,
        };
        for i in req.rights_count {
            qm.rights[i] = req.rights[i];
            req.rights[i] = -1;
        }
        req.rights_count = 0;
        knix_unix_sockets::msg_push(sockets, target_id, qm);
        return need;
    }

    // Receive path (SYS_READ / SYS_READV / SYS_RECVFROM / SYS_RECVMSG)
    let peek = (req.msg_flags & MSG_PEEK) != 0;
    let waitall = (req.msg_flags & MSG_WAITALL) != 0 && !nonblock && !peek;
    let trunc_flag = (req.msg_flags & MSG_TRUNC) != 0;

    if kind == .Stream {
        if sockets.entries[sid].state == .Listening { return knix_abi::ERR_INVAL; }
        if sockets.entries[sid].state != .Connected && !sockets.entries[sid].peer_closed {
            return knix_abi::ERR_NOTCONN;
        }
        if req.length == 0 {
            if req.is_msg {
                var flags_out: u32 = 0;
                let crc = deliver_recv_control(pid, memory, table, ro_mounts, sockets, req, false,
                                               knix_unix_sockets::QueuedMessage {}, false, peek, flags_out);
                if crc < 0 { return crc; }
            }
            return 0;
        }
        let avail = knix_unix_sockets::rx_available(sockets, sid);
        let peer = sockets.entries[sid].peer;
        let peer_eof = sockets.entries[sid].shut_rd || sockets.entries[sid].peer_closed ||
                       !knix_unix_sockets::valid_id(sockets, peer) || sockets.entries[peer].shut_wr;
        if avail == 0 {
            if peer_eof {
                if req.completed > 0 { return req.completed; }
                if req.is_msg {
                    var flags_out: u32 = 0;
                    let crc = deliver_recv_control(pid, memory, table, ro_mounts, sockets, req, false,
                                                   knix_unix_sockets::QueuedMessage {}, false, peek, flags_out);
                    if crc < 0 { return crc; }
                }
                return 0;
            }
            return if nonblock { knix_abi::ERR_AGAIN } else { WAIT };
        }
        var want = min(req.length - (req.completed as u64), avail as u64) as i64;
        var has_cmsg = false;
        var cmsg = knix_unix_sockets::QueuedMessage {};
        let hm, found_m = knix_unix_sockets::msg_peek(sockets, sid);
        if found_m {
            let cur_pos = sockets.entries[sid].rx_total_read;
            if cur_pos < hm.stream_start {
                let before = (hm.stream_start - cur_pos) as i64;
                if before < want { want = before; }
            } else if cur_pos == hm.stream_start {
                has_cmsg = true;
                cmsg = hm;
                if hm.payload_len < want { want = hm.payload_len; }
            }
        }
        var tmp: u8[>..] = [];
        tmp.resize(want, 0);
        let got = knix_unix_sockets::rx_peek(sockets, sid, tmp[..]);
        let copied = write_to_guest_spans(pid, memory, spans, req.completed as u64, tmp[..got]);
        if copied <= 0 { return knix_abi::ERR_FAULT; }

        if req.is_recvfrom && req.addr_ptr != 0 {
            let paddr = if knix_unix_sockets::valid_id(sockets, peer) { sockets.entries[peer].addr }
                        else { knix_unix_sockets::UnixAddress {} };
            let erc = encode_sockaddr(pid, memory, paddr, req.addr_ptr, req.addrlen_ptr);
            if erc < 0 { return erc; }
        }
        if req.is_msg {
            if req.addr_ptr != 0 && req.msg_namelen > 0 {
                var out_nlen: i64 = 0;
                var nraw: u8[4] = [0; 4];
                knix_stat::put_field(nraw[..], 0, 0, 4);
                let _ = out_nlen;
                if knix_memory::write(pid, req.msghdr_ptr + 8, nraw[..]) != 4 { return knix_abi::ERR_FAULT; }
            }
            var flags_out: u32 = 0;
            let crc = deliver_recv_control(pid, memory, table, ro_mounts, sockets, req,
                                           sockets.entries[sid].passcred, cmsg, has_cmsg, peek, flags_out);
            if crc < 0 { return crc; }
        } else if !peek && has_cmsg && cmsg.rights_count > 0 {
            // Discarded SCM_RIGHTS on plain read()/recvfrom().
            for i in cmsg.rights_count {
                let idx = cmsg.rights[i];
                if idx >= 0 {
                    let prev = table.descriptions[idx];
                    knix_resources::release_description(table, idx);
                    if prev.references == 1 { knix_io::release_description_resource(ro_mounts, table, sockets, prev); }
                }
            }
        }
        if !peek {
            knix_unix_sockets::rx_consume(sockets, sid, copied);
            if has_cmsg { knix_unix_sockets::msg_pop(sockets, sid); }
        }
        req.completed += copied;
        if waitall && !has_cmsg && (req.completed as u64) < req.length { return WAIT; }
        return req.completed;
    }

    // SOCK_DGRAM / SOCK_SEQPACKET receive
    if kind == .SeqPacket {
        if sockets.entries[sid].state == .Listening { return knix_abi::ERR_INVAL; }
        if sockets.entries[sid].state != .Connected && !sockets.entries[sid].peer_closed {
            return knix_abi::ERR_NOTCONN;
        }
    }
    let msg, has_msg = knix_unix_sockets::msg_peek(sockets, sid);
    if !has_msg {
        let peer = sockets.entries[sid].peer;
        let eof = sockets.entries[sid].shut_rd ||
                  (kind == .SeqPacket && (sockets.entries[sid].peer_closed ||
                                          !knix_unix_sockets::valid_id(sockets, peer) || sockets.entries[peer].shut_wr));
        if eof {
            if req.is_msg {
                var flags_out: u32 = 0;
                let crc = deliver_recv_control(pid, memory, table, ro_mounts, sockets, req, false,
                                               knix_unix_sockets::QueuedMessage {}, false, peek, flags_out);
                if crc < 0 { return crc; }
            }
            return 0;
        }
        return if nonblock { knix_abi::ERR_AGAIN } else { WAIT };
    }
    let copy_want = min(req.length, msg.payload_len as u64) as i64;
    if copy_want > 0 {
        var tmp: u8[>..] = [];
        tmp.resize(copy_want, 0);
        let got = knix_unix_sockets::rx_peek(sockets, sid, tmp[..]);
        let copied = write_to_guest_spans(pid, memory, spans, 0, tmp[..got]);
        if copied <= 0 { return knix_abi::ERR_FAULT; }
    }
    if req.is_recvfrom && req.addr_ptr != 0 {
        let erc = encode_sockaddr(pid, memory, msg.sender, req.addr_ptr, req.addrlen_ptr);
        if erc < 0 { return erc; }
    }
    var flags_out: u32 = if copy_want < msg.payload_len { MSG_TRUNC as u32 } else { 0 };
    if req.is_msg {
        if req.addr_ptr != 0 && req.msg_namelen > 0 {
            var full_nlen: i64 = 0;
            if msg.sender.kind != .None {
                let nrc = encode_sockaddr_direct(pid, memory, msg.sender, req.addr_ptr, req.msg_namelen, full_nlen);
                if nrc < 0 { return nrc; }
            }
            var nraw: u8[4] = [0; 4];
            knix_stat::put_field(nraw[..], 0, full_nlen as u64, 4);
            if knix_memory::write(pid, req.msghdr_ptr + 8, nraw[..]) != 4 { return knix_abi::ERR_FAULT; }
        }
        let crc = deliver_recv_control(pid, memory, table, ro_mounts, sockets, req,
                                       sockets.entries[sid].passcred, msg, true, peek, flags_out);
        if crc < 0 { return crc; }
    } else if !peek && msg.rights_count > 0 {
        for i in msg.rights_count {
            let idx = msg.rights[i];
            if idx >= 0 {
                let prev = table.descriptions[idx];
                knix_resources::release_description(table, idx);
                if prev.references == 1 { knix_io::release_description_resource(ro_mounts, table, sockets, prev); }
            }
        }
    }
    if !peek {
        knix_unix_sockets::rx_consume(sockets, sid, msg.payload_len);
        knix_unix_sockets::msg_pop(sockets, sid);
    }
    return if trunc_flag { msg.payload_len } else { copy_want };
}

fn park_or_finish(pid: i32, group_pid: i32, wslot: i64, memory: const knix_execution::GuestMemory&,
                  table: knix_resources::DescriptorTable&, ro_mounts: knix_ro_mount_io::HostMounts&,
                  sockets: knix_unix_sockets::UnixSockets&, rt: SocketRuntime&,
                  creds: knix_policy::Credentials, vpid: i32, wait: SocketWait) -> i64, i64 {
    knix_resources::retain_description(table, wait.description);
    rt.waits[wslot] = wait;
    rt.active_waits += 1;
    let res = try_wait(pid, group_pid, wslot, memory, table, ro_mounts, sockets, rt, creds, vpid);
    if res == WAIT {
        let sid = table.descriptions[wait.description].resource;
        if knix_unix_sockets::valid_id(sockets, sid) {
            let to_us = if wait.op == .Recv || wait.op == .Accept { sockets.entries[sid].rcvtimeo_us }
                        else { sockets.entries[sid].sndtimeo_us };
            if to_us > 0 { rt.waits[wslot].deadline_ns = clock_ns() + to_us * 1000; }
        }
        return 0, wslot;
    }
    finish_wait(rt, wslot, table, ro_mounts, sockets);
    return res, -1;
}

fn submit_io(pid: i32, group_pid: i32, proc_idx: i64, thread_slot: i64, memory: const knix_execution::GuestMemory&,
             table: knix_resources::DescriptorTable&, ro_mounts: knix_ro_mount_io::HostMounts&,
             sockets: knix_unix_sockets::UnixSockets&, rt: SocketRuntime&, creds: knix_policy::Credentials,
             vpid: i32, desc_idx: i64, call: u64, arg1: u64, arg2: u64) -> i64, i64 {
    let wslot = alloc_wait(rt, thread_slot);
    if wslot < 0 { return knix_abi::ERR_AGAIN, -1; }
    let reading = call == knix_abi::SYS_READ || call == knix_abi::SYS_READV;
    let is_vec = call == knix_abi::SYS_READV || call == knix_abi::SYS_WRITEV;
    var length = min(arg2, MAX_RW_COUNT);
    var vec_count: i64 = 0;
    if is_vec {
        var spans: SocketSpan[>..] = [];
        let rc = load_iov(pid, memory, arg1, arg2, spans);
        if rc < 0 { return rc, -1; }
        length = save_spans(rt, wslot, spans[..]);
        vec_count = spans.len;
    }
    let w = SocketWait {
        op: if reading { .Recv } else { .Send },
        proc_idx: proc_idx,
        thread_slot: thread_slot,
        description: desc_idx,
        syscall_op: call,
        address: arg1,
        length: length,
        vector_count: vec_count,
        is_vec: is_vec,
    };
    return park_or_finish(pid, group_pid, wslot, memory, table, ro_mounts, sockets, rt, creds, vpid, w);
}

fn handle_getsockopt(pid: i32, memory: const knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
                     sockets: knix_unix_sockets::UnixSockets&, fd_raw: u64, level: u64, optname: u64,
                     val_ptr: u64, len_ptr: u64) -> i64 {
    let desc_idx, err = require_socket(table, fd_raw);
    if err < 0 { return err; }
    if (level & 0xffffffff) != SOL_SOCKET { return knix_abi::ERR_NOPROTOOPT; }
    if len_ptr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { len_ptr }, knix_execution::CAN_WRITE) < 4 {
        return knix_abi::ERR_FAULT;
    }
    var lraw: u8[4] = [0; 4];
    if knix_memory::read(pid, len_ptr, lraw[..]) != 4 { return knix_abi::ERR_FAULT; }
    let cap = knix_elf::le32(lraw[..], 0) as! i32;
    if cap < 0 { return knix_abi::ERR_INVAL; }
    let sid = table.descriptions[desc_idx].resource;
    let s: knix_unix_sockets::UnixSocket& = sockets.entries[sid];
    let opt = optname & 0xffffffff;
    var out: u8[16] = [0; 16];
    var out_len: i64 = 4;
    if opt == SO_REUSEADDR { knix_stat::put_field(out[..], 0, if s.reuseaddr { 1 } else { 0 }, 4); }
    else if opt == SO_TYPE { knix_stat::put_field(out[..], 0, type_code(s.kind), 4); }
    else if opt == SO_ERROR {
        knix_stat::put_field(out[..], 0, s.so_error as! u64, 4);
        s.so_error = 0;
    } else if opt == SO_SNDBUF { knix_stat::put_field(out[..], 0, s.sndbuf, 4); }
    else if opt == SO_RCVBUF { knix_stat::put_field(out[..], 0, s.rcvbuf, 4); }
    else if opt == SO_KEEPALIVE { knix_stat::put_field(out[..], 0, if s.keepalive { 1 } else { 0 }, 4); }
    else if opt == SO_LINGER { out_len = 8; }
    else if opt == SO_PASSCRED { knix_stat::put_field(out[..], 0, if s.passcred { 1 } else { 0 }, 4); }
    else if opt == SO_PEERCRED {
        out_len = 12;
        if s.state == .Connected || s.peer_closed {
            knix_stat::put_field(out[..], 0, s.peer_pid as! u64, 4);
            knix_stat::put_field(out[..], 4, s.peer_uid, 4);
            knix_stat::put_field(out[..], 8, s.peer_gid, 4);
        } else {
            knix_stat::put_field(out[..], 0, 0, 4);
            knix_stat::put_field(out[..], 4, 0xffffffff, 4);
            knix_stat::put_field(out[..], 8, 0xffffffff, 4);
        }
    } else if opt == SO_RCVTIMEO || opt == SO_SNDTIMEO {
        out_len = 16;
        let us = if opt == SO_RCVTIMEO { s.rcvtimeo_us } else { s.sndtimeo_us };
        knix_stat::put_field(out[..], 0, (us / 1_000_000) as u64, 8);
        knix_stat::put_field(out[..], 8, (us % 1_000_000) as u64, 8);
    }
    else if opt == SO_ACCEPTCONN { knix_stat::put_field(out[..], 0, if s.state == .Listening { 1 } else { 0 }, 4); }
    else if opt == SO_PROTOCOL { knix_stat::put_field(out[..], 0, 0, 4); }
    else if opt == SO_DOMAIN { knix_stat::put_field(out[..], 0, knix_unix_sockets::AF_UNIX, 4); }
    else { return knix_abi::ERR_NOPROTOOPT; }

    let copy_len = min(cap as i64, out_len);
    if copy_len > 0 {
        if val_ptr == 0 ||
           knix_execution::accessible(memory, knix_execution::GuestAddress { val_ptr }, knix_execution::CAN_WRITE) < (copy_len as u64) ||
           knix_memory::write(pid, val_ptr, out[..copy_len]) != copy_len {
            return knix_abi::ERR_FAULT;
        }
    }
    knix_stat::put_field(lraw[..], 0, copy_len as u64, 4);
    return if knix_memory::write(pid, len_ptr, lraw[..]) == 4 { 0 } else { knix_abi::ERR_FAULT };
}

fn handle_setsockopt(pid: i32, memory: const knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
                     sockets: knix_unix_sockets::UnixSockets&, fd_raw: u64, level: u64, optname: u64,
                     val_ptr: u64, optlen_raw: u64) -> i64 {
    let desc_idx, err = require_socket(table, fd_raw);
    if err < 0 { return err; }
    if (level & 0xffffffff) != SOL_SOCKET { return knix_abi::ERR_NOPROTOOPT; }
    let optlen = (optlen_raw & 0xffffffff) as! i32;
    if optlen < 0 { return knix_abi::ERR_INVAL; }
    let sid = table.descriptions[desc_idx].resource;
    let s: knix_unix_sockets::UnixSocket& = sockets.entries[sid];
    let opt = optname & 0xffffffff;
    if opt == SO_REUSEADDR || opt == SO_KEEPALIVE || opt == SO_PASSCRED || opt == SO_SNDBUF || opt == SO_RCVBUF {
        if optlen < 4 { return knix_abi::ERR_INVAL; }
        if val_ptr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { val_ptr }, knix_execution::CAN_READ) < 4 {
            return knix_abi::ERR_FAULT;
        }
        var raw: u8[4] = [0; 4];
        if knix_memory::read(pid, val_ptr, raw[..]) != 4 { return knix_abi::ERR_FAULT; }
        let v = knix_elf::le32(raw[..], 0);
        if opt == SO_REUSEADDR { s.reuseaddr = v != 0; }
        else if opt == SO_KEEPALIVE { s.keepalive = v != 0; }
        else if opt == SO_PASSCRED { s.passcred = v != 0; }
        else if opt == SO_SNDBUF { s.sndbuf = min(262144, max(4096, v as i64)) as u32; }
        else { s.rcvbuf = min(262144, max(4096, v as i64)) as u32; }
        return 0;
    }
    if opt == SO_LINGER {
        if optlen < 8 { return knix_abi::ERR_INVAL; }
        if val_ptr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { val_ptr }, knix_execution::CAN_READ) < 8 {
            return knix_abi::ERR_FAULT;
        }
        return 0;
    }
    if opt == SO_RCVTIMEO || opt == SO_SNDTIMEO {
        if optlen < 16 { return knix_abi::ERR_INVAL; }
        if val_ptr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { val_ptr }, knix_execution::CAN_READ) < 16 {
            return knix_abi::ERR_FAULT;
        }
        var raw: u8[16] = [0; 16];
        if knix_memory::read(pid, val_ptr, raw[..]) != 16 { return knix_abi::ERR_FAULT; }
        let sec = knix_elf::le64(raw[..], 0) as! i64;
        let usec = knix_elf::le64(raw[..], 8) as! i64;
        if usec < 0 || usec >= 1_000_000 { return -33; }
        var total_us: i64 = 0;
        if sec > 0 || (sec == 0 && usec > 0) {
            let clamped = if sec > 9_000_000 { 9_000_000 } else { sec };
            total_us = clamped * 1_000_000 + usec;
        }
        if opt == SO_RCVTIMEO { s.rcvtimeo_us = total_us; }
        else { s.sndtimeo_us = total_us; }
        return 0;
    }
    return knix_abi::ERR_NOPROTOOPT;
}

fn dispatch(pid: i32, group_pid: i32, proc_idx: i64, thread_slot: i64, memory: const knix_execution::GuestMemory&,
            table: knix_resources::DescriptorTable&, ro_mounts: knix_ro_mount_io::HostMounts&,
            fs: const knix_io::ProcessFs&, sockets: knix_unix_sockets::UnixSockets&,
            rt: SocketRuntime&, creds: knix_policy::Credentials, vpid: i32, frame: const u64[:]) -> i64, i64 {
    let call = frame[0];
    if call == knix_abi::SYS_SOCKET {
        return create_socket(table, sockets, creds, vpid, frame[1], frame[2], frame[3]), -1;
    }
    if call == knix_abi::SYS_SOCKETPAIR {
        return create_socketpair(pid, memory, table, sockets, creds, vpid, frame[1], frame[2], frame[3], frame[4]), -1;
    }
    if call == knix_abi::SYS_BIND {
        return handle_bind(pid, memory, table, ro_mounts, fs, sockets, frame[1], frame[2], frame[3]), -1;
    }
    if call == knix_abi::SYS_LISTEN {
        let desc_idx, err = require_socket(table, frame[1]);
        if err < 0 { return err, -1; }
        return knix_unix_sockets::listen_socket(sockets, table.descriptions[desc_idx].resource,
            (frame[2] & 0xffffffff) as! i32, vpid, creds.user.effective, creds.group.effective), -1;
    }
    if call == knix_abi::SYS_SHUTDOWN {
        let desc_idx, err = require_socket(table, frame[1]);
        if err < 0 { return err, -1; }
        return knix_unix_sockets::shutdown_socket(sockets, table.descriptions[desc_idx].resource, frame[2] & 0xffffffff), -1;
    }
    if call == knix_abi::SYS_GETSOCKNAME || call == knix_abi::SYS_GETPEERNAME {
        let desc_idx, err = require_socket(table, frame[1]);
        if err < 0 { return err, -1; }
        let sid = table.descriptions[desc_idx].resource;
        if call == knix_abi::SYS_GETSOCKNAME {
            return encode_sockaddr(pid, memory, sockets.entries[sid].addr, frame[2], frame[3]), -1;
        }
        let peer = sockets.entries[sid].peer;
        if peer < 0 || !knix_unix_sockets::valid_id(sockets, peer) { return knix_abi::ERR_NOTCONN, -1; }
        return encode_sockaddr(pid, memory, sockets.entries[peer].addr, frame[2], frame[3]), -1;
    }
    if call == knix_abi::SYS_GETSOCKOPT {
        return handle_getsockopt(pid, memory, table, sockets, frame[1], frame[2], frame[3], frame[4], frame[5]), -1;
    }
    if call == knix_abi::SYS_SETSOCKOPT {
        return handle_setsockopt(pid, memory, table, sockets, frame[1], frame[2], frame[3], frame[4], frame[5]), -1;
    }
    let wslot = alloc_wait(rt, thread_slot);
    if wslot < 0 { return knix_abi::ERR_AGAIN, -1; }
    if call == knix_abi::SYS_ACCEPT || call == knix_abi::SYS_ACCEPT4 {
        let desc_idx, err = require_socket(table, frame[1]);
        if err < 0 { return err, -1; }
        let flags = if call == knix_abi::SYS_ACCEPT4 { frame[4] & 0xffffffff } else { 0 };
        if (flags & ~(knix_unix_sockets::SOCK_NONBLOCK | knix_unix_sockets::SOCK_CLOEXEC)) != 0 {
            return knix_abi::ERR_INVAL, -1;
        }
        let sid = table.descriptions[desc_idx].resource;
        if sockets.entries[sid].kind == .Datagram { return knix_abi::ERR_OPNOTSUPP, -1; }
        if sockets.entries[sid].state != .Listening { return knix_abi::ERR_INVAL, -1; }
        let w = SocketWait {
            op: .Accept,
            proc_idx: proc_idx,
            thread_slot: thread_slot,
            description: desc_idx,
            syscall_op: call,
            accept_flags: flags,
            addr_ptr: frame[2],
            addrlen_ptr: frame[3],
        };
        return park_or_finish(pid, group_pid, wslot, memory, table, ro_mounts, sockets, rt, creds, vpid, w);
    }
    if call == knix_abi::SYS_CONNECT {
        let desc_idx, err = require_socket(table, frame[1]);
        if err < 0 { return err, -1; }
        let sid = table.descriptions[desc_idx].resource;
        let is_dgram = sockets.entries[sid].kind == .Datagram;
        var addr = knix_unix_sockets::UnixAddress {};
        var is_unspec = false;
        let drc = decode_sockaddr(pid, memory, fs, frame[2], frame[3], false, is_dgram, addr, is_unspec);
        if drc < 0 { return drc, -1; }
        if is_dgram {
            if is_unspec {
                sockets.entries[sid].peer = -1;
                sockets.entries[sid].peer_closed = false;
                return 0, -1;
            }
            let tid, lerr = lookup_target(ro_mounts, sockets, addr);
            if lerr < 0 { return lerr, -1; }
            if sockets.entries[tid].kind != .Datagram { return knix_abi::ERR_PROTOTYPE, -1; }
            sockets.entries[sid].peer = tid;
            sockets.entries[sid].peer_closed = false;
            return 0, -1;
        }
        if sockets.entries[sid].state == .Connected { return knix_abi::ERR_ISCONN, -1; }
        if sockets.entries[sid].state == .Listening { return knix_abi::ERR_INVAL, -1; }
        let w = SocketWait {
            op: .Connect,
            proc_idx: proc_idx,
            thread_slot: thread_slot,
            description: desc_idx,
            syscall_op: call,
            has_dest: true,
            dest: addr,
        };
        return park_or_finish(pid, group_pid, wslot, memory, table, ro_mounts, sockets, rt, creds, vpid, w);
    }
    if call == knix_abi::SYS_SENDTO {
        let desc_idx, err = require_socket(table, frame[1]);
        if err < 0 { return err, -1; }
        var has_dest = false;
        var dest = knix_unix_sockets::UnixAddress {};
        if frame[5] != 0 && (frame[6] & 0xffffffff) != 0 {
            let sid = table.descriptions[desc_idx].resource;
            if sockets.entries[sid].kind != .Datagram {
                return if sockets.entries[sid].state == .Connected { knix_abi::ERR_ISCONN } else { knix_abi::ERR_OPNOTSUPP }, -1;
            }
            var unspec = false;
            let drc = decode_sockaddr(pid, memory, fs, frame[5], frame[6], false, false, dest, unspec);
            if drc < 0 { return drc, -1; }
            has_dest = true;
        }
        let w = SocketWait {
            op: .Send,
            proc_idx: proc_idx,
            thread_slot: thread_slot,
            description: desc_idx,
            syscall_op: call,
            address: frame[2],
            length: min(frame[3], MAX_RW_COUNT),
            msg_flags: frame[4] & 0xffffffff,
            has_dest: has_dest,
            dest: dest,
        };
        return park_or_finish(pid, group_pid, wslot, memory, table, ro_mounts, sockets, rt, creds, vpid, w);
    }
    if call == knix_abi::SYS_RECVFROM {
        let desc_idx, err = require_socket(table, frame[1]);
        if err < 0 { return err, -1; }
        let w = SocketWait {
            op: .Recv,
            proc_idx: proc_idx,
            thread_slot: thread_slot,
            description: desc_idx,
            syscall_op: call,
            address: frame[2],
            length: min(frame[3], MAX_RW_COUNT),
            msg_flags: frame[4] & 0xffffffff,
            addr_ptr: frame[5],
            addrlen_ptr: frame[6],
            is_recvfrom: true,
        };
        return park_or_finish(pid, group_pid, wslot, memory, table, ro_mounts, sockets, rt, creds, vpid, w);
    }
    if call == knix_abi::SYS_SENDMSG || call == knix_abi::SYS_RECVMSG {
        let desc_idx, err = require_socket(table, frame[1]);
        if err < 0 { return err, -1; }
        let hdr_ptr = frame[2];
        let need_perm = if call == knix_abi::SYS_RECVMSG { knix_execution::CAN_WRITE } else { knix_execution::CAN_READ };
        if hdr_ptr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { hdr_ptr }, need_perm) < 56 {
            return knix_abi::ERR_FAULT, -1;
        }
        var raw: u8[56] = [0; 56];
        if knix_memory::read(pid, hdr_ptr, raw[..]) != 56 { return knix_abi::ERR_FAULT, -1; }
        let msg_name = knix_elf::le64(raw[..], 0);
        let msg_namelen = knix_elf::le32(raw[..], 8) as u64;
        let msg_iov = knix_elf::le64(raw[..], 16);
        let msg_iovlen = knix_elf::le64(raw[..], 24);
        let msg_control = knix_elf::le64(raw[..], 32);
        let msg_controllen = knix_elf::le64(raw[..], 40);
        var spans: SocketSpan[>..] = [];
        let irc = load_iov(pid, memory, msg_iov, msg_iovlen, spans);
        if irc < 0 { return irc, -1; }
        let total = save_spans(rt, wslot, spans[..]);
        var w = SocketWait {
            op: if call == knix_abi::SYS_RECVMSG { .Recv } else { .Send },
            proc_idx: proc_idx,
            thread_slot: thread_slot,
            description: desc_idx,
            syscall_op: call,
            length: total,
            vector_count: spans.len,
            msg_flags: frame[3] & 0xffffffff,
            addr_ptr: msg_name,
            msghdr_ptr: hdr_ptr,
            msg_namelen: min(msg_namelen, 110) as i64,
            control_ptr: msg_control,
            control_len: min(msg_controllen, MAX_CONTROL as u64) as i64,
            is_vec: true,
            is_msg: true,
        };
        if call == knix_abi::SYS_SENDMSG {
            if msg_name != 0 && msg_namelen != 0 {
                let sid = table.descriptions[desc_idx].resource;
                if sockets.entries[sid].kind != .Datagram {
                    return if sockets.entries[sid].state == .Connected { knix_abi::ERR_ISCONN } else { knix_abi::ERR_OPNOTSUPP }, -1;
                }
                var unspec = false;
                let drc = decode_sockaddr(pid, memory, fs, msg_name, msg_namelen, false, false, w.dest, unspec);
                if drc < 0 { return drc, -1; }
                w.has_dest = true;
            }
            let crc = parse_send_control(pid, memory, table, ro_mounts, sockets, msg_control, msg_controllen, w);
            if crc < 0 { return crc, -1; }
        }
        return park_or_finish(pid, group_pid, wslot, memory, table, ro_mounts, sockets, rt, creds, vpid, w);
    }
    return knix_abi::ERR_NOSYS, -1;
}

fn interrupt_wait(threads: knix_execution::ThreadGroup&, actions: const knix_execution::SignalActions&,
                  table: knix_resources::DescriptorTable&, ro_mounts: knix_ro_mount_io::HostMounts&,
                  sockets: knix_unix_sockets::UnixSockets&, rt: SocketRuntime&, wslot: i64, tslot: i64,
                  sock_slots: i64[knix_execution::THREAD_LIMIT]&,
                  reply_restart: u64[knix_execution::THREAD_LIMIT]&, sig: i64) {
    let completed = rt.waits[wslot].completed;
    let op = rt.waits[wslot].syscall_op;
    finish_wait(rt, wslot, table, ro_mounts, sockets);
    sock_slots[tslot] = -1;
    if completed > 0 {
        threads.entries[tslot].reply = completed;
        reply_restart[tslot] = 0;
    } else if (actions.flags[sig] & knix_execution::RESTART) != 0 {
        threads.entries[tslot].reply = knix_abi::RESTART_SYSCALL;
        reply_restart[tslot] = op;
    } else {
        threads.entries[tslot].reply = knix_abi::ERR_INTR;
        reply_restart[tslot] = 0;
    }
    threads.entries[tslot].reply_pending = true;
}

fn wake_waiters(proc_idx: i64, group_pid: i32, threads: knix_execution::ThreadGroup&,
                actions: const knix_execution::SignalActions&, memory: const knix_execution::GuestMemory&,
                table: knix_resources::DescriptorTable&, ro_mounts: knix_ro_mount_io::HostMounts&,
                sockets: knix_unix_sockets::UnixSockets&, rt: SocketRuntime&,
                identities: const knix_policy::Credentials[:], vpid: i32,
                sock_slots: i64[knix_execution::THREAD_LIMIT]&,
                reply_restart: u64[knix_execution::THREAD_LIMIT]&) -> i32 {
    if !has_waits(rt) { return 0; }
    var progressed = true;
    while progressed && has_waits(rt) {
        progressed = false;
        var shared_w: i64 = -1;
        var shared_t: i64 = -1;
        var shared_sig: i64 = 0;
        var now_ns: i64 = 0;
        for wslot in rt.waits.len {
            if rt.waits[wslot].op == .None || rt.waits[wslot].proc_idx != proc_idx { continue; }
            let tslot = rt.waits[wslot].thread_slot;
            if threads.entries[tslot].id == 0 { continue; }
            let target = threads.entries[tslot].kernel_id;
            let res = try_wait(target, group_pid, wslot, memory, table, ro_mounts, sockets, rt, identities[tslot], vpid);
            if res != WAIT {
                finish_wait(rt, wslot, table, ro_mounts, sockets);
                sock_slots[tslot] = -1;
                threads.entries[tslot].reply = res;
                threads.entries[tslot].reply_pending = true;
                reply_restart[tslot] = 0;
                progressed = true;
                continue;
            }
            if rt.waits[wslot].deadline_ns > 0 {
                if now_ns == 0 { now_ns = clock_ns(); }
                if now_ns >= rt.waits[wslot].deadline_ns {
                    let done = if rt.waits[wslot].completed > 0 { rt.waits[wslot].completed } else { knix_abi::ERR_AGAIN };
                    finish_wait(rt, wslot, table, ro_mounts, sockets);
                    sock_slots[tslot] = -1;
                    threads.entries[tslot].reply = done;
                    threads.entries[tslot].reply_pending = true;
                    reply_restart[tslot] = 0;
                    progressed = true;
                    continue;
                }
            }
            var pending: u64 = 0;
            let status = knix_linux_signal::pending(target, 0, pending);
            if status < 0 { return status; }
            let sig = knix_execution::interrupting_signal(actions, pending);
            if sig != 0 {
                interrupt_wait(threads, actions, table, ro_mounts, sockets, rt, wslot, tslot, sock_slots, reply_restart, sig);
                progressed = true;
            } else if shared_t < 0 {
                let sh = knix_linux_signal::pending(target, 1, pending);
                if sh < 0 { return sh; }
                let ssig = knix_execution::interrupting_signal(actions, pending);
                if ssig != 0 { shared_w = wslot; shared_t = tslot; shared_sig = ssig; }
            }
        }
        if shared_t >= 0 {
            interrupt_wait(threads, actions, table, ro_mounts, sockets, rt, shared_w, shared_t, sock_slots, reply_restart, shared_sig);
            progressed = true;
        }
    }
    return 0;
}

fn cancel_wait(rt: SocketRuntime&, table: knix_resources::DescriptorTable&,
               ro_mounts: knix_ro_mount_io::HostMounts&, sockets: knix_unix_sockets::UnixSockets&, wslot: i64) {
    if wslot >= 0 && wslot < rt.waits.len && rt.waits[wslot].op != .None { finish_wait(rt, wslot, table, ro_mounts, sockets); }
}
