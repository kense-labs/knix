import application.guest_netlink;
import shim.linux_netlink;
import platform.windows_workspace_transport;
import std;
import application.file_calls;
import application.windows_code;
import application.windows_io;
import application.windows_paths;
import application.windows_threads;
import application.windows_workspace_files;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.policy.credentials;
import domain.resources.descriptor_table;
import domain.resources.unix_sockets;
import domain.resources.virtual_files;
import platform.windows_api;
import shim.elf64;
import shim.linux_stat;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;

namespace knix_windows_sockets;
namespace nl = knix_linux_netlink;
namespace guest_nl = knix_guest_netlink;
namespace transport = knix_workspace_transport;
namespace paths = knix_windows_paths;
namespace workspace = knix_workspace_files;

let WAIT: i64 = -4096;
let WAIT_LIMIT: i64 = 64;
let MAX_IOV: i64 = knix_windows_io::MAX_IOV;
let MAX_RW_COUNT: u64 = knix_windows_io::MAX_RW_COUNT;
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

enum WaitOp { None, Accept, Connect, Recv, Send }

struct SocketWait {
    op: WaitOp = .None,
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
    deadline_ms: i64 = 0,
}

root struct SocketRuntime {
    interface_mask: i64 = -1,
    waits: SocketWait[>..] = [],
    vectors: knix_windows_io::WriteSpan[>..] = [],
    active: i64 = 0,
}

fn is_socket_call(call: u64) -> bool {
    return call == knix_abi::SYS_SOCKET || call == knix_abi::SYS_SOCKETPAIR ||
           call == knix_abi::SYS_BIND || call == knix_abi::SYS_LISTEN ||
           call == knix_abi::SYS_ACCEPT || call == knix_abi::SYS_ACCEPT4 ||
           call == knix_abi::SYS_CONNECT || call == knix_abi::SYS_GETSOCKNAME ||
           call == knix_abi::SYS_GETPEERNAME || call == knix_abi::SYS_SENDTO ||
           call == knix_abi::SYS_RECVFROM || call == knix_abi::SYS_SENDMSG ||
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

fn canonical_workspace_path(mount: const workspace::Mount&, token: u64, leaf: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var rel: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let size = workspace::guest_path(mount, token, rel[..]);
    if size < 0 { return false; }
    out.append(rel[..size]);
    if leaf.len > 0 {
        if out[..] != "/" { out.push(47); }
        out.append(leaf);
    }
    return out.len > 0 && out.len < knix_unix_sockets::MAX_ADDR_LEN;
}

fn reap(sockets: knix_unix_sockets::UnixSockets&, table: knix_resources::DescriptorTable&) {
    if sockets.entries.len == 0 { return; }
    var changed = true;
    while changed {
        changed = false;
        var live: bool[knix_unix_sockets::SOCKET_LIMIT] = [false; knix_unix_sockets::SOCKET_LIMIT];
        for desc in table.descriptions {
            if desc.references > 0 && desc.kind == .UnixSocket &&
               desc.resource >= 0 && desc.resource < sockets.entries.len {
                live[desc.resource] = true;
            }
        }
        // Unaccepted server sockets sit in a live listener's accept queue until accept() installs an fd.
        for sid in sockets.entries.len {
            if !live[sid] || sockets.entries[sid].state != .Listening { continue; }
            let l: const knix_unix_sockets::UnixSocket& = sockets.entries[sid];
            let base = sid * knix_unix_sockets::BACKLOG_LIMIT;
            for k in l.accept_count {
                let srv = sockets.accepts[base + ((l.accept_head + k) % knix_unix_sockets::BACKLOG_LIMIT)];
                if srv >= 0 && srv < sockets.entries.len { live[srv] = true; }
            }
        }
        var released: i64[>..] = [];
        for sid in sockets.entries.len {
            if sockets.entries[sid].state != .Free && !live[sid] {
                released.clear();
                knix_unix_sockets::close_socket(sockets, sid, released);
                for desc_idx in released {
                    if desc_idx >= 0 { knix_resources::release_description(table, desc_idx); }
                }
                changed = true;
            }
        }
    }
}

fn alloc_wait(rt: SocketRuntime&) -> i64 {
    for i in rt.waits.len {
        if rt.waits[i].op == .None { return i; }
    }
    if rt.waits.len >= WAIT_LIMIT { return -1; }
    let idx = rt.waits.len;
    rt.waits.push(SocketWait {});
    return idx;
}

fn release_wait_rights(wait: SocketWait&, table: knix_resources::DescriptorTable&) {
    for i in wait.rights_count {
        let idx = wait.rights[i];
        if idx >= 0 {
            knix_resources::release_description(table, idx);
            wait.rights[i] = -1;
        }
    }
    wait.rights_count = 0;
}

fn finish_wait(rt: SocketRuntime&, wslot: i64, table: knix_resources::DescriptorTable&,
               sockets: knix_unix_sockets::UnixSockets&) {
    if wslot < 0 || wslot >= rt.waits.len || rt.waits[wslot].op == .None { return; }
    release_wait_rights(rt.waits[wslot], table);
    let desc_idx = rt.waits[wslot].description;
    if desc_idx >= 0 { knix_resources::release_description(table, desc_idx); }
    rt.waits[wslot] = SocketWait {};
    rt.active -= 1;
    reap(sockets, table);
}

fn cancel_wait(rt: SocketRuntime&, wslot: i64, table: knix_resources::DescriptorTable&,
               sockets: knix_unix_sockets::UnixSockets&) {
    finish_wait(rt, wslot, table, sockets);
}

fn read_guest(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
              addr: u64, out: u8[:]) -> bool {
    if out.len == 0 { return true; }
    if addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_READ) < (out.len as u64) {
        return false;
    }
    knix_windows_code::read(code, addr, out);
    return true;
}

fn write_guest(memory: const knix_execution::GuestMemory&, addr: u64, data: const u8[:]) -> bool {
    if data.len == 0 { return true; }
    if addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_WRITE) < (data.len as u64) {
        return false;
    }
    knix_win::copy_native_bytes(addr, data[0], data.len as u64);
    return true;
}

fn require_socket(table: const knix_resources::DescriptorTable&, fd_raw: u64) -> i64, i64 {
    let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { (fd_raw & 0xffffffff) as i64 });
    if desc_idx < 0 { return -1, knix_abi::ERR_BADF; }
    if table.descriptions[desc_idx].kind != .UnixSocket { return -1, knix_abi::ERR_NOTSOCK; }
    return desc_idx, 0;
}

fn fionread_ioctl(memory: const knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
                  sockets: const knix_unix_sockets::UnixSockets&, fd_raw: u64, arg_addr: u64) -> i64 {
    let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { (fd_raw & 0xffffffff) as i64 });
    if desc_idx < 0 { return knix_abi::ERR_BADF; }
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
    return if write_guest(memory, arg_addr, raw[..]) { 0 } else { knix_abi::ERR_FAULT };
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

// Only query the session policy once. No host adapter identifiers cross the broker.
fn interfaces(rt: SocketRuntime&, link: transport::Link) -> i64 {
    if rt.interface_mask >= 0 { return rt.interface_mask; }
    if link.base == 0 { rt.interface_mask = 0; return 0; }
    var empty: u8[0] = [];
    let r = transport::call(link, transport::Request { operation: transport::NET_INTERFACES }, empty[..], empty[..]);
    if r.result < 0 { return r.result; }
    if r.result > 3 { return -5; }
    rt.interface_mask = r.result;
    return rt.interface_mask;
}

fn interface_ioctl(rt: SocketRuntime&, link: transport::Link, memory: const knix_execution::GuestMemory&,
                   code: const knix_x64_code::CodeMap&, ptr: u64, by_index: bool) -> i64 {
    var req: u8[40] = [0;40];
    if !read_guest(memory,code,ptr,req[..]) { return -14; }
    let mask = interfaces(rt,link);
    if mask < 0 { return mask; }
    let rc = nl::interface_name(mask,req[..],by_index);
    if rc != 0 { return rc; }
    return if write_guest(memory,ptr,req[..]) { 0 } else { -14 };
}

fn netlink_address(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                   ptr: u64, size: u64, kernel: bool) -> i64, u32, u32 {
    var raw: u8[12] = [0;12];
    if (size & 0xffffffff) < 12 { return -22,0,0; }
    if !read_guest(memory,code,ptr,raw[..]) { return -14,0,0; }
    if knix_elf::le16(raw[..],0) != 16 { return -22,0,0; }
    let port = knix_elf::le32(raw[..],4);
    let groups = knix_elf::le32(raw[..],8);
    if kernel && (port != 0 || groups != 0) { return -1,0,0; }
    return 0,port,groups;
}

fn create_socket(table: knix_resources::DescriptorTable&, sockets: knix_unix_sockets::UnixSockets&,
                 creds: knix_policy::Credentials, vpid: i32, domain: u64, raw_type: u64, proto: u64) -> i64 {
    let netlink = (domain & 0xffffffff) == 16;
    if !netlink && (domain & 0xffffffff) != knix_unix_sockets::AF_UNIX { return knix_abi::ERR_AFNOSUPPORT; }
    var kind = knix_unix_sockets::SocketType.Stream;
    var nonblock = false;
    var cloexec = false;
    let base_type = raw_type & 15;
    let protocol = (proto & 0xffffffff) as! i32;
    if netlink && base_type != 2 && base_type != 3 { return -22; }
    let flags = if netlink { (raw_type & ~15) | 2 } else { raw_type };
    let trc = parse_socket_type(flags & 0xffffffff, kind, nonblock, cloexec);
    if trc < 0 { return trc; }
    if (netlink && protocol != nl::ROUTE && protocol != nl::UEVENT) ||
       (!netlink && protocol != 0) { return knix_abi::ERR_PROTONOSUPPORT; }
    let sid = knix_unix_sockets::alloc_socket(sockets, kind, vpid, creds.user.effective, creds.group.effective);
    if sid < 0 { return knix_abi::ERR_MFILE; }
    if netlink {
        sockets.entries[sid].nl_protocol = protocol;
        sockets.entries[sid].nl_type = base_type;
        sockets.entries[sid].addr = guest_nl::address(0,0);
    }
    let status: u64 = 2 | (if nonblock { knix_io::O_NONBLOCK } else { 0 });
    let fd = knix_resources::open_resource(table, .UnixSocket, sid, cloexec, status);
    if fd < 0 {
        var dummy: i64[>..] = [];
        knix_unix_sockets::close_socket(sockets, sid, dummy);
        return knix_io::fd_result(fd);
    }
    return fd;
}

fn create_socketpair(memory: const knix_execution::GuestMemory&, table: knix_resources::DescriptorTable&,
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
    if !write_guest(memory, sv_addr, raw[..]) {
        knix_resources::close_descriptor(table, knix_resources::GuestFd { fd0 });
        knix_resources::close_descriptor(table, knix_resources::GuestFd { fd1 });
        var dummy: i64[>..] = [];
        knix_unix_sockets::close_socket(sockets, s0, dummy);
        knix_unix_sockets::close_socket(sockets, s1, dummy);
        return knix_abi::ERR_FAULT;
    }
    return 0;
}

fn decode_sockaddr(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                   files: const knix_resources::VirtualFiles&, mount: const workspace::Mount&,
                   table: const knix_resources::DescriptorTable&, cwd: knix_resources::PathEntry,
                   addr_ptr: u64, addrlen_raw: u64, for_bind: bool, allow_unspec: bool,
                   out: knix_unix_sockets::UnixAddress&, is_unspec: bool&, exists_on_disk: bool&) -> i64 {
    is_unspec = false;
    exists_on_disk = false;
    out = knix_unix_sockets::UnixAddress {};
    let len_u = addrlen_raw & 0xffffffff;
    if len_u < 2 || len_u > 110 { return knix_abi::ERR_INVAL; }
    let len = len_u as i64;
    var raw: u8[110] = [0; 110];
    if !read_guest(memory, code, addr_ptr, raw[..len]) { return knix_abi::ERR_FAULT; }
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
    var path_buf: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    for i in plen { path_buf[i] = raw[2 + i]; }
    let policy: paths::FinalComponent = if for_bind { .Preserve } else { .Follow };
    let loc, prob = paths::locate(files, mount, table, cwd, knix_io::AT_FDCWD, path_buf[..], plen, policy);
    if prob < 0 { return prob; }
    defer workspace::close_directory(mount, loc.owned);
    if loc.entry.kind != .WorkspaceDirectory {
        if for_bind { return knix_abi::ERR_ROFS; }
        if loc.entry.resource >= 0 { exists_on_disk = true; }
        return if exists_on_disk { knix_abi::ERR_CONNREFUSED } else { knix_abi::ERR_NOENT };
    }
    let token = loc.entry.resource as u64;
    let leaf = path_buf[loc.start..loc.end];
    if for_bind {
        if workspace::is_ro_token(mount, token) { return knix_abi::ERR_ROFS; }
        if loc.require_directory || leaf.len == 0 { return knix_abi::ERR_INVAL; }
        if workspace::stat(mount, token, leaf, true, false).result == 0 { return knix_abi::ERR_ADDRINUSE; }
    } else if loc.require_directory || leaf.len == 0 {
        return knix_abi::ERR_CONNREFUSED;
    } else {
        if workspace::stat(mount, token, leaf, true, false).result == 0 { exists_on_disk = true; }
    }
    var canon: u8[>..] = [];
    if !canonical_workspace_path(mount, token, leaf, canon) { return knix_abi::ERR_NAMETOOLONG; }
    out = knix_unix_sockets::make_pathname(canon[..]);
    return 0;
}

fn encode_sockaddr(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                   addr: const knix_unix_sockets::UnixAddress&, addr_ptr: u64, addrlen_ptr: u64) -> i64 {
    var len_raw: u8[4] = [0; 4];
    if !read_guest(memory, code, addrlen_ptr, len_raw[..]) { return knix_abi::ERR_FAULT; }
    let cap = knix_elf::le32(len_raw[..], 0) as! i32;
    if cap < 0 { return knix_abi::ERR_INVAL; }
    var full_len: i64 = 0;
    let rc = encode_sockaddr_direct(memory, addr, addr_ptr, cap, full_len);
    if rc < 0 { return rc; }
    knix_stat::put_field(len_raw[..], 0, full_len as u64, 4);
    return if write_guest(memory, addrlen_ptr, len_raw[..]) { 0 } else { knix_abi::ERR_FAULT };
}

fn encode_sockaddr_direct(memory: const knix_execution::GuestMemory&, addr: const knix_unix_sockets::UnixAddress&,
                          addr_ptr: u64, cap: i64, out_len: i64&) -> i64 {
    var raw: u8[110] = [0; 110];
    raw[0] = 1;
    raw[1] = 0;
    var full_len: i64 = 2;
    if addr.kind == .Netlink {
        raw[..12].move_from(addr.bytes[..12]);
        full_len = 12;
    } else if addr.kind == .Abstract {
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
    if copy_len > 0 && !write_guest(memory, addr_ptr, raw[..copy_len]) { return knix_abi::ERR_FAULT; }
    return 0;
}

fn save_spans(rt: SocketRuntime&, wslot: i64, spans: const knix_windows_io::WriteSpan[:]) -> u64 {
    var total: u64 = 0;
    for s in spans { total = min(MAX_RW_COUNT, total + min(s.size, MAX_RW_COUNT)); }
    if spans.len == 0 { return 0; }
    let begin = wslot * MAX_IOV;
    let end = begin + spans.len;
    if rt.vectors.len < end { rt.vectors.resize(end, knix_windows_io::WriteSpan { 0, 0 }); }
    for s, idx in spans { rt.vectors[begin + idx] = s; }
    return total;
}

fn parse_send_control(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                      table: knix_resources::DescriptorTable&, ctrl_ptr: u64, ctrl_len: u64,
                      wait: SocketWait&) -> i64 {
    if ctrl_len == 0 { return 0; }
    if ctrl_len > (MAX_CONTROL as u64) { return knix_abi::ERR_INVAL; }
    let clen = ctrl_len as i64;
    var raw: u8[>..] = [];
    raw.resize(clen, 0);
    if !read_guest(memory, code, ctrl_ptr, raw[..]) { return knix_abi::ERR_FAULT; }
    var off: i64 = 0;
    while off + 16 <= clen {
        let cmsg_len = knix_elf::le64(raw[..], off);
        if cmsg_len < 16 || cmsg_len > ((clen - off) as u64) {
            release_wait_rights(wait, table);
            return knix_abi::ERR_INVAL;
        }
        let level = knix_elf::le32(raw[..], off + 8) as u64;
        let ctype = knix_elf::le32(raw[..], off + 12) as! i32;
        if level == SOL_SOCKET && ctype == SCM_RIGHTS {
            let nfds = ((cmsg_len - 16) / 4) as i64;
            if wait.rights_count + nfds > knix_unix_sockets::MAX_RIGHTS {
                release_wait_rights(wait, table);
                return knix_abi::ERR_INVAL;
            }
            for i in nfds {
                let fd_num = knix_elf::le32(raw[..], off + 16 + i * 4) as! i32;
                let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { fd_num });
                if desc_idx < 0 {
                    release_wait_rights(wait, table);
                    return knix_abi::ERR_BADF;
                }
                knix_resources::retain_description(table, desc_idx);
                wait.rights[wait.rights_count] = desc_idx;
                wait.rights_count += 1;
            }
        } else if level == SOL_SOCKET && ctype == SCM_CREDENTIALS {
            if cmsg_len < 28 {
                release_wait_rights(wait, table);
                return knix_abi::ERR_INVAL;
            }
        } else {
            release_wait_rights(wait, table);
            return knix_abi::ERR_INVAL;
        }
        let step = ((cmsg_len + 7) & ~7) as i64;
        if step <= 0 { break; }
        off += step;
    }
    return 0;
}

fn deliver_recv_control(memory: const knix_execution::GuestMemory&, table: knix_resources::DescriptorTable&,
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

    if ctrl_used > 0 && !write_guest(memory, req.control_ptr, out[..ctrl_used]) {
        for i in installed { knix_resources::close_descriptor(table, knix_resources::GuestFd { installed_fds[i] }); }
        return knix_abi::ERR_FAULT;
    }
    var meta: u8[12] = [0; 12];
    knix_stat::put_field(meta[..], 0, ctrl_used as u64, 8);
    knix_stat::put_field(meta[..], 8, out_flags, 4);
    if !write_guest(memory, req.msghdr_ptr + 40, meta[..]) {
        for i in installed { knix_resources::close_descriptor(table, knix_resources::GuestFd { installed_fds[i] }); }
        return knix_abi::ERR_FAULT;
    }

    if !peek && has_msg && msg.rights_count > 0 {
        for i in msg.rights_count {
            let idx = msg.rights[i];
            if idx >= 0 { knix_resources::release_description(table, idx); }
        }
    }
    return 0;
}

fn lookup_bound(sockets: const knix_unix_sockets::UnixSockets&, addr: const knix_unix_sockets::UnixAddress&,
                exists_on_disk: bool = false) -> i64, i64 {
    let tid = knix_unix_sockets::find_bound(sockets, addr);
    if tid >= 0 { return tid, 0; }
    if tid == -2 { return -1, knix_abi::ERR_CONNREFUSED; }
    if addr.kind == .Pathname {
        return -1, if exists_on_disk { knix_abi::ERR_CONNREFUSED } else { knix_abi::ERR_NOENT };
    }
    return -1, knix_abi::ERR_CONNREFUSED;
}

fn wait_ready_io(rt: const SocketRuntime&, wslot: i64, table: const knix_resources::DescriptorTable&,
                 sockets: const knix_unix_sockets::UnixSockets&) -> bool {
    if wslot < 0 || wslot >= rt.waits.len { return true; }
    let req: const SocketWait& = rt.waits[wslot];
    if req.op == .None || req.description < 0 { return true; }
    let file = table.descriptions[req.description];
    let sid = file.resource;
    if !knix_unix_sockets::valid_id(sockets, sid) { return true; }
    let nonblock = (file.status_flags & knix_io::O_NONBLOCK) != 0 || (req.msg_flags & MSG_DONTWAIT) != 0;
    if nonblock { return true; }
    let s: const knix_unix_sockets::UnixSocket& = sockets.entries[sid];

    if req.op == .Accept {
        return s.state != .Listening || s.accept_count > 0;
    }
    if req.op == .Connect {
        let tid = knix_unix_sockets::find_bound(sockets, req.dest);
        if tid < 0 { return true; }
        if sockets.entries[tid].state != .Listening || sockets.entries[tid].kind != s.kind { return true; }
        return knix_unix_sockets::can_accept_connect(sockets, tid);
    }
    if req.op == .Send {
        if s.kind == .Stream {
            if s.state != .Connected && !s.peer_closed { return true; }
            let peer = s.peer;
            if s.shut_wr || s.peer_closed || !knix_unix_sockets::valid_id(sockets, peer) || sockets.entries[peer].shut_rd {
                return true;
            }
            if req.length == 0 { return true; }
            let room = knix_unix_sockets::rx_room(sockets, peer);
            let need_msg = req.completed == 0 && (req.rights_count > 0 || knix_unix_sockets::capture_credentials(sockets, sid, peer));
            return room > 0 && (!need_msg || knix_unix_sockets::msg_can_push(sockets, peer));
        }
        var target_id: i64 = -1;
        if s.kind == .SeqPacket {
            if s.state != .Connected && !s.peer_closed { return true; }
            target_id = s.peer;
            if s.shut_wr || s.peer_closed || !knix_unix_sockets::valid_id(sockets, target_id) || sockets.entries[target_id].shut_rd {
                return true;
            }
        } else {
            if s.shut_wr { return true; }
            if req.has_dest {
                if s.peer >= 0 { return true; }
                target_id = knix_unix_sockets::find_bound(sockets, req.dest);
                if target_id < 0 || sockets.entries[target_id].kind != .Datagram { return true; }
            } else {
                if s.peer_closed || s.peer < 0 || !knix_unix_sockets::valid_id(sockets, s.peer) { return true; }
                target_id = s.peer;
            }
            if sockets.entries[target_id].shut_rd { return true; }
        }
        if req.length > (knix_unix_sockets::BUFFER_CAPACITY as u64) { return true; }
        return knix_unix_sockets::msg_can_push(sockets, target_id) &&
               knix_unix_sockets::rx_room(sockets, target_id) >= (req.length as i64);
    }

    // Recv
    if s.kind == .Stream {
        if s.state == .Listening || (s.state != .Connected && !s.peer_closed) || req.length == 0 { return true; }
        if knix_unix_sockets::rx_available(sockets, sid) > 0 { return true; }
        let peer = s.peer;
        return s.shut_rd || s.peer_closed || !knix_unix_sockets::valid_id(sockets, peer) || sockets.entries[peer].shut_wr;
    }
    if s.kind == .SeqPacket && (s.state == .Listening || (s.state != .Connected && !s.peer_closed)) { return true; }
    if s.msg_count > 0 || s.shut_rd { return true; }
    if s.kind == .SeqPacket {
        let peer = s.peer;
        return s.peer_closed || !knix_unix_sockets::valid_id(sockets, peer) || sockets.entries[peer].shut_wr;
    }
    return false;
}

fn wait_ready(rt: const SocketRuntime&, wslot: i64, table: const knix_resources::DescriptorTable&,
              sockets: const knix_unix_sockets::UnixSockets&, now: i64, wake: i64&) -> bool {
    if wait_ready_io(rt, wslot, table, sockets) { return true; }
    let deadline = rt.waits[wslot].deadline_ms;
    if deadline > 0 {
        if now >= deadline { return true; }
        if deadline < wake { wake = deadline; }
    }
    return false;
}

fn try_wait_once(rt: SocketRuntime&, wslot: i64, memory: const knix_execution::GuestMemory&,
                 code: const knix_x64_code::CodeMap&, table: knix_resources::DescriptorTable&,
                 sockets: knix_unix_sockets::UnixSockets&, creds: knix_policy::Credentials,
                 vpid: i32) -> i64, bool {
    let req: SocketWait& = rt.waits[wslot];
    let file = table.descriptions[req.description];
    let sid = file.resource;
    if !knix_unix_sockets::valid_id(sockets, sid) { return knix_abi::ERR_BADF, false; }
    let nonblock = (file.status_flags & knix_io::O_NONBLOCK) != 0 || (req.msg_flags & MSG_DONTWAIT) != 0;

    if req.op == .Accept {
        if sockets.entries[sid].state != .Listening { return knix_abi::ERR_INVAL, false; }
        let srv_id = knix_unix_sockets::peek_accept(sockets, sid);
        if srv_id < 0 { return (if nonblock { knix_abi::ERR_AGAIN } else { WAIT }), false; }
        let cloexec = (req.accept_flags & knix_unix_sockets::SOCK_CLOEXEC) != 0;
        let nb = (req.accept_flags & knix_unix_sockets::SOCK_NONBLOCK) != 0;
        let status: u64 = 2 | (if nb { knix_io::O_NONBLOCK } else { 0 });
        let new_fd = knix_resources::open_resource(table, .UnixSocket, srv_id, cloexec, status);
        if new_fd < 0 { return knix_io::fd_result(new_fd), false; }
        if req.addr_ptr != 0 {
            let cli_id = sockets.entries[srv_id].peer;
            let cli_addr = if knix_unix_sockets::valid_id(sockets, cli_id) { sockets.entries[cli_id].addr }
                           else { knix_unix_sockets::UnixAddress {} };
            let erc = encode_sockaddr(memory, code, cli_addr, req.addr_ptr, req.addrlen_ptr);
            if erc < 0 {
                knix_resources::close_descriptor(table, knix_resources::GuestFd { new_fd });
                return erc, false;
            }
        }
        knix_unix_sockets::pop_accept(sockets, sid);
        return new_fd, false;
    }

    if req.op == .Connect {
        let tid, lerr = lookup_bound(sockets, req.dest);
        if lerr < 0 { return lerr, false; }
        if sockets.entries[tid].kind != sockets.entries[sid].kind { return knix_abi::ERR_PROTOTYPE, false; }
        if sockets.entries[tid].state != .Listening { return knix_abi::ERR_CONNREFUSED, false; }
        if !knix_unix_sockets::can_accept_connect(sockets, tid) {
            return (if nonblock { knix_abi::ERR_AGAIN } else { WAIT }), false;
        }
        let srv_id = knix_unix_sockets::alloc_socket(sockets, sockets.entries[sid].kind,
                                                     sockets.entries[tid].owner_pid,
                                                     sockets.entries[tid].owner_uid, sockets.entries[tid].owner_gid);
        if srv_id < 0 { return knix_abi::ERR_NOBUFS, false; }
        knix_unix_sockets::enqueue_accept(sockets, tid, sid, srv_id, vpid, creds.user.effective, creds.group.effective);
        return 0, false;
    }

    let single: knix_windows_io::WriteSpan[1] = [knix_windows_io::WriteSpan { req.address, req.length }];
    let begin = wslot * MAX_IOV;
    let spans: const knix_windows_io::WriteSpan[:] = if req.is_vec { rt.vectors[begin..begin + req.vector_count] } else { single[..] };
    let kind = sockets.entries[sid].kind;

    if req.op == .Send {
        if sockets.entries[sid].nl_protocol >= 0 {
            if req.rights_count != 0 || sockets.entries[sid].nl_protocol != nl::ROUTE { return -1,false; }
            if req.length > 65536 { return -90,false; }
            var packet: u8[>..] = [];
            packet.resize(req.length as i64,0);
            let used, fault = knix_windows_io::copy_spans(memory,code,spans,0,packet[..]);
            if fault || used != packet.len { return -14,false; }
            return guest_nl::request(sockets,sid,vpid as u32,rt.interface_mask,packet[..]),false;
        }
        let nosig = (req.msg_flags & MSG_NOSIGNAL) != 0;
        if kind == .Stream {
            if sockets.entries[sid].state != .Connected && !sockets.entries[sid].peer_closed {
                return knix_abi::ERR_NOTCONN, false;
            }
            let peer = sockets.entries[sid].peer;
            let broken = sockets.entries[sid].shut_wr || sockets.entries[sid].peer_closed ||
                         !knix_unix_sockets::valid_id(sockets, peer) || sockets.entries[peer].shut_rd;
            if broken {
                return (if req.completed == 0 { knix_abi::ERR_PIPE } else { req.completed }), !nosig;
            }
            if req.length == 0 {
                return (if req.rights_count == 0 { 0 } else { knix_abi::ERR_INVAL }), false;
            }
            let remaining = req.length - (req.completed as u64);
            let room = knix_unix_sockets::rx_room(sockets, peer) as u64;
            let need_msg = req.completed == 0 && (req.rights_count > 0 || knix_unix_sockets::capture_credentials(sockets, sid, peer));
            if room == 0 || (need_msg && !knix_unix_sockets::msg_can_push(sockets, peer)) {
                if !nonblock { return WAIT, false; }
                return (if req.completed == 0 { knix_abi::ERR_AGAIN } else { req.completed }), false;
            }
            let chunk = min(room, remaining) as i64;
            var tmp: u8[>..] = [];
            tmp.resize(chunk, 0);
            let used, fault = knix_windows_io::copy_spans(memory, code, spans, req.completed as u64, tmp[..]);
            if fault && req.completed + used == 0 { return knix_abi::ERR_FAULT, false; }
            if used > 0 {
                let start_off = sockets.entries[peer].rx_total_written;
                if !knix_unix_sockets::rx_append(sockets, peer, tmp[..used]) { return knix_abi::ERR_IO, false; }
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
            if !fault && !nonblock && (req.completed as u64) < req.length { return WAIT, false; }
            return req.completed, false;
        }

        var target_id: i64 = -1;
        if kind == .SeqPacket {
            if sockets.entries[sid].state != .Connected && !sockets.entries[sid].peer_closed {
                return knix_abi::ERR_NOTCONN, false;
            }
            target_id = sockets.entries[sid].peer;
            if sockets.entries[sid].shut_wr || sockets.entries[sid].peer_closed ||
               !knix_unix_sockets::valid_id(sockets, target_id) || sockets.entries[target_id].shut_rd {
                return knix_abi::ERR_PIPE, !nosig;
            }
        } else {
            if sockets.entries[sid].shut_wr { return knix_abi::ERR_PIPE, !nosig; }
            if req.has_dest {
                if sockets.entries[sid].peer >= 0 { return knix_abi::ERR_ISCONN, false; }
                let tid, lerr = lookup_bound(sockets, req.dest);
                if lerr < 0 { return lerr, false; }
                if sockets.entries[tid].kind != .Datagram { return knix_abi::ERR_PROTOTYPE, false; }
                target_id = tid;
            } else {
                if sockets.entries[sid].peer_closed { return knix_abi::ERR_CONNREFUSED, false; }
                if sockets.entries[sid].peer < 0 { return knix_abi::ERR_DESTADDRREQ, false; }
                target_id = sockets.entries[sid].peer;
                if !knix_unix_sockets::valid_id(sockets, target_id) { return knix_abi::ERR_CONNREFUSED, false; }
            }
            if sockets.entries[target_id].shut_rd { return knix_abi::ERR_CONNREFUSED, false; }
        }
        if req.length > (knix_unix_sockets::BUFFER_CAPACITY as u64) { return knix_abi::ERR_MSGSIZE, false; }
        let need = req.length as i64;
        if !knix_unix_sockets::msg_can_push(sockets, target_id) || knix_unix_sockets::rx_room(sockets, target_id) < need {
            return (if nonblock { knix_abi::ERR_AGAIN } else { WAIT }), false;
        }
        if need > 0 {
            var tmp: u8[>..] = [];
            tmp.resize(need, 0);
            let used, fault = knix_windows_io::copy_spans(memory, code, spans, 0, tmp[..]);
            if fault || used != need { return knix_abi::ERR_FAULT, false; }
            if !knix_unix_sockets::rx_append(sockets, target_id, tmp[..]) { return knix_abi::ERR_IO, false; }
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
        return need, false;
    }

    // Receive path
    let peek = (req.msg_flags & MSG_PEEK) != 0;
    let waitall = (req.msg_flags & MSG_WAITALL) != 0 && !nonblock && !peek;
    let trunc_flag = (req.msg_flags & MSG_TRUNC) != 0;

    if kind == .Stream {
        if sockets.entries[sid].state == .Listening { return knix_abi::ERR_INVAL, false; }
        if sockets.entries[sid].state != .Connected && !sockets.entries[sid].peer_closed {
            return knix_abi::ERR_NOTCONN, false;
        }
        if req.length == 0 {
            if req.is_msg {
                var flags_out: u32 = 0;
                let crc = deliver_recv_control(memory, table, req, false, knix_unix_sockets::QueuedMessage {}, false, peek, flags_out);
                if crc < 0 { return crc, false; }
            }
            return 0, false;
        }
        let avail = knix_unix_sockets::rx_available(sockets, sid);
        let peer = sockets.entries[sid].peer;
        let peer_eof = sockets.entries[sid].shut_rd || sockets.entries[sid].peer_closed ||
                       !knix_unix_sockets::valid_id(sockets, peer) || sockets.entries[peer].shut_wr;
        if avail == 0 {
            if peer_eof {
                if req.completed > 0 { return req.completed, false; }
                if req.is_msg {
                    var flags_out: u32 = 0;
                    let crc = deliver_recv_control(memory, table, req, false, knix_unix_sockets::QueuedMessage {}, false, peek, flags_out);
                    if crc < 0 { return crc, false; }
                }
                return 0, false;
            }
            return (if nonblock { knix_abi::ERR_AGAIN } else { WAIT }), false;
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
        let copied = knix_windows_io::copy_to_guest(memory, spans, req.completed as u64, tmp[..got]);
        if copied <= 0 { return knix_abi::ERR_FAULT, false; }

        if req.is_recvfrom && req.addr_ptr != 0 {
            let paddr = if knix_unix_sockets::valid_id(sockets, peer) { sockets.entries[peer].addr }
                        else { knix_unix_sockets::UnixAddress {} };
            let erc = encode_sockaddr(memory, code, paddr, req.addr_ptr, req.addrlen_ptr);
            if erc < 0 { return erc, false; }
        }
        if req.is_msg {
            if req.addr_ptr != 0 && req.msg_namelen > 0 {
                var nraw: u8[4] = [0; 4];
                if !write_guest(memory, req.msghdr_ptr + 8, nraw[..]) { return knix_abi::ERR_FAULT, false; }
            }
            var flags_out: u32 = 0;
            let crc = deliver_recv_control(memory, table, req, sockets.entries[sid].passcred, cmsg, has_cmsg, peek, flags_out);
            if crc < 0 { return crc, false; }
        } else if !peek && has_cmsg && cmsg.rights_count > 0 {
            for i in cmsg.rights_count {
                if cmsg.rights[i] >= 0 { knix_resources::release_description(table, cmsg.rights[i]); }
            }
        }
        if !peek {
            knix_unix_sockets::rx_consume(sockets, sid, copied);
            if has_cmsg { knix_unix_sockets::msg_pop(sockets, sid); }
        }
        req.completed += copied;
        if waitall && !has_cmsg && (req.completed as u64) < req.length { return WAIT, false; }
        return req.completed, false;
    }

    // SOCK_DGRAM / SOCK_SEQPACKET receive
    if kind == .SeqPacket {
        if sockets.entries[sid].state == .Listening { return knix_abi::ERR_INVAL, false; }
        if sockets.entries[sid].state != .Connected && !sockets.entries[sid].peer_closed {
            return knix_abi::ERR_NOTCONN, false;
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
                let crc = deliver_recv_control(memory, table, req, false, knix_unix_sockets::QueuedMessage {}, false, peek, flags_out);
                if crc < 0 { return crc, false; }
            }
            return 0, false;
        }
        return (if nonblock { knix_abi::ERR_AGAIN } else { WAIT }), false;
    }
    let copy_want = min(req.length, msg.payload_len as u64) as i64;
    if copy_want > 0 {
        var tmp: u8[>..] = [];
        tmp.resize(copy_want, 0);
        let got = knix_unix_sockets::rx_peek(sockets, sid, tmp[..]);
        let copied = knix_windows_io::copy_to_guest(memory, spans, 0, tmp[..got]);
        if copied <= 0 { return knix_abi::ERR_FAULT, false; }
    }
    if req.is_recvfrom && req.addr_ptr != 0 {
        let erc = encode_sockaddr(memory, code, msg.sender, req.addr_ptr, req.addrlen_ptr);
        if erc < 0 { return erc, false; }
    }
    var flags_out: u32 = if copy_want < msg.payload_len { MSG_TRUNC as u32 } else { 0 };
    if req.is_msg {
        if req.addr_ptr != 0 && req.msg_namelen > 0 {
            var full_nlen: i64 = 0;
            if msg.sender.kind != .None {
                let nrc = encode_sockaddr_direct(memory, msg.sender, req.addr_ptr, req.msg_namelen, full_nlen);
                if nrc < 0 { return nrc, false; }
            }
            var nraw: u8[4] = [0; 4];
            knix_stat::put_field(nraw[..], 0, full_nlen as u64, 4);
            if !write_guest(memory, req.msghdr_ptr + 8, nraw[..]) { return knix_abi::ERR_FAULT, false; }
        }
        let crc = deliver_recv_control(memory, table, req, sockets.entries[sid].passcred, msg, true, peek, flags_out);
        if crc < 0 { return crc, false; }
    } else if !peek && msg.rights_count > 0 {
        for i in msg.rights_count {
            if msg.rights[i] >= 0 { knix_resources::release_description(table, msg.rights[i]); }
        }
    }
    if !peek {
        knix_unix_sockets::rx_consume(sockets, sid, msg.payload_len);
        knix_unix_sockets::msg_pop(sockets, sid);
    }
    return (if trunc_flag { msg.payload_len } else { copy_want }), false;
}

fn try_wait(rt: SocketRuntime&, wslot: i64, memory: const knix_execution::GuestMemory&,
            code: const knix_x64_code::CodeMap&, table: knix_resources::DescriptorTable&,
            sockets: knix_unix_sockets::UnixSockets&, creds: knix_policy::Credentials,
            vpid: i32) -> i64, bool {
    let res, broken = try_wait_once(rt, wslot, memory, code, table, sockets, creds, vpid);
    if res == WAIT && rt.waits[wslot].deadline_ms > 0 &&
       knix_windows_threads::monotonic_ms() >= rt.waits[wslot].deadline_ms {
        let done = if rt.waits[wslot].completed > 0 { rt.waits[wslot].completed } else { knix_abi::ERR_AGAIN };
        return done, broken;
    }
    return res, broken;
}

fn park_or_finish(rt: SocketRuntime&, wslot: i64, memory: const knix_execution::GuestMemory&,
                  code: const knix_x64_code::CodeMap&, table: knix_resources::DescriptorTable&,
                  sockets: knix_unix_sockets::UnixSockets&, creds: knix_policy::Credentials,
                  vpid: i32, wait: SocketWait) -> i64, i64, bool {
    knix_resources::retain_description(table, wait.description);
    rt.waits[wslot] = wait;
    rt.active += 1;
    let res, broken = try_wait(rt, wslot, memory, code, table, sockets, creds, vpid);
    if res == WAIT {
        let sid = table.descriptions[wait.description].resource;
        if knix_unix_sockets::valid_id(sockets, sid) {
            let to_us = if wait.op == .Recv || wait.op == .Accept { sockets.entries[sid].rcvtimeo_us }
                        else { sockets.entries[sid].sndtimeo_us };
            if to_us > 0 {
                rt.waits[wslot].deadline_ms = knix_windows_threads::monotonic_ms() + (to_us + 999) / 1000;
            }
        }
        return 0, wslot, broken;
    }
    finish_wait(rt, wslot, table, sockets);
    return res, -1, broken;
}

fn submit_io(rt: SocketRuntime&, memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
             table: knix_resources::DescriptorTable&, sockets: knix_unix_sockets::UnixSockets&,
             creds: knix_policy::Credentials, vpid: i32, desc_idx: i64,
             call: u64, arg1: u64, arg2: u64) -> i64, i64, bool {
    let wslot = alloc_wait(rt);
    if wslot < 0 { return knix_abi::ERR_AGAIN, -1, false; }
    let reading = call == knix_abi::SYS_READ || call == knix_abi::SYS_READV;
    let is_vec = call == knix_abi::SYS_READV || call == knix_abi::SYS_WRITEV;
    var length = min(arg2, MAX_RW_COUNT);
    var vec_count: i64 = 0;
    if is_vec {
        var spans: knix_windows_io::WriteSpan[>..] = [];
        let rc = knix_windows_io::load_vectors(memory, code, arg1, arg2, spans);
        if rc < 0 { return rc, -1, false; }
        length = save_spans(rt, wslot, spans[..]);
        vec_count = spans.len;
    }
    let w = SocketWait {
        op: if reading { .Recv } else { .Send },
        description: desc_idx,
        syscall_op: call,
        address: arg1,
        length: length,
        vector_count: vec_count,
        is_vec: is_vec,
    };
    return park_or_finish(rt, wslot, memory, code, table, sockets, creds, vpid, w);
}

fn handle_getsockopt(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                     table: const knix_resources::DescriptorTable&, sockets: knix_unix_sockets::UnixSockets&,
                     fd_raw: u64, level: u64, optname: u64, val_ptr: u64, len_ptr: u64) -> i64 {
    let desc_idx, err = require_socket(table, fd_raw);
    if err < 0 { return err; }
    if (level & 0xffffffff) != SOL_SOCKET { return knix_abi::ERR_NOPROTOOPT; }
    var lraw: u8[4] = [0; 4];
    if !read_guest(memory, code, len_ptr, lraw[..]) { return knix_abi::ERR_FAULT; }
    let cap = knix_elf::le32(lraw[..], 0) as! i32;
    if cap < 0 { return knix_abi::ERR_INVAL; }
    let sid = table.descriptions[desc_idx].resource;
    let s: knix_unix_sockets::UnixSocket& = sockets.entries[sid];
    let opt = optname & 0xffffffff;
    var out: u8[16] = [0; 16];
    var out_len: i64 = 4;
    if opt == SO_REUSEADDR { knix_stat::put_field(out[..], 0, if s.reuseaddr { 1 } else { 0 }, 4); }
    else if opt == SO_TYPE { knix_stat::put_field(out[..], 0, if s.nl_protocol >= 0 { s.nl_type } else { type_code(s.kind) }, 4); }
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
    else if opt == SO_PROTOCOL { knix_stat::put_field(out[..], 0, if s.nl_protocol >= 0 { s.nl_protocol as u64 } else { 0 }, 4); }
    else if opt == SO_DOMAIN { knix_stat::put_field(out[..], 0, if s.nl_protocol >= 0 { 16 } else { 1 }, 4); }
    else { return knix_abi::ERR_NOPROTOOPT; }

    let copy_len = min(cap as i64, out_len);
    if copy_len > 0 && !write_guest(memory, val_ptr, out[..copy_len]) { return knix_abi::ERR_FAULT; }
    knix_stat::put_field(lraw[..], 0, copy_len as u64, 4);
    return if write_guest(memory, len_ptr, lraw[..]) { 0 } else { knix_abi::ERR_FAULT };
}

fn handle_setsockopt(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                     table: const knix_resources::DescriptorTable&, sockets: knix_unix_sockets::UnixSockets&,
                     fd_raw: u64, level: u64, optname: u64, val_ptr: u64, optlen_raw: u64) -> i64 {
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
        var raw: u8[4] = [0; 4];
        if !read_guest(memory, code, val_ptr, raw[..]) { return knix_abi::ERR_FAULT; }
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
        var raw: u8[8] = [0; 8];
        return if read_guest(memory, code, val_ptr, raw[..]) { 0 } else { knix_abi::ERR_FAULT };
    }
    if opt == SO_RCVTIMEO || opt == SO_SNDTIMEO {
        if optlen < 16 { return knix_abi::ERR_INVAL; }
        var raw: u8[16] = [0; 16];
        if !read_guest(memory, code, val_ptr, raw[..]) { return knix_abi::ERR_FAULT; }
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

fn dispatch(rt: SocketRuntime&, memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
            files: const knix_resources::VirtualFiles&, mount: const workspace::Mount&,
            table: knix_resources::DescriptorTable&, cwd: knix_resources::PathEntry,
            sockets: knix_unix_sockets::UnixSockets&, creds: knix_policy::Credentials,
            vpid: i32, frame: const u64[:]) -> i64, i64, bool {
    let call = frame[0];
    if call == knix_abi::SYS_SOCKET {
        if (frame[1]&0xffffffff) == 16 {
            let mask = interfaces(rt,mount.link);
            if mask < 0 { return mask,-1,false; }
        }
        return create_socket(table, sockets, creds, vpid, frame[1], frame[2], frame[3]), -1, false;
    }
    if call == knix_abi::SYS_SOCKETPAIR {
        return create_socketpair(memory, table, sockets, creds, vpid, frame[1], frame[2], frame[3], frame[4]), -1, false;
    }
    if call == knix_abi::SYS_BIND || call == knix_abi::SYS_CONNECT || call == knix_abi::SYS_GETPEERNAME {
        let desc, err = require_socket(table,frame[1]);
        if err < 0 { return err,-1,false; }
        let sid = table.descriptions[desc].resource;
        if sockets.entries[sid].nl_protocol >= 0 {
            if call == knix_abi::SYS_GETPEERNAME {
                let nl_addr = guest_nl::address(0, 0);
                return encode_sockaddr(memory, code, nl_addr, frame[2], frame[3]), -1, false;
            }
            let connecting = call == knix_abi::SYS_CONNECT;
            let rc, port, groups = netlink_address(memory,code,frame[2],frame[3],connecting);
            if rc < 0 { return rc,-1,false; }
            if connecting && sockets.entries[sid].state != .Unbound { return 0,-1,false; }
            return guest_nl::bind(sockets,sid,vpid as u32,port,groups),-1,false;
        }
    }
    if call == knix_abi::SYS_BIND {
        let desc_idx, err = require_socket(table, frame[1]);
        if err < 0 { return err, -1, false; }
        var addr = knix_unix_sockets::UnixAddress {};
        var is_unspec = false;
        var exists = false;
        let drc = decode_sockaddr(memory, code, files, mount, table, cwd, frame[2], frame[3], true, false, addr, is_unspec, exists);
        if drc < 0 { return drc, -1, false; }
        return knix_unix_sockets::bind_socket(sockets, table.descriptions[desc_idx].resource, addr), -1, false;
    }
    if call == knix_abi::SYS_LISTEN {
        let desc_idx, err = require_socket(table, frame[1]);
        if err < 0 { return err, -1, false; }
        return knix_unix_sockets::listen_socket(sockets, table.descriptions[desc_idx].resource,
            (frame[2] & 0xffffffff) as! i32, vpid, creds.user.effective, creds.group.effective), -1, false;
    }
    if call == knix_abi::SYS_SHUTDOWN {
        let desc_idx, err = require_socket(table, frame[1]);
        if err < 0 { return err, -1, false; }
        return knix_unix_sockets::shutdown_socket(sockets, table.descriptions[desc_idx].resource, frame[2] & 0xffffffff), -1, false;
    }
    if call == knix_abi::SYS_GETSOCKNAME || call == knix_abi::SYS_GETPEERNAME {
        let desc_idx, err = require_socket(table, frame[1]);
        if err < 0 { return err, -1, false; }
        let sid = table.descriptions[desc_idx].resource;
        if call == knix_abi::SYS_GETSOCKNAME {
            return encode_sockaddr(memory, code, sockets.entries[sid].addr, frame[2], frame[3]), -1, false;
        }
        let peer = sockets.entries[sid].peer;
        if peer < 0 || !knix_unix_sockets::valid_id(sockets, peer) { return knix_abi::ERR_NOTCONN, -1, false; }
        return encode_sockaddr(memory, code, sockets.entries[peer].addr, frame[2], frame[3]), -1, false;
    }
    if call == knix_abi::SYS_GETSOCKOPT {
        return handle_getsockopt(memory, code, table, sockets, frame[1], frame[2], frame[3], frame[4], frame[5]), -1, false;
    }
    if call == knix_abi::SYS_SETSOCKOPT {
        return handle_setsockopt(memory, code, table, sockets, frame[1], frame[2], frame[3], frame[4], frame[5]), -1, false;
    }
    let wslot = alloc_wait(rt);
    if wslot < 0 { return knix_abi::ERR_AGAIN, -1, false; }
    if call == knix_abi::SYS_ACCEPT || call == knix_abi::SYS_ACCEPT4 {
        let desc_idx, err = require_socket(table, frame[1]);
        if err < 0 { return err, -1, false; }
        let flags = if call == knix_abi::SYS_ACCEPT4 { frame[4] & 0xffffffff } else { 0 };
        if (flags & ~(knix_unix_sockets::SOCK_NONBLOCK | knix_unix_sockets::SOCK_CLOEXEC)) != 0 {
            return knix_abi::ERR_INVAL, -1, false;
        }
        let sid = table.descriptions[desc_idx].resource;
        if sockets.entries[sid].kind == .Datagram { return knix_abi::ERR_OPNOTSUPP, -1, false; }
        if sockets.entries[sid].state != .Listening { return knix_abi::ERR_INVAL, -1, false; }
        let w = SocketWait {
            op: .Accept,
            description: desc_idx,
            syscall_op: call,
            accept_flags: flags,
            addr_ptr: frame[2],
            addrlen_ptr: frame[3],
        };
        return park_or_finish(rt, wslot, memory, code, table, sockets, creds, vpid, w);
    }
    if call == knix_abi::SYS_CONNECT {
        let desc_idx, err = require_socket(table, frame[1]);
        if err < 0 { return err, -1, false; }
        let sid = table.descriptions[desc_idx].resource;
        let is_dgram = sockets.entries[sid].kind == .Datagram;
        var addr = knix_unix_sockets::UnixAddress {};
        var is_unspec = false;
        var exists = false;
        let drc = decode_sockaddr(memory, code, files, mount, table, cwd, frame[2], frame[3], false, is_dgram, addr, is_unspec, exists);
        if drc < 0 { return drc, -1, false; }
        if is_dgram {
            if is_unspec {
                sockets.entries[sid].peer = -1;
                sockets.entries[sid].peer_closed = false;
                return 0, -1, false;
            }
            let tid, lerr = lookup_bound(sockets, addr, exists);
            if lerr < 0 { return lerr, -1, false; }
            if sockets.entries[tid].kind != .Datagram { return knix_abi::ERR_PROTOTYPE, -1, false; }
            sockets.entries[sid].peer = tid;
            sockets.entries[sid].peer_closed = false;
            return 0, -1, false;
        }
        if sockets.entries[sid].state == .Connected { return knix_abi::ERR_ISCONN, -1, false; }
        if sockets.entries[sid].state == .Listening { return knix_abi::ERR_INVAL, -1, false; }
        let _, lerr = lookup_bound(sockets, addr, exists);
        if lerr < 0 { return lerr, -1, false; }
        let w = SocketWait {
            op: .Connect,
            description: desc_idx,
            syscall_op: call,
            has_dest: true,
            dest: addr,
        };
        return park_or_finish(rt, wslot, memory, code, table, sockets, creds, vpid, w);
    }
    if call == knix_abi::SYS_SENDTO {
        let desc_idx, err = require_socket(table, frame[1]);
        if err < 0 { return err, -1, false; }
        var has_dest = false;
        var dest = knix_unix_sockets::UnixAddress {};
        if frame[5] != 0 && (frame[6] & 0xffffffff) != 0 {
            let sid = table.descriptions[desc_idx].resource;
            if sockets.entries[sid].nl_protocol >= 0 {
                let rc, _, _ = netlink_address(memory,code,frame[5],frame[6],true);
                if rc < 0 { return rc,-1,false; }
            } else {
                if sockets.entries[sid].kind != .Datagram {
                    return (if sockets.entries[sid].state == .Connected { knix_abi::ERR_ISCONN } else { knix_abi::ERR_OPNOTSUPP }), -1, false;
                }
                var unspec = false;
                var exists = false;
                let drc = decode_sockaddr(memory, code, files, mount, table, cwd, frame[5], frame[6], false, false, dest, unspec, exists);
                if drc < 0 { return drc, -1, false; }
                let _, lerr = lookup_bound(sockets, dest, exists);
                if lerr < 0 { return lerr, -1, false; }
                has_dest = true;
            }
        }
        let w = SocketWait {
            op: .Send,
            description: desc_idx,
            syscall_op: call,
            address: frame[2],
            length: min(frame[3], MAX_RW_COUNT),
            msg_flags: frame[4] & 0xffffffff,
            has_dest: has_dest,
            dest: dest,
        };
        return park_or_finish(rt, wslot, memory, code, table, sockets, creds, vpid, w);
    }
    if call == knix_abi::SYS_RECVFROM {
        let desc_idx, err = require_socket(table, frame[1]);
        if err < 0 { return err, -1, false; }
        let w = SocketWait {
            op: .Recv,
            description: desc_idx,
            syscall_op: call,
            address: frame[2],
            length: min(frame[3], MAX_RW_COUNT),
            msg_flags: frame[4] & 0xffffffff,
            addr_ptr: frame[5],
            addrlen_ptr: frame[6],
            is_recvfrom: true,
        };
        return park_or_finish(rt, wslot, memory, code, table, sockets, creds, vpid, w);
    }
    if call == knix_abi::SYS_SENDMSG || call == knix_abi::SYS_RECVMSG {
        let desc_idx, err = require_socket(table, frame[1]);
        if err < 0 { return err, -1, false; }
        let hdr_ptr = frame[2];
        let need_perm = if call == knix_abi::SYS_RECVMSG { knix_execution::CAN_WRITE } else { knix_execution::CAN_READ };
        if hdr_ptr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { hdr_ptr }, need_perm) < 56 {
            return knix_abi::ERR_FAULT, -1, false;
        }
        var raw: u8[56] = [0; 56];
        knix_windows_code::read(code, hdr_ptr, raw[..]);
        let msg_name = knix_elf::le64(raw[..], 0);
        let msg_namelen = knix_elf::le32(raw[..], 8) as u64;
        let msg_iov = knix_elf::le64(raw[..], 16);
        let msg_iovlen = knix_elf::le64(raw[..], 24);
        let msg_control = knix_elf::le64(raw[..], 32);
        let msg_controllen = knix_elf::le64(raw[..], 40);
        var spans: knix_windows_io::WriteSpan[>..] = [];
        let irc = knix_windows_io::load_vectors(memory, code, msg_iov, msg_iovlen, spans);
        if irc < 0 { return irc, -1, false; }
        let total = save_spans(rt, wslot, spans[..]);
        var w = SocketWait {
            op: if call == knix_abi::SYS_RECVMSG { .Recv } else { .Send },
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
                if sockets.entries[sid].nl_protocol >= 0 {
                    let rc, _, _ = netlink_address(memory,code,msg_name,msg_namelen,true);
                    if rc < 0 { return rc,-1,false; }
                } else {
                    if sockets.entries[sid].kind != .Datagram {
                        return (if sockets.entries[sid].state == .Connected { knix_abi::ERR_ISCONN } else { knix_abi::ERR_OPNOTSUPP }), -1, false;
                    }
                    var unspec = false;
                    var exists = false;
                    let drc = decode_sockaddr(memory, code, files, mount, table, cwd, msg_name, msg_namelen, false, false, w.dest, unspec, exists);
                    if drc < 0 { return drc, -1, false; }
                    let _, lerr = lookup_bound(sockets, w.dest, exists);
                    if lerr < 0 { return lerr, -1, false; }
                    w.has_dest = true;
                }
            }
            let crc = parse_send_control(memory, code, table, msg_control, msg_controllen, w);
            if crc < 0 { return crc, -1, false; }
        }
        return park_or_finish(rt, wslot, memory, code, table, sockets, creds, vpid, w);
    }
    return knix_abi::ERR_NOSYS, -1, false;
}
