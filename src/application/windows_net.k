import shim.linux_netlink;
import std;
import application.net_config;
import application.windows_code;
import application.windows_io;
import domain.execution.address_space;
import domain.policy.net_policy;
import domain.policy.ssh_agent;
import domain.resources.descriptor_table;
import domain.resources.unix_sockets;
import platform.windows_api;
import platform.windows_workspace_transport;
import shim.elf64;
import shim.linux_stat;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;

namespace knix_windows_net;
namespace proto = knix_workspace_transport;

let MAX_SOCKETS: i64 = 64;
let INVALID_SOCKET: u64 = 0xffffffffffffffff;
let INVALID_HANDLE: u64 = 0xffffffffffffffff;
let AF_UNIX: u64 = 1;
let AF_INET: u64 = 2;
let AF_INET6_LINUX: u64 = 10;
let AF_INET6_WIN: i32 = 23;
let SOCK_STREAM: u64 = 1;
let SOCK_DGRAM: u64 = 2;
let SOCK_NONBLOCK: u64 = 0x800;
let SOCK_CLOEXEC: u64 = 0x80000;
let ERR_ENETUNREACH: i64 = -101;
let MAX_SSH_BUF: i64 = 262148;

fn wsa_to_linux_errno(err: i32) -> i64 {
    if err == 10035 { return knix_abi::ERR_AGAIN; }
    if err == 10036 || err == 10037 { return knix_abi::ERR_INPROGRESS; }
    if err == 10040 { return knix_abi::ERR_MSGSIZE; }
    if err == 10047 { return knix_abi::ERR_AFNOSUPPORT; }
    if err == 10048 { return knix_abi::ERR_ADDRINUSE; }
    if err == 10049 { return knix_abi::ERR_ADDRNOTAVAIL; }
    if err == 10051 { return ERR_ENETUNREACH; }
    if err == 10054 { return knix_abi::ERR_CONNRESET; }
    if err == 10056 { return knix_abi::ERR_ISCONN; }
    if err == 10057 { return knix_abi::ERR_NOTCONN; }
    if err == 10060 { return knix_abi::ERR_TIMEDOUT; }
    if err == 10061 { return knix_abi::ERR_CONNREFUSED; }
    if err == 10013 { return knix_abi::ERR_ACCES; }
    return knix_abi::ERR_INVAL;
}

struct HostSlot {
    active: bool = false,
    sock: u64 = INVALID_SOCKET,
    domain_linux: u64 = 0,
    stype: u64 = 0,
    dns_peer: bool = false,
    ssh_proxy: bool = false,
    pipe_handle: u64 = INVALID_HANDLE,
    ssh_failed: bool = false,
}

root struct HostNetBroker {
    cfg: knix_net_config::NetConfig = knix_net_config::NetConfig {},
    wsa_started: bool = false,
    slots: HostSlot[MAX_SOCKETS] = [HostSlot {}; MAX_SOCKETS],
    ssh_active_conns: i64 = 0,
    ssh_tx: u8[>..] = [],
    ssh_rx: u8[>..] = [],
    ssh_rx_pos: i64 = 0,
    ssh_owner_slot: i64 = -1,
}

fn ensure_wsa(b: HostNetBroker&) -> bool {
    if b.wsa_started { return true; }
    var wsa: u8[512] = [0; 512];
    if knix_win::wsa_startup(0x0202, wsa[0]) != 0 { return false; }
    b.wsa_started = true;
    return true;
}

fn alloc_host_slot(b: HostNetBroker&) -> i64 {
    for i in MAX_SOCKETS {
        if !b.slots[i].active {
            b.slots[i] = HostSlot { active: true };
            return i;
        }
    }
    return -1;
}

fn release_host_slot(b: HostNetBroker&, idx: i64) {
    if idx < 0 || idx >= MAX_SOCKETS || !b.slots[idx].active { return; }
    if b.slots[idx].sock != INVALID_SOCKET { let _ = knix_win::wsa_closesocket(b.slots[idx].sock); }
    if b.slots[idx].pipe_handle != INVALID_HANDLE { let _ = knix_win::close_handle(b.slots[idx].pipe_handle); }
    if b.slots[idx].ssh_proxy && b.ssh_active_conns > 0 { b.ssh_active_conns -= 1; }
    if b.ssh_owner_slot == idx {
        b.ssh_tx.clear();
        b.ssh_rx.clear();
        b.ssh_rx_pos = 0;
        b.ssh_owner_slot = -1;
    }
    b.slots[idx] = HostSlot {};
}

fn close_all_host(b: HostNetBroker&) {
    for i in MAX_SOCKETS {
        if b.slots[i].active { release_host_slot(b, i); }
    }
}

fn pod_sockaddr(cfg: const knix_net_config::NetConfig&, raw: const u8[:], is_bind: bool,
                udp: bool, out: u8[:]) -> i64 {
    if cfg.pod.id.len != 64 || cfg.pod.host_net || raw.len < 8 { return knix_abi::ERR_INVAL; }
    let port = ((raw[2] as i64) << 8) | raw[3];
    if port <= 0 || port > 65535 { return knix_abi::ERR_INVAL; }
    let loopback = raw[4] == 127 && raw[5] == 0 && raw[6] == 0 && raw[7] == 1;
    let any = raw[4] == 0 && raw[5] == 0 && raw[6] == 0 && raw[7] == 0;
    let digits = "0123456789abcdef";
    var ip: u8[8] = [0; 8];
    for i in 4 {
        ip[i * 2] = digits[raw[4 + i] >> 4];
        ip[i * 2 + 1] = digits[raw[4 + i] & 15];
    }
    // A pod route is the eight-byte IPv4 hex value followed by the immutable
    // forty-byte sandbox id. Keep that suffix on both bind and connect so a
    // guest endpoint resolves to the same directory created by krun_pod_dir.
    var target: u8[>..] = [];
    if is_bind || any || loopback {
        target.append(cfg.pod.id[24..]);
    } else {
        target.append(ip[..]);
        target.append(cfg.pod.id[32..]);
    }
    if udp {
        // Windows Winsock has no AF_UNIX datagram implementation. Keep the
        // private pod namespace by using the host loopback port selected by
        // the pod endpoint. The krun host shim maps /u<port> binds to the
        // same loopback address.
        for i in out.len { out[i] = 0; }
        out[0] = 2; out[1] = 0;
        out[2] = (port >> 8) as u8; out[3] = port as u8;
        out[4] = 127; out[5] = 0; out[6] = 0; out[7] = 1;
        return 16;
    }
    let kind = if loopback { if udp { "\\d" } else { "\\l" } } else { if udp { "\\u" } else { "\\t" } };
    var root: u8[>..] = [];
    if !knix_win::temp_path_utf8(root) { return knix_abi::ERR_IO; }
    // Winsock AF_UNIX limits sun_path to 108 bytes. Keep the Windows private
    // root short enough for the 33-byte temp path while retaining the per-IP
    // symlink created by krun_pod_dir.
    let path = str(root[..], "\\k", cfg.pod.id[..24], "\\", target, kind, port);
    if path.len + 3 > out.len { return knix_abi::ERR_NAMETOOLONG; }
    for i in out.len { out[i] = 0; }
    out[0] = AF_UNIX as u8;
    out[1] = 0;
    for i in path.len { out[2 + i] = path[i]; }
    out[2 + path.len] = 0;
    return (path.len + 3) as i64;
}

fn translate_sockaddr_to_win(cfg: const knix_net_config::NetConfig&, raw: const u8[:], is_bind: bool,
                             udp: bool, out: u8[:], is_dns_out: bool&) -> i64 {
    is_dns_out = false;
    if raw.len < 2 { return knix_abi::ERR_INVAL; }
    let fam = knix_elf::le16(raw, 0);
    if fam == 2 {
        if raw.len < 16 { return knix_abi::ERR_INVAL; }
        if cfg.pod.id.len == 64 && !cfg.pod.host_net {
            return pod_sockaddr(cfg, raw, is_bind, udp, out);
        }
        let port = ((raw[2] as u16) << 8) | raw[3];
        let ip4 = knix_net_policy::ipv4_be(raw[4], raw[5], raw[6], raw[7]);
        if cfg.mode == .Offline { return ERR_ENETUNREACH; }
        let is_lo = (ip4 >> 24) == 127 || (is_bind && ip4 == 0);
        if cfg.mode == .Loopback && !is_lo { return ERR_ENETUNREACH; }
        if !is_bind && cfg.mode == .Online && cfg.block_private && !is_lo {
            if knix_net_policy::is_blocked_egress_ipv4(ip4) { return knix_abi::ERR_PERM; }
        }
        if !is_bind && port == 53 { is_dns_out = true; }
        if !is_bind && port == 853 && knix_net_config::domain_rules_active(cfg) { return knix_abi::ERR_PERM; }
        for i in 16 { out[i] = raw[i]; }
        return 16;
    }
    if fam == 10 {
        if raw.len < 28 { return knix_abi::ERR_INVAL; }
        let port = ((raw[2] as u16) << 8) | raw[3];
        let hi = knix_net_policy::read_be64(raw, 8);
        let lo = knix_net_policy::read_be64(raw, 16);
        if cfg.mode == .Offline { return ERR_ENETUNREACH; }
        let is_lo6 = (hi == 0 && lo == 1) || (is_bind && hi == 0 && lo == 0);
        if cfg.mode == .Loopback && !is_lo6 { return ERR_ENETUNREACH; }
        if !is_bind && cfg.mode == .Online && cfg.block_private && !is_lo6 {
            if knix_net_policy::is_blocked_egress_ipv6(hi, lo) { return knix_abi::ERR_PERM; }
        }
        if !is_bind && port == 53 { is_dns_out = true; }
        if !is_bind && port == 853 && knix_net_config::domain_rules_active(cfg) { return knix_abi::ERR_PERM; }
        for i in 28 { out[i] = raw[i]; }
        out[0] = AF_INET6_WIN as u8;
        out[1] = 0;
        return 28;
    }
    return knix_abi::ERR_AFNOSUPPORT;
}

fn translate_sockaddr_to_linux(buf: u8[:], len: i64) {
    if len >= 2 && knix_elf::le16(buf[..len], 0) == (AF_INET6_WIN as u16) {
        buf[0] = AF_INET6_LINUX as u8;
        buf[1] = 0;
    }
}

fn ssh_open_pipe(b: HostNetBroker&, slot: i64) -> bool {
    if b.slots[slot].pipe_handle != INVALID_HANDLE { return true; }
    let ep = knix_net_config::endpoint_view(b.cfg.ssh_agent_endpoint);
    if ep.len == 0 || ep.len >= 256 { return false; }
    var wide: u16[300] = [0; 300];
    let n = knix_win::utf8_to_wide(65001, 0, ep[0], ep.len as i32, wide[..], 299);
    if n <= 0 { return false; }
    wide[n] = 0;
    let h = knix_win::open_file(wide[..], 0xc0000000, 0, 0, 3, 0x80, 0);
    if h == INVALID_HANDLE { return false; }
    b.slots[slot].pipe_handle = h;
    return true;
}

fn pipe_write_all(h: u64, data: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < data.len {
        var w: u32 = 0;
        let chunk = min(65536, data.len - off) as u32;
        if knix_win::write_bytes(h, data[off], chunk, w, 0) == 0 || w == 0 { return false; }
        off += w;
    }
    return true;
}

fn pipe_read_exact(h: u64, out: u8[:]) -> bool {
    var off: i64 = 0;
    while off < out.len {
        var r: u32 = 0;
        let chunk = min(65536, out.len - off) as u32;
        if knix_win::read_bytes(h, out[off], chunk, r, 0) == 0 || r == 0 { return false; }
        off += r;
    }
    return true;
}

fn host_ssh_tx(b: HostNetBroker&, slot: i64, data: const u8[:]) -> i64 {
    if b.slots[slot].ssh_failed { return knix_abi::ERR_PIPE; }
    if b.ssh_owner_slot != slot {
        b.ssh_tx.clear(); b.ssh_rx.clear(); b.ssh_rx_pos = 0; b.ssh_owner_slot = slot;
    }
    if b.ssh_tx.len + data.len > MAX_SSH_BUF { b.slots[slot].ssh_failed = true; return knix_abi::ERR_PIPE; }
    b.ssh_tx.append(data);
    while b.ssh_tx.len >= 5 {
        let flen, ok = knix_ssh_agent::parse_frame_header(b.ssh_tx[0], b.ssh_tx[1], b.ssh_tx[2], b.ssh_tx[3]);
        if !ok { b.slots[slot].ssh_failed = true; b.ssh_tx.clear(); return knix_abi::ERR_PIPE; }
        let total = 4 + (flen as i64);
        if b.ssh_tx.len < total { break; }
        let dec = knix_ssh_agent::classify_client_message(flen, b.ssh_tx[4]);
        if dec == .Allow {
            if !ssh_open_pipe(b, slot) || !pipe_write_all(b.slots[slot].pipe_handle, b.ssh_tx[..total]) {
                var fail: u8[5] = [0, 0, 0, 1, 5];
                b.ssh_rx.append(fail[..]);
            } else {
                var rl: u8[4] = [0; 4];
                if !pipe_read_exact(b.slots[slot].pipe_handle, rl[..]) {
                    b.slots[slot].ssh_failed = true; b.ssh_tx.clear(); return knix_abi::ERR_PIPE;
                }
                let rlen, rok = knix_ssh_agent::parse_frame_header(rl[0], rl[1], rl[2], rl[3]);
                if !rok { b.slots[slot].ssh_failed = true; b.ssh_tx.clear(); return knix_abi::ERR_PIPE; }
                var body: u8[>..] = [];
                body.resize(rlen as i64, 0);
                if !pipe_read_exact(b.slots[slot].pipe_handle, body[..]) {
                    b.slots[slot].ssh_failed = true; b.ssh_tx.clear(); return knix_abi::ERR_PIPE;
                }
                b.ssh_rx.append(rl[..]);
                b.ssh_rx.append(body[..]);
            }
        } else if dec == .RejectFailure {
            var fail: u8[5] = [0, 0, 0, 1, 5];
            b.ssh_rx.append(fail[..]);
        } else {
            b.slots[slot].ssh_failed = true; b.ssh_tx.clear(); return knix_abi::ERR_PIPE;
        }
        var rem: u8[>..] = [];
        if total < b.ssh_tx.len { rem.append(b.ssh_tx[total..]); }
        b.ssh_tx.clear();
        b.ssh_tx.append(rem[..]);
    }
    return data.len;
}

struct AlignedPollFds {
    align: u64 = 0,
    data: u8[1024] = [0; 1024],
}

fn set_nonblock(socket: u64, enabled: bool) -> i64 {
    var value: u32 = if enabled { 1 } else { 0 };
    // Winsock FIONBIO is 0x8004667e, independent of Linux ioctl numbers.
    if knix_win::wsa_ioctlsocket(socket, -2147195266, value) != 0 {
        return wsa_to_linux_errno(knix_win::wsa_last_error());
    }
    return 0;
}

fn update_nonblock(link: proto::Link, slot: i64, flags: u64) -> i64 {
    if link.base == 0 || slot < 0 || slot >= MAX_SOCKETS { return knix_abi::ERR_BADF; }
    var empty: u8[0] = [];
    let request = proto::Request { operation: proto::NET_NONBLOCK, token: slot as u64, flags: flags & SOCK_NONBLOCK };
    let reply = proto::call(link, request, empty[..], empty[..]);
    return reply.result;
}

fn serve_host(b: HostNetBroker&, link: proto::Link) -> bool {
    let req = proto::read_request(link);
    let data_addr = link.base + proto::HEADER_BYTES;
    let op = req.operation;
    var reply = proto::Reply { result: knix_abi::ERR_OPNOTSUPP };

    if op == proto::NET_INTERFACES {
        let mask = if b.cfg.pod.id.len != 0 { -97 } else { knix_linux_netlink::interfaces(b.cfg.mode,b.cfg.block_private) };
        return proto::send_reply(link, proto::Reply { result: mask });
    }
    if op == proto::NET_POLL {
        let cnt = min(req.count, MAX_SOCKETS as u64) as i64;
        if cnt <= 0 { return proto::send_reply(link, proto::Reply { result: 0 }); }
        var slots_in: u8[MAX_SOCKETS] = [0; MAX_SOCKETS];
        let _ = knix_win::read_native_bytes(slots_in[0], data_addr, cnt as u64);
        var pfds = AlignedPollFds {};
        var pfd_to_idx: i64[MAX_SOCKETS] = [0; MAX_SOCKETS];
        var n_wsa: i64 = 0;
        var out_ev: u8[MAX_SOCKETS * 4] = [0; MAX_SOCKETS * 4];
        for i in cnt {
            let slot = slots_in[i] as i64;
            if slot < 0 || slot >= MAX_SOCKETS || !b.slots[slot].active {
                knix_stat::put_field(out_ev[..], i * 4, 0x020, 4); // POLLNVAL
                continue;
            }
            if b.slots[slot].ssh_proxy {
                var ev: u64 = 0x104; // WRITABLE
                if b.ssh_owner_slot == slot && b.ssh_rx.len > b.ssh_rx_pos { ev |= 0x041; } // READABLE
                if b.slots[slot].ssh_failed { ev |= 0x041 | 0x010; } // READABLE | POLLHUP
                knix_stat::put_field(out_ev[..], i * 4, ev, 4);
                continue;
            }
            let off = n_wsa * 16;
            knix_stat::put_field(pfds.data[..], off, b.slots[slot].sock, 8);
            // Winsock POLLRDNORM (0x0100) | POLLWRNORM (0x0010)
            knix_stat::put_field(pfds.data[..], off + 8, 0x0110, 2);
            knix_stat::put_field(pfds.data[..], off + 10, 0, 2);
            pfd_to_idx[n_wsa] = i;
            n_wsa += 1;
        }
        if n_wsa > 0 && ensure_wsa(b) {
            let prc = knix_win::wsa_poll(pfds.data[0], n_wsa as u32, 0);
            if prc > 0 {
                for j in n_wsa {
                    let rev = knix_elf::le16(pfds.data[..], j * 16 + 10) as u64;
                    let lev = knix_net_policy::wsapoll_revents_to_linux(rev);
                    knix_stat::put_field(out_ev[..], pfd_to_idx[j] * 4, lev, 4);
                }
            }
        }
        let out_bytes = cnt * 4;
        let _ = knix_win::copy_native_bytes(data_addr, out_ev[0], out_bytes as u64);
        return proto::send_reply(link, proto::Reply { result: out_bytes });
    }
    if op == proto::NET_SOCKET {
        if b.cfg.mode == .Offline { return proto::send_reply(link, proto::Reply { result: knix_abi::ERR_AFNOSUPPORT }); }
        if !ensure_wsa(b) { return proto::send_reply(link, proto::Reply { result: knix_abi::ERR_IO }); }
        let dom_l = req.flags;
        let base_t = req.target & 0xf;
        if base_t != SOCK_STREAM && base_t != SOCK_DGRAM { return proto::send_reply(link, proto::Reply { result: knix_abi::ERR_SOCKTNOSUPPORT }); }
        let af: i32 = if b.cfg.pod.id.len == 64 && !b.cfg.pod.host_net && base_t == SOCK_DGRAM { 2 }
                      else if b.cfg.pod.id.len == 64 && !b.cfg.pod.host_net { AF_UNIX as i32 }
                      else if dom_l == AF_INET { 2 }
                      else if dom_l == AF_INET6_LINUX { AF_INET6_WIN }
                      else { -1 };
        if af < 0 { return proto::send_reply(link, proto::Reply { result: knix_abi::ERR_AFNOSUPPORT }); }
        let s = knix_win::wsa_socket(af, base_t as i32, req.extra as i32);
        if s == INVALID_SOCKET { return proto::send_reply(link, proto::Reply { result: wsa_to_linux_errno(knix_win::wsa_last_error()) }); }
        if (req.target & SOCK_NONBLOCK) != 0 {
            let error = set_nonblock(s, true);
            if error < 0 {
                let _ = knix_win::wsa_closesocket(s);
                return proto::send_reply(link, proto::Reply { result: error });
            }
        }
        let slot = alloc_host_slot(b);
        if slot < 0 { let _ = knix_win::wsa_closesocket(s); return proto::send_reply(link, proto::Reply { result: knix_abi::ERR_MFILE }); }
        b.slots[slot] = HostSlot { active: true, sock: s, domain_linux: dom_l, stype: base_t };
        return proto::send_reply(link, proto::Reply { result: slot });
    }
    if op == proto::SSH_CONNECT {
        if !b.cfg.ssh_agent_enabled || b.cfg.mode != .Online { return proto::send_reply(link, proto::Reply { result: knix_abi::ERR_NOENT }); }
        if b.ssh_active_conns >= knix_ssh_agent::MAX_CONNS { return proto::send_reply(link, proto::Reply { result: knix_abi::ERR_AGAIN }); }
        let slot = alloc_host_slot(b);
        if slot < 0 { return proto::send_reply(link, proto::Reply { result: knix_abi::ERR_MFILE }); }
        b.slots[slot] = HostSlot { active: true, ssh_proxy: true };
        b.ssh_active_conns += 1;
        return proto::send_reply(link, proto::Reply { result: slot });
    }

    let slot = req.token as i64;
    if slot < 0 || slot >= MAX_SOCKETS || !b.slots[slot].active {
        return proto::send_reply(link, proto::Reply { result: knix_abi::ERR_BADF });
    }
    if op == proto::NET_CLOSE || op == proto::SSH_CLOSE {
        release_host_slot(b, slot);
        return proto::send_reply(link, proto::Reply { result: 0 });
    }
    if op == proto::SSH_WRITE {
        let n = min(req.count, proto::IO_LIMIT as u64) as i64;
        var buf: u8[>..] = [];
        buf.resize(n, 0);
        if n > 0 { let _ = knix_win::read_native_bytes(buf[0], data_addr, n as u64); }
        return proto::send_reply(link, proto::Reply { result: host_ssh_tx(b, slot, buf[..]) });
    }
    if op == proto::SSH_READ {
        let cap = min(req.count, proto::IO_LIMIT as u64) as i64;
        if b.ssh_owner_slot != slot { return proto::send_reply(link, proto::Reply { result: 0 }); }
        let avail = b.ssh_rx.len - b.ssh_rx_pos;
        if avail <= 0 {
            return proto::send_reply(link, proto::Reply { result: if b.slots[slot].ssh_failed { 0 } else { knix_abi::ERR_AGAIN } });
        }
        let take = min(avail, cap);
        let _ = knix_win::copy_native_bytes(data_addr, b.ssh_rx[b.ssh_rx_pos], take as u64);
        b.ssh_rx_pos += take;
        if b.ssh_rx_pos >= b.ssh_rx.len { b.ssh_rx.clear(); b.ssh_rx_pos = 0; }
        return proto::send_reply(link, proto::Reply { result: take });
    }
    let s = b.slots[slot].sock;
    if op == proto::NET_NONBLOCK {
        if s == INVALID_SOCKET || (req.flags & ~SOCK_NONBLOCK) != 0 {
            return proto::send_reply(link, proto::Reply { result: knix_abi::ERR_INVAL });
        }
        return proto::send_reply(link, proto::Reply { result: set_nonblock(s, req.flags != 0) });
    }
    if op == proto::NET_CONNECT || op == proto::NET_BIND {
        let alen = min(req.count, 128) as i64;
        var raw: u8[128] = [0; 128];
        if alen > 0 { let _ = knix_win::read_native_bytes(raw[0], data_addr, alen as u64); }
        var waddr: u8[128] = [0; 128];
        var is_dns = false;
        let wlen = translate_sockaddr_to_win(b.cfg, raw[..alen], op == proto::NET_BIND,
                                             b.slots[slot].stype == SOCK_DGRAM, waddr[..], is_dns);
        if wlen < 0 { return proto::send_reply(link, proto::Reply { result: wlen }); }
        let rc = if op == proto::NET_CONNECT {
            b.slots[slot].dns_peer = is_dns;
            knix_win::wsa_connect(s, waddr[0], wlen as i32)
        } else {
            knix_win::wsa_bind(s, waddr[0], wlen as i32)
        };
        if rc == 0 {
            reply.result = 0;
        } else {
            let werr = knix_win::wsa_last_error();
            // Winsock reports WSAEWOULDBLOCK (10035) for non-blocking connect; POSIX/Linux expects EINPROGRESS.
            reply.result = if op == proto::NET_CONNECT && werr == 10035 { knix_abi::ERR_INPROGRESS }
                           else { wsa_to_linux_errno(werr) };
        }
        return proto::send_reply(link, reply);
    }
    if op == proto::NET_LISTEN {
        let rc = knix_win::wsa_listen(s, req.flags as i32);
        reply.result = if rc == 0 { 0 } else { wsa_to_linux_errno(knix_win::wsa_last_error()) };
        return proto::send_reply(link, reply);
    }
    if op == proto::NET_ACCEPT {
        var peer: u8[128] = [0; 128];
        var plen: i32 = 128;
        let cs = knix_win::wsa_accept(s, peer[0], plen);
        if cs == INVALID_SOCKET { return proto::send_reply(link, proto::Reply { result: wsa_to_linux_errno(knix_win::wsa_last_error()) }); }
        // Unlike Winsock, Linux accept does not inherit O_NONBLOCK.
        let error = set_nonblock(cs, (req.flags & SOCK_NONBLOCK) != 0);
        if error < 0 {
            let _ = knix_win::wsa_closesocket(cs);
            return proto::send_reply(link, proto::Reply { result: error });
        }
        let nslot = alloc_host_slot(b);
        if nslot < 0 { let _ = knix_win::wsa_closesocket(cs); return proto::send_reply(link, proto::Reply { result: knix_abi::ERR_MFILE }); }
        b.slots[nslot] = HostSlot { active: true, sock: cs, domain_linux: b.slots[slot].domain_linux, stype: b.slots[slot].stype };
        var peer_len: u64 = 0;
        if plen > 0 && plen <= 128 {
            translate_sockaddr_to_linux(peer[..], plen);
            let _ = knix_win::copy_native_bytes(data_addr, peer[0], plen as u64);
            peer_len = plen as u64;
        }
        return proto::send_reply(link, proto::Reply { result: nslot, size: peer_len });
    }
    if op == proto::NET_SEND {
        let total = min(req.count, proto::IO_LIMIT as u64) as i64;
        let alen = min(req.path_length, 128) as i64;
        let dlen = total - alen;
        if dlen < 0 { return proto::send_reply(link, proto::Reply { result: knix_abi::ERR_INVAL }); }
        var pkt: u8[>..] = [];
        pkt.resize(total, 0);
        if total > 0 { let _ = knix_win::read_native_bytes(pkt[0], data_addr, total as u64); }
        var sent: i32 = 0;
        if alen > 0 {
            var waddr: u8[128] = [0; 128];
            var is_dns = false;
            let wlen = translate_sockaddr_to_win(b.cfg, pkt[..alen], false,
                                                 b.slots[slot].stype == SOCK_DGRAM, waddr[..], is_dns);
            if wlen < 0 { return proto::send_reply(link, proto::Reply { result: wlen }); }
            b.slots[slot].dns_peer = is_dns;
            sent = knix_win::wsa_sendto(s, pkt[alen], dlen as i32, 0, waddr[0], wlen as i32);
        } else {
            sent = if dlen > 0 { knix_win::wsa_send(s, pkt[0], dlen as i32, 0) } else { 0 };
        }
        reply.result = if sent < 0 { wsa_to_linux_errno(knix_win::wsa_last_error()) } else { sent };
        return proto::send_reply(link, reply);
    }
    if op == proto::NET_RECV {
        let want_addr = req.flags == 1;
        let max_cap = if want_addr { proto::IO_LIMIT - 128 } else { proto::IO_LIMIT };
        let cap = min(req.count, max_cap as u64) as i64;
        var buf: u8[>..] = [];
        buf.resize(if cap > 0 { cap } else { 1 }, 0);
        var from: u8[128] = [0; 128];
        var flen: i32 = 128;
        let got = if want_addr { knix_win::wsa_recvfrom(s, buf[0], cap as i32, 0, from[0], flen) }
                  else { knix_win::wsa_recv(s, buf[0], cap as i32, 0) };
        if got < 0 { return proto::send_reply(link, proto::Reply { result: wsa_to_linux_errno(knix_win::wsa_last_error()) }); }
        var out_n = got as i64;
        var addr_n: i64 = 0;
        if want_addr && flen > 0 && flen <= 128 {
            translate_sockaddr_to_linux(from[..], flen);
            let _ = knix_win::copy_native_bytes(data_addr, from[0], flen as u64);
            addr_n = flen;
        }
        let payload_addr = data_addr + (addr_n as u64);
        if out_n > 0 {
            if b.slots[slot].dns_peer && b.cfg.block_private && knix_net_policy::dns_reply_has_blocked_ip(buf[..out_n], true) {
                var ref_pkt: u8[512] = [0; 512];
                let rlen = knix_net_policy::build_dns_refused_reply(buf[..out_n], ref_pkt[..]);
                if rlen > 0 {
                    out_n = min(rlen, cap);
                    let _ = knix_win::copy_native_bytes(payload_addr, ref_pkt[0], out_n as u64);
                    return proto::send_reply(link, proto::Reply { result: out_n, size: addr_n as u64 });
                }
            }
            let _ = knix_win::copy_native_bytes(payload_addr, buf[0], out_n as u64);
        }
        return proto::send_reply(link, proto::Reply { result: out_n, size: addr_n as u64 });
    }
    if op == proto::NET_GETSOCKNAME || op == proto::NET_GETPEERNAME {
        var addr: u8[128] = [0; 128];
        var alen: i32 = 128;
        let rc = if op == proto::NET_GETSOCKNAME { knix_win::wsa_getsockname(s, addr[0], alen) }
                 else { knix_win::wsa_getpeername(s, addr[0], alen) };
        if rc != 0 { return proto::send_reply(link, proto::Reply { result: wsa_to_linux_errno(knix_win::wsa_last_error()) }); }
        translate_sockaddr_to_linux(addr[..], alen);
        let _ = knix_win::copy_native_bytes(data_addr, addr[0], alen as u64);
        return proto::send_reply(link, proto::Reply { result: alen });
    }
    if op == proto::NET_SETSOCKOPT {
        if req.count >= 4 {
            var v: u8[4] = [0; 4];
            let _ = knix_win::read_native_bytes(v[0], data_addr, 4);
            if req.flags == 1 && req.target == 2 {
                let _ = knix_win::wsa_setsockopt(s, 0xffff, 0x0004, v[0], 4);
            } else if req.flags == 1 && req.target == 9 {
                let _ = knix_win::wsa_setsockopt(s, 0xffff, 0x0008, v[0], 4);
            } else if req.flags == 6 && req.target == 1 {
                let _ = knix_win::wsa_setsockopt(s, 6, 1, v[0], 4);
            }
        }
        return proto::send_reply(link, proto::Reply { result: 0 });
    }
    if op == proto::NET_GETSOCKOPT {
        var z: u8[4] = [0; 4];
        var olen: i32 = 4;
        if req.flags == 1 && req.target == 4 {
            // SOL_SOCKET / SO_ERROR: translate Winsock error code to positive Linux errno.
            if knix_win::wsa_getsockopt(s, 0xffff, 0x1007, z[0], olen) == 0 {
                let werr = knix_elf::le32(z[..], 0) as! i32;
                let lerr: u64 = if werr == 0 { 0 } else { (-wsa_to_linux_errno(werr)) as u64 };
                knix_stat::put_field(z[..], 0, lerr, 4);
            }
        } else if req.flags == 1 && req.target == 3 {
            // SOL_SOCKET / SO_TYPE
            knix_stat::put_field(z[..], 0, b.slots[slot].stype, 4);
        } else if req.flags == 1 && req.target == 2 {
            let _ = knix_win::wsa_getsockopt(s, 0xffff, 0x0004, z[0], olen);
        } else if req.flags == 1 && req.target == 9 {
            let _ = knix_win::wsa_getsockopt(s, 0xffff, 0x0008, z[0], olen);
        } else if req.flags == 6 && req.target == 1 {
            let _ = knix_win::wsa_getsockopt(s, 6, 1, z[0], olen);
        }
        let _ = knix_win::copy_native_bytes(data_addr, z[0], 4);
        return proto::send_reply(link, proto::Reply { result: 4 });
    }
    if op == proto::NET_SHUTDOWN {
        let rc = knix_win::wsa_shutdown(s, req.flags as i32);
        return proto::send_reply(link, proto::Reply { result: if rc == 0 { 0 } else { wsa_to_linux_errno(knix_win::wsa_last_error()) } });
    }
    return proto::send_reply(link, reply);
}

// =========================================================================
// Worker-side (inside zero-capability AppContainer) net/SSH RPC proxy
// =========================================================================

fn guest_read(memory: const knix_execution::GuestMemory&, code_map: const knix_x64_code::CodeMap&, addr: u64, dst: u8[:]) -> bool {
    if dst.len == 0 { return true; }
    if addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_READ) < (dst.len as u64) {
        return false;
    }
    knix_windows_code::read(code_map, addr, dst);
    return true;
}

fn guest_write(memory: const knix_execution::GuestMemory&, addr: u64, src: const u8[:]) -> bool {
    if src.len == 0 { return true; }
    if addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_WRITE) < (src.len as u64) {
        return false;
    }
    let _ = knix_win::copy_native_bytes(addr, src[0], src.len as u64);
    return true;
}

struct WorkerNet {
    active: bool[MAX_SOCKETS] = [false; MAX_SOCKETS],
    is_ssh: bool[MAX_SOCKETS] = [false; MAX_SOCKETS],
    poll_events: u32[MAX_SOCKETS] = [0; MAX_SOCKETS],
    poll_gen: u64[MAX_SOCKETS] = [0; MAX_SOCKETS],
    has_active: bool = false,
}

fn refresh_poll(wn: WorkerNet&, link: proto::Link) {
    if !wn.has_active || link.base == 0 { return; }
    var slots_in: u8[MAX_SOCKETS] = [0; MAX_SOCKETS];
    var cnt: i64 = 0;
    for i in MAX_SOCKETS {
        if wn.active[i] {
            slots_in[cnt] = i as u8;
            cnt += 1;
        }
    }
    if cnt == 0 { wn.has_active = false; return; }
    var out_ev: u8[MAX_SOCKETS * 4] = [0; MAX_SOCKETS * 4];
    let r = proto::call(link, proto::Request { operation: proto::NET_POLL, count: cnt as u64 }, slots_in[..cnt], out_ev[..cnt * 4]);
    if r.result != cnt * 4 { return; }
    for i in cnt {
        let slot = slots_in[i] as i64;
        let ev = knix_elf::le32(out_ev[..cnt * 4], i * 4);
        if wn.poll_events[slot] != ev {
            wn.poll_events[slot] = ev;
            wn.poll_gen[slot] += 1;
        }
    }
}

fn reap_worker(wn: WorkerNet&, link: proto::Link, table: const knix_resources::DescriptorTable&) {
    if !wn.has_active { return; }
    var live: bool[MAX_SOCKETS] = [false; MAX_SOCKETS];
    for desc in table.descriptions {
        if desc.references > 0 && (desc.kind == .NetSocket || desc.kind == .SshAgentProxy) &&
           desc.resource >= 0 && desc.resource < MAX_SOCKETS {
            live[desc.resource] = true;
        }
    }
    var empty: u8[0] = [];
    var any_left = false;
    for i in MAX_SOCKETS {
        if wn.active[i] && !live[i] {
            if link.base != 0 {
                let op = if wn.is_ssh[i] { proto::SSH_CLOSE } else { proto::NET_CLOSE };
                let _ = proto::call(link, proto::Request { operation: op, token: i as u64 }, empty[..], empty[..]);
            }
            wn.active[i] = false;
            wn.is_ssh[i] = false;
            wn.poll_events[i] = 0;
        } else if wn.active[i] {
            any_left = true;
        }
    }
    wn.has_active = any_left;
}

fn net_io_endpoint(table: const knix_resources::DescriptorTable&, call: u64, fd_raw: u64) -> i64 {
    if call != knix_abi::SYS_READ && call != knix_abi::SYS_READV &&
       call != knix_abi::SYS_WRITE && call != knix_abi::SYS_WRITEV { return -1; }
    let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { (fd_raw & 0xffffffff) as i64 });
    if desc_idx < 0 { return -1; }
    let k = table.descriptions[desc_idx].kind;
    return if k == .NetSocket || k == .SshAgentProxy { desc_idx } else { -1 };
}

fn handle_worker_io(link: proto::Link, memory: const knix_execution::GuestMemory&, code_map: const knix_x64_code::CodeMap&,
                    table: const knix_resources::DescriptorTable&, desc_idx: i64, call: u64, a1: u64, a2: u64) -> i64 {
    if link.base == 0 { return knix_abi::ERR_BADF; }
    let slot = table.descriptions[desc_idx].resource;
    let is_ssh = table.descriptions[desc_idx].kind == .SshAgentProxy;
    var empty: u8[0] = [];
    if call == knix_abi::SYS_READ || call == knix_abi::SYS_WRITE {
        let n = min(a2, proto::IO_LIMIT as u64) as i64;
        if n == 0 { return 0; }
        var buf: u8[>..] = [];
        buf.resize(n, 0);
        if call == knix_abi::SYS_WRITE {
            if !guest_read(memory, code_map, a1, buf[..]) { return knix_abi::ERR_FAULT; }
            let op = if is_ssh { proto::SSH_WRITE } else { proto::NET_SEND };
            let r = proto::call(link, proto::Request { operation: op, token: slot as u64, count: n as u64 }, buf[..], empty[..]);
            return r.result;
        }
        let op = if is_ssh { proto::SSH_READ } else { proto::NET_RECV };
        let r = proto::call(link, proto::Request { operation: op, token: slot as u64, count: n as u64 }, empty[..], buf[..]);
        if r.result > 0 && !guest_write(memory, a1, buf[..r.result]) { return knix_abi::ERR_FAULT; }
        return r.result;
    }
    let iovcnt = a2 as i64;
    if iovcnt < 0 || iovcnt > 1024 { return knix_abi::ERR_INVAL; }
    var total: i64 = 0;
    var iov: u8[16] = [0; 16];
    var buf: u8[>..] = [];
    for i in iovcnt {
        if !guest_read(memory, code_map, a1 + (i as u64) * 16, iov[..]) {
            return if total > 0 { total } else { knix_abi::ERR_FAULT };
        }
        let base = knix_elf::le64(iov[..], 0);
        let len = knix_elf::le64(iov[..], 8);
        if len == 0 { continue; }
        let take = min(len, proto::IO_LIMIT as u64) as i64;
        buf.resize(take, 0);
        if call == knix_abi::SYS_WRITEV {
            if !guest_read(memory, code_map, base, buf[..]) { return if total > 0 { total } else { knix_abi::ERR_FAULT }; }
            let op = if is_ssh { proto::SSH_WRITE } else { proto::NET_SEND };
            let r = proto::call(link, proto::Request { operation: op, token: slot as u64, count: take as u64 }, buf[..], empty[..]);
            if r.result < 0 { return if total > 0 { total } else { r.result }; }
            total += r.result;
            if r.result < take { break; }
        } else {
            let op = if is_ssh { proto::SSH_READ } else { proto::NET_RECV };
            let r = proto::call(link, proto::Request { operation: op, token: slot as u64, count: take as u64 }, empty[..], buf[..]);
            if r.result < 0 { return if total > 0 { total } else { r.result }; }
            if r.result > 0 && !guest_write(memory, base, buf[..r.result]) {
                return if total > 0 { total } else { knix_abi::ERR_FAULT };
            }
            total += r.result;
            if r.result < take { break; }
        }
    }
    return total;
}

fn try_dispatch_worker(wn: WorkerNet&, link: proto::Link, sockets: const knix_unix_sockets::UnixSockets&,
                       memory: const knix_execution::GuestMemory&,
                       code_map: const knix_x64_code::CodeMap&, table: knix_resources::DescriptorTable&,
                       frame: const u64[:]) -> bool, i64 {
    let call = frame[0];
    var empty: u8[0] = [];
    if call == knix_abi::SYS_SOCKET {
        let dom = frame[1] & 0xffffffff;
        if dom != AF_INET && dom != AF_INET6_LINUX { return false, 0; }
        if link.base == 0 { return true, knix_abi::ERR_AFNOSUPPORT; }
        let raw_t = frame[2] & 0xffffffff;
        let cloexec = (raw_t & SOCK_CLOEXEC) != 0;
        let nonblock = (raw_t & SOCK_NONBLOCK) != 0;
        let r = proto::call(link, proto::Request { operation: proto::NET_SOCKET, target: raw_t, flags: dom, extra: frame[3] & 0xffffffff }, empty[..], empty[..]);
        if r.result < 0 { return true, r.result; }
        let slot = r.result;
        let gfd = knix_resources::open_resource(table, .NetSocket, slot, cloexec, 2 | (if nonblock { 0x800 } else { 0 }));
        if gfd < 0 {
            let _ = proto::call(link, proto::Request { operation: proto::NET_CLOSE, token: slot as u64 }, empty[..], empty[..]);
            return true, knix_abi::ERR_MFILE;
        }
        wn.active[slot] = true;
        wn.is_ssh[slot] = false;
        wn.poll_events[slot] = 0;
        wn.has_active = true;
        return true, gfd;
    }
    let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { (frame[1] & 0xffffffff) as i64 });
    if desc_idx < 0 { return false, 0; }
    let kind = table.descriptions[desc_idx].kind;

    if call == knix_abi::SYS_CONNECT && kind == .UnixSocket {
        let sid = table.descriptions[desc_idx].resource;
        if !knix_unix_sockets::valid_id(sockets,sid) || sockets.entries[sid].nl_protocol >= 0 { return false,0; }
        let alen = (frame[3] & 0xffffffff) as i64;
        if alen >= 3 && alen <= 110 && frame[2] != 0 {
            var raw: u8[110] = [0; 110];
            if guest_read(memory, code_map, frame[2], raw[..alen]) && knix_elf::le16(raw[..], 0) == 1 && raw[2] != 0 {
                var end: i64 = 2;
                while end < alen && raw[end] != 0 { end += 1; }
                if raw[2..end] == "/run/krun-agent/ssh-agent.sock" {
                    if link.base == 0 { return true, knix_abi::ERR_NOENT; }
                    let r = proto::call(link, proto::Request { operation: proto::SSH_CONNECT }, empty[..], empty[..]);
                    if r.result < 0 { return true, r.result; }
                    let slot = r.result;
                    wn.active[slot] = true;
                    wn.is_ssh[slot] = true;
                    wn.poll_events[slot] = 0x104;
                    wn.has_active = true;
                    table.descriptions[desc_idx].kind = .SshAgentProxy;
                    table.descriptions[desc_idx].resource = slot;
                    return true, 0;
                }
            }
        }
        return false, 0;
    }

    if kind != .NetSocket && kind != .SshAgentProxy { return false, 0; }
    if link.base == 0 { return true, knix_abi::ERR_BADF; }
    let slot = table.descriptions[desc_idx].resource as u64;
    let is_ssh = kind == .SshAgentProxy;

    if call == knix_abi::SYS_CONNECT || call == knix_abi::SYS_BIND {
        if is_ssh { return true, knix_abi::ERR_ISCONN; }
        let alen = (frame[3] & 0xffffffff) as i64;
        if alen < 2 || alen > 128 || frame[2] == 0 { return true, knix_abi::ERR_INVAL; }
        var raw: u8[128] = [0; 128];
        if !guest_read(memory, code_map, frame[2], raw[..alen]) { return true, knix_abi::ERR_FAULT; }
        let op = if call == knix_abi::SYS_CONNECT { proto::NET_CONNECT } else { proto::NET_BIND };
        let r = proto::call(link, proto::Request { operation: op, token: slot, count: alen as u64 }, raw[..alen], empty[..]);
        return true, r.result;
    }
    if call == knix_abi::SYS_LISTEN {
        let r = proto::call(link, proto::Request { operation: proto::NET_LISTEN, token: slot, flags: frame[2] }, empty[..], empty[..]);
        return true, r.result;
    }
    if call == knix_abi::SYS_ACCEPT || call == knix_abi::SYS_ACCEPT4 {
        let aflags = if call == knix_abi::SYS_ACCEPT4 { frame[4] & 0xffffffff } else { 0 };
        let nonblock = (aflags & SOCK_NONBLOCK) != 0;
        let r = proto::call(link, proto::Request { operation: proto::NET_ACCEPT, token: slot, flags: aflags }, empty[..], empty[..]);
        if r.result < 0 { return true, r.result; }
        let nslot = r.result;
        let status: u64 = 2 | (if nonblock { SOCK_NONBLOCK } else { 0 });
        let gfd = knix_resources::open_resource(table, .NetSocket, nslot, (aflags & SOCK_CLOEXEC) != 0, status);
        if gfd < 0 {
            let _ = proto::call(link, proto::Request { operation: proto::NET_CLOSE, token: nslot as u64 }, empty[..], empty[..]);
            return true, knix_abi::ERR_MFILE;
        }
        wn.active[nslot] = true;
        wn.is_ssh[nslot] = false;
        wn.poll_events[nslot] = 0;
        wn.has_active = true;
        if frame[2] != 0 && frame[3] != 0 && r.size > 0 && r.size <= 128 {
            var ulen_b: u8[4] = [0; 4];
            if guest_read(memory, code_map, frame[3], ulen_b[..]) {
                let plen = r.size as i64;
                var peer: u8[128] = [0; 128];
                let _ = knix_win::read_native_bytes(peer[0], link.base + proto::HEADER_BYTES, plen as u64);
                let cap = knix_elf::le32(ulen_b[..], 0) as i64;
                let cp = min(cap, plen);
                if cp > 0 { let _ = guest_write(memory, frame[2], peer[..cp]); }
                knix_stat::put_field(ulen_b[..], 0, plen as u64, 4);
                let _ = guest_write(memory, frame[3], ulen_b[..]);
            }
        }
        return true, gfd;
    }
    if call == knix_abi::SYS_SENDTO {
        let n = min(frame[3], (proto::IO_LIMIT - 128) as u64) as i64;
        var alen: i64 = 0;
        if !is_ssh && frame[5] != 0 && (frame[6] & 0xffffffff) > 0 {
            alen = min(frame[6] & 0xffffffff, 128) as i64;
        }
        var pkt: u8[>..] = [];
        pkt.resize(alen + n, 0);
        if alen > 0 && !guest_read(memory, code_map, frame[5], pkt[..alen]) { return true, knix_abi::ERR_FAULT; }
        if n > 0 && !guest_read(memory, code_map, frame[2], pkt[alen..]) { return true, knix_abi::ERR_FAULT; }
        let op = if is_ssh { proto::SSH_WRITE } else { proto::NET_SEND };
        let r = proto::call(link, proto::Request { operation: op, token: slot, count: (alen + n) as u64, path_length: alen as u64 }, pkt[..], empty[..]);
        return true, r.result;
    }
    if call == knix_abi::SYS_RECVFROM {
        let want_addr = !is_ssh && frame[5] != 0 && frame[6] != 0;
        let max_n = if want_addr { proto::IO_LIMIT - 128 } else { proto::IO_LIMIT };
        let n = min(frame[3], max_n as u64) as i64;
        if n == 0 && !want_addr { return true, 0; }
        var buf: u8[>..] = [];
        buf.resize(if n > 0 { n } else { 1 }, 0);
        if want_addr {
            let r = proto::call(link, proto::Request { operation: proto::NET_RECV, token: slot, flags: 1, count: n as u64 }, empty[..], empty[..]);
            if r.result < 0 { return true, r.result; }
            let alen = min(r.size, 128) as i64;
            if alen > 0 {
                var from: u8[128] = [0; 128];
                let _ = knix_win::read_native_bytes(from[0], link.base + proto::HEADER_BYTES, alen as u64);
                var ulen_b: u8[4] = [0; 4];
                if !guest_read(memory, code_map, frame[6], ulen_b[..]) { return true, knix_abi::ERR_FAULT; }
                let cap = knix_elf::le32(ulen_b[..], 0) as i64;
                let cp = min(cap, alen);
                if cp > 0 && !guest_write(memory, frame[5], from[..cp]) { return true, knix_abi::ERR_FAULT; }
                knix_stat::put_field(ulen_b[..], 0, alen as u64, 4);
                let _ = guest_write(memory, frame[6], ulen_b[..]);
            }
            if r.result > 0 {
                let _ = knix_win::read_native_bytes(buf[0], link.base + proto::HEADER_BYTES + (alen as u64), r.result as u64);
                if !guest_write(memory, frame[2], buf[..r.result]) { return true, knix_abi::ERR_FAULT; }
            }
            return true, r.result;
        }
        let op = if is_ssh { proto::SSH_READ } else { proto::NET_RECV };
        let r = proto::call(link, proto::Request { operation: op, token: slot, count: n as u64 }, empty[..], buf[..]);
        if r.result > 0 && !guest_write(memory, frame[2], buf[..r.result]) { return true, knix_abi::ERR_FAULT; }
        return true, r.result;
    }
    if call == knix_abi::SYS_GETSOCKNAME || call == knix_abi::SYS_GETPEERNAME {
        var addr: u8[128] = [0; 128];
        let op = if call == knix_abi::SYS_GETSOCKNAME { proto::NET_GETSOCKNAME } else { proto::NET_GETPEERNAME };
        let r = proto::call(link, proto::Request { operation: op, token: slot, count: 128 }, empty[..], addr[..]);
        if r.result < 0 { return true, r.result; }
        var ulen_b: u8[4] = [0; 4];
        if !guest_read(memory, code_map, frame[3], ulen_b[..]) { return true, knix_abi::ERR_FAULT; }
        let cap = knix_elf::le32(ulen_b[..], 0) as i64;
        let cp = min(cap, r.result);
        if cp > 0 && !guest_write(memory, frame[2], addr[..cp]) { return true, knix_abi::ERR_FAULT; }
        knix_stat::put_field(ulen_b[..], 0, r.result as u64, 4);
        let _ = guest_write(memory, frame[3], ulen_b[..]);
        return true, 0;
    }
    if call == knix_abi::SYS_SETSOCKOPT {
        let vlen = min(frame[5] & 0xffffffff, 256) as i64;
        var val: u8[256] = [0; 256];
        if vlen > 0 && !guest_read(memory, code_map, frame[4], val[..vlen]) { return true, knix_abi::ERR_FAULT; }
        let r = proto::call(link, proto::Request { operation: proto::NET_SETSOCKOPT, token: slot, target: frame[3], flags: frame[2], count: vlen as u64 }, val[..vlen], empty[..]);
        return true, r.result;
    }
    if call == knix_abi::SYS_GETSOCKOPT {
        var val: u8[4] = [0; 4];
        let r = proto::call(link, proto::Request { operation: proto::NET_GETSOCKOPT, token: slot, target: frame[3], flags: frame[2], count: 4 }, empty[..], val[..]);
        if r.result < 0 { return true, r.result; }
        var cap: i64 = r.result;
        if frame[5] != 0 {
            var ulen_b: u8[4] = [0; 4];
            if !guest_read(memory, code_map, frame[5], ulen_b[..]) { return true, knix_abi::ERR_FAULT; }
            cap = min(knix_elf::le32(ulen_b[..], 0) as i64, r.result);
            knix_stat::put_field(ulen_b[..], 0, cap as u64, 4);
            let _ = guest_write(memory, frame[5], ulen_b[..]);
        }
        if cap > 0 && frame[4] != 0 && !guest_write(memory, frame[4], val[..cap]) { return true, knix_abi::ERR_FAULT; }
        return true, 0;
    }
    if call == knix_abi::SYS_SHUTDOWN {
        let r = proto::call(link, proto::Request { operation: proto::NET_SHUTDOWN, token: slot, flags: frame[2] }, empty[..], empty[..]);
        return true, r.result;
    }
    return true, knix_abi::ERR_OPNOTSUPP;
}
