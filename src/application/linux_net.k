import application.pod_net;
import application.linux_sockets;
import std;
import application.guest_io;
import application.guest_memory;
import application.net_config;
import application.ro_mount_io;
import domain.execution.address_space;
import domain.policy.net_policy;
import domain.policy.ssh_agent;
import domain.resources.descriptor_table;
import platform.linux_kernel;
import shim.elf64;
import shim.linux_x86_64.readiness;
import shim.linux_stat;
import shim.linux_x86_64.syscall;

namespace knix_linux_net;

let MAX_NET_SOCKETS: i64 = 256;
let AF_UNIX: u64 = 1;
let AF_INET: u64 = 2;
let AF_INET6: u64 = 10;
let SOCK_STREAM: u64 = 1;
let SOCK_DGRAM: u64 = 2;
let SOCK_NONBLOCK: u64 = 0x800;
let SOCK_CLOEXEC: u64 = 0x80000;
let ERR_ENETUNREACH: i64 = -101;
let MAX_SSH_BUF: i64 = 262148;

struct NetSlot {
    active: bool = false,
    host_fd: i32 = -1,
    port_lock: i32 = -1,
    domain: u64 = 0,
    stype: u64 = 0,
    listening: bool = false,
    proto: u64 = 0,
    nonblock: bool = false,
    use_host_inet: bool = false,
    dns_peer: bool = false,
    ssh_proxy: bool = false,
    ssh_host_fd: i32 = -1,
    ssh_failed: bool = false,
    dns_reply: u8[512] = [0; 512],
    dns_reply_len: i64 = 0,
}

root struct NetRuntime {
    cfg: knix_net_config::NetConfig = knix_net_config::NetConfig {},
    slots: NetSlot[MAX_NET_SOCKETS] = [NetSlot {}; MAX_NET_SOCKETS],
    ssh_active_conns: i64 = 0,
    ssh_tx: u8[>..] = [],
    ssh_rx: u8[>..] = [],
    ssh_rx_pos: i64 = 0,
    ssh_owner_slot: i64 = -1,
    ssh_blocked_mutating: i64 = 0,
    allowed_ipv4: u32[64] = [0; 64],
    allowed_ipv4_count: i64 = 0,
    audit_tcp_blocked_priv: i64 = 0,
    audit_dns_allowed: i64 = 0,
    audit_dns_blocked_dom: i64 = 0,
    audit_dns_blocked_rebind: i64 = 0,
}

fn h_close(fd: i32) {
    if fd >= 0 {
        let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(3, 57), fd as u64);
    }
}

fn h_socket(domain: u64, stype: u64, proto: u64) -> i64 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(41, 198), domain, stype, proto);
}

fn h_connect(fd: i32, addr: const u8[:]) -> i64 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(42, 203), fd as u64,
        knix_linux_kernel::buffer_address(addr), addr.len as u64);
}

fn h_bind(fd: i32, addr: const u8[:]) -> i64 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(49, 200), fd as u64,
        knix_linux_kernel::buffer_address(addr), addr.len as u64);
}

fn h_listen(fd: i32, backlog: u64) -> i64 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(50, 201), fd as u64, backlog);
}

fn h_accept4(fd: i32, addr: u8[:], alen: u32&, flags: u64) -> i64 {
    var lb: u8[4] = [0; 4];
    knix_stat::put_field(lb[..], 0, alen, 4);
    let r = knix_linux_kernel::invoke(knix_linux_kernel::number(288, 242), fd as u64,
        knix_linux_kernel::buffer_address(addr), knix_linux_kernel::buffer_address(lb[..]), flags);
    alen = knix_elf::le32(lb[..], 0);
    return r;
}

fn h_sendto(fd: i32, buf: const u8[:], flags: u64, addr: const u8[:]) -> i64 {
    let a_ptr: u64 = if addr.len > 0 { knix_linux_kernel::buffer_address(addr) } else { 0 };
    return knix_linux_kernel::invoke(knix_linux_kernel::number(44, 206), fd as u64,
        knix_linux_kernel::buffer_address(buf), buf.len as u64, flags, a_ptr, addr.len as u64);
}

fn h_recvfrom(fd: i32, buf: u8[:], flags: u64, addr: u8[:], alen: u32&, want_addr: bool) -> i64 {
    var lb: u8[4] = [0; 4];
    knix_stat::put_field(lb[..], 0, alen, 4);
    let a_ptr: u64 = if want_addr { knix_linux_kernel::buffer_address(addr) } else { 0 };
    let l_ptr: u64 = if want_addr { knix_linux_kernel::buffer_address(lb[..]) } else { 0 };
    let r = knix_linux_kernel::invoke(knix_linux_kernel::number(45, 207), fd as u64,
        knix_linux_kernel::buffer_address(buf), buf.len as u64, flags, a_ptr, l_ptr);
    if want_addr { alen = knix_elf::le32(lb[..], 0); }
    return r;
}

fn h_read(fd: i32, buf: u8[:]) -> i64 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(0, 63), fd as u64,
        knix_linux_kernel::buffer_address(buf), buf.len as u64);
}

fn h_write(fd: i32, buf: const u8[:]) -> i64 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(1, 64), fd as u64,
        knix_linux_kernel::buffer_address(buf), buf.len as u64);
}

fn h_getsockname(fd: i32, addr: u8[:], alen: u32&) -> i64 {
    var lb: u8[4] = [0; 4];
    knix_stat::put_field(lb[..], 0, alen, 4);
    let r = knix_linux_kernel::invoke(knix_linux_kernel::number(51, 204), fd as u64,
        knix_linux_kernel::buffer_address(addr), knix_linux_kernel::buffer_address(lb[..]));
    alen = knix_elf::le32(lb[..], 0);
    return r;
}

fn h_getpeername(fd: i32, addr: u8[:], alen: u32&) -> i64 {
    var lb: u8[4] = [0; 4];
    knix_stat::put_field(lb[..], 0, alen, 4);
    let r = knix_linux_kernel::invoke(knix_linux_kernel::number(52, 205), fd as u64,
        knix_linux_kernel::buffer_address(addr), knix_linux_kernel::buffer_address(lb[..]));
    alen = knix_elf::le32(lb[..], 0);
    return r;
}

fn h_setsockopt(fd: i32, level: u64, optname: u64, val: const u8[:]) -> i64 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(54, 208), fd as u64, level, optname,
        knix_linux_kernel::buffer_address(val), val.len as u64);
}

fn h_getsockopt(fd: i32, level: u64, optname: u64, val: u8[:], vlen: u32&) -> i64 {
    var lb: u8[4] = [0; 4];
    knix_stat::put_field(lb[..], 0, vlen, 4);
    let r = knix_linux_kernel::invoke(knix_linux_kernel::number(55, 209), fd as u64, level, optname,
        knix_linux_kernel::buffer_address(val), knix_linux_kernel::buffer_address(lb[..]));
    vlen = knix_elf::le32(lb[..], 0);
    return r;
}

fn h_shutdown(fd: i32, how: u64) -> i64 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(48, 210), fd as u64, how);
}

fn h_ioctl_fionread(fd: i32, avail_out: u32&) -> i64 {
    var raw: u8[4] = [0; 4];
    let rc = knix_linux_kernel::invoke(knix_linux_kernel::number(16, 29), fd as u64, 0x541b,
        knix_linux_kernel::buffer_address(raw[..]));
    if rc == 0 { avail_out = knix_elf::le32(raw[..], 0); }
    return rc;
}

fn fionread_ioctl(pid: i32, memory: const knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
                  rt: const NetRuntime&, fd_raw: u64, arg_addr: u64) -> i64, bool {
    let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { (fd_raw & 0xffffffff) as i64 });
    if desc_idx < 0 { return knix_abi::ERR_BADF, true; }
    if table.descriptions[desc_idx].kind != .NetSocket { return 0, false; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { arg_addr }, knix_execution::CAN_WRITE) < 4 {
        return knix_abi::ERR_FAULT, true;
    }
    let slot = table.descriptions[desc_idx].resource;
    if slot < 0 || slot >= MAX_NET_SOCKETS || !rt.slots[slot].active { return knix_abi::ERR_BADF, true; }
    var avail: u32 = 0;
    if rt.slots[slot].dns_reply_len > 0 {
        avail = rt.slots[slot].dns_reply_len as u32;
    } else {
        let rc0 = h_ioctl_fionread(rt.slots[slot].host_fd, avail);
        if rc0 == 0 && avail == 0 && rt.slots[slot].dns_peer {
            if h_poll_in(rt.slots[slot].host_fd, 1500) > 0 {
                let _ = h_ioctl_fionread(rt.slots[slot].host_fd, avail);
            }
        } else if rc0 < 0 {
            return rc0, true;
        }
    }
    var raw: u8[4] = [0; 4];
    knix_stat::put_field(raw[..], 0, avail, 4);
    return if knix_memory::write(pid, arg_addr, raw[..]) == 4 { 0 } else { knix_abi::ERR_FAULT }, true;
}

fn h_poll_in(fd: i32, timeout_ms: i64) -> i64 {
    var pfd: u8[8] = [0; 8];
    knix_stat::put_field(pfd[..], 0, fd as! u64, 4);
    pfd[4] = 1; // POLLIN
    var ts: u8[16] = [0; 16];
    let sec = (timeout_ms / 1000) as u64;
    let nsec = ((timeout_ms % 1000) * 1000000) as u64;
    knix_stat::put_field(ts[..], 0, sec, 8);
    knix_stat::put_field(ts[..], 8, nsec, 8);
    return knix_linux_kernel::invoke(knix_linux_kernel::number(271, 73),
        knix_linux_kernel::buffer_address(pfd[..]), 1,
        knix_linux_kernel::buffer_address(ts[..]), 0, 8);
}

// A blocking accept on the supervisor thread stalls every forked guest.
// SOCK_NONBLOCK in accept4 controls the new fd, not the listener.
fn pending_accept(table: const knix_resources::DescriptorTable&, rt: const NetRuntime&, frame: const u64[:]) -> i64 {
    if frame[0] != knix_abi::SYS_ACCEPT && frame[0] != knix_abi::SYS_ACCEPT4 { return -1; }
    let desc, ok = knix_resources::describe(table,knix_resources::GuestFd { (frame[1] & 0xffffffff) as i64 });
    if !ok || desc.kind != .NetSocket || (desc.status_flags & knix_io::O_NONBLOCK) != 0 { return -1; }
    let idx = desc.resource;
    if idx < 0 || idx >= MAX_NET_SOCKETS || !rt.slots[idx].active || !rt.slots[idx].listening { return -1; }
    return if h_poll_in(rt.slots[idx].host_fd,0) == 0 { idx } else { -1 };
}

fn sync_nonblock(table: const knix_resources::DescriptorTable&, rt: const NetRuntime&, fd_raw: u64) {
    let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { (fd_raw & 0xffffffff) as i64 });
    if desc_idx < 0 || table.descriptions[desc_idx].kind != .NetSocket { return; }
    let slot = table.descriptions[desc_idx].resource;
    if slot < 0 || slot >= MAX_NET_SOCKETS || !rt.slots[slot].active || rt.slots[slot].host_fd < 0 { return; }
    let nb: u64 = if (table.descriptions[desc_idx].status_flags & knix_io::O_NONBLOCK) != 0 { SOCK_NONBLOCK } else { 0 };
    let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(72, 25), rt.slots[slot].host_fd as u64, 4, nb);
}

// Sample all host-backed sockets once per readiness pass. The guest scheduler
// owns waiting, timeouts and interruption for poll, select and epoll alike.
fn sample_events(rt: const NetRuntime&, events: u32[:]) {
    var fds: u8[MAX_NET_SOCKETS*8] = [0;MAX_NET_SOCKETS*8];
    var slots: i64[MAX_NET_SOCKETS] = [0;MAX_NET_SOCKETS];
    var count: i64 = 0;
    for i in MAX_NET_SOCKETS {
        events[i] = 0;
        if !rt.slots[i].active || rt.slots[i].host_fd < 0 { continue; }
        if rt.slots[i].dns_reply_len > 0 { events[i] = knix_ready_abi::READABLE; }
        slots[count] = i;
        knix_stat::put_field(fds[..],count*8,rt.slots[i].host_fd as u64,4);
        let mask = knix_ready_abi::READABLE | knix_ready_abi::WRITABLE | knix_ready_abi::POLLPRI |
                   knix_ready_abi::POLLRDHUP | knix_ready_abi::POLLRDBAND | knix_ready_abi::POLLWRBAND;
        knix_stat::put_field(fds[..],count*8+4,mask,2);
        count += 1;
    }
    if count == 0 { return; }
    var ts: u8[16] = [0;16];
    let rc = knix_linux_kernel::invoke(knix_linux_kernel::number(271,73),
        knix_linux_kernel::buffer_address(fds[..]),count as u64,
        knix_linux_kernel::buffer_address(ts[..]),0,8);
    if rc > 0 {
        for i in count { events[slots[i]] |= knix_elf::le16(fds[..],i*8+6); }
    }
}

fn alloc_slot(rt: NetRuntime&) -> i64 {
    for i in MAX_NET_SOCKETS {
        if !rt.slots[i].active {
            rt.slots[i] = NetSlot { active: true };
            return i;
        }
    }
    return -1;
}

fn release_slot(rt: NetRuntime&, idx: i64) {
    if idx < 0 || idx >= MAX_NET_SOCKETS || !rt.slots[idx].active { return; }
    if rt.slots[idx].host_fd >= 0 { h_close(rt.slots[idx].host_fd); }
    h_close(rt.slots[idx].port_lock);
    if rt.slots[idx].ssh_host_fd >= 0 { h_close(rt.slots[idx].ssh_host_fd); }
    if rt.slots[idx].ssh_proxy && rt.ssh_active_conns > 0 { rt.ssh_active_conns -= 1; }
    if rt.ssh_owner_slot == idx {
        rt.ssh_tx.clear();
        rt.ssh_rx.clear();
        rt.ssh_rx_pos = 0;
        rt.ssh_owner_slot = -1;
    }
    rt.slots[idx] = NetSlot {};
}

fn parse_json_int_field(raw: const u8[:], key: const u8[:]) -> i64 {
    if raw.len < key.len + 4 { return 0; }
    var i: i64 = 0;
    while i + key.len + 2 < raw.len {
        if raw[i] == 34 && raw[(i + 1)..(i + 1 + key.len)] == key && raw[i + 1 + key.len] == 34 {
            var j = i + 2 + key.len;
            while j < raw.len && (raw[j] == 58 || raw[j] == 32) { j += 1; }
            var val: i64 = 0;
            while j < raw.len && raw[j] >= 48 && raw[j] <= 57 {
                val = val * 10 + (raw[j] - 48);
                j += 1;
            }
            return val;
        }
        i += 1;
    }
    return 0;
}

fn h_openat_cstr(path: const u8[:], flags: u64, mode: u64) -> i32 {
    var cp: u8[>..] = [];
    cp.append(path);
    cp.push(0);
    let fd = knix_linux_kernel::invoke(knix_linux_kernel::number(257, 56),
        (-100) as! u64, knix_linux_kernel::buffer_address(cp[..]), flags, mode);
    return if fd >= 0 { fd as i32 } else { -1 };
}

fn h_read_small(path: const u8[:], out: u8[>..]&) {
    let fd = h_openat_cstr(path, 0, 0);
    if fd < 0 { return; }
    var buf: u8[512] = [0; 512];
    let n = knix_linux_kernel::invoke(knix_linux_kernel::number(0, 63),
        fd as u64, knix_linux_kernel::buffer_address(buf[..]), 512);
    h_close(fd);
    if n > 0 { out.append(buf[..n]); }
}

fn h_write_all_fd(fd: i32, data: const u8[:]) {
    var off: i64 = 0;
    while off < data.len {
        let n = knix_linux_kernel::invoke(knix_linux_kernel::number(1, 64),
            fd as u64, knix_linux_kernel::buffer_address(data[off..]), (data.len - off) as u64);
        if n <= 0 { break; }
        off += n;
    }
}

fn flush_net_audit(rt: const NetRuntime&) {
    if rt.audit_tcp_blocked_priv == 0 && rt.audit_dns_allowed == 0 &&
       rt.audit_dns_blocked_dom == 0 && rt.audit_dns_blocked_rebind == 0 {
        return;
    }
    var path: u8[>..] = [];
    if !env("KRUN_NET_AUDIT_PATH", path) || path.len == 0 { return; }
    var prev: u8[>..] = [];
    h_read_small(path[..], prev);
    let tcp_p = parse_json_int_field(prev[..], "tcpBlockedPrivate") + rt.audit_tcp_blocked_priv;
    let dns_a = parse_json_int_field(prev[..], "dnsAllowed") + rt.audit_dns_allowed;
    let dns_d = parse_json_int_field(prev[..], "dnsBlockedDomain") + rt.audit_dns_blocked_dom;
    let dns_r = parse_json_int_field(prev[..], "dnsBlockedRebind") + rt.audit_dns_blocked_rebind;
    let out = str("{\"tcpBlockedPrivate\":", tcp_p, ",\"dnsAllowed\":", dns_a,
                  ",\"dnsBlockedDomain\":", dns_d, ",\"dnsBlockedRebind\":", dns_r, "}\n");
    var tmp: u8[>..] = [];
    tmp.append(path[..]);
    tmp.append(".tmp");
    let fd = h_openat_cstr(tmp[..], 0x241, 0x1a4);
    if fd >= 0 {
        h_write_all_fd(fd, out);
        h_close(fd);
        tmp.push(0);
        var dp: u8[>..] = [];
        dp.append(path[..]);
        dp.push(0);
        let at_cwd = (-100) as! u64;
        let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(264, 38),
            at_cwd, knix_linux_kernel::buffer_address(tmp[..]),
            at_cwd, knix_linux_kernel::buffer_address(dp[..]));
    }
}

fn emit_ssh_audit(blocked_cnt: i64) {
    var path: u8[>..] = [];
    if !env("KRUN_AUDIT_LOG", path) || path.len == 0 { return; }
    let line = str("{\"schema\":\"krun.audit.v1\",\"event\":\"ssh_agent_filter\",\"outcome\":\"blocked\",\"detail\":{\"blocked_mutating\":", blocked_cnt, "}}\n");
    let fd = h_openat_cstr(path[..], 0x441, 0x1a4);
    if fd >= 0 {
        h_write_all_fd(fd, line);
        h_close(fd);
    }
}

fn close_all(rt: NetRuntime&) {
    flush_net_audit(rt);
    for i in MAX_NET_SOCKETS {
        if rt.slots[i].active { release_slot(rt, i); }
    }
}

fn reap_unused(rt: NetRuntime&, table: const knix_resources::DescriptorTable&) {
    var live: bool[MAX_NET_SOCKETS] = [false; MAX_NET_SOCKETS];
    for desc in table.descriptions {
        if desc.references > 0 && (desc.kind == .NetSocket || desc.kind == .SshAgentProxy) &&
           desc.resource >= 0 && desc.resource < MAX_NET_SOCKETS {
            live[desc.resource] = true;
        }
    }
    for i in MAX_NET_SOCKETS {
        if rt.slots[i].active && !live[i] { release_slot(rt, i); }
    }
}

fn extract_dns_qname(pkt: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if pkt.len < knix_net_policy::DNS_HEADER_LEN || pkt.len > knix_net_policy::MAX_DNS_PACKET { return false; }
    let qd = knix_net_policy::read_be16(pkt, 4);
    if qd < 1 { return false; }
    if knix_net_policy::skip_dns_name(pkt, knix_net_policy::DNS_HEADER_LEN) < 0 { return false; }
    var pos: i64 = knix_net_policy::DNS_HEADER_LEN;
    var steps: i64 = 0;
    while pos < pkt.len && steps < 64 {
        let l = pkt[pos] as i64;
        if l == 0 { return out.len > 0; }
        if (l & 0xc0) != 0 { return false; }
        if pos + 1 + l >= pkt.len { return false; }
        if out.len > 0 { out.push(46); }
        for k in l { out.push(pkt[pos + 1 + k]); }
        pos = pos + 1 + l;
        steps += 1;
    }
    return false;
}

fn is_domain_permitted(cfg: const knix_net_config::NetConfig&, qname: const u8[:]) -> bool {
    for i in cfg.deny_count {
        if knix_net_policy::domain_matches_rule(qname, knix_net_config::domain_view(cfg.deny_domains[i])) {
            return false;
        }
    }
    if cfg.allow_count > 0 {
        for i in cfg.allow_count {
            if knix_net_policy::domain_matches_rule(qname, knix_net_config::domain_view(cfg.allow_domains[i])) {
                return true;
            }
        }
        return false;
    }
    return true;
}

fn record_dns_allowed_ipv4s(rt: NetRuntime&, pkt: const u8[:]) {
    if pkt.len < knix_net_policy::DNS_HEADER_LEN || pkt.len > knix_net_policy::MAX_DNS_PACKET { return; }
    let qd = knix_net_policy::read_be16(pkt, 4) as i64;
    let an = knix_net_policy::read_be16(pkt, 6) as i64;
    if qd > 8 || an > 32 { return; }
    var pos: i64 = knix_net_policy::DNS_HEADER_LEN;
    for _ in qd {
        let nxt = knix_net_policy::skip_dns_name(pkt, pos);
        if nxt < 0 || nxt + 4 > pkt.len { return; }
        pos = nxt + 4;
    }
    for _ in an {
        let nxt = knix_net_policy::skip_dns_name(pkt, pos);
        if nxt < 0 || nxt + 10 > pkt.len { return; }
        let rtype = knix_net_policy::read_be16(pkt, nxt);
        let rdlen = knix_net_policy::read_be16(pkt, nxt + 8) as i64;
        let rdata = nxt + 10;
        if rdata + rdlen > pkt.len { return; }
        if rtype == 1 && rdlen == 4 && rt.allowed_ipv4_count < 64 {
            rt.allowed_ipv4[rt.allowed_ipv4_count] = knix_net_policy::read_be32(pkt, rdata);
            rt.allowed_ipv4_count += 1;
        }
        pos = rdata + rdlen;
    }
}

fn is_allowed_ipv4(rt: const NetRuntime&, ip4: u32) -> bool {
    for i in rt.allowed_ipv4_count {
        if rt.allowed_ipv4[i] == ip4 { return true; }
    }
    return false;
}

fn check_sockaddr_policy(rt: NetRuntime&, stype: u64, raw: const u8[:], is_bind: bool,
                         is_dns_out: bool&) -> i64 {
    let cfg: const knix_net_config::NetConfig& = rt.cfg;
    is_dns_out = false;
    if raw.len < 2 { return knix_abi::ERR_INVAL; }
    let fam = knix_elf::le16(raw, 0);
    if fam == 2 {
        if raw.len < 16 { return knix_abi::ERR_INVAL; }
        let port = ((raw[2] as u16) << 8) | raw[3];
        let ip4 = knix_net_policy::ipv4_be(raw[4], raw[5], raw[6], raw[7]);
        if cfg.mode == .Offline { return ERR_ENETUNREACH; }
        let is_lo = (ip4 >> 24) == 127 || (is_bind && ip4 == 0);
        if cfg.mode == .Loopback && !is_lo { return ERR_ENETUNREACH; }
        if !is_bind && port == 53 { is_dns_out = true; }
        let is_udp_dns = !is_bind && port == 53 && stype == SOCK_DGRAM;
        if !is_bind && cfg.mode == .Online && !is_udp_dns {
            if port == 853 && (cfg.block_private || knix_net_config::domain_rules_active(cfg)) {
                rt.audit_tcp_blocked_priv += 1;
                return knix_abi::ERR_PERM;
            }
            if cfg.block_private && !is_lo && knix_net_policy::is_blocked_egress_ipv4(ip4) {
                rt.audit_tcp_blocked_priv += 1;
                return knix_abi::ERR_PERM;
            }
            if cfg.allow_count > 0 && !is_lo && !is_allowed_ipv4(rt, ip4) {
                rt.audit_tcp_blocked_priv += 1;
                return knix_abi::ERR_PERM;
            }
        }
        return 0;
    }
    if fam == 10 {
        if raw.len < 28 { return knix_abi::ERR_INVAL; }
        let port = ((raw[2] as u16) << 8) | raw[3];
        let hi = knix_net_policy::read_be64(raw, 8);
        let lo = knix_net_policy::read_be64(raw, 16);
        if cfg.mode == .Offline { return ERR_ENETUNREACH; }
        let is_lo6 = (hi == 0 && lo == 1) || (is_bind && hi == 0 && lo == 0);
        if cfg.mode == .Loopback && !is_lo6 { return ERR_ENETUNREACH; }
        if !is_bind && port == 53 { is_dns_out = true; }
        let is_udp_dns = !is_bind && port == 53 && stype == SOCK_DGRAM;
        if !is_bind && cfg.mode == .Online && !is_udp_dns {
            if port == 853 && (cfg.block_private || knix_net_config::domain_rules_active(cfg)) {
                rt.audit_tcp_blocked_priv += 1;
                return knix_abi::ERR_PERM;
            }
            if cfg.block_private && !is_lo6 && knix_net_policy::is_blocked_egress_ipv6(hi, lo) {
                rt.audit_tcp_blocked_priv += 1;
                return knix_abi::ERR_PERM;
            }
        }
        return 0;
    }
    return knix_abi::ERR_AFNOSUPPORT;
}

fn ssh_connect_host(rt: NetRuntime&, slot: i64) -> bool {
    if rt.slots[slot].ssh_host_fd >= 0 { return true; }
    let ep = knix_net_config::endpoint_view(rt.cfg.ssh_agent_endpoint);
    if ep.len == 0 || ep.len >= 106 { return false; }
    let hfd = h_socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if hfd < 0 { return false; }
    var sun: u8[110] = [0; 110];
    sun[0] = 1;
    sun[1] = 0;
    for i in ep.len { sun[2 + i] = ep[i]; }
    let slen = 2 + ep.len + 1;
    if h_connect(hfd as i32, sun[..slen]) != 0 {
        h_close(hfd as i32);
        return false;
    }
    rt.slots[slot].ssh_host_fd = hfd as i32;
    return true;
}

fn ssh_write_all(fd: i32, data: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < data.len {
        let w = h_write(fd, data[off..]);
        if w <= 0 { return false; }
        off += w;
    }
    return true;
}

fn ssh_read_exact(fd: i32, out: u8[:]) -> bool {
    var off: i64 = 0;
    while off < out.len {
        let r = h_read(fd, out[off..]);
        if r <= 0 { return false; }
        off += r;
    }
    return true;
}

fn ssh_process_tx(rt: NetRuntime&, slot: i64, data: const u8[:]) -> i64 {
    if rt.slots[slot].ssh_failed { return knix_abi::ERR_PIPE; }
    if rt.ssh_owner_slot != slot {
        rt.ssh_tx.clear();
        rt.ssh_rx.clear();
        rt.ssh_rx_pos = 0;
        rt.ssh_owner_slot = slot;
    }
    if rt.ssh_tx.len + data.len > MAX_SSH_BUF {
        rt.slots[slot].ssh_failed = true;
        return knix_abi::ERR_PIPE;
    }
    rt.ssh_tx.append(data);
    while rt.ssh_tx.len >= 4 {
        let flen, ok = knix_ssh_agent::parse_frame_header(rt.ssh_tx[0], rt.ssh_tx[1], rt.ssh_tx[2], rt.ssh_tx[3]);
        if !ok {
            rt.slots[slot].ssh_failed = true;
            rt.ssh_tx.clear();
            return data.len;
        }
        let total = 4 + (flen as i64);
        if rt.ssh_tx.len < total { break; }
        let opcode = rt.ssh_tx[4];
        let dec = knix_ssh_agent::classify_client_message(flen, opcode);
        if dec == .Allow {
            if !ssh_connect_host(rt, slot) || !ssh_write_all(rt.slots[slot].ssh_host_fd, rt.ssh_tx[..total]) {
                var fail_resp: u8[5] = [0, 0, 0, 1, 5];
                rt.ssh_rx.append(fail_resp[..]);
            } else {
                var rlen_b: u8[4] = [0; 4];
                if !ssh_read_exact(rt.slots[slot].ssh_host_fd, rlen_b[..]) {
                    rt.slots[slot].ssh_failed = true;
                    rt.ssh_tx.clear();
                    return knix_abi::ERR_PIPE;
                }
                let rlen, rok = knix_ssh_agent::parse_frame_header(rlen_b[0], rlen_b[1], rlen_b[2], rlen_b[3]);
                if !rok {
                    rt.slots[slot].ssh_failed = true;
                    rt.ssh_tx.clear();
                    return knix_abi::ERR_PIPE;
                }
                var body: u8[>..] = [];
                body.resize(rlen as i64, 0);
                if !ssh_read_exact(rt.slots[slot].ssh_host_fd, body[..]) {
                    rt.slots[slot].ssh_failed = true;
                    rt.ssh_tx.clear();
                    return knix_abi::ERR_PIPE;
                }
                rt.ssh_rx.append(rlen_b[..]);
                rt.ssh_rx.append(body[..]);
            }
        } else if dec == .RejectFailure {
            rt.ssh_blocked_mutating += 1;
            emit_ssh_audit(rt.ssh_blocked_mutating);
            var fail_resp: u8[5] = [0, 0, 0, 1, 5];
            rt.ssh_rx.append(fail_resp[..]);
        } else {
            rt.slots[slot].ssh_failed = true;
            rt.ssh_tx.clear();
            return knix_abi::ERR_PIPE;
        }
        var rem: u8[>..] = [];
        if total < rt.ssh_tx.len { rem.append(rt.ssh_tx[total..]); }
        rt.ssh_tx.clear();
        rt.ssh_tx.append(rem[..]);
    }
    return data.len;
}

fn ssh_read_rx(rt: NetRuntime&, slot: i64, out: u8[:]) -> i64 {
    if rt.ssh_owner_slot != slot { return 0; }
    let avail = rt.ssh_rx.len - rt.ssh_rx_pos;
    if avail <= 0 { return if rt.slots[slot].ssh_failed { 0 } else { knix_abi::ERR_AGAIN }; }
    let take = min(avail, out.len);
    for i in take { out[i] = rt.ssh_rx[rt.ssh_rx_pos + i]; }
    rt.ssh_rx_pos += take;
    if rt.ssh_rx_pos >= rt.ssh_rx.len {
        rt.ssh_rx.clear();
        rt.ssh_rx_pos = 0;
    }
    return take;
}

fn net_io_endpoint(table: const knix_resources::DescriptorTable&, call: u64, fd_raw: u64) -> i64 {
    if call != knix_abi::SYS_READ && call != knix_abi::SYS_READV &&
       call != knix_abi::SYS_WRITE && call != knix_abi::SYS_WRITEV { return -1; }
    let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { (fd_raw & 0xffffffff) as i64 });
    if desc_idx < 0 { return -1; }
    let k = table.descriptions[desc_idx].kind;
    return if k == .NetSocket || k == .SshAgentProxy { desc_idx } else { -1 };
}

fn handle_io(pid: i32, memory: const knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
             rt: NetRuntime&, desc_idx: i64, call: u64, a1: u64, a2: u64) -> i64 {
    let slot = table.descriptions[desc_idx].resource;
    if slot < 0 || slot >= MAX_NET_SOCKETS || !rt.slots[slot].active { return knix_abi::ERR_BADF; }
    let is_ssh = table.descriptions[desc_idx].kind == .SshAgentProxy;
    if call == knix_abi::SYS_READ || call == knix_abi::SYS_WRITE {
        let n = min(a2, 65536) as i64;
        if n == 0 { return 0; }
        let perm = if call == knix_abi::SYS_READ { knix_execution::CAN_WRITE } else { knix_execution::CAN_READ };
        if knix_execution::accessible(memory, knix_execution::GuestAddress { a1 }, perm) < (n as u64) {
            return knix_abi::ERR_FAULT;
        }
        var buf: u8[>..] = [];
        buf.resize(n, 0);
        if call == knix_abi::SYS_WRITE {
            if knix_memory::read(pid, a1, buf[..]) != n { return knix_abi::ERR_FAULT; }
            if is_ssh { return ssh_process_tx(rt, slot, buf[..]); }
            if rt.slots[slot].dns_peer && rt.slots[slot].stype == SOCK_DGRAM {
                if buf.len < knix_net_policy::DNS_HEADER_LEN { return buf.len; }
                var qname: u8[>..] = [];
                if !extract_dns_qname(buf[..], qname) {
                    let rlen = knix_net_policy::build_dns_refused_reply(buf[..], rt.slots[slot].dns_reply[..]);
                    if rlen > 0 { rt.slots[slot].dns_reply_len = rlen; }
                    return buf.len;
                }
                if knix_net_config::domain_rules_active(rt.cfg) {
                    if !is_domain_permitted(rt.cfg, qname[..]) {
                        rt.audit_dns_blocked_dom += 1;
                        let rlen = knix_net_policy::build_dns_refused_reply(buf[..], rt.slots[slot].dns_reply[..]);
                        if rlen > 0 { rt.slots[slot].dns_reply_len = rlen; }
                        return buf.len;
                    }
                    rt.audit_dns_allowed += 1;
                }
            }
            return h_write(rt.slots[slot].host_fd, buf[..]);
        }
        if !is_ssh && rt.slots[slot].dns_reply_len > 0 {
            let take = min(rt.slots[slot].dns_reply_len, n);
            if knix_memory::write(pid, a1, rt.slots[slot].dns_reply[..take]) != take { return knix_abi::ERR_FAULT; }
            rt.slots[slot].dns_reply_len = 0;
            return take;
        }
        var got = if is_ssh { ssh_read_rx(rt, slot, buf[..]) } else { h_read(rt.slots[slot].host_fd, buf[..]) };
        if !is_ssh && got == -11 && rt.slots[slot].dns_peer {
            if h_poll_in(rt.slots[slot].host_fd, 1500) > 0 {
                got = h_read(rt.slots[slot].host_fd, buf[..]);
            }
        }
        if !is_ssh && got > 0 && rt.slots[slot].dns_peer {
            if rt.cfg.block_private && knix_net_policy::dns_reply_has_blocked_ip(buf[..got], true) {
                rt.audit_dns_blocked_rebind += 1;
                var ref_pkt: u8[512] = [0; 512];
                let rlen = knix_net_policy::build_dns_refused_reply(buf[..got], ref_pkt[..]);
                if rlen > 0 {
                    let out_n = min(rlen, n);
                    if knix_memory::write(pid, a1, ref_pkt[..out_n]) != out_n { return knix_abi::ERR_FAULT; }
                    return out_n;
                }
            }
            if rt.cfg.allow_count > 0 { record_dns_allowed_ipv4s(rt, buf[..got]); }
        }
        if got > 0 && knix_memory::write(pid, a1, buf[..got]) != got { return knix_abi::ERR_FAULT; }
        return got;
    }
    let iovcnt = a2 as i64;
    if iovcnt < 0 || iovcnt > 1024 { return knix_abi::ERR_INVAL; }
    var total: i64 = 0;
    var iov: u8[16] = [0; 16];
    var buf: u8[>..] = [];
    for i in iovcnt {
        if knix_memory::read(pid, a1 + (i as u64) * 16, iov[..]) != 16 { return if total > 0 { total } else { knix_abi::ERR_FAULT }; }
        let base = knix_elf::le64(iov[..], 0);
        let len = knix_elf::le64(iov[..], 8);
        if len == 0 { continue; }
        let take = min(len, 65536) as i64;
        buf.resize(take, 0);
        if call == knix_abi::SYS_WRITEV {
            if knix_memory::read(pid, base, buf[..]) != take { return if total > 0 { total } else { knix_abi::ERR_FAULT }; }
            let w = if is_ssh { ssh_process_tx(rt, slot, buf[..]) } else { h_write(rt.slots[slot].host_fd, buf[..]) };
            if w < 0 { return if total > 0 { total } else { w }; }
            total += w;
            if w < take { break; }
        } else {
            let r = if is_ssh { ssh_read_rx(rt, slot, buf[..]) } else { h_read(rt.slots[slot].host_fd, buf[..]) };
            if r < 0 { return if total > 0 { total } else { r }; }
            if r > 0 && knix_memory::write(pid, base, buf[..r]) != r { return if total > 0 { total } else { knix_abi::ERR_FAULT }; }
            total += r;
            if r < take { break; }
        }
    }
    return total;
}

fn pod_bind(e: NetSlot&, addr: const u8[:], n: i64) -> i64 {
    if e.port_lock >= 0 { return knix_abi::ERR_INVAL; }
    let public_path = knix_pod_net::binding_path(addr[2..n-1],false);
    let local_path = knix_pod_net::binding_path(addr[2..n-1],true);
    let lock = h_openat_cstr(str(public_path[..public_path.len-1],".lock"),0xa0042,0x180);
    if lock < 0 { return -13; }
    if knix_linux_kernel::invoke(knix_linux_kernel::number(73,32),lock as u64,6) < 0 {
        h_close(lock);
        return -98;
    }
    let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(263,35),(-100) as! u64,
        knix_linux_kernel::buffer_address(public_path[..]),0);
    let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(263,35),(-100) as! u64,
        knix_linux_kernel::buffer_address(local_path[..]),0);
    let rc = h_bind(e.host_fd,addr[..n]);
    if rc < 0 { h_close(lock); } else { e.port_lock = lock; }
    return rc;
}

fn pod_autobind(rt: NetRuntime&, slot: i64, local: bool = false) -> i64 {
    var addr: u8[128] = [0;128];
    for i in 16384 {
        let n = knix_pod_net::encode(rt.cfg.pod,rt.slots[slot].stype == SOCK_DGRAM,32768+i,false,addr[..],local);
        if n < 0 { return n; }
        let rc = pod_bind(rt.slots[slot],addr[..],n);
        if rc != -98 { return rc; }
    }
    return -98;
}

fn switch_slot_to_host_inet(rt: NetRuntime&, slot: i64) -> i64 {
    if rt.slots[slot].use_host_inet { return 0; }
    let htype = rt.slots[slot].stype | SOCK_CLOEXEC | (if rt.slots[slot].nonblock { SOCK_NONBLOCK } else { 0 });
    let nfd = h_socket(rt.slots[slot].domain, htype, rt.slots[slot].proto);
    if nfd < 0 { return nfd; }
    h_close(rt.slots[slot].host_fd);
    h_close(rt.slots[slot].port_lock);
    rt.slots[slot].host_fd = nfd as i32;
    rt.slots[slot].port_lock = -1;
    rt.slots[slot].use_host_inet = true;
    return 0;
}

fn pod_address(rt: const NetRuntime&, slot: i64, bytes: u8[:], len: u32&) {
    if rt.cfg.pod.id.len == 0 || rt.slots[slot].use_host_inet { return; }
    var inet: u8[16] = [0;16];
    inet[0] = 2; inet[4] = 127; inet[7] = 1;
    if len <= 128 {
        let _ = knix_pod_net::peer(rt.cfg.pod,rt.slots[slot].stype == SOCK_DGRAM,bytes[..len],inet[..]);
    }
    for i in 16 { bytes[i] = inet[i]; }
    len = 16;
}

fn try_dispatch(pid: i32, memory: const knix_execution::GuestMemory&, table: knix_resources::DescriptorTable&,
                fs: const knix_io::ProcessFs&, rt: NetRuntime&, frame: const u64[:]) -> bool, i64 {
    let call = frame[0];
    if call == knix_abi::SYS_SOCKET {
        let dom = frame[1] & 0xffffffff;
        if dom != AF_INET && dom != AF_INET6 { return false, 0; }
        if rt.cfg.mode == .Offline { return true, knix_abi::ERR_AFNOSUPPORT; }
        let raw_type = frame[2] & 0xffffffff;
        let base_t = raw_type & 0xf;
        if base_t != SOCK_STREAM && base_t != SOCK_DGRAM { return true, knix_abi::ERR_SOCKTNOSUPPORT; }
        let cloexec = (raw_type & SOCK_CLOEXEC) != 0;
        let nonblock = (raw_type & SOCK_NONBLOCK) != 0;
        let htype = base_t | SOCK_CLOEXEC | (if nonblock { SOCK_NONBLOCK } else { 0 });
        let pod = rt.cfg.pod.id.len > 0;
        // The pod transport implements IPv4 only. Resolver family probes
        // must distinguish unsupported sockets from routing failures.
        if pod && dom != AF_INET { return true, knix_abi::ERR_AFNOSUPPORT; }
        let hfd = h_socket(if pod { 1 } else { dom }, htype, if pod { 0 } else { frame[3] & 0xffffffff });
        if hfd < 0 { return true, hfd; }
        let slot = alloc_slot(rt);
        if slot < 0 { h_close(hfd as i32); return true, knix_abi::ERR_MFILE; }
        let status: u64 = 2 | (if nonblock { knix_io::O_NONBLOCK } else { 0 });
        let gfd = knix_resources::open_resource(table, .NetSocket, slot, cloexec, status);
        if gfd < 0 {
            h_close(hfd as i32);
            rt.slots[slot] = NetSlot {};
            return true, knix_io::fd_result(gfd);
        }
        rt.slots[slot] = NetSlot { active: true, host_fd: hfd as i32, domain: dom, stype: base_t, proto: frame[3] & 0xffffffff, nonblock: nonblock };
        return true, gfd;
    }

    let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { (frame[1] & 0xffffffff) as i64 });
    if desc_idx < 0 { return false, 0; }
    let kind = table.descriptions[desc_idx].kind;

    // Intercept connect(AF_UNIX, "/run/krun-agent/ssh-agent.sock") on a UnixSocket!
    if call == knix_abi::SYS_CONNECT && kind == .UnixSocket {
        let alen = (frame[3] & 0xffffffff) as i64;
        if alen >= 3 && alen <= 110 && frame[2] != 0 {
            var raw: u8[110] = [0; 110];
            if knix_memory::read(pid, frame[2], raw[..alen]) == alen && knix_elf::le16(raw[..], 0) == 1 && raw[2] != 0 {
                var end: i64 = 2;
                while end < alen && raw[end] != 0 { end += 1; }
                var norm: u8[>..] = [];
                if knix_ro_mount_io::join_and_normalize(knix_io::current_cwd(fs), raw[2..end], norm) &&
                   norm[..] == "/run/krun-agent/ssh-agent.sock" {
                    if !rt.cfg.ssh_agent_enabled || rt.cfg.mode != .Online { return true, knix_abi::ERR_NOENT; }
                    if rt.ssh_active_conns >= knix_ssh_agent::MAX_CONNS { return true, knix_abi::ERR_AGAIN; }
                    let slot = alloc_slot(rt);
                    if slot < 0 { return true, knix_abi::ERR_MFILE; }
                    rt.slots[slot] = NetSlot { active: true, ssh_proxy: true };
                    rt.ssh_active_conns += 1;
                    table.descriptions[desc_idx].kind = .SshAgentProxy;
                    table.descriptions[desc_idx].resource = slot;
                    return true, 0;
                }
            }
        }
        return false, 0;
    }

    if kind != .NetSocket && kind != .SshAgentProxy { return false, 0; }
    let slot = table.descriptions[desc_idx].resource;
    if slot < 0 || slot >= MAX_NET_SOCKETS || !rt.slots[slot].active { return true, knix_abi::ERR_BADF; }
    let is_ssh = kind == .SshAgentProxy;

    if call == knix_abi::SYS_CONNECT || call == knix_abi::SYS_BIND {
        if is_ssh { return true, knix_abi::ERR_ISCONN; }
        let alen = (frame[3] & 0xffffffff) as i64;
        if alen < 2 || alen > 128 || frame[2] == 0 { return true, knix_abi::ERR_INVAL; }
        var raw: u8[128] = [0; 128];
        if knix_memory::read(pid, frame[2], raw[..alen]) != alen { return true, knix_abi::ERR_FAULT; }
        if rt.cfg.pod.id.len > 0 && !rt.slots[slot].use_host_inet {
            if rt.cfg.pod.host_net && (call == knix_abi::SYS_BIND || !knix_pod_net::endpoint_exists(rt.cfg.pod, rt.slots[slot].stype == SOCK_DGRAM, raw[..alen])) {
                let sw = switch_slot_to_host_inet(rt, slot);
                if sw < 0 { return true, sw; }
            }
        }
        if rt.cfg.pod.id.len > 0 && !rt.slots[slot].use_host_inet {
            var addr: u8[128] = [0;128];
            let n = knix_pod_net::endpoint(rt.cfg.pod,rt.slots[slot].stype == SOCK_DGRAM,raw[..alen],false,addr[..],call == knix_abi::SYS_BIND);
            if n < 0 { return true,n; }
            if call == knix_abi::SYS_BIND {
                if n == 0 { return true,pod_autobind(rt,slot,addr[0] == 1); }
                return true,pod_bind(rt.slots[slot],addr[..],n);
            }
            if rt.slots[slot].port_lock < 0 {
                let is_loop_dst = alen >= 8 && raw[0] == 2 && raw[4] == 127 && raw[5] == 0 && raw[6] == 0 && raw[7] == 1;
                let rc = pod_autobind(rt,slot,is_loop_dst);
                if rc < 0 { return true,rc; }
            }
            let crc = h_connect(rt.slots[slot].host_fd,addr[..n]);
            if crc < 0 && rt.slots[slot].stype == SOCK_DGRAM && (crc == -2 || crc == -111) {
                return true,0;
            }
            return true,crc;
        }
        var is_dns = false;
        let p_rc = check_sockaddr_policy(rt, rt.slots[slot].stype, raw[..alen], call == knix_abi::SYS_BIND, is_dns);
        if p_rc < 0 { return true, p_rc; }
        if call == knix_abi::SYS_CONNECT {
            rt.slots[slot].dns_peer = is_dns;
            return true, h_connect(rt.slots[slot].host_fd, raw[..alen]);
        }
        return true, h_bind(rt.slots[slot].host_fd, raw[..alen]);
    }
    if call == knix_abi::SYS_LISTEN {
        if is_ssh { return true, knix_abi::ERR_OPNOTSUPP; }
        let result = h_listen(rt.slots[slot].host_fd, frame[2]);
        if result == 0 { rt.slots[slot].listening = true; }
        return true, result;
    }
    if call == knix_abi::SYS_ACCEPT || call == knix_abi::SYS_ACCEPT4 {
        if is_ssh { return true, knix_abi::ERR_OPNOTSUPP; }
        let aflags = if call == knix_abi::SYS_ACCEPT4 { frame[4] & 0xffffffff } else { 0 };
        let cloexec = (aflags & SOCK_CLOEXEC) != 0;
        let nonblock = (aflags & SOCK_NONBLOCK) != 0;
        var peer: u8[128] = [0; 128];
        var plen: u32 = 128;
        let cfd = h_accept4(rt.slots[slot].host_fd, peer[..], plen, SOCK_CLOEXEC | (if nonblock { SOCK_NONBLOCK } else { 0 }));
        if cfd < 0 { return true, cfd; }
        pod_address(rt,slot,peer[..],plen);
        let nslot = alloc_slot(rt);
        if nslot < 0 { h_close(cfd as i32); return true, knix_abi::ERR_MFILE; }
        let gfd = knix_resources::open_resource(table, .NetSocket, nslot, cloexec, 2 | (if nonblock { knix_io::O_NONBLOCK } else { 0 }));
        if gfd < 0 { h_close(cfd as i32); rt.slots[nslot] = NetSlot {}; return true, knix_io::fd_result(gfd); }
        rt.slots[nslot] = NetSlot { active: true, host_fd: cfd as i32, domain: rt.slots[slot].domain, stype: rt.slots[slot].stype };
        if frame[2] != 0 && frame[3] != 0 {
            var ulen_b: u8[4] = [0; 4];
            if knix_memory::read(pid, frame[3], ulen_b[..]) == 4 {
                let cap = knix_elf::le32(ulen_b[..], 0);
                let cp = min(cap, plen) as i64;
                if cp > 0 { let _ = knix_memory::write(pid, frame[2], peer[..cp]); }
                knix_stat::put_field(ulen_b[..], 0, plen, 4);
                let _ = knix_memory::write(pid, frame[3], ulen_b[..]);
            }
        }
        return true, gfd;
    }
    if call == knix_abi::SYS_SENDMMSG {
        if is_ssh { return true, knix_abi::ERR_OPNOTSUPP; }
        let msgvec = frame[2];
        let vlen_raw = frame[3] & 0xffffffff;
        let flags = frame[4] & 0xffffffff;
        if vlen_raw == 0 { return true, 0; }
        if msgvec == 0 { return true, knix_abi::ERR_FAULT; }
        let vlen = min(vlen_raw, 16) as i64;
        var sent_cnt: i64 = 0;
        for mi in vlen {
            let entry_addr = msgvec + ((mi as u64) * 64);
            var hdr: u8[56] = [0; 56];
            if knix_execution::accessible(memory, knix_execution::GuestAddress { entry_addr }, knix_execution::CAN_READ) < 56 ||
               knix_memory::read(pid, entry_addr, hdr[..]) != 56 {
                return true, if sent_cnt > 0 { sent_cnt } else { knix_abi::ERR_FAULT };
            }
            if knix_elf::le64(hdr[..], 40) != 0 {
                return true, if sent_cnt > 0 { sent_cnt } else { knix_abi::ERR_OPNOTSUPP };
            }
            let name = knix_elf::le64(hdr[..], 0);
            let alen = knix_elf::le32(hdr[..], 8) as i64;
            var spans: knix_linux_sockets::SocketSpan[>..] = [];
            let lrc = knix_linux_sockets::load_iov(pid, memory, knix_elf::le64(hdr[..], 16),
                                                   knix_elf::le64(hdr[..], 24), spans);
            if lrc < 0 { return true, if sent_cnt > 0 { sent_cnt } else { lrc }; }
            var buf: u8[>..] = [];
            for span in spans {
                if span.size == 0 { continue; }
                let off = buf.len;
                if span.size > ((65507 - off) as u64) { return true, if sent_cnt > 0 { sent_cnt } else { knix_abi::ERR_MSGSIZE }; }
                if knix_execution::accessible(memory, knix_execution::GuestAddress { span.address }, knix_execution::CAN_READ) < span.size {
                    return true, if sent_cnt > 0 { sent_cnt } else { knix_abi::ERR_FAULT };
                }
                buf.resize(off + (span.size as i64), 0);
                if knix_memory::read(pid, span.address, buf[off..]) != (span.size as i64) {
                    return true, if sent_cnt > 0 { sent_cnt } else { knix_abi::ERR_FAULT };
                }
            }
            var wrc: i64 = 0;
            if name != 0 && alen > 0 {
                if alen < 2 || alen > 128 { return true, if sent_cnt > 0 { sent_cnt } else { knix_abi::ERR_INVAL }; }
                var raw: u8[128] = [0; 128];
                if knix_memory::read(pid, name, raw[..alen]) != alen {
                    return true, if sent_cnt > 0 { sent_cnt } else { knix_abi::ERR_FAULT };
                }
                if rt.cfg.pod.id.len > 0 && !rt.slots[slot].use_host_inet {
                    if rt.cfg.pod.host_net && !knix_pod_net::endpoint_exists(rt.cfg.pod, true, raw[..alen]) {
                        let sw = switch_slot_to_host_inet(rt, slot);
                        if sw < 0 { return true, if sent_cnt > 0 { sent_cnt } else { sw }; }
                    }
                }
                if rt.cfg.pod.id.len > 0 && !rt.slots[slot].use_host_inet {
                    if rt.slots[slot].stype != SOCK_DGRAM { return true, if sent_cnt > 0 { sent_cnt } else { knix_abi::ERR_INVAL }; }
                    var addr: u8[128] = [0; 128];
                    let size = knix_pod_net::endpoint(rt.cfg.pod, true, raw[..alen], false, addr[..]);
                    if size < 0 { return true, if sent_cnt > 0 { sent_cnt } else { size }; }
                    if rt.slots[slot].port_lock < 0 {
                        let brc = pod_autobind(rt, slot);
                        if brc < 0 { return true, if sent_cnt > 0 { sent_cnt } else { brc }; }
                    }
                    wrc = h_sendto(rt.slots[slot].host_fd, buf[..], flags, addr[..size]);
                } else {
                    var is_dns = false;
                    let p_rc = check_sockaddr_policy(rt, rt.slots[slot].stype, raw[..alen], false, is_dns);
                    if p_rc < 0 { return true, if sent_cnt > 0 { sent_cnt } else { p_rc }; }
                    rt.slots[slot].dns_peer = is_dns;
                    wrc = h_sendto(rt.slots[slot].host_fd, buf[..], flags, raw[..alen]);
                }
            } else {
                var empty: u8[0] = [];
                wrc = h_sendto(rt.slots[slot].host_fd, buf[..], flags, empty[..]);
            }
            if wrc < 0 { return true, if sent_cnt > 0 { sent_cnt } else { wrc }; }
            var mlen_b: u8[4] = [0; 4];
            knix_stat::put_field(mlen_b[..], 0, wrc as u64, 4);
            let _ = knix_memory::write(pid, entry_addr + 56, mlen_b[..]);
            sent_cnt += 1;
        }
        return true, sent_cnt;
    }
    if call == knix_abi::SYS_SENDTO || call == knix_abi::SYS_SENDMSG {
        var name = frame[5];
        var alen = (frame[6] & 0xffffffff) as i64;
        var flags = frame[4] & 0xffffffff;
        var buf: u8[>..] = [];
        if call == knix_abi::SYS_SENDMSG {
            if is_ssh || rt.cfg.pod.id.len == 0 || rt.slots[slot].stype != SOCK_DGRAM {
                return true, knix_abi::ERR_OPNOTSUPP;
            }
            var hdr: u8[56] = [0; 56];
            if knix_execution::accessible(memory, knix_execution::GuestAddress { frame[2] }, knix_execution::CAN_READ) < 56 ||
               knix_memory::read(pid, frame[2], hdr[..]) != 56 { return true, knix_abi::ERR_FAULT; }
            if knix_elf::le64(hdr[..], 40) != 0 { return true, knix_abi::ERR_OPNOTSUPP; }
            name = knix_elf::le64(hdr[..], 0);
            alen = knix_elf::le32(hdr[..], 8) as i64;
            flags = frame[3] & 0xffffffff;
            var spans: knix_linux_sockets::SocketSpan[>..] = [];
            let rc = knix_linux_sockets::load_iov(pid, memory, knix_elf::le64(hdr[..], 16),
                                                  knix_elf::le64(hdr[..], 24), spans);
            if rc < 0 { return true, rc; }
            // Assemble one atomic IPv4 UDP payload before routing it via the
            // same pod endpoint and source-port allocation as sendto.
            for span in spans {
                if span.size == 0 { continue; }
                let off = buf.len;
                if span.size > ((65507 - off) as u64) { return true, knix_abi::ERR_MSGSIZE; }
                if knix_execution::accessible(memory, knix_execution::GuestAddress { span.address }, knix_execution::CAN_READ) < span.size {
                    return true, knix_abi::ERR_FAULT;
                }
                buf.resize(off + (span.size as i64), 0);
                if knix_memory::read(pid, span.address, buf[off..]) != (span.size as i64) { return true, knix_abi::ERR_FAULT; }
            }
        } else {
            let n = min(frame[3], 65536) as i64;
            buf.resize(n, 0);
            if n > 0 && knix_memory::read(pid, frame[2], buf[..]) != n { return true, knix_abi::ERR_FAULT; }
        }
        if is_ssh { return true, ssh_process_tx(rt, slot, buf[..]); }
        if name != 0 && alen > 0 {
            if alen < 2 || alen > 128 { return true, knix_abi::ERR_INVAL; }
            var raw: u8[128] = [0; 128];
            if knix_memory::read(pid, name, raw[..alen]) != alen { return true, knix_abi::ERR_FAULT; }
            if rt.cfg.pod.id.len > 0 && !rt.slots[slot].use_host_inet {
                if rt.cfg.pod.host_net && !knix_pod_net::endpoint_exists(rt.cfg.pod, true, raw[..alen]) {
                    let sw = switch_slot_to_host_inet(rt, slot);
                    if sw < 0 { return true, sw; }
                }
            }
            if rt.cfg.pod.id.len > 0 && !rt.slots[slot].use_host_inet {
                if rt.slots[slot].stype != SOCK_DGRAM { return true,knix_abi::ERR_INVAL; }
                var addr: u8[128] = [0;128];
                let size = knix_pod_net::endpoint(rt.cfg.pod,true,raw[..alen],false,addr[..]);
                if size < 0 { return true,size; }
                if rt.slots[slot].port_lock < 0 {
                    let rc = pod_autobind(rt,slot);
                    if rc < 0 { return true,rc; }
                }
                return true,h_sendto(rt.slots[slot].host_fd,buf[..],flags,addr[..size]);
            }
            var is_dns = false;
            let p_rc = check_sockaddr_policy(rt, rt.slots[slot].stype, raw[..alen], false, is_dns);
            if p_rc < 0 { return true, p_rc; }
            rt.slots[slot].dns_peer = is_dns;
            if is_dns && rt.slots[slot].stype == SOCK_DGRAM {
                if buf.len < knix_net_policy::DNS_HEADER_LEN { return true, buf.len; }
                var qname: u8[>..] = [];
                if !extract_dns_qname(buf[..], qname) {
                    let rlen = knix_net_policy::build_dns_refused_reply(buf[..], rt.slots[slot].dns_reply[..]);
                    if rlen > 0 { rt.slots[slot].dns_reply_len = rlen; }
                    return true, buf.len;
                }
                if knix_net_config::domain_rules_active(rt.cfg) {
                    if !is_domain_permitted(rt.cfg, qname[..]) {
                        rt.audit_dns_blocked_dom += 1;
                        let rlen = knix_net_policy::build_dns_refused_reply(buf[..], rt.slots[slot].dns_reply[..]);
                        if rlen > 0 { rt.slots[slot].dns_reply_len = rlen; }
                        return true, buf.len;
                    }
                    rt.audit_dns_allowed += 1;
                }
            }
            return true, h_sendto(rt.slots[slot].host_fd, buf[..], flags, raw[..alen]);
        }
        if rt.slots[slot].dns_peer && rt.slots[slot].stype == SOCK_DGRAM {
            if buf.len < knix_net_policy::DNS_HEADER_LEN { return true, buf.len; }
            var qname: u8[>..] = [];
            if !extract_dns_qname(buf[..], qname) {
                let rlen = knix_net_policy::build_dns_refused_reply(buf[..], rt.slots[slot].dns_reply[..]);
                if rlen > 0 { rt.slots[slot].dns_reply_len = rlen; }
                return true, buf.len;
            }
            if knix_net_config::domain_rules_active(rt.cfg) {
                if !is_domain_permitted(rt.cfg, qname[..]) {
                    rt.audit_dns_blocked_dom += 1;
                    let rlen = knix_net_policy::build_dns_refused_reply(buf[..], rt.slots[slot].dns_reply[..]);
                    if rlen > 0 { rt.slots[slot].dns_reply_len = rlen; }
                    return true, buf.len;
                }
                rt.audit_dns_allowed += 1;
            }
        }
        var empty: u8[0] = [];
        return true, h_sendto(rt.slots[slot].host_fd, buf[..], flags, empty[..]);
    }
    if call == knix_abi::SYS_RECVFROM {
        let n = min(frame[3], 65536) as i64;
        if n == 0 { return true, 0; }
        var buf: u8[>..] = [];
        buf.resize(n, 0);
        if is_ssh {
            let got = ssh_read_rx(rt, slot, buf[..]);
            if got > 0 && knix_memory::write(pid, frame[2], buf[..got]) != got { return true, knix_abi::ERR_FAULT; }
            return true, got;
        }
        if rt.slots[slot].dns_reply_len > 0 {
            let take = min(rt.slots[slot].dns_reply_len, n);
            if knix_memory::write(pid, frame[2], rt.slots[slot].dns_reply[..take]) != take { return true, knix_abi::ERR_FAULT; }
            rt.slots[slot].dns_reply_len = 0;
            return true, take;
        }
        var peer: u8[128] = [0; 128];
        var plen: u32 = 128;
        let want_addr = frame[5] != 0 && frame[6] != 0;
        var got = h_recvfrom(rt.slots[slot].host_fd, buf[..], frame[4] & 0xffffffff, peer[..], plen, want_addr);
        if got == -11 && rt.slots[slot].dns_peer {
            if h_poll_in(rt.slots[slot].host_fd, 1500) > 0 {
                got = h_recvfrom(rt.slots[slot].host_fd, buf[..], frame[4] & 0xffffffff, peer[..], plen, want_addr);
            }
        }
        if got > 0 {
            if want_addr {
                pod_address(rt,slot,peer[..],plen);
                var ulen_b: u8[4] = [0; 4];
                if knix_memory::read(pid, frame[6], ulen_b[..]) == 4 {
                    let cap = knix_elf::le32(ulen_b[..], 0);
                    let cp = min(cap, plen) as i64;
                    if cp > 0 { let _ = knix_memory::write(pid, frame[5], peer[..cp]); }
                    knix_stat::put_field(ulen_b[..], 0, plen, 4);
                    let _ = knix_memory::write(pid, frame[6], ulen_b[..]);
                }
            }
            if rt.slots[slot].dns_peer && rt.cfg.block_private {
                if knix_net_policy::dns_reply_has_blocked_ip(buf[..got], true) {
                    rt.audit_dns_blocked_rebind += 1;
                    var ref_pkt: u8[512] = [0; 512];
                    let rlen = knix_net_policy::build_dns_refused_reply(buf[..got], ref_pkt[..]);
                    if rlen > 0 {
                        let out_n = min(rlen, n);
                        if knix_memory::write(pid, frame[2], ref_pkt[..out_n]) != out_n { return true, knix_abi::ERR_FAULT; }
                        return true, out_n;
                    }
                }
            }
            if rt.slots[slot].dns_peer && rt.cfg.allow_count > 0 {
                record_dns_allowed_ipv4s(rt, buf[..got]);
            }
            if knix_memory::write(pid, frame[2], buf[..got]) != got { return true, knix_abi::ERR_FAULT; }
        }
        return true, got;
    }
    if call == knix_abi::SYS_RECVMSG {
        var hdr: u8[56] = [0; 56];
        if frame[2] == 0 || knix_memory::read(pid, frame[2], hdr[..]) != 56 { return true, knix_abi::ERR_FAULT; }
        let msg_name = knix_elf::le64(hdr[..], 0);
        let msg_namelen = knix_elf::le32(hdr[..], 8);
        let msg_iov = knix_elf::le64(hdr[..], 16);
        let msg_iovlen = knix_elf::le64(hdr[..], 24);
        if msg_iov == 0 || msg_iovlen == 0 { return true, 0; }
        var iov: u8[16] = [0; 16];
        if knix_memory::read(pid, msg_iov, iov[..]) != 16 { return true, knix_abi::ERR_FAULT; }
        let base = knix_elf::le64(iov[..], 0);
        let n = min(knix_elf::le64(iov[..], 8), 65536) as i64;
        if n == 0 { return true, 0; }
        if rt.slots[slot].dns_reply_len > 0 {
            let take = min(rt.slots[slot].dns_reply_len, n);
            if knix_memory::write(pid, base, rt.slots[slot].dns_reply[..take]) != take { return true, knix_abi::ERR_FAULT; }
            rt.slots[slot].dns_reply_len = 0;
            return true, take;
        }
        var buf: u8[>..] = [];
        buf.resize(n, 0);
        var peer: u8[128] = [0; 128];
        var plen: u32 = 128;
        let want_addr = msg_name != 0 && msg_namelen > 0;
        var got = h_recvfrom(rt.slots[slot].host_fd, buf[..], frame[3] & 0xffffffff, peer[..], plen, want_addr);
        if got == -11 && rt.slots[slot].dns_peer {
            if h_poll_in(rt.slots[slot].host_fd, 1500) > 0 {
                got = h_recvfrom(rt.slots[slot].host_fd, buf[..], frame[3] & 0xffffffff, peer[..], plen, want_addr);
            }
        }
        if got > 0 {
            if want_addr {
                pod_address(rt,slot,peer[..],plen);
                let cp = min(msg_namelen, plen) as i64;
                if cp > 0 { let _ = knix_memory::write(pid, msg_name, peer[..cp]); }
                knix_stat::put_field(hdr[..], 8, plen, 4);
                knix_stat::put_field(hdr[..], 40, 0, 8);
                knix_stat::put_field(hdr[..], 48, 0, 4);
                let _ = knix_memory::write(pid, frame[2], hdr[..]);
            }
            if rt.slots[slot].dns_peer && rt.cfg.block_private {
                if knix_net_policy::dns_reply_has_blocked_ip(buf[..got], true) {
                    rt.audit_dns_blocked_rebind += 1;
                    var ref_pkt: u8[512] = [0; 512];
                    let rlen = knix_net_policy::build_dns_refused_reply(buf[..got], ref_pkt[..]);
                    if rlen > 0 {
                        let out_n = min(rlen, n);
                        if knix_memory::write(pid, base, ref_pkt[..out_n]) != out_n { return true, knix_abi::ERR_FAULT; }
                        return true, out_n;
                    }
                }
            }
            if rt.slots[slot].dns_peer && rt.cfg.allow_count > 0 {
                record_dns_allowed_ipv4s(rt, buf[..got]);
            }
            if knix_memory::write(pid, base, buf[..got]) != got { return true, knix_abi::ERR_FAULT; }
        }
        return true, got;
    }
    if call == knix_abi::SYS_GETSOCKNAME || call == knix_abi::SYS_GETPEERNAME {
        if is_ssh { return true, 0; }
        var addr: u8[128] = [0; 128];
        var alen: u32 = 128;
        let rc = if call == knix_abi::SYS_GETSOCKNAME { h_getsockname(rt.slots[slot].host_fd, addr[..], alen) }
                 else { h_getpeername(rt.slots[slot].host_fd, addr[..], alen) };
        if rc < 0 { return true, rc; }
        pod_address(rt,slot,addr[..],alen);
        var ulen_b: u8[4] = [0; 4];
        if knix_memory::read(pid, frame[3], ulen_b[..]) != 4 { return true, knix_abi::ERR_FAULT; }
        let cap = knix_elf::le32(ulen_b[..], 0);
        let cp = min(cap, alen) as i64;
        if cp > 0 && knix_memory::write(pid, frame[2], addr[..cp]) != cp { return true, knix_abi::ERR_FAULT; }
        knix_stat::put_field(ulen_b[..], 0, alen, 4);
        let _ = knix_memory::write(pid, frame[3], ulen_b[..]);
        return true, 0;
    }
    if call == knix_abi::SYS_SETSOCKOPT {
        if is_ssh { return true, 0; }
        let vlen = min(frame[5] & 0xffffffff, 256) as i64;
        var val: u8[256] = [0; 256];
        if vlen > 0 && knix_memory::read(pid, frame[4], val[..vlen]) != vlen { return true, knix_abi::ERR_FAULT; }
        let rc = h_setsockopt(rt.slots[slot].host_fd, frame[2], frame[3], val[..vlen]);
        if rc < 0 && rt.cfg.pod.id.len > 0 && (rc == -95 || rc == -92) {
            let lvl = frame[2] & 0xffffffff;
            if lvl == 0 || lvl == 1 || lvl == 6 || lvl == 41 { return true, 0; }
        }
        return true, rc;
    }
    if call == knix_abi::SYS_GETSOCKOPT {
        if is_ssh { return true, 0; }
        var ulen_b: u8[4] = [0; 4];
        if knix_memory::read(pid, frame[5], ulen_b[..]) != 4 { return true, knix_abi::ERR_FAULT; }
        let cap = min(knix_elf::le32(ulen_b[..], 0), 256);
        var val: u8[256] = [0; 256];
        var vlen: u32 = cap;
        var rc = h_getsockopt(rt.slots[slot].host_fd, frame[2], frame[3], val[..cap], vlen);
        if rc < 0 && rt.cfg.pod.id.len > 0 && (rc == -95 || rc == -92) {
            let lvl = frame[2] & 0xffffffff;
            if lvl == 0 || lvl == 1 || lvl == 6 || lvl == 41 {
                vlen = min(cap, 4);
                rc = 0;
            }
        }
        if rc < 0 { return true, rc; }
        let cp = min(cap, vlen) as i64;
        if cp > 0 && knix_memory::write(pid, frame[4], val[..cp]) != cp { return true, knix_abi::ERR_FAULT; }
        knix_stat::put_field(ulen_b[..], 0, vlen, 4);
        let _ = knix_memory::write(pid, frame[5], ulen_b[..]);
        return true, 0;
    }
    if call == knix_abi::SYS_SHUTDOWN {
        if is_ssh { return true, 0; }
        return true, h_shutdown(rt.slots[slot].host_fd, frame[2]);
    }
    return true, knix_abi::ERR_OPNOTSUPP;
}
