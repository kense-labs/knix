import std;
import domain.policy.net_policy;
import platform.darwin_runtime;

namespace knix_darwin_domains;

// Resolve exact names before the worker is sealed. Guest name lookup and
// destination checks use the same snapshot until this execution ends.
struct Pin {
    family: i32 = 0,
    hi: u64 = 0,
    lo: u64 = 0,
}
struct Snapshot {
    pins: Pin[32] = [Pin {}; 32],
    count: i64 = 0,
    // 32 pins, each with a 253-byte name, 47-byte address and two separators.
    hosts: u8[9664] = [0; 9664],
    len: i64 = 0,
}
fn permits(s: const Snapshot&, family: i32, hi: u64, lo: u64) -> bool {
    if s.count == 0 { return true; }
    for i in s.count {
        let p = s.pins[i];
        if p.family == family && p.hi == hi && p.lo == lo { return true; }
    }
    false
}
fn valid_name(name: const u8[:]) -> bool {
    if name.len == 0 || name.len > 253 { return false; }
    var n = 0;
    for i in name.len {
        let c = name[i];
        if c == 46 {
            if n == 0 || name[i-1] == 45 { return false; }
            n = 0;
        } else {
            if !(c >= 48 && c <= 57 || c >= 65 && c <= 90 || c >= 97 && c <= 122 || c == 45 && n > 0) { return false; }
            n++;
            if n > 63 { return false; }
        }
    }
    n > 0 && name[name.len-1] != 45
}
fn pin(s: Snapshot&, name: const u8[:], ip: const u8[:], private_block: bool) -> bool {
    var addr: u8[16] = [0;16];
    var text: u8[48] = [0;48];
    if ip.len == 0 || ip.len >= text.len || s.count >= s.pins.len || s.len+ip.len+name.len+2 > s.hosts.len { return false; }
    for i in ip.len { if ip[i] == 0 { return false; } text[i]=ip[i]; }
    var p = Pin {};
    if knix_darwin_rt::sys_inet_pton(knix_darwin_rt::D_AF_INET,text[0],addr[0]) == 1 {
        let v = knix_net_policy::read_be32(addr[..],0);
        if private_block && knix_net_policy::is_blocked_egress_ipv4(v) { return false; }
        p.family = 2; p.lo = v;
    } else if knix_darwin_rt::sys_inet_pton(knix_darwin_rt::D_AF_INET6,text[0],addr[0]) == 1 {
        p.family = 10;
        p.hi = knix_net_policy::read_be64(addr[..],0);
        p.lo = knix_net_policy::read_be64(addr[..],8);
        if private_block && knix_net_policy::is_blocked_egress_ipv6(p.hi,p.lo) { return false; }
    } else { return false; }
    for b in ip { s.hosts[s.len] = b; s.len++; }
    s.hosts[s.len] = 32; s.len++;
    for b in name { s.hosts[s.len] = b; s.len++; }
    s.hosts[s.len] = 10; s.len++;
    s.pins[s.count] = p; s.count++;
    true
}
fn prepare<Resolve>(s: Snapshot&, allow: const u8[:], deny: const u8[:], private_block: bool, resolve: Resolve) -> bool {
    if allow.len == 0 { return deny.len == 0; }
    var start = 0;
    for i in 0..allow.len+1 {
        if i < allow.len && allow[i] != 44 { continue; }
        let rule = allow[start..i];
        var split = 0;
        while split < rule.len && rule[split] != 61 { split++; }
        let name = rule[..split];
        start = i+1;
        if !valid_name(name) { return false; }
        var blocked = false;
        var off = 0;
        for j in 0..deny.len+1 {
            if j < deny.len && deny[j] != 44 { continue; }
            if knix_net_policy::domain_matches_rule(name,deny[off..j]) { blocked = true; }
            off = j+1;
        }
        if blocked { continue; }
        // An explicit address is a per-launch hosts entry. Apply the same
        // address policy as resolver results, including private CIDR checks.
        if split < rule.len {
            if !pin(s,name,rule[split+1..],private_block) { return false; }
            continue;
        }
        var ips: u8[>..] = [];
        if !resolve(name, ips) { return false; }
        let before = s.count;
        var at = 0;
        for j in ips.len {
            if ips[j] != 10 { continue; }
            if pin(s,name,ips[at..j],private_block) && s.count-before >= 2 { break; }
            at = j+1;
        }
        if s.count == before { return false; }
    }
    s.count > 0
}
