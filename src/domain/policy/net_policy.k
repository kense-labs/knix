namespace knix_net_policy;

enum NetworkMode { Offline, Loopback, Online }

let MAX_DNS_PACKET: i64 = 512;
let MAX_DNS_JUMPS: i64 = 16;
let DNS_HEADER_LEN: i64 = 12;

fn ipv4_be(a: u8, b: u8, c: u8, d: u8) -> u32 {
    return ((a as u32) << 24) | ((b as u32) << 16) | ((c as u32) << 8) | d;
}

// Fail-closed private/special-use IPv4 egress classifier (RFC 1918, loopback,
// link-local, CGNAT, 0/8, TEST-NET, benchmarking, multicast, reserved).
fn is_blocked_egress_ipv4(ip: u32) -> bool {
    let a = (ip >> 24) & 0xff;
    let b = (ip >> 16) & 0xff;
    let c = (ip >> 8) & 0xff;
    if a == 0 { return true; }                              // 0.0.0.0/8
    if a == 10 { return true; }                             // 10.0.0.0/8 (RFC1918)
    if a == 100 && (b >= 64 && b <= 127) { return true; }   // 100.64.0.0/10 (CGNAT)
    if a == 127 { return true; }                            // 127.0.0.0/8 (loopback)
    if a == 169 && b == 254 { return true; }                // 169.254.0.0/16 (link-local / IMDS)
    if a == 172 && (b >= 16 && b <= 31) { return true; }    // 172.16.0.0/12 (RFC1918)
    if a == 192 && b == 0 && c == 0 { return true; }        // 192.0.0.0/24 (IETF protocol)
    if a == 192 && b == 0 && c == 2 { return true; }        // 192.0.2.0/24 (TEST-NET-1)
    if a == 192 && b == 168 { return true; }                // 192.168.0.0/16 (RFC1918)
    if a == 198 && (b == 18 || b == 19) { return true; }    // 198.18.0.0/15 (benchmark)
    if a == 198 && b == 51 && c == 100 { return true; }     // 198.51.100.0/24 (TEST-NET-2)
    if a == 203 && b == 0 && c == 113 { return true; }      // 203.0.113.0/24 (TEST-NET-3)
    if a >= 224 { return true; }                            // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
    return false;
}

// Fail-closed private/special-use IPv6 egress classifier over full 128-bit space (hi:lo big-endian).
fn is_blocked_egress_ipv6(hi: u64, lo: u64) -> bool {
    if hi == 0 && lo == 0 { return true; }                  // ::/128 unspecified
    if hi == 0 && lo == 1 { return true; }                  // ::1/128 loopback
    let top8 = (hi >> 56) & 0xff;
    let top16 = (hi >> 48) & 0xffff;
    let top32 = (hi >> 32) & 0xffffffff;
    if (top8 & 0xfe) == 0xfc { return true; }               // fc00::/7 ULA
    if (top16 & 0xffc0) == 0xfe80 { return true; }          // fe80::/10 link-local
    if (top16 & 0xffc0) == 0xfec0 { return true; }          // fec0::/10 site-local
    if top8 == 0xff { return true; }                        // ff00::/8 multicast
    if top32 == 0x20010db8 { return true; }                 // 2001:db8::/32 documentation
    if top32 == 0x20010000 { return true; }                 // 2001::/32 Teredo
    if top32 == 0x01000000 && (hi & 0xffffffff) == 0 { return true; } // 100::/64 discard
    // ::ffff:0:0/96 IPv4-mapped IPv6
    if hi == 0 && (lo >> 32) == 0x0000ffff {
        return is_blocked_egress_ipv4((lo & 0xffffffff) as u32);
    }
    // ::ffff:0:0:0/96 IPv4-translated
    if hi == 0 && (lo >> 32) == 0x00000000 && lo != 0 {
        return true; // deprecated IPv4-compatible ::/96
    }
    // 64:ff9b::/96 well-known NAT64 prefix
    if hi == 0x0064ff9b00000000 && (lo >> 32) == 0 {
        return is_blocked_egress_ipv4((lo & 0xffffffff) as u32);
    }
    // 64:ff9b:1::/48 local-use NAT64 prefix
    if (hi >> 16) == 0x0064ff9b0001 { return true; }
    // 2002::/16 6to4 (embedded IPv4 in bits 16..47 of hi)
    if top16 == 0x2002 {
        let embedded = ((hi >> 16) & 0xffffffff) as u32;
        return is_blocked_egress_ipv4(embedded);
    }
    return false;
}

// Loopback preview port filter: blocks privileged ports (<1024 except 80/443),
// internal krun/knix relay ports (4050..=4058), and sensitive host daemon ports.
fn is_allowed_preview_port(port: u16) -> bool {
    if port == 80 || port == 443 { return true; }
    if port < 1024 { return false; }
    if port >= 4050 && port <= 4058 { return false; }
    if port == 2375 || port == 2376 { return false; }  // Docker daemon
    if port == 5432 || port == 6379 { return false; }  // Postgres / Redis
    return true;
}

fn ascii_lower(b: u8) -> u8 {
    return if b >= 65 && b <= 90 { b + 32 } else { b };
}

fn trim_trailing_dot(s: const u8[:]) -> i64 {
    var n = s.len;
    while n > 0 && s[n - 1] == 46 { n -= 1; }
    return n;
}

// Match normalized DNS domain against exact rule (`example.com`) or wildcard (`*.example.com` / `.example.com`).
fn domain_matches_rule(domain: const u8[:], rule: const u8[:]) -> bool {
    let dlen = trim_trailing_dot(domain);
    let rlen = trim_trailing_dot(rule);
    if dlen <= 0 || rlen <= 0 { return false; }
    var rstart: i64 = 0;
    var wildcard = false;
    if rlen >= 2 && rule[0] == 42 && rule[1] == 46 { // "*."
        rstart = 2;
        wildcard = true;
    } else if rule[0] == 46 { // "."
        rstart = 1;
        wildcard = true;
    }
    let slen = rlen - rstart;
    if slen <= 0 || dlen < slen { return false; }
    if !wildcard {
        if dlen != slen { return false; }
        for i in slen {
            if ascii_lower(domain[i]) != ascii_lower(rule[rstart + i]) { return false; }
        }
        return true;
    }
    // Wildcard matches exact apex `suffix` OR `<sub...>.<suffix>`.
    let off = dlen - slen;
    if off > 0 && domain[off - 1] != 46 { return false; }
    for i in slen {
        if ascii_lower(domain[off + i]) != ascii_lower(rule[rstart + i]) { return false; }
    }
    return true;
}

// Bounded RFC 1035 DNS name skipper (defends against 0xC0 compression pointer loops and truncation).
// Returns the byte offset immediately after the wire name, or -1 if malformed.
fn skip_dns_name(pkt: const u8[:], start: i64) -> i64 {
    if start < 0 || start >= pkt.len || pkt.len > MAX_DNS_PACKET { return -1; }
    var pos = start;
    var jumped = false;
    var end_pos: i64 = -1;
    var steps: i64 = 0;
    while steps < MAX_DNS_JUMPS {
        if pos < 0 || pos >= pkt.len { return -1; }
        let tag = pkt[pos];
        if tag == 0 {
            return if jumped { end_pos } else { pos + 1 };
        }
        let kind = tag & 0xc0;
        if kind == 0xc0 {
            if pos + 1 >= pkt.len { return -1; }
            let ptr = (((tag & 0x3f) as i64) << 8) | pkt[pos + 1];
            if ptr >= pkt.len || ptr == pos { return -1; }
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            pos = ptr;
            steps += 1;
            continue;
        }
        if kind != 0 { return -1; } // reserved label bits 01/10
        let label_len = tag as i64;
        if pos + 1 + label_len >= pkt.len { return -1; }
        pos = pos + 1 + label_len;
        steps += 1;
    }
    return -1;
}

fn read_be16(pkt: const u8[:], off: i64) -> u16 {
    return ((pkt[off] as u16) << 8) | pkt[off + 1];
}

fn read_be32(pkt: const u8[:], off: i64) -> u32 {
    return ((pkt[off] as u32) << 24) | ((pkt[off + 1] as u32) << 16) |
           ((pkt[off + 2] as u32) << 8) | pkt[off + 3];
}

fn read_be64(pkt: const u8[:], off: i64) -> u64 {
    return ((read_be32(pkt, off) as u64) << 32) | read_be32(pkt, off + 4);
}

// Inspect an RFC 1035 DNS response packet for private/blocked A (type 1) or AAAA (type 28) answers.
// Returns true if the packet is malformed or contains any blocked IP when `block_private` is set.
fn dns_reply_has_blocked_ip(pkt: const u8[:], block_private: bool) -> bool {
    if pkt.len < DNS_HEADER_LEN || pkt.len > MAX_DNS_PACKET { return true; }
    let qdcount = read_be16(pkt, 4) as i64;
    let ancount = read_be16(pkt, 6) as i64;
    if qdcount > 8 || ancount > 32 { return true; }
    var pos: i64 = DNS_HEADER_LEN;
    for _ in qdcount {
        let next = skip_dns_name(pkt, pos);
        if next < 0 || next + 4 > pkt.len { return true; }
        pos = next + 4; // QTYPE(2) + QCLASS(2)
    }
    for _ in ancount {
        let next = skip_dns_name(pkt, pos);
        if next < 0 || next + 10 > pkt.len { return true; }
        let rtype = read_be16(pkt, next);
        let rdlen = read_be16(pkt, next + 8) as i64;
        let rdata = next + 10;
        if rdata + rdlen > pkt.len { return true; }
        if block_private {
            if rtype == 1 && rdlen == 4 {
                if is_blocked_egress_ipv4(read_be32(pkt, rdata)) { return true; }
            } else if rtype == 28 && rdlen == 16 {
                let hi = read_be64(pkt, rdata);
                let lo = read_be64(pkt, rdata + 8);
                if is_blocked_egress_ipv6(hi, lo) { return true; }
            }
        }
        pos = rdata + rdlen;
    }
    return false;
}

// Build a minimal RFC 1035 RCODE=5 (REFUSED) reply preserving TXID, RD flag, and question section.
fn build_dns_refused_reply(req: const u8[:], out: u8[:]) -> i64 {
    if req.len < DNS_HEADER_LEN || out.len < DNS_HEADER_LEN { return -1; }
    out[0] = req[0];
    out[1] = req[1];
    // QR=1 (0x80), preserve OPCODE (bits 6..3) and RD (bit 0)
    out[2] = 0x80 | (req[2] & 0x79);
    // RA=1 (0x80) | RCODE=5 (REFUSED)
    out[3] = 0x85;
    // Copy QDCOUNT=0 (or first question if valid and fits)
    out[4] = 0; out[5] = 0;
    out[6] = 0; out[7] = 0;
    out[8] = 0; out[9] = 0;
    out[10] = 0; out[11] = 0;
    let qdcount = read_be16(req, 4);
    if qdcount >= 1 {
        let qend = skip_dns_name(req, DNS_HEADER_LEN);
        if qend > DNS_HEADER_LEN && qend + 4 <= req.len && qend + 4 <= out.len {
            out[4] = 0;
            out[5] = 1;
            for i in DNS_HEADER_LEN..(qend + 4) {
                out[i] = req[i];
            }
            return qend + 4;
        }
    }
    return DNS_HEADER_LEN;
}

// Translate Winsock WSAPoll revents bitmask to Linux POLL*/EPOLL* event mask.
// Preserves error (POLLERR), peer hangup (POLLIN|POLLRDNORM|POLLHUP|POLLRDHUP), and POLLNVAL fail-closed.
fn wsapoll_revents_to_linux(rev: u64) -> u64 {
    var lev: u64 = 0;
    if (rev & 0x0300) != 0 { lev |= 0x041; } // POLLIN | POLLRDNORM
    if (rev & 0x0010) != 0 { lev |= 0x104; } // POLLOUT | POLLWRNORM
    if (rev & 0x0001) != 0 { lev |= 0x008; } // POLLERR
    if (rev & 0x0002) != 0 { lev |= 0x041 | 0x010 | 0x2000; } // READABLE | POLLHUP | POLLRDHUP
    if (rev & 0x0004) != 0 { lev |= 0x020; } // POLLNVAL
    return lev;
}

// The Pod transport uses Unix sockets. A missing datagram route is
// connection refusal and must never be reported as a connected socket.
fn pod_connect_result(datagram: bool, status: i64) -> i64
    ensures success: (result == 0) == (status == 0)
    ensures refused: !(datagram && status == -2) || result == -111
    ensures preserved: (datagram && status == -2) || result == status
{
    if datagram && status == -2 { return -111; }
    return status;
}

// Corporate proxy egress gate: --block-private must never be bypassed by routing private targets through a proxy.
fn proxy_target_allowed(block_private: bool, target_is_private: bool, proxy_configured: bool, proxy_host_allowed: bool) -> bool
    ensures blocks_private: !(block_private && target_is_private) || !result
    ensures requires_allowed_proxy: !(proxy_configured && !proxy_host_allowed) || !result
    ensures exact: result == (!(block_private && target_is_private) && (!proxy_configured || proxy_host_allowed))
{
    if block_private && target_is_private { return false; }
    if proxy_configured && !proxy_host_allowed { return false; }
    return true;
}

// Corporate CA bundle mount path gate: must be absolute, bounded, NUL-free, and traversal-free.
fn ca_bundle_path_ok(path_len: i64, is_abs: bool, has_dotdot: bool, has_nul: bool) -> bool
    requires path_len >= 0 && path_len <= 65536
    ensures requires_abs: is_abs || !result
    ensures no_traversal: !has_dotdot || !result
    ensures no_nul: !has_nul || !result
    ensures exact: result == (path_len >= 2 && path_len <= 4096 && is_abs && !has_dotdot && !has_nul)
{
    return path_len >= 2 && path_len <= 4096 && is_abs && !has_dotdot && !has_nul;
}
