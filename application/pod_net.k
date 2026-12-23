namespace knix_pod_net;

import std;
import os;

// Network nonce (24 hex), IPv4 (8 hex), sandbox generation (32 hex).
struct Scope {
    id: u8[..64] = "",
    hostname: u8[..64] = "knix",
    host_net: bool = false,
}

fn parse(mode: const u8[:], scope: Scope&) -> bool {
    var off: i64 = 0;
    var is_host = false;
    if mode.len == 68 && mode[..4] == "pod:" { off = 4; }
    else if mode.len == 72 && mode[..8] == "hostpod:" { off = 8; is_host = true; }
    else { return false; }
    for b in mode[off..] {
        if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') { return false; }
    }
    scope.id = mode[off..];
    scope.host_net = is_host;
    return true;
}

fn endpoint_exists(scope: const Scope&, udp: bool, raw: const u8[:]) -> bool {
    var addr: u8[128] = [0; 128];
    let n = endpoint(scope, udp, raw, false, addr[..], false);
    if n <= 3 { return false; }
    return stat_mode(addr[2..n - 1], false) >= 0;
}

fn network(scope: const Scope&) -> u8[>..] {
    return str("/tmp/knix-pod-",scope.id[..24],"/");
}

fn directory(scope: const Scope&) -> u8[>..] {
    return str(network(scope),scope.id[24..]);
}

fn pack(path: const u8[:], darwin: bool, out: u8[:]) -> i64 {
    let len = path.len + 3;
    if len > 106 || len > out.len { return -36; }
    out[0] = if darwin { len as u8 } else { 1 };
    out[1] = if darwin { 1 } else { 0 };
    for i in path.len { out[i+2] = path[i]; }
    out[len-1] = 0;
    return len;
}

fn encode(scope: const Scope&, udp: bool, port: i64, darwin: bool, out: u8[:], local: bool = false) -> i64 {
    let kind = if local { if udp { "/d" } else { "/l" } } else { if udp { "/u" } else { "/t" } };
    return pack(str(directory(scope),kind,port),darwin,out);
}

// Local-only and public sockets compete for one lock. Unlink both stale names on rebind.
fn binding_path(path: const u8[:], local: bool) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(path);
    var pos = path.len;
    while pos > 0 && path[pos-1] != '/' { pos -= 1; }
    let udp = path[pos] == 'u' || path[pos] == 'd';
    out[pos] = if local { if udp { 'd' } else { 'l' } } else { if udp { 'u' } else { 't' } };
    out.push(0);
    return out;
}

fn endpoint(scope: const Scope&, udp: bool, raw: const u8[:], darwin: bool, out: u8[:], bind: bool = false) -> i64 {
    if scope.id.len != 64 || raw.len < 16 || raw[0] != 2 || raw[1] != 0 { return -97; }
    let is_loop = raw[4]==127 && raw[5]==0 && raw[6]==0 && raw[7]==1;
    let any = raw[4]==0 && raw[5]==0 && raw[6]==0 && raw[7]==0;
    let digits = "0123456789abcdef";
    var ip: u8[8] = [0;8];
    for i in 4 {
        ip[i*2] = digits[raw[4+i] >> 4];
        ip[i*2+1] = digits[raw[4+i] & 15];
    }
    let remote = !is_loop && !any && ip[..] != scope.id[24..32];
    if remote && bind { return -99; }
    let port = ((raw[2] as i64) << 8) | raw[3];
    if port == 0 {
        if !bind || out.len == 0 { return -22; }
        // A zero result requests an ephemeral port with the same bind scope.
        out[0] = if is_loop { 1 } else { 0 };
        return 0;
    }
    if remote {
        return pack(str(network(scope),ip[..],if udp { "/u" } else { "/t" },port),darwin,out);
    }
    if is_loop || (any && !bind) {
        let path = str(directory(scope),if udp { "/d" } else { "/l" },port);
        if bind || stat_mode(path[..],false) >= 0 { return pack(path[..],darwin,out); }
    }
    return encode(scope,udp,port,darwin,out);
}

fn peer(scope: const Scope&, udp: bool, address: const u8[:], out: u8[:]) -> bool {
    if scope.id.len != 64 || out.len < 16 { return false; }
    let prefix = network(scope);
    let start = prefix.len+2;
    if address.len < start+11 || address[2..start] != prefix[..] { return false; }
    let offset = if address[start+8] == '/' { start+8 } else { start+40 };
    if address.len <= offset+2 || address[offset] != '/' { return false; }
    let kind = address[offset+1];
    if kind != (if udp { 'u' } else { 't' }) && kind != (if udp { 'd' } else { 'l' }) { return false; }
    var port: i64 = 0;
    for b in address[offset+2..] {
        if b == 0 { break; }
        if b < 48 || b > 57 { return false; }
        port = port*10 + (b-48);
        if port > 65535 { return false; }
    }
    if port == 0 { return false; }
    for i in 16 { out[i]=0; }
    out[0]=2; out[2]=(port >> 8) as u8; out[3]=(port & 255) as u8;
    if (kind == 'l' || kind == 'd') && address[start..start+8] == scope.id[24..32] {
        out[4]=127; out[7]=1;
    } else {
        for i in 8 {
            let b = address[start+i];
            if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') { return false; }
            let v = if b <= '9' { b-48 } else { b-87 };
            out[4+i/2] = (out[4+i/2] << 4) | v;
        }
    }
    return true;
}
