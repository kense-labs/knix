import domain.policy.net_policy;
import shim.linux_stat;
import shim.elf64;

namespace knix_linux_netlink;

let FAMILY: i32 = 16;
let ROUTE: i32 = 0;
let UEVENT: i32 = 15;
let GETLINK: u32 = 18;
let GETADDR: u32 = 22;

let LOOPBACK: i64 = 1;
let EGRESS: i64 = 2;
let REPLY_CAPACITY: i64 = 192;

fn interfaces(mode: knix_net_policy::NetworkMode, block_private: bool) -> i64 {
    if mode == .Online { return if block_private { EGRESS } else { EGRESS | LOOPBACK }; }
    return if mode == .Loopback { LOOPBACK } else { 0 };
}

fn put_le16(out: u8[:], offset: i64, value: u64) { knix_stat::put_field(out,offset,value,2); }
fn put_le32(out: u8[:], offset: i64, value: u64) { knix_stat::put_field(out,offset,value,4); }

fn address(out: u8[:], port: u32, groups: u32) {
    put_le16(out,0,16);
    put_le32(out,4,port);
    put_le32(out,8,groups);
}

fn header(out: u8[:], size: u64, kind: u64, seq: u32, port: u32) {
    put_le32(out,0,size);
    put_le16(out,4,kind);
    put_le16(out,6,2); // NLM_F_MULTI
    put_le32(out,8,seq);
    put_le32(out,12,port);
}

fn interface_address(out: u8[:], seq: u32, port: u32, ipv6: bool, egress: bool) -> i64 {
    let size: i64 = if ipv6 { 20 } else { 8 };
    header(out,(24+size*2) as u64,20,seq,port);
    out[16] = if ipv6 { 10 } else { 2 };
    out[17] = if egress { 32 } else if ipv6 { 128 } else { 8 };
    out[18] = 128; // IFA_F_PERMANENT
    out[19] = if egress { 0 } else { 254 }; // RT_SCOPE_UNIVERSE or RT_SCOPE_HOST
    put_le32(out,20,if egress { 2 } else { 1 });
    for i in 2 {
        let at = 24+i*size;
        put_le16(out,at,size as u64);
        put_le16(out,at+2,(i+1) as u64); // IFA_ADDRESS, IFA_LOCAL
        // TEST-NET-1 /32 identifies the virtual egress in this namespace.
        // No host address is exported or used to grant network access.
        if egress { out[at+4] = 192; out[at+6] = 2; }
        else if !ipv6 { out[at+4] = 127; }
        out[at+size-1] = 1;
    }
    return 24+size*2;
}

fn link_name(egress: bool) -> const u8[:] {
    return if egress { "knix0" } else { "lo" };
}

fn interface_name(mask: i64, req: u8[:], by_index: bool) -> i64 {
    if req.len < 40 { return -14; }
    for i in 2 {
        if (mask & (i+1)) == 0 { continue; }
        let name = link_name(i==1);
        if by_index {
            if knix_elf::le32(req,16) != (i+1) as u32 { continue; }
            for j in 16 { req[j] = 0; }
            req[..name.len].move_from(name);
        } else {
            if req[name.len] != 0 || req[..name.len] != name { continue; }
            put_le32(req,16,(i+1) as u64);
        }
        return 0;
    }
    return -19;
}

fn interface_link(out: u8[:], seq: u32, port: u32, egress: bool) -> i64 {
    let name = link_name(egress);
    let size = (37 + name.len + 3) & ~3;
    header(out,size as u64,16,seq,port);
    put_le16(out,18,if egress { 65534 } else { 772 }); // ARPHRD_NONE or LOOPBACK
    put_le32(out,20,if egress { 2 } else { 1 });
    // UP, RUNNING, LOWER_UP plus either POINTOPOINT|NOARP or LOOPBACK.
    put_le32(out,24,if egress { 0x100d1 } else { 0x10049 });
    put_le16(out,32,(5+name.len) as u64);
    put_le16(out,34,3); // IFLA_IFNAME
    out[36..36+name.len].move_from(name);
    return size;
}

fn validate(data: const u8[:]) -> i64 {
    if data.len < 17 { return -22; }
    let n = knix_elf::le32(data,0) as i64;
    if n < 17 || n > data.len || data.len > ((n+3)&~3) { return -22; }
    let op = knix_elf::le32(data,4);
    let kind = op&0xffff;
    if (op&0x3010000)!=0x3010000 || (kind!=GETLINK && kind!=GETADDR) { return -95; }
    return 0;
}

// Encode one multipart guest-only snapshot, including NLMSG_DONE.
fn dump(mask: i64, port: u32, data: const u8[:], reply: u8[:]) -> i64 {
    let rc = validate(data);
    if rc != 0 { return rc; }
    if reply.len < REPLY_CAPACITY { return -90; }
    for i in REPLY_CAPACITY { reply[i] = 0; }
    let kind = knix_elf::le32(data,4)&0xffff;
    let seq = knix_elf::le32(data,8);
    var at: i64 = 0;
    let loopback = (mask & LOOPBACK) != 0;
    let online = (mask & EGRESS) != 0;
    if kind == GETLINK {
        if loopback { at = interface_link(reply,seq,port,false); }
        if online { at += interface_link(reply[at..],seq,port,true); }
    } else {
        if data[16]==0 || data[16]==2 {
            if loopback { at = interface_address(reply,seq,port,false,false); }
            if online { at += interface_address(reply[at..],seq,port,false,true); }
        }
        if loopback && (data[16]==0 || data[16]==10) {
            at += interface_address(reply[at..],seq,port,true,false);
        }
    }
    header(reply[at..],20,3,seq,port); // NLMSG_DONE with zero error
    return at+20;
}
