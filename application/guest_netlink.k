import domain.resources.unix_sockets;
import shim.linux_netlink;
import shim.elf64;

namespace knix_guest_netlink;
namespace local = knix_unix_sockets;
namespace nl = knix_linux_netlink;

fn address(port: u32, groups: u32) -> local::UnixAddress {
    var addr = local::UnixAddress { kind: .Netlink, len: 12 };
    nl::address(addr.bytes[..],port,groups);
    return addr;
}

fn bind(sockets: local::UnixSockets&, sid: i64, pid: u32, requested: u32, groups: u32) -> i64 {
    let protocol = sockets.entries[sid].nl_protocol;
    let current = knix_elf::le32(sockets.entries[sid].addr.bytes[..],4);
    var port = requested;
    if port == 0 { port = current; }
    if port == 0 { port = pid; }
    if current != 0 && port != current { return -22; }
    while true {
        var used = false;
        for i in sockets.entries.len {
            if i != sid && sockets.entries[i].nl_protocol == protocol &&
               knix_elf::le32(sockets.entries[i].addr.bytes[..],4) == port {
                used = true;
                break;
            }
        }
        if !used { break; }
        if requested != 0 { return -98; }
        port = if port == pid { 0xffffffff } else { port-1 };
    }
    sockets.entries[sid].addr = address(port,groups);
    sockets.entries[sid].state = .Bound;
    return 0;
}

fn request(sockets: local::UnixSockets&, sid: i64, pid: u32, mask: i64, data: const u8[:]) -> i64 {
    if sockets.entries[sid].nl_protocol != nl::ROUTE { return -1; }
    if sockets.entries[sid].state == .Unbound {
        let check = nl::validate(data);
        if check < 0 { return check; }
        let rc = bind(sockets,sid,pid,0,0);
        if rc < 0 { return rc; }
    }
    let port = knix_elf::le32(sockets.entries[sid].addr.bytes[..],4);
    var reply: u8[nl::REPLY_CAPACITY] = [0;nl::REPLY_CAPACITY];
    let size = nl::dump(mask,port,data,reply[..]);
    if size < 0 { return size; }
    if !local::msg_can_push(sockets,sid) || local::rx_room(sockets,sid) < size { return -11; }
    if !local::rx_append(sockets,sid,reply[..size]) { return -5; }
    local::msg_push(sockets,sid,local::QueuedMessage {payload_len:size,sender:address(0,0),sender_pid:0});
    return data.len;
}
