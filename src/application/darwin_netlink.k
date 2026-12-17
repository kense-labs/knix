import shim.linux_netlink;
import std;
import application.darwin_fs;
import platform.darwin_runtime;

namespace knix_netlink;
namespace dfs = knix_darwin_fs;
namespace rt = knix_darwin_rt;
namespace nl = knix_linux_netlink;

let FAMILY: i32 = nl::FAMILY;

// The guest has a fixed device set. Pollers can subscribe to its event
// stream, but neither host devices nor host route messages enter the queue.
fn create(fs: dfs::DarwinFs&, flags: u64, protocol: i32) -> i64 {
    let kind = (flags&15) as i32;
    if (kind != 2 && kind != 3) || (flags & ~0x8080f) != 0 { return -22; }
    if protocol != nl::ROUTE && protocol != nl::UEVENT { return -93; }
    if fs.net.pod.id.len != 0 { return -97; }
    let fd = dfs::alloc_fd(fs);
    if fd < 0 { return -24; }
    var pair: i32[2] = [-1,-1];
    if rt::sys_socketpair(rt::D_AF_UNIX,rt::D_SOCK_DGRAM,0,pair[0]) != 0 { return rt::last_linux_errno(); }
    for h in pair {
        let _ = rt::knix_darwin_fcntl_arg(h,rt::D_F_SETFD,1);
    }
    if (flags&0x800)!=0 && rt::knix_darwin_fcntl_arg(pair[0],rt::D_F_SETFL,rt::D_O_NONBLOCK)<0 {
        let err = rt::last_linux_errno();
        for h in pair { let _ = rt::sys_close(h); }
        return err;
    }
    fs.fds[fd] = dfs::FdEntry {kind:.Socket,host_fd:pair[0],socket_aux:pair[1],
        flags:2|(flags&0x800),cloexec:(flags&0x80000)!=0,event_root:fd,sock_domain:FAMILY,sock_type:kind,sock_proto:protocol};
    return fd;
}

fn bind(fs: dfs::DarwinFs&, fd: i64, pid: u32, requested: u32, groups: u32) -> i64 {
    let owner = fs.fds[fd].event_root;
    var port = requested;
    if port == 0 { port = fs.fds[fd].nl_port; }
    if port == 0 { port = pid; }
    if fs.fds[fd].nl_port != 0 && port != fs.fds[fd].nl_port { return -22; }
    while true {
        var used = false;
        for i in dfs::MAX_FDS {
            if fs.fds[i].event_root != owner && fs.fds[i].nl_port == port && fs.fds[i].sock_domain == FAMILY &&
               fs.fds[i].sock_proto == fs.fds[fd].sock_proto { used = true; break; }
        }
        if !used { break; }
        if requested != 0 { return -98; }
        port = if port == pid { 0xffffffff } else { port-1 };
    }
    for i in dfs::MAX_FDS {
        if fs.fds[i].event_root == owner {
            fs.fds[i].nl_port = port;
            fs.fds[i].nl_groups = groups;
        }
    }
    return 0;
}

fn interface_name(fs: const dfs::DarwinFs&, addr: u64, by_index: bool) -> i64 {
    if fs.net.pod.id.len != 0 { return -19; }
    var req: u8[40] = [0;40];
    let _ = rt::knix_darwin_read_mem(req[0],addr,40);
    let rc = nl::interface_name(nl::interfaces(fs.net.mode,fs.net.block_private),req[..],by_index);
    if rc != 0 { return rc; }
    return if rt::checked_copyout(addr,req[..]) { 0 } else { -14 };
}

fn request(fs: dfs::DarwinFs&, fd: i64, pid: u32, data: const u8[:]) -> i64 {
    if fs.fds[fd].sock_proto != nl::ROUTE { return -1; }
    if fs.fds[fd].nl_port == 0 {
        let check = nl::validate(data);
        if check != 0 { return check; }
        let rc = bind(fs,fd,pid,0,0);
        if rc != 0 { return rc; }
    }
    var reply: u8[nl::REPLY_CAPACITY] = [0;nl::REPLY_CAPACITY];
    let size = nl::dump(nl::interfaces(fs.net.mode,fs.net.block_private),fs.fds[fd].nl_port,data,reply[..]);
    if size < 0 { return size; }
    let sent = rt::sys_send(fs.fds[fd].socket_aux,reply[0],size as u64,128);
    return if sent<0 { rt::last_linux_errno() } else { data.len };
}
