import shim.elf64;
import std;
import application.darwin_x64_files;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.signal_mask;
import domain.resources.descriptor_table;
import platform.darwin_runtime;
import shim.linux_stat;
import shim.x86_64.user_mode;

namespace knix_darwin_x64_sockets;
namespace rt = knix_darwin_rt;
namespace mem = knix_execution;
namespace fs = knix_resources;
namespace io = knix_darwin_x64_files;

fn is_socket(kind: fs::ResourceKind) -> bool { return kind == .NetSocket || kind == .UnixSocket; }

fn copy_in(memory: const mem::GuestMemory&, addr: u64, bytes: u8[:]) -> bool {
    if bytes.len == 0 { return true; }
    if mem::accessible(memory,mem::GuestAddress {addr},mem::CAN_READ) < (bytes.len as u64) { return false; }
    let _ = rt::knix_darwin_read_mem(bytes[0],io::backing(addr),bytes.len as u64);
    return true;
}

fn nonblocking(fd: i32, enabled: bool) -> i64 {
    let flags = if enabled {rt::D_O_NONBLOCK} else {0};
    return if rt::knix_darwin_fcntl_arg(fd,rt::D_F_SETFL,flags) < 0 {rt::last_linux_errno()} else {0};
}

fn install(handles: fs::DescriptorTable&, fd: i32, flags: u64, local: bool) -> i64 {
    if fd < 0 { return rt::last_linux_errno(); }
    let err = nonblocking(fd,(flags & 0x800) != 0);
    if err < 0 { let _ = rt::sys_close(fd); return err; }
    let kind = if local {fs::ResourceKind.UnixSocket} else {fs::ResourceKind.NetSocket};
    let n = fs::open_resource(handles,kind,fd,(flags & 0x80000) != 0,2 | (flags & 0x800));
    if n < 0 { let _ = rt::sys_close(fd); return -24; }
    return n;
}

fn close_one(handles: fs::DescriptorTable&, number: i64) {
    let ok, desc = fs::close_and_release(handles,fs::GuestFd {number});
    if ok && is_socket(desc.kind) { let _ = rt::sys_close(desc.resource as i32); }
}

fn pair(memory: const mem::GuestMemory&, handles: fs::DescriptorTable&, flags: u64, ptr: u64) -> i64 {
    var ends: i32[2] = [-1,-1];
    if rt::sys_socketpair(1,(flags & 15) as i32,0,ends) < 0 { return rt::last_linux_errno(); }
    let a = install(handles,ends[0],flags,true);
    if a < 0 { let _ = rt::sys_close(ends[1]); return a; }
    let b = install(handles,ends[1],flags,true);
    if b < 0 { close_one(handles,a); return b; }
    var bytes: u8[8] = [0;8];
    knix_stat::put_field(bytes[..],0,a as u64,4);
    knix_stat::put_field(bytes[..],4,b as u64,4);
    if io::copy_out(memory,ptr,bytes[..]) { return 0; }
    close_one(handles,a);
    close_one(handles,b);
    return -14;
}

// Translate both the family and the leading sa_len byte. This mode only
// admits literal loopback destinations, including for unconnected sendto.
fn local_address(memory: const mem::GuestMemory&, ptr: u64, length: u64, addr: u8[:]) -> i64 {
    if length < 2 || length > (addr.len as u64) { return -22; }
    if !copy_in(memory,ptr,addr[..length as i64]) { return -14; }
    if addr[1] != 0 { return -97; }
    if addr[0] == 2 {
        if length < 16 { return -22; }
        if addr[4] != 127 || addr[5] != 0 || addr[6] != 0 || addr[7] != 1 { return -13; }
        addr[0] = 16;
        addr[1] = 2;
    } else if addr[0] == 10 {
        if length < 28 { return -22; }
        for i in 8..23 { if addr[i] != 0 { return -13; } }
        if addr[23] != 1 { return -13; }
        addr[0] = 28;
        addr[1] = 30;
    } else { return -97; }
    return 0;
}

fn copy_address(memory: const mem::GuestMemory&, ptr: u64, length: u64, addr: u8[:], size: u32) -> i64 {
    if size < 2 || size > addr.len { return -22; }
    var bytes: u8[4] = [0;4];
    if !copy_in(memory,length,bytes[..]) { return -14; }
    let n = min(knix_x64_user::unsigned_imm(bytes[..],4),size as u64);
    addr[0] = if addr[1] == 30 {10} else {addr[1]};
    addr[1] = 0;
    knix_stat::put_field(bytes[..],0,size,4);
    return if io::copy_out(memory,ptr,addr[..n as i64]) && io::copy_out(memory,length,bytes[..]) {0} else {-14};
}

fn exchange(memory: const mem::GuestMemory&, fd: i32, reading: bool, ptr: u64, size: u64,
            flags: u64, address: u64, length: u64) -> i64 {
    if (flags & ~0x4142) != 0 { return -95; }
    let mode = ((flags & 2) | (if (flags & 64) != 0 {128} else {0}) |
                (if (flags & 256) != 0 {64} else {0})) as i32;
    let n = min(65536 as u64,size);
    var data: u8[65536] = [0;65536];
    var addr: u8[128] = [0;128];
    if reading {
        if mem::accessible(memory,mem::GuestAddress {ptr},mem::CAN_WRITE) < n { return -14; }
        var len: u32 = 128;
        let got = if address == 0 {rt::sys_recv(fd,data[0],n,mode)}
                  else {rt::sys_recvfrom(fd,data[0],n,mode,addr[0],len)};
        if got < 0 { return rt::last_linux_errno(); }
        if address != 0 && len > 0 && copy_address(memory,address,length,addr[..],len) != 0 { return -14; }
        return if io::copy_out(memory,ptr,data[..got]) {got} else {-14};
    }
    if !copy_in(memory,ptr,data[..n as i64]) { return -14; }
    if address != 0 {
        let err = local_address(memory,address,length,addr[..]);
        if err < 0 { return err; }
    }
    let sent = if address == 0 {rt::sys_send(fd,data[0],n,mode)}
               else {rt::sys_sendto(fd,data[0],n,mode,addr[0],addr[0])};
    return if sent < 0 {rt::last_linux_errno()} else {sent};
}

// One-buffer channel messages, including one SCM_RIGHTS socket. Both
// endpoints must be Unix socketpairs created by this execution. Translate
// the descriptor in each direction, never copy host control data to Linux.
fn message(memory: const mem::GuestMemory&, handles: fs::DescriptorTable&, fd: i32,
           ptr: u64, flags: u64, reading: bool) -> i64 {
    if (flags & ~0x40004040) != 0 { return -95; }
    var header: u8[56] = [0;56];
    if !copy_in(memory,ptr,header[..]) { return -14; }
    if reading && mem::accessible(memory,mem::GuestAddress {ptr},mem::CAN_WRITE) < 56 { return -14; }
    if knix_elf::le64(header[..],0) != 0 || knix_elf::le64(header[..],24) != 1 { return -95; }
    var vector: u8[16] = [0;16];
    if !copy_in(memory,knix_elf::le64(header[..],16),vector[..]) { return -14; }
    let base = knix_elf::le64(vector[..],0);
    let len = min(65536,knix_elf::le64(vector[..],8));
    if len == 0 { return -22; }
    var data: u8[65536] = [0;65536];
    var rights: u8[24] = [0;24];
    let address = knix_elf::le64(header[..],32);
    let capacity = knix_elf::le64(header[..],40);
    let mode: i32 = if (flags & 64) != 0 {128} else {0};
    var ctl = rt::DarwinControl {};
    if !reading {
        if !copy_in(memory,base,data[..len as i64]) { return -14; }
        if capacity != 0 {
            if capacity < 20 || capacity > 24 { return -22; }
            if !copy_in(memory,address,rights[..20]) { return -14; }
            if knix_elf::le64(rights[..],0) != 20 || knix_elf::le32(rights[..],8) != 1 ||
               knix_elf::le32(rights[..],12) != 1 { return -95; }
            let source,valid = fs::describe(handles,fs::GuestFd {knix_elf::le32(rights[..],16) as i64});
            if !valid { return -9; }
            if source.kind != .UnixSocket { return -95; }
            ctl.len = 16;
            knix_stat::put_field(ctl.bytes[..],0,16,4);
            knix_stat::put_field(ctl.bytes[..],4,0xffff,4);
            knix_stat::put_field(ctl.bytes[..],8,1,4);
            knix_stat::put_field(ctl.bytes[..],12,source.resource as u64,4);
        }
        let sent = rt::unix_msg(fd,data[0],len,mode,ctl,1);
        return if sent < 0 {rt::last_linux_errno()} else {sent};
    }
    if mem::accessible(memory,mem::GuestAddress {base},mem::CAN_WRITE) < len { return -14; }
    if capacity >= 20 {
        if mem::accessible(memory,mem::GuestAddress {address},mem::CAN_WRITE) < min(24,capacity) { return -14; }
        ctl.len = 16;
    }
    let got = rt::unix_msg(fd,data[0],len,mode,ctl,0);
    if got < 0 { return rt::last_linux_errno(); }
    var n: u64 = 0;
    var report: u64 = if (ctl.flags & 32) != 0 {8} else {0};
    if ctl.len == 16 && knix_elf::le32(ctl.bytes[..],0) == 16 &&
       knix_elf::le32(ctl.bytes[..],4) == 0xffff && knix_elf::le32(ctl.bytes[..],8) == 1 {
        let host_fd = knix_elf::le32(ctl.bytes[..],12) as! i32;
        let opts = rt::knix_darwin_fcntl_arg(host_fd,rt::D_F_GETFL,0);
        let status: u64 = if (opts & rt::D_O_NONBLOCK) != 0 {0x802} else {2};
        let opened = fs::open_resource(handles,.UnixSocket,host_fd,(flags & 0x40000000) != 0,status);
        if opened < 0 { let _ = rt::sys_close(host_fd); report |= 8; }
        else {
            n = min(24,capacity);
            knix_stat::put_field(rights[..],0,20,8);
            knix_stat::put_field(rights[..],8,1,4);
            knix_stat::put_field(rights[..],12,1,4);
            knix_stat::put_field(rights[..],16,opened as u64,4);
            if !io::copy_out(memory,address,rights[..n as i64]) { close_one(handles,opened); return -14; }
        }
    }
    knix_stat::put_field(header[..],40,n,8);
    knix_stat::put_field(header[..],48,report,4);
    if !io::copy_out(memory,ptr,header[..]) || (got > 0 && !io::copy_out(memory,base,data[..got])) { return -14; }
    return got;
}

fn notify(handles: fs::DescriptorTable&, signals: mem::SignalState&, actions: const mem::SignalActions&, pid: i32) {
    for i in fs::FD_LIMIT {
        let desc = handles.descriptions[i];
        if desc.references == 0 || !is_socket(desc.kind) || desc.async_pid != pid || (desc.status_flags & 0x2000) == 0 { continue; }
        var event = rt::DarwinPollFd { fd: desc.resource as i32, events: 1 };
        if rt::sys_poll(event,1,0) < 0 { continue; }
        let ready = (event.revents & 17) as u32;
        if ready != 0 && desc.async_ready == 0 {
            let _ = mem::enqueue_signal(signals,actions,mem::PendingSignal {number: 29});
        }
        handles.descriptions[i].async_ready = ready;
    }
}

fn call(memory: const mem::GuestMemory&, handles: fs::DescriptorTable&, allowed: bool,
        pid: i32, op: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> i64, bool {
    if op == 41 || op == 53 {
        let kind = b & 15;
        if (b & ~0x8080f) != 0 || (kind != 1 && kind != 2) { return -94,true; }
        if op == 53 {
            if a != 1 || c != 0 { return -97,true; }
            return pair(memory,handles,b,d),true;
        }
        if !allowed { return -13,true; }
        if a != 2 && a != 10 { return -97,true; }
        if c != 0 && !(kind == 1 && c == 6) && !(kind == 2 && c == 17) { return -93,true; }
        let host = rt::sys_socket(if a == 2 {2} else {30},kind as i32,c as i32);
        return install(handles,host,b,false),true;
    }
    if op > 1 && op != 16 && (op < 42 || op > 55) && op != 72 && op != 288 { return 0,false; }
    let id = fs::GuestFd {(a & 0xffffffff) as i64};
    let desc, ok = fs::describe(handles,id);
    if !ok || !is_socket(desc.kind) {
        if (op >= 42 && op <= 55) || op == 288 { return if ok {-88} else {-9},true; }
        return 0,false;
    }
    let fd = desc.resource as i32;
    if op == 0 || op == 1 { return exchange(memory,fd,op == 0,b,c,0,0,0),true; }
    if op == 46 || op == 47 {
        if desc.kind != .UnixSocket { return -95,true; }
        return message(memory,handles,fd,b,c,op == 47),true;
    }
    if op == 44 || op == 45 { return exchange(memory,fd,op == 45,b,c,d,e,f),true; }
    if op == 16 && (b == 0x5421 || b == 0x5452) {
        var value: u8[4] = [0;4];
        if !copy_in(memory,c,value[..]) { return -14,true; }
        let enabled = knix_x64_user::unsigned_imm(value[..],4) != 0;
        let flag: u64 = if b == 0x5421 {0x800} else {0x2000};
        if b == 0x5421 {
            let err = nonblocking(fd,enabled);
            if err < 0 { return err,true; }
        }
        fs::set_status_flags(handles,id,if enabled {desc.status_flags | flag} else {desc.status_flags & ~flag});
        return 0,true;
    }
    if op == 72 && b == 4 {
        let err = nonblocking(fd,(c & 0x800) != 0);
        if err < 0 { return err,true; }
        fs::set_status_flags(handles,id,(desc.status_flags & ~0x2800) | (c & 0x2800));
        return 0,true;
    }
    if op == 72 && b == 8 {
        if c != 0 && c != (pid as u64) { return -3,true; }
        let index = fs::slot(handles,id);
        handles.descriptions[index].async_pid = c as i32;
        return 0,true;
    }
    if op == 72 && b == 9 { return desc.async_pid,true; }
    var addr: u8[128] = [0;128];
    if op == 42 || op == 49 {
        if !allowed || desc.kind != .NetSocket { return -13,true; }
        let err = local_address(memory,b,c,addr[..]);
        if err < 0 { return err,true; }
        let rc = if op == 42 { rt::sys_connect(fd,addr[0],addr[0]) } else {rt::sys_bind(fd,addr[0],addr[0])};
        return if rc < 0 {rt::last_linux_errno()} else {0},true;
    }
    if op == 50 { return if rt::sys_listen(fd,b as! i32) < 0 {rt::last_linux_errno()} else {0},true; }
    if op == 48 { return if rt::sys_shutdown(fd,b as! i32) < 0 {rt::last_linux_errno()} else {0},true; }
    if op == 51 || op == 52 || op == 43 || op == 288 {
        var size: u32 = 128;
        if op == 51 || op == 52 {
            let rc = if op == 51 {rt::sys_getsockname(fd,addr[0],size)} else {rt::sys_getpeername(fd,addr[0],size)};
            if rc < 0 { return rt::last_linux_errno(),true; }
            return copy_address(memory,b,c,addr[..],size),true;
        }
        let flags: u64 = if op == 288 {d} else {0};
        if (flags & ~0x80800) != 0 { return -22,true; }
        let accepted = rt::sys_accept(fd,addr[0],size);
        if accepted < 0 { return rt::last_linux_errno(),true; }
        if b != 0 {
            let err = copy_address(memory,b,c,addr[..],size);
            if err < 0 { let _ = rt::sys_close(accepted); return err,true; }
        }
        return install(handles,accepted,flags,false),true;
    }
    if op == 55 {
        let opt: i32 = if b == 6 && c == 1 {1} else if b != 1 {0}
                       else if c == 4 {rt::D_SO_ERROR} else if c == 2 {rt::D_SO_REUSEADDR}
                       else if c == 9 {rt::D_SO_KEEPALIVE} else if c == 7 {rt::D_SO_SNDBUF}
                       else if c == 8 {rt::D_SO_RCVBUF} else {0};
        if opt == 0 { return -92,true; }
        var length: u8[4] = [0;4];
        if !copy_in(memory,e,length[..]) { return -14,true; }
        let n = min(knix_elf::le32(length[..],0) as u64,4);
        if mem::accessible(memory,mem::GuestAddress {e},mem::CAN_WRITE) < 4 ||
           mem::accessible(memory,mem::GuestAddress {d},mem::CAN_WRITE) < n { return -14,true; }
        var bytes: u8[4] = [0;4];
        var size: u32 = 4;
        if rt::sys_getsockopt(fd,if b == 1 {rt::D_SOL_SOCKET} else {6},opt,bytes[0],size) < 0 {
            return rt::last_linux_errno(),true;
        }
        if opt == rt::D_SO_ERROR {
            let linux = -rt::darwin_to_linux_errno(knix_elf::le32(bytes[..],0) as! i32);
            knix_stat::put_field(bytes[..],0,linux as u64,4);
        }
        knix_stat::put_field(length[..],0,n,4);
        if !io::copy_out(memory,e,length[..]) || (n != 0 && !io::copy_out(memory,d,bytes[..n as i64])) { return -14,true; }
        return 0,true;
    }
    if op == 54 && e == 4 {
        var bytes: u8[4] = [0;4];
        if !copy_in(memory,d,bytes[..]) { return -14,true; }
        let opt: i32 = if b == 6 && c == 1 {1} else if b != 1 {0} else if c == 2 {rt::D_SO_REUSEADDR}
                       else if c == 9 {rt::D_SO_KEEPALIVE} else if c == 7 {rt::D_SO_SNDBUF}
                       else if c == 8 {rt::D_SO_RCVBUF} else {0};
        if opt == 0 { return -92,true; }
        let rc = rt::sys_setsockopt(fd,if b == 1 {rt::D_SOL_SOCKET} else {6},opt,bytes[0],4);
        return if rc < 0 {rt::last_linux_errno()} else {0},true;
    }
    return 0,false;
}
