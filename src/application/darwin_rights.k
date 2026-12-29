import application.darwin_fs;
import platform.darwin_runtime;
import shim.aarch64.user_mode;

namespace knix_darwin_rights;

// Linux arm64 cmsghdr uses 8-byte alignment; Darwin uses 4. Only permit
// local pairs created in this guest and descriptors backed by its own table.
fn encode(fs: const knix_darwin_fs::DarwinFs&, addr: u64, len: u64, control: knix_darwin_rt::DarwinControl&) -> i64 {
    if len < 20 || len > 1032 { return -22; }
    var raw: u8[1032] = [0;1032];
    let _ = knix_darwin_rt::knix_darwin_read_mem(raw[0],addr,len);
    let size = knix_arm64_user::read_le32(raw[..],0);
    if knix_arm64_user::read_le32(raw[..],4) != 0 || size < 20 || size > 1024 ||
       (size&3) != 0 || size > len || len > ((size+7)&~7) { return -22; }
    if knix_arm64_user::read_le32(raw[..],8) != 1 || knix_arm64_user::read_le32(raw[..],12) != 1 { return -95; }
    // The first Darwin descriptor is a private acknowledgement pipe.
    control.len = size;
    knix_darwin_fs::put_le32(control.bytes[..],0,control.len);
    knix_darwin_fs::put_le32(control.bytes[..],4,knix_darwin_rt::D_SOL_SOCKET as u64);
    knix_darwin_fs::put_le32(control.bytes[..],8,1);
    for i in ((size-16)/4) as i64 {
        let fd = knix_arm64_user::read_le32(raw[..],16+i*4) as i64;
        if fd >= knix_darwin_fs::MAX_FDS { return -9; }
        let entry: const knix_darwin_fs::FdEntry& = fs.fds[fd];
        if entry.host_fd < 0 { return -9; }
        if entry.kind != .HostFile && entry.kind != .Memfd && entry.kind != .HostDir && entry.kind != .Pipe && !entry.local_pair { return -95; }
        knix_darwin_fs::put_le32(control.bytes[..],16+i*4,entry.host_fd as u64);
    }
    return 0;
}

// A Darwin AF_UNIX stream can hang up if its last process reference
// disappears while the endpoint is queued in SCM_RIGHTS. Keep a bounded
// reference until recvmsg installs it or the message is discarded. Closing
// the private writer signals both cases without blocking a guest thread.
fn transmit(fs: knix_darwin_fs::DarwinFs&, host: i32, data: u8&, len: u64, mode: i32,
            ctl: knix_darwin_rt::DarwinControl&) -> i64 {
    var pipe: i32[2] = [-1,-1];
    if knix_darwin_rt::sys_pipe(pipe) != 0 { return knix_darwin_rt::last_linux_errno(); }
    defer knix_darwin_rt::sys_close(pipe[0]);
    defer knix_darwin_rt::sys_close(pipe[1]);
    knix_darwin_fs::put_le32(ctl.bytes[..],12,pipe[1] as u64);
    let start = fs.pending_rights.len;
    var sent = false;
    defer {
        if !sent {
            for j in start..fs.pending_rights.len {
                let _ = knix_darwin_rt::sys_close(fs.pending_rights[j].ack);
                let _ = knix_darwin_rt::sys_close(fs.pending_rights[j].socket);
            }
            fs.pending_rights.resize(start,knix_darwin_fs::InFlight {});
        }
    }
    for i in ((ctl.len-16)/4) as i64 {
        let fd = knix_arm64_user::read_le32(ctl.bytes[..],16+i*4) as i32;
        var stat = knix_darwin_rt::DarwinStat {};
        if knix_darwin_rt::sys_fstat(fd,stat) != 0 { return -9; }
        if (stat.mode&0xf000) != 0xc000 { continue; }
        if fs.pending_rights.len >= knix_darwin_fs::MAX_FDS { return -109; }
        let ack = knix_darwin_rt::sys_dup(pipe[0]);
        if ack < 0 { return -24; }
        let copy = knix_darwin_rt::sys_dup(fd);
        if copy < 0 { let _ = knix_darwin_rt::sys_close(ack); return -24; }
        fs.pending_rights.push(knix_darwin_fs::InFlight {ack:ack,socket:copy});
    }
    let result = knix_darwin_rt::unix_msg(host,data,len,mode,ctl,1);
    if result < 0 { return knix_darwin_rt::last_linux_errno(); }
    sent = true;
    return result;
}

fn install(fs: knix_darwin_fs::DarwinFs&, host: i32, cloexec: bool) -> i64 {
    let slot = knix_darwin_fs::alloc_fd(fs);
    if slot < 0 || knix_darwin_rt::knix_darwin_fcntl_arg(host,knix_darwin_rt::D_F_SETFD,1) < 0 { return -1; }
    var stat = knix_darwin_rt::DarwinStat {};
    if knix_darwin_rt::sys_fstat(host,stat) != 0 { return -1; }
    let mode = stat.mode & 0xf000;
    let flags = knix_darwin_rt::knix_darwin_fcntl_arg(host,knix_darwin_rt::D_F_GETFL,0);
    if flags < 0 { return -1; }
    var entry = knix_darwin_fs::FdEntry {host_fd:host,flags:(flags&3) as u64,cloexec:cloexec};
    if (flags&knix_darwin_rt::D_O_NONBLOCK)!=0 { entry.flags |= 0x800; }
    if mode == 0x8000 {
        entry.kind = .HostFile;
        entry.read_only = (flags&3) == 0;
    } else if mode == 0x4000 {
        // Directory capabilities support fstat, fsync and enumeration.
        // A transferred descriptor does not grant a new path or mount.
        entry.kind = .HostDir;
        entry.read_only = true;
    } else if mode == 0x1000 {
        entry.kind = .Pipe;
    } else if mode == 0xc000 {
        var raw: u8[4] = [0;4];
        var size: u32 = 4;
        if knix_darwin_rt::sys_getsockopt(host,knix_darwin_rt::D_SOL_SOCKET,0x1008,raw[0],size) != 0 { return -1; }
        entry.kind = .Socket;
        entry.local_pair = true;
        entry.sock_domain = 1;
        entry.sock_type = knix_arm64_user::read_le32(raw[..],0) as i32;
    } else { return -1; }
    fs.fds[slot] = entry;
    return slot;
}

fn decode(fs: knix_darwin_fs::DarwinFs&, control: const knix_darwin_rt::DarwinControl&,
          addr: u64, capacity: u64, cloexec: bool) -> u64, u32 {
    var raw: u8[1032] = [0;1032];
    var used: u64 = 0;
    var flags: u32 = if (control.flags&0x20)!=0 { 8 } else { 0 };
    if control.len == 0 { return 0,flags; }
    let size = knix_arm64_user::read_le32(control.bytes[..],0);
    if size < 16 || size > control.len || size > 1024 ||
       knix_arm64_user::read_le32(control.bytes[..],4) != 65535 ||
       knix_arm64_user::read_le32(control.bytes[..],8) != 1 { return 0,8; }
    let ack = knix_arm64_user::read_le32(control.bytes[..],12) as i32;
    defer knix_darwin_rt::sys_close(ack);
    for i in ((size-16)/4) as i64 {
        let host = knix_arm64_user::read_le32(control.bytes[..],16+i*4) as i32;
        let slot = if 20+used <= capacity { install(fs,host,cloexec) } else { -1 };
        if slot < 0 {
            let _ = knix_darwin_rt::sys_close(host);
            flags |= 8;
            continue;
        }
        knix_darwin_fs::put_le32(raw[..],16+(used as i64),slot as u64);
        used += 4;
    }
    if used == 0 { return 0,flags; }
    used += 16;
    knix_darwin_fs::put_le64(raw[..],0,used);
    knix_darwin_fs::put_le32(raw[..],8,1);
    knix_darwin_fs::put_le32(raw[..],12,1);
    let bytes = min(capacity,(used+7)&~7);
    let _ = knix_darwin_rt::knix_darwin_write_mem(addr,raw[0],bytes);
    return bytes,flags;
}
