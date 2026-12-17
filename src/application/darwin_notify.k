import std;
import application.darwin_fs;
import platform.darwin_runtime;

namespace knix_notify;
namespace rt = knix_darwin_rt;
namespace dfs = knix_darwin_fs;

// Each record occupies one local datagram. The existing descriptor poller
// observes the read end, including when a different guest thread writes.
fn create(fs: dfs::DarwinFs&, flags: u64) -> i64 {
    if (flags & ~0x80800) != 0 { return -22; }
    let fd = dfs::alloc_fd(fs);
    if fd < 0 { return -24; }
    var pair: i32[2] = [-1,-1];
    if rt::sys_socketpair(rt::D_AF_UNIX,rt::D_SOCK_DGRAM,0,pair[0]) != 0 { return rt::last_linux_errno(); }
    fs.fds[fd] = dfs::FdEntry {kind:.Notify,host_fd:pair[0],flags:flags&0x800,
        cloexec:(flags&0x80000)!=0,event_root:fd,notify_writer:pair[1]};
    return fd;
}

fn send(fs: dfs::DarwinFs&, owner: i64, wd: u32, mask: u32, cookie: u32, name: const u8[:]) {
    var raw: u8[272] = [0;272];
    let length = if name.len == 0 { 0 } else { (name.len+16)&~15 };
    if length > 256 { return; }
    dfs::put_le32(raw[..],0,wd);
    dfs::put_le32(raw[..],4,mask);
    dfs::put_le32(raw[..],8,cookie);
    dfs::put_le32(raw[..],12,length as u64);
    raw[16..16+name.len].move_from(name);
    if rt::sys_send(fs.fds[owner].notify_writer,raw[0],(16+length) as u64,128) < 0 {
        fs.fds[owner].notify_overflow = true;
    }
}

fn read(fs: dfs::DarwinFs&, fd: i64, out: u8[:]) -> i64 {
    let owner = fs.fds[fd].event_root;
    let host = fs.fds[fd].host_fd;
    var used: i64 = 0;
    var raw: u8[272] = [0;272];
    while used < out.len {
        let mode: i32 = if used != 0 || (fs.fds[fd].flags&0x800)!=0 { 128 } else { 0 };
        let size = rt::sys_recv(host,raw[0],272,mode|2);
        if size < 0 { return if used == 0 { rt::last_linux_errno() } else { used }; }
        if size < 16 || size > out.len-used { return if used == 0 { -22 } else { used }; }
        let got = rt::sys_recv(host,out[used],size as u64,128);
        if got <= 0 { return if used == 0 { -11 } else { used }; }
        used += got;
        if fs.fds[owner].notify_overflow {
            fs.fds[owner].notify_overflow = false;
            send(fs,owner,0xffffffff,0x4000,0,"");
        }
    }
    return used;
}

fn watch(fs: dfs::DarwinFs&, fd: i64, addr: u64, mask: u32) -> i64 {
    if fd < 0 || fd >= fs.fds.len || fs.fds[fd].kind == .Free { return -9; }
    if fs.fds[fd].kind != .Notify || (mask&0xfff)==0 || (mask&~0xb7000fff)!=0 || (mask&0x30000000)==0x30000000 { return -22; }
    if fs.empty_root { return -2; }
    var raw: u8[>..] = [];
    var norm: u8[>..] = [];
    var rel: u8[>..] = [];
    if !dfs::read_guest_cstr(addr,raw) { return -14; }
    if !dfs::normalize_guest_path(dfs::fstr_view(fs.cwd),raw[..],norm) { return -2; }
    if norm.len > dfs::MAX_PATH_LEN { return -36; }
    let mount = dfs::resolve_mount(fs,norm[..],rel);
    if mount < 0 { return -2; }
    rel.push(0);
    let flags = rt::D_O_NOFOLLOW_ANY | rt::D_O_NONBLOCK | rt::D_O_CLOEXEC;
    let h = rt::knix_darwin_openat(fs.mounts[mount].root_fd,rel[0],flags,0);
    if h < 0 { return rt::last_linux_errno(); }
    defer { let _ = rt::sys_close(h); }
    var stat = rt::DarwinStat {};
    if rt::sys_fstat(h,stat) != 0 { return rt::last_linux_errno(); }
    let dir = (stat.mode&0xf000)==0x4000;
    if !dir && (mask&0x1000000)!=0 { return -20; }
    let root = fs.fds[fd].event_root;
    for w,i in fs.watches {
        if w.owner == root && dfs::fstr_view(w.path) == norm[..] {
            if (mask&0x10000000)!=0 { return -17; }
            fs.watches[i].mask = if (mask&0x20000000)!=0 { w.mask|mask } else { mask };
            return w.wd;
        }
    }
    if fs.watches.len >= dfs::WATCHES || fs.next_watch >= 0x7fffffff { return -28; }
    var item = dfs::FileWatch {owner:root,wd:fs.next_watch,mask:mask,dir:dir};
    dfs::fstr_set(item.path,norm[..]);
    fs.next_watch += 1;
    fs.watches.push(item);
    return item.wd;
}

fn remove(fs: dfs::DarwinFs&, fd: i64, wd: u32) -> i64 {
    if fd < 0 || fd >= fs.fds.len || fs.fds[fd].kind == .Free { return -9; }
    if fs.fds[fd].kind != .Notify { return -22; }
    for w,i in fs.watches {
        if w.owner == fs.fds[fd].event_root && w.wd == wd {
            send(fs,w.owner,wd,0x8000,0,"");
            fs.watches[i] = fs.watches[fs.watches.len-1];
            fs.watches.pop();
            return 0;
        }
    }
    return -22;
}

fn close(fs: dfs::DarwinFs&, fd: i64) {
    if fs.fds[fd].event_root != fd { return; }
    var next: i64 = -1;
    for i in fs.fds.len {
        if i != fd && fs.fds[i].event_root == fd { next = i; break; }
    }
    var n = fs.watches.len;
    while n > 0 {
        n -= 1;
        if fs.watches[n].owner != fd { continue; }
        if next >= 0 { fs.watches[n].owner = next; }
        else { fs.watches[n] = fs.watches[fs.watches.len-1]; fs.watches.pop(); }
    }
    if next < 0 { let _ = rt::sys_close(fs.fds[fd].notify_writer); }
    else { fs.fds[next].notify_overflow = fs.fds[fd].notify_overflow; }
}

fn change(fs: dfs::DarwinFs&, path: const u8[:], event: u32, directory: bool = false, cookie: u32 = 0) {
    if fs.watches.len == 0 || path.len == 0 { return; }
    var last = path.len;
    while last > 0 && path[last-1] != 47 { last -= 1; }
    var n = fs.watches.len;
    while n > 0 {
        n -= 1;
        let w = fs.watches[n];
        let watched = dfs::fstr_view(w.path);
        let direct = watched == path;
        if !direct && (!w.dir || last == 0 || watched != path[..max(1,last-1)]) { continue; }
        var mask = event;
        if direct && event == 0x200 { mask = 0x400; }
        if direct && event == 0x40 { mask = 0x800; }
        if direct && (event == 0x80 || event == 0x100) { continue; }
        let matched = (mask&w.mask)!=0;
        if matched {
            let name = if direct { "" } else { path[last..] };
            send(fs,w.owner,w.wd,if directory { mask|0x40000000 } else { mask },if direct { 0 } else { cookie },name);
        }
        if (direct && event == 0x200) || (matched && (w.mask&0x80000000)!=0) {
            let _ = remove(fs,w.owner,w.wd);
        }
    }
}

// A file may still be open when the guest publishes it via rename.
fn retarget_files(fs: dfs::DarwinFs&, old: const u8[:], dest: const u8[:], directory: bool) {
    for i in fs.fds.len {
        if fs.fds[i].kind != .HostFile && fs.fds[i].kind != .HostDir { continue; }
        let path = dfs::fstr_view(fs.fds[i].guest_path);
        if path.len==0 { continue; }
        if path==dest { dfs::detach_name(fs.fds[i]); continue; }
        if path!=old && !(directory && path.len>old.len &&
            path[old.len]==47 && path[..old.len]==old) { continue; }
        let suffix = path.len-old.len;
        if dest.len==0 { dfs::detach_name(fs.fds[i]); continue; }
        if dest.len+suffix>dfs::MAX_PATH_LEN { fs.fds[i].guest_path.len=0; continue; }
        fs.fds[i].guest_path.bytes[dest.len..dest.len+suffix].move_from(path[old.len..]);
        dfs::fstr_set(fs.fds[i].guest_path,dest);
        fs.fds[i].guest_path.len += suffix;
    }
}

fn moved(fs: dfs::DarwinFs&, old: const u8[:], dest: const u8[:], directory: bool) {
    retarget_files(fs,old,dest,directory);
    fs.move_cookie = if fs.move_cookie == 0xffffffff { 1 } else { fs.move_cookie+1 };
    change(fs,old,0x40,directory,fs.move_cookie);
    change(fs,dest,0x80,directory,fs.move_cookie);
    var i = fs.watches.len;
    while i > 0 {
        i -= 1;
        let w = fs.watches[i];
        let path = dfs::fstr_view(w.path);
        // Atomic replacement retires the watch on the previous destination.
        if path == dest {
            if (w.mask&0x400)!=0 { send(fs,w.owner,w.wd,0x400,0,""); }
            let _ = remove(fs,w.owner,w.wd);
        } else if path == old || (directory && path.len > old.len &&
                  path[old.len]==47 && path[..old.len]==old) {
            let tail = path[old.len..];
            if dest.len+tail.len > dfs::MAX_PATH_LEN {
                let _ = remove(fs,w.owner,w.wd);
            } else {
                dfs::fstr_set(fs.watches[i].path,dest);
                fs.watches[i].path.bytes[dest.len..dest.len+tail.len].move_from(tail);
                fs.watches[i].path.len += tail.len;
            }
        }
    }
}

fn activity(fs: dfs::DarwinFs&, fd: i64, mask: u32) {
    if fs.watches.len == 0 || fs.fds[fd].kind != .HostFile { return; }
    let path = fs.fds[fd].guest_path;
    change(fs,dfs::fstr_view(path),mask);
}
