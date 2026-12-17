import application.darwin_fs;
import domain.execution.shared_views;
import platform.darwin_runtime;
import shim.aarch64.user_mode;

namespace knix_video;
namespace dfs = knix_darwin_fs;
namespace rt = knix_darwin_rt;

// The only source is an explicitly mounted, read-only frame FIFO. A
// capability query never opens the pipe or starts the host camera.
let WIDTH: u64 = 640;
let HEIGHT: u64 = 480;
let BYTES: u64 = WIDTH*HEIGHT*3/2;
let STRIDE: u64 = (BYTES+rt::PAGE_SIZE-1) & ~(rt::PAGE_SIZE-1);
let FOURCC: u32 = 0x32315559; // YU12 (planar I420)
let CAPS: u64 = 0x04000001; // STREAMING | VIDEO_CAPTURE

fn source(fs: const dfs::DarwinFs&) -> i32 {
    for i in fs.mount_count {
        let m: const dfs::MountEntry& = fs.mounts[i];
        if m.active && m.video_input {
            return i as i32;
        }
    }
    return -1;
}

fn enabled(fs: const dfs::DarwinFs&) -> bool {
    return !fs.empty_root && source(fs) >= 0;
}

fn address(views: const knix_execution::SharedViews&, slot: u64) -> u64 {
    for i in views.entries.len {
        let v = views.entries[i];
        if v.video_slot == slot && v.writable && v.end-v.start == STRIDE { return v.start; }
    }
    return 0;
}

fn slot_for_map(views: const knix_execution::SharedViews&, c: const dfs::Capture&,
                offset: u64, size: u64) -> u64 {
    let index = offset/STRIDE;
    if size != STRIDE || offset%STRIDE != 0 || index >= c.buffers || (c.queued&(1<<index))!=0 { return 0; }
    let slot = c.generation+index;
    return if address(views,slot) == 0 { slot } else { 0 };
}

fn start(fs: dfs::DarwinFs&, fd: i64) -> i64 {
    let mount = source(fs);
    if mount < 0 { return -19; }
    let input: const dfs::MountEntry& = fs.mounts[mount];
    if fs.fds[fd].host_fd >= 0 { return 0; }
    if fs.fds[fd].capture.queued == 0 { return -22; }
    for i in fs.fds.len {
        if fs.fds[i].kind == .Video && fs.fds[i].host_fd >= 0 { return -16; }
    }
    let name = "frames.i420\x00";
    let flags = rt::D_O_RDONLY | rt::D_O_NONBLOCK | rt::D_O_NOFOLLOW | rt::D_O_CLOEXEC;
    let pipe = rt::knix_darwin_openat(input.root_fd,name[0],flags,0);
    if pipe < 0 { return rt::last_linux_errno(); }
    var stat = rt::DarwinStat {};
    if rt::sys_fstat(pipe,stat) != 0 || (stat.mode&0xf000) != 0x1000 ||
       stat.dev != input.video_dev || stat.ino != input.video_ino {
        let _ = rt::sys_close(pipe);
        return -19;
    }
    fs.fds[fd].host_fd = pipe;
    return 0;
}

// A FIFO may split a frame over many reads. Never publish a partial frame.
// Only a complete, still-live anonymous V4L2 mapping can receive pixels.
fn dequeue(e: dfs::FdEntry&, views: const knix_execution::SharedViews&) -> i64 {
    let c: dfs::Capture& = e.capture;
    if e.host_fd < 0 { return -22; }
    if c.queued == 0 { return -11; }
    while (c.queued & (1<<c.next)) == 0 { c.next = (c.next+1)%c.buffers; }
    let base = address(views,c.generation+c.next);
    if base == 0 { return -22; }
    // A readable Darwin FIFO can contain only the first part of a frame.
    // Bound the wait for its remaining chunks even if a writer stalls.
    let deadline = rt::monotonic_ms()+50;
    while c.partial < BYTES {
        let n = rt::copyout_read(e.host_fd,base+c.partial,BYTES-c.partial);
        if n < 0 {
            let err = rt::last_linux_errno();
            let left = deadline-rt::monotonic_ms();
            if err != -11 || c.partial == 0 || left <= 0 { return err; }
            var pollfd = rt::DarwinPollFd {fd:e.host_fd,events:1};
            if rt::sys_poll(pollfd,1,left as i32) <= 0 { return err; }
            continue;
        }
        if n == 0 { return -5; }
        c.partial += n as u64;
    }
    let index = c.next;
    c.partial = 0;
    c.queued &= ~(1<<index);
    c.next = (index+1)%c.buffers;
    c.sequence += 1;
    return index as i64;
}

fn get(b: const u8[:], i: i64) -> u32 { return knix_arm64_user::read_le32(b,i); }
fn put(b: u8[:], i: i64, v: u64) { dfs::put_le32(b,i,v); }

// Linux arm64 videodev2.h. Match complete ioctl values (including sizes)
// and never pass a Linux request, pointer or device name into host ioctl.
fn control(fs: dfs::DarwinFs&, views: const knix_execution::SharedViews&,
           fd: i64, request: u32, arg: u64) -> i64 {
    let len = ((request>>16)&0x3fff) as i64;
    if (request&0xff00) != 0x5600 || len == 0 || len > 208 { return -25; }
    if arg < 0x100000000 || arg > 0xffffffffffffffff-(len as u64) { return -14; }
    var bytes: u8[208] = [0;208];
    let b = bytes[..len];
    if (request&0x40000000) != 0 && !rt::checked_copyin(arg,b) { return -14; }
    let e: dfs::FdEntry& = fs.fds[fd];
    let c: dfs::Capture& = e.capture;
    let index = get(b,0);
    if request == 0x80685600 {
        b[..4].move_from("knix");
        b[16..26].move_from("KOS Camera");
        b[48..61].move_from("platform:knix");
        put(b,80,0x060100);
        put(b,84,CAPS|0x80000000);
        put(b,88,CAPS);
    } else if request == 0xc0405602 {
        if index != 0 || get(b,4) != 1 { return -22; }
        b[12..16].move_from("I420");
        put(b,44,FOURCC);
    } else if request == 0xc02c564a {
        if index != 0 || get(b,4) != FOURCC { return -22; }
        put(b,8,1); put(b,12,WIDTH); put(b,16,HEIGHT);
    } else if request == 0xc034564b {
        if index != 0 || get(b,4) != FOURCC || get(b,8) != WIDTH || get(b,12) != HEIGHT { return -22; }
        put(b,16,1); put(b,20,1); put(b,24,30);
    } else if request == 0xc0d05604 || request == 0xc0d05605 || request == 0xc0d05640 {
        if index != 1 { return -22; }
        put(b,8,WIDTH); put(b,12,HEIGHT); put(b,16,FOURCC);
        put(b,20,1); put(b,24,WIDTH); put(b,28,BYTES); put(b,32,1);
    } else if request == 0xc0cc5615 || request == 0xc0cc5616 {
        if index != 1 { return -22; }
        put(b,4,0x1000); put(b,12,1); put(b,16,30);
    } else if request == 0xc0145608 {
        if get(b,4)!=1 || get(b,8)!=1 { return -22; }
        if e.host_fd>=0 { return -16; }
        fs.video_generation += 8;
        e.capture = dfs::Capture {generation:fs.video_generation,buffers:min(index,4)};
        put(b,0,e.capture.buffers); put(b,12,1);
    } else if request == 0xc0585609 || request == 0xc058560f || request == 0xc0585611 {
        if get(b,4)!=1 || c.buffers==0 { return -22; }
        var id = index;
        if request == 0xc0585611 {
            if get(b,60)!=1 { return -22; }
            let result = dequeue(e,views);
            if result<0 { return result; }
            id = result as u32;
            let ms = rt::monotonic_ms() as u64;
            put(b,0,id); put(b,8,BYTES); put(b,16,1);
            dfs::put_le64(b,24,ms/1000);
            dfs::put_le64(b,32,(ms%1000)*1000);
            put(b,56,c.sequence-1);
        } else if id >= c.buffers { return -22; }
        let mapped = address(views,c.generation+id) != 0;
        if request == 0xc058560f {
            if get(b,60)!=1 || !mapped || (c.queued&(1<<id))!=0 { return -22; }
            c.queued |= 1<<id;
        }
        var flags: u64 = 0x2000;
        if mapped { flags |= 1; }
        if (c.queued&(1<<id))!=0 { flags |= 2; }
        put(b,12,flags); put(b,60,1); put(b,64,id*STRIDE); put(b,72,BYTES);
    } else if request == 0x40045612 {
        if index != 1 { return -22; }
        return start(fs,fd);
    } else if request == 0x40045613 {
        if index != 1 { return -22; }
        if e.host_fd >= 0 { let _ = rt::sys_close(e.host_fd); e.host_fd = -1; }
        c.queued = 0; c.partial = 0; c.next = 0; c.sequence = 0;
        return 0;
    } else { return -22; }
    return if rt::checked_copyout(arg,b) { 0 } else { -14 };
}
