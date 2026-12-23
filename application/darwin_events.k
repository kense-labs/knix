import application.darwin_fs;
import application.darwin_threads;
import platform.darwin_runtime;
import domain.resources.event_counters;
import domain.resources.event_polls;
import domain.execution.thread_group;
import shim.aarch64.user_mode;

namespace knix_darwin_events;

fn create(fs: knix_darwin_fs::DarwinFs&, counter: bool, value: u64, flags: u64) -> i64 {
    if (flags & ~(if counter { 0x80801 as u64 } else { 0x80000 as u64 })) != 0 { return -22; }
    let fd = knix_darwin_fs::alloc_fd(fs);
    if fd < 0 { return -24; }
    var entry = knix_darwin_fs::FdEntry {kind:.Epoll,cloexec:(flags&0x80000)!=0,event_root:fd};
    if counter {
        entry.kind = .Counter;
        entry.flags = 2 | (flags&0x800);
        entry.counter = knix_event_counters::Counter {value&0xffffffff,(flags&1)!=0};
    }
    fs.fds[fd] = entry;
    return fd;
}

// Duplicated event descriptors refer to one open file description.
fn forget(fs: knix_darwin_fs::DarwinFs&, fd: i64) {
    let polls: knix_event_polls::EventPolls& = fs.polls;
    if fs.fds[fd].event_root >= 0 {
        if fs.fds[fd].event_root != fd { return; }
        var next: i64 = -1;
        for i in fs.fds.len {
            if i == fd || fs.fds[i].event_root != fd { continue; }
            if next < 0 { next = i; fs.fds[next].counter = fs.fds[fd].counter; }
            fs.fds[i].event_root = next;
        }
        if next >= 0 {
            for i in polls.registrations.len {
                if polls.registrations[i].owner == fd { polls.registrations[i].owner = next; }
                if polls.registrations[i].target == fd { polls.registrations[i].target = next; }
            }
            return;
        }
    }
    var i = polls.registrations.len;
    while i > 0 {
        i -= 1;
        let w = polls.registrations[i];
        if w.owner == fd || w.target == fd { knix_event_polls::remove(polls,i); }
    }
}

fn control(fs: knix_darwin_fs::DarwinFs&, ep: i64, op: u64, fd: i64, addr: u64) -> i64 {
    if ep < 0 || ep >= fs.fds.len || fs.fds[ep].kind == .Free ||
       fd < 0 || fd >= fs.fds.len || fs.fds[fd].kind == .Free { return -9; }
    if fs.fds[ep].kind != .Epoll || fd == ep || op < 1 || op > 3 { return -22; }
    if fs.fds[fd].kind != .Socket && fs.fds[fd].kind != .Pipe && fs.fds[fd].kind != .Counter && fs.fds[fd].kind != .Notify { return -1; }
    let owner = fs.fds[ep].event_root;
    if fs.fds[fd].event_root < 0 { fs.fds[fd].event_root = fd; }
    let target = fs.fds[fd].event_root;
    let idx = knix_event_polls::find(fs.polls,owner,fd,target);
    if op == 1 && idx >= 0 { return -17; }
    if op != 1 && idx < 0 { return -2; }
    if op == 2 { knix_event_polls::remove(fs.polls,idx); return 0; }
    var raw: u8[16] = [0;16];
    let _ = knix_darwin_rt::knix_darwin_read_mem(raw[0],addr,16);
    let mask = knix_arm64_user::read_le32(raw[..],0);
    let data = knix_arm64_user::read_le32(raw[..],8) | ((knix_arm64_user::read_le32(raw[..],12) as u64)<<32);
    if (mask & ~0xc000201f) != 0 { return -22; }
    let reg = knix_event_polls::Registration {owner:owner,owner_identity:0,target_identity:0,nested:false,descriptor:fd,target:target,interest:(mask&0x201f)|24,
        oneshot:(mask&0x40000000)!=0,edge:(mask&0x80000000)!=0,data:data};
    if idx >= 0 { fs.polls.registrations[idx] = reg; }
    else {
        if fs.polls.registrations.len == knix_event_polls::WATCH_LIMIT { return -28; }
        fs.polls.registrations.push(reg);
    }
    return 0;
}

fn ready(c: const knix_event_counters::Counter&) -> u32 {
    var bits: u32 = 0;
    if c.count > 0 { bits |= 1; }
    if knix_event_counters::has_room(c,1) { bits |= 4; }
    return bits;
}

// Both ppoll and epoll_pwait resume the same syscall after another guest
// thread runs. Keep one absolute timeout through all scheduler rotations.
fn slice_ms(s: knix_darwin_threads::State&, timeout: i32) -> i32 {
    let ctx: knix_darwin_threads::Context& = s.slots[s.current];
    let now = knix_darwin_rt::monotonic_ms();
    if !ctx.polling { ctx.poll_end = if timeout < 0 { -1 } else { now+timeout }; }
    ctx.polling = false;
    if ctx.poll_end >= 0 && now >= ctx.poll_end { return 0; }
    if s.group.active == 1 { return if ctx.poll_end < 0 { -1 } else { (ctx.poll_end-now) as i32 }; }
    return idle_slice(s);
}

// A single host thread serves all guest pollers. Probe each without
// blocking before allowing one millisecond of sleep for the entire round.
// A repeated slot starts a new round even when other slots are in waitid.
fn idle_slice(s: knix_darwin_threads::State&) -> i32 {
    for i in knix_execution::THREAD_LIMIT {
        if i != s.current && s.group.entries[i].id != 0 &&
           s.group.entries[i].wait.order == 0 && !s.slots[i].polling {
            s.poll_seen = 0;
            return 0;
        }
    }
    let bit = (1 as u64) << s.current;
    if (s.poll_seen & bit) != 0 {
        s.poll_seen = bit;
        return 1;
    }
    s.poll_seen |= bit;
    return 0;
}

fn retry(s: knix_darwin_threads::State&) {
    let ctx: knix_darwin_threads::Context& = s.slots[s.current];
    ctx.polling = ctx.poll_end < 0 || knix_darwin_rt::monotonic_ms() < ctx.poll_end;
}

fn wait_events(fs: knix_darwin_fs::DarwinFs&, s: knix_darwin_threads::State&, ep: i64,
               dst: u64, limit: i32, timeout: i32, max_slice: i32 = -1) -> i64 {
    if ep < 0 || ep >= fs.fds.len || fs.fds[ep].kind == .Free { return -9; }
    if fs.fds[ep].kind != .Epoll || limit <= 0 || limit > 0x7ffffff { return -22; }
    let owner = fs.fds[ep].event_root;
    var pfds: knix_darwin_rt::DarwinPollFd[knix_event_polls::WATCH_LIMIT] = [knix_darwin_rt::DarwinPollFd {};knix_event_polls::WATCH_LIMIT];
    var slots: i64[knix_event_polls::WATCH_LIMIT] = [0;knix_event_polls::WATCH_LIMIT];
    var count: i64 = 0;
    for i in fs.polls.registrations.len {
        let w = fs.polls.registrations[i];
        if w.owner != owner || !w.enabled { continue; }
        let e: const knix_darwin_fs::FdEntry& = fs.fds[w.target];
        if e.kind == .Counter {
            knix_event_polls::refresh(fs.polls,i,ready(e.counter),1,4,e.counter.writes,e.counter.reads);
        } else {
            slots[count] = i;
            let interest = if w.edge { w.interest & ~w.current } else { w.interest };
            pfds[count] = knix_darwin_rt::DarwinPollFd {fd:e.host_fd,events:(interest&7) as i16};
            count += 1;
        }
    }
    var ms = slice_ms(s,timeout);
    if max_slice >= 0 && (ms < 0 || ms > max_slice) { ms = max_slice; }
    let rc = knix_darwin_rt::sys_poll(pfds[0],count as u32,if knix_event_polls::pending(fs.polls,owner) { 0 } else { ms });
    if rc < 0 { return knix_darwin_rt::last_linux_errno(); }
    for i in count {
        var bits = (pfds[i].revents as! u16) as u32;
        let watch = fs.polls.registrations[slots[i]];
        if watch.edge { bits |= watch.current; }
        if (bits&16)!=0 { bits |= 0x2000; }
        knix_event_polls::refresh(fs.polls,slots[i],bits,1,4,0,0);
    }
    let through = fs.polls.sequence;
    var n: i64 = 0;
    while n < limit {
        let idx = knix_event_polls::next(fs.polls,owner,through);
        if idx < 0 { break; }
        let watch = fs.polls.registrations[idx];
        var raw: u8[16] = [0;16];
        knix_darwin_fs::put_le32(raw[..],0,watch.current);
        knix_darwin_fs::put_le64(raw[..],8,watch.data);
        let _ = knix_darwin_rt::knix_darwin_write_mem(dst+(n as u64)*16,raw[0],16);
        knix_event_polls::delivered(fs.polls,idx);
        n += 1;
    }
    if n == 0 { retry(s); }
    return n;
}
