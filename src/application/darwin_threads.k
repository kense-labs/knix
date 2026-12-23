import domain.execution.thread_group;
import domain.policy.user_namespace;
import platform.darwin_runtime;
import application.darwin_fs;
import shim.aarch64.user_mode;

namespace knix_darwin_threads;

// The Darwin signal gate has one active CPU. Switch guest threads at
// syscall boundaries, leaving address-space metadata shared by the group.
struct Context {
    x: u64[31] = [0;31],
    q: u64[64] = [0;64],
    sp: u64 = 0, pc: u64 = 0, tls: u64 = 0, flags: u64 = 0,
    x18: u64 = 0,
    blocked: u64 = 0,
    filter_head: i64 = 0,
    rights: knix_user_ns::Rights = knix_user_ns::Rights {},
    name: u8[16] = [0;16],
    polling: bool = false, poll_end: i64 = -1,
    sleep_until: i64 = 0, sleep_realtime: bool = false,
    futex_expected: u32 = 0,
}
struct TrapFrame {
    saved: Context = Context {},
    address: u64 = 0,
}
struct State {
    traps: TrapFrame[knix_execution::THREAD_LIMIT] = [TrapFrame {};knix_execution::THREAD_LIMIT],
    group: knix_execution::ThreadGroup = knix_execution::ThreadGroup {},
    slots: Context[knix_execution::THREAD_LIMIT] = [Context {};knix_execution::THREAD_LIMIT],
    current: i64 = 0,
    poll_seen: u64 = 0,
    clock_reads: i64 = 0, clock_until: i64 = 0,
    limit: i64 = 1,
}

fn reset(s: State&, pid: i32) {
    s.traps[0].address = 0;
    s.slots[0].blocked = s.slots[s.current].blocked;
    s.slots[0].filter_head = s.slots[s.current].filter_head;
    s.slots[0].rights = s.slots[s.current].rights;
    s.slots[0].name = s.slots[s.current].name;
    s.current = 0;
    s.clock_reads = 0;
    s.poll_seen = 0;
    s.slots[0].polling = false;
    s.slots[0].sleep_until = 0;
    s.group = knix_execution::ThreadGroup { next_id:pid };
    let _ = knix_execution::add_thread(s.group,0,pid,0);
}

fn exec_name(s: State&, path: const u8[:]) {
    var pos: i64 = 0;
    for i in path.len { if path[i] == 47 { pos = i+1; } }
    for i in 16 {
        s.slots[s.current].name[i] = if i < 15 && pos+i < path.len { path[pos+i] } else { 0 };
    }
}

fn save(c: Context&, r: const knix_darwin_rt::DarwinRegs&) {
    c.x = r.x; c.q = r.q; c.pc = r.pc; c.sp = r.sp;
    c.tls = r.tpidr; c.flags = r.nzcv; c.x18 = r.wide[3];
}

fn put_tid(addr: u64, tid: i32) {
    var buf: u8[4] = [0;4];
    knix_darwin_fs::put_le32(buf[..],0,tid as u64);
    let _ = knix_darwin_rt::knix_darwin_write_mem(addr,buf[0],4);
}

fn clone_thread(s: State&, r: const knix_darwin_rt::DarwinRegs&) -> i64 {
    let f = r.x[0];
    // Require shared VM, file table, FS context and signal handlers.
    if (f & 0x10f00) != 0x10f00 || (f & ~0x17d0f00) != 0 || r.x[1] == 0 { return -22; }
    let slot = knix_execution::free_thread(s.group);
    if slot < 0 || s.group.active >= s.limit { return -11; }
    let clear = if (f & 0x200000) != 0 { r.x[4] } else { 0 };
    let tid = knix_execution::add_thread(s.group,slot,0,clear);
    let child: Context& = s.slots[slot];
    s.traps[slot].address = 0;
    save(child,r);
    child.blocked = s.slots[s.current].blocked;
    child.filter_head = s.slots[s.current].filter_head;
    child.rights = s.slots[s.current].rights;
    child.name = s.slots[s.current].name;
    child.polling = false;
    child.sleep_until = 0;
    child.x[0] = 0;
    child.sp = r.x[1];
    if (f & 0x80000) != 0 { child.tls = r.x[3]; }
    if (f & 0x100000) != 0 { put_tid(r.x[2],tid); }
    if (f & 0x1000000) != 0 { put_tid(r.x[4],tid); }
    return tid;
}

fn finish(s: State&, status: i64) {
    let clear = s.group.entries[s.current].clear_tid;
    if clear != 0 {
        put_tid(clear,0);
        let _ = knix_execution::wake_futex(s.group,knix_execution::FutexKey {address:clear},0xffffffff,1);
    }
    knix_execution::remove_thread(s.group,s.current,status);
}

fn now(real: bool) -> i64 {
    var ts = knix_darwin_rt::DarwinTimespec {};
    let _ = knix_darwin_rt::sys_clock_gettime(if real { knix_darwin_rt::D_CLOCK_REALTIME } else { knix_darwin_rt::D_CLOCK_MONOTONIC },ts);
    return ts.sec*1000000000+ts.nsec;
}

// A blocking host sleep would stop every guest sharing this signal gate.
// Relative waits always use monotonic time, including CLOCK_REALTIME.
fn park_sleep(s: State&, sec: i64, nsec: i64, absolute: bool, realtime: bool) {
    let limit: i64 = 9223372036854775807;
    let origin = if absolute { 0 } else { now(false) };
    let seconds = min(sec, limit / 1000000000) * 1000000000;
    let duration = if sec > limit / 1000000000 { limit } else { seconds + min(nsec, limit - seconds) };
    let c: Context& = s.slots[s.current];
    c.sleep_realtime = absolute && realtime;
    c.sleep_until = origin + min(duration, limit - origin);
}

fn futex(s: State&, addr: u64, op: u64, value: u64, timeout: u64, mask: u64) -> i64 {
    if (addr&3) != 0 { return -22; }
    let cmd = op & 127;
    let key = knix_execution::FutexKey {address:addr,process_private:(op&128)!=0};
    let bits: u32 = if cmd == 9 || cmd == 10 { mask as! u32 } else { 0xffffffff };
    if bits == 0 { return -22; }
    if cmd == 1 || cmd == 10 { return knix_execution::wake_futex(s.group,key,bits,value as! u32); }
    if cmd != 0 && cmd != 9 { return -38; }
    var buf: u8[16] = [0;16];
    let _ = knix_darwin_rt::knix_darwin_read_mem(buf[0],addr,4);
    if knix_arm64_user::read_le32(buf[..],0) != (value as! u32) { return -11; }
    var expires: i64 = -1;
    let real = (op&256)!=0;
    if timeout != 0 {
        let _ = knix_darwin_rt::knix_darwin_read_mem(buf[0],timeout,16);
        let sec = knix_arm64_user::read_le32(buf[..],0) as i64;
        let ns = knix_arm64_user::read_le32(buf[..],8) as i64;
        if ns >= 1000000000 || knix_arm64_user::read_le32(buf[..],12) != 0 || knix_arm64_user::read_le32(buf[..],4) != 0 { return -22; }
        expires = sec*1000000000+ns;
        if cmd == 0 { expires += now(false); }
    }
    s.slots[s.current].futex_expected = value as! u32;
    knix_execution::park_futex(s.group,s.current,key,bits,expires,0,.Legacy,real);
    return 0;
}

fn schedule(s: State&, r: knix_darwin_rt::DarwinRegs&, deadline: i64, clock_read: bool) -> bool {
    // A successful clock read wakes no peers. Avoid rechecking every
    // idle poller on each read, but bound the delay to runnable peers
    // by both a syscall count and elapsed time at syscall boundaries.
    if clock_read && s.group.active > 1 {
        let t = now(false);
        if s.clock_reads == 0 { s.clock_until = t+250000; }
        s.clock_reads += 1;
        if s.clock_reads < 16 && t < s.clock_until { return true; }
    }
    s.clock_reads = 0;
    if s.group.active == 1 && s.group.entries[s.current].id != 0 && s.group.entries[s.current].wait.order == 0 &&
       s.slots[s.current].sleep_until == 0 { return true; }
    if s.group.entries[s.current].id != 0 { save(s.slots[s.current],r); }
    while s.group.active > 0 {
        // Process-shared futexes (e.g. musl sem_t) may be woken by another forked process.
        for i in knix_execution::THREAD_LIMIT {
            let entry: knix_execution::GuestThread& = s.group.entries[i];
            if entry.id != 0 && entry.wait.order != 0 && !entry.wait.key.process_private {
                var word: u8[4] = [0;4];
                let _ = knix_darwin_rt::knix_darwin_read_mem(word[0],entry.wait.key.address,4);
                if knix_arm64_user::read_le32(word[..],0) != s.slots[i].futex_expected {
                    entry.wait = knix_execution::FutexWait {};
                    entry.reply = 0;
                    entry.reply_pending = true;
                }
            }
        }
        let mono = now(false);
        let real = now(true);
        knix_execution::expire_futex(s.group,mono,-110,real);
        let slots = s.slots[..];
        let awake = fn[slots: const Context[:], mono: i64, real: i64](slot: i64) -> bool {
            let current = if slots[slot].sleep_realtime { real } else { mono };
            return slots[slot].sleep_until <= current;
        };
        let next = knix_execution::next_ready_thread(s.group,awake);
        if next >= 0 {
            s.current = next;
            s.slots[next].sleep_until = 0;
            let c: const Context& = s.slots[next];
            r.x = c.x; r.q = c.q; r.pc = c.pc; r.sp = c.sp;
            r.tpidr = c.tls; r.nzcv = c.flags; r.wide[3] = c.x18;
            if s.group.entries[next].reply_pending {
                r.x[0] = s.group.entries[next].reply as! u64;
                s.group.entries[next].reply_pending = false;
            }
            return true;
        }
        if deadline > 0 && knix_darwin_rt::monotonic_ms() >= deadline { return false; }
        var nap = knix_darwin_rt::DarwinTimespec { nsec:1000000 };
        let _ = knix_darwin_rt::sys_nanosleep(nap,0);
    }
    return false;
}
