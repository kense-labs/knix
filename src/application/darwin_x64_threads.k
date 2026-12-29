import application.darwin_x64_process;
import application.darwin_x64_files;
import application.thread_calls;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import platform.darwin_runtime;
import shim.linux_stat;

namespace knix_darwin_x64_threads;
namespace rt = knix_darwin_rt;
namespace io = knix_darwin_x64_files;
namespace proc = knix_darwin_x64_process;
namespace mem = knix_execution;

// The dispatcher runs one guest context at a time. No native thread can
// enter the code cache while a different thread is linking a new block.
struct Context {
    frame: u64[96] = [0;96],
    legacy: u8[160] = [0;160],
    backward: bool = false,
    ip: u64 = 0,
    signals: mem::SignalState = mem::SignalState {},
}

root struct Threads {
    group: mem::ThreadGroup = mem::ThreadGroup {},
    slot: i64 = 0,
    retry_at: i64[mem::THREAD_LIMIT] = [0;mem::THREAD_LIMIT],
    sleep_until: i64[mem::THREAD_LIMIT] = [0;mem::THREAD_LIMIT],
    deadlines: i64[mem::THREAD_LIMIT] = [0;mem::THREAD_LIMIT],
    saved: Context[>..] = [],
}

fn initialize(pool: Threads&, pid: i32, clear: u64 = 0) {
    // After fork the other contexts and their quota slots stay in the parent.
    pool.slot = 0;
    pool.deadlines[0] = 0;
    pool.retry_at[0] = 0;
    pool.sleep_until[0] = 0;
    pool.group = mem::ThreadGroup { next_id: pid };
    let _ = mem::add_thread(pool.group,0,pid,clear);
    pool.group.next_id = 0x10000000;
}

fn release(pool: const Threads&, family: const proc::Family&) {
    for _ in pool.group.active - 1 { proc::return_slot(family); }
}

fn store_id(memory: const mem::GuestMemory&, address: u64, tid: i32) -> bool {
    var bytes: u8[4] = [0;4];
    knix_stat::put_field(bytes[..],0,tid as u64,4);
    return io::copy_out(memory,address,bytes[..]);
}

fn spawn(pool: Threads&, family: const proc::Family&, memory: const mem::GuestMemory&,
         parent: const u64[96]&, legacy: const u8[160]&, backward: bool, blocked: u64, ip: u64) -> i64 {
    let args = knix_threads::CloneRequest {flags: parent[22], stack_pointer: parent[21],
        parent_tid: parent[17], child_tid: parent[25], tls: parent[23]};
    let flags = args.flags;
    if (flags & knix_threads::CLONE_PIDFD) != 0 { return -38; }
    let error = knix_threads::validate_clone(memory,args);
    if error != 0 { return error; }
    let slot = mem::free_thread(pool.group);
    if slot < 0 { return -11; }
    var byte: u8[1] = [0];
    if rt::sys_read(family.slots[0],byte[0],1) != 1 { return -11; }
    let clear = if (flags & knix_threads::CHILD_CLEAR) != 0 {args.child_tid} else {0};
    let id = mem::add_thread(pool.group,slot,0,clear);
    if ((flags & knix_threads::PARENT_SET) != 0 && !store_id(memory,args.parent_tid,id)) ||
       ((flags & knix_threads::CHILD_SET) != 0 && !store_id(memory,args.child_tid,id)) {
        mem::remove_thread(pool.group,slot,0);
        proc::return_slot(family);
        return -14;
    }
    while pool.saved.len <= slot { pool.saved.push(Context {}); }
    pool.deadlines[slot] = 0;
    pool.retry_at[slot] = 0;
    pool.sleep_until[slot] = 0;
    let child: Context& = pool.saved[slot];
    child.frame = parent;
    child.frame[0] = args.stack_pointer;
    if (flags & knix_threads::SET_TLS) != 0 { child.frame[1] = args.tls; }
    child.frame[15] = 0;
    child.frame[16] = ip;
    child.frame[26] = parent[8] >> 32;
    child.legacy = legacy;
    child.backward = backward;
    child.ip = ip;
    child.signals = mem::SignalState {blocked};
    return id;
}

fn finish(pool: Threads&, family: const proc::Family&, memory: const mem::GuestMemory&, status: i64) {
    let clear = pool.group.entries[pool.slot].clear_tid;
    if clear != 0 && store_id(memory,clear,0) {
        let _ = mem::wake_futex(pool.group,mem::FutexKey {address: clear},0xffffffff,1);
    }
    mem::remove_thread(pool.group,pool.slot,status);
    proc::return_slot(family);
}

fn schedule(pool: Threads&, frame: u64[96]&, legacy: u8[160]&, backward: bool&, ip: u64&, signals: mem::SignalState&) -> bool {
    var selected: i64 = -1;
    while selected < 0 {
        let now = rt::monotonic_ms();
        mem::expire_futex(pool.group,now,-110);
        let retry = pool.retry_at[..];
        let ready = fn[retry: const i64[:],now: i64](slot: i64) -> bool { return retry[slot] <= now; };
        selected = mem::next_ready_thread(pool.group,ready);
        if selected >= 0 {
            pool.retry_at[selected] = 0;
            break;
        }
        var earliest: i64 = -1;
        for entry,i in pool.group.entries {
            let check = pool.retry_at[i];
            if entry.id != 0 && check > now && (earliest < 0 || check < earliest) { earliest = check; }
            let until = entry.wait.expires;
            if entry.wait.order != 0 && until >= 0 && (earliest < 0 || until < earliest) { earliest = until; }
        }
        if earliest < 0 { return false; }
        let ms = earliest - now;
        let pause = rt::DarwinTimespec {ms/1000,(ms%1000)*1000000};
        let _ = rt::sys_nanosleep(pause,0);
    }
    if selected != pool.slot {
        if pool.group.entries[pool.slot].id != 0 {
            pool.saved[pool.slot] = Context {frame,legacy,backward,ip,signals};
        }
        let next: Context& = pool.saved[selected];
        frame = next.frame;
        legacy = next.legacy;
        backward = next.backward;
        ip = next.ip;
        signals = next.signals;
        pool.slot = selected;
    }
    if pool.group.entries[selected].reply_pending {
        frame[15] = pool.group.entries[selected].reply as! u64;
        pool.group.entries[selected].reply_pending = false;
    }
    return true;
}
