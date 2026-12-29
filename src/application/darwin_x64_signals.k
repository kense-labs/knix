import application.darwin_x64_mail;
import application.darwin_x64_files;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.signal_mask;
import domain.execution.timers;
import shim.elf64;
import shim.linux_clock;
import shim.linux_stat;
import shim.linux_x86_64.signal_frame;
import shim.x86_64.code_map;
import platform.darwin_runtime;

namespace knix_darwin_x64_signals;
namespace rt = knix_darwin_rt;
namespace io = knix_darwin_x64_files;
namespace mem = knix_execution;
namespace abi = knix_x64_signal_frame;
namespace timer = knix_timers;
namespace clock = knix_linux_clock;

// Linux gregset order through RSP. RIP is the dispatcher's guest IP.
// Never expose or restore the native exit stub, stack, table or cache.
let REGISTERS: i64[16] = [23,24,25,26,27,28,29,30,22,21,20,18,17,15,16,0];

fn now() -> i64 {
    var ts = rt::DarwinTimespec {};
    if rt::sys_clock_gettime(rt::D_CLOCK_MONOTONIC,ts) != 0 { return -1; }
    return ts.sec * clock::NANOS_PER_SECOND + ts.nsec;
}

// ITIMER_REAL belongs to the guest process. The carrier's setitimer is
// reserved for the execution deadline and is never changed by Linux calls.
fn interval(memory: const mem::GuestMemory&, schedule: timer::Schedule&, nr: u64,
            which: u64, arg: u64, previous: u64) -> i64 {
    if which != 0 { return if which <= 2 {-38} else {-22}; }
    let time = now();
    if time < 0 { return -5; }
    let output = if nr == 36 {arg} else {previous};
    var data: u8[32] = [0;32];
    var period: i64 = 0;
    var delay: i64 = 0;
    if nr == 38 && arg != 0 {
        if mem::accessible(memory,mem::GuestAddress {arg},mem::CAN_READ) < 32 { return -14; }
        let _ = rt::knix_darwin_read_mem(data[0],io::backing(arg),32);
        period = clock::decode_duration(data[..16],true);
        delay = clock::decode_duration(data[16..],true);
        if period < 0 || delay < 0 { return -22; }
    }
    if nr == 36 || output != 0 {
        clock::encode_time(data[..16],schedule.interval,true);
        clock::encode_time(data[16..],timer::remaining(schedule,time),true);
        if !io::copy_out(memory,output,data[..]) { return -14; }
    }
    if nr == 38 { timer::set(schedule,.Monotonic,time,delay,period,false); }
    return 0;
}

fn expire(schedule: timer::Schedule&, state: mem::SignalState&, actions: const mem::SignalActions&) {
    if schedule.deadline >= 0 && timer::expire(schedule,now()) > 0 {
        let _ = mem::enqueue_signal(state,actions,mem::PendingSignal {number: 14,code: 128});
    }
}

fn deliver(memory: const mem::GuestMemory&, code: const knix_x64_code::CodeMap&,
           state: mem::SignalState&, actions: mem::SignalActions&, frame: u64[:],
           legacy: const u8[:], backward: bool&, ip: u64&) -> i64 {
    let signal = mem::take_signal(state,actions);
    let n = signal.number;
    let mask = if state.restore_saved_mask {state.saved_mask} else {state.blocked};
    state.restore_saved_mask = false;
    if n == 0 { state.blocked = mask; return 0; }
    let handler = actions.handlers[n];
    let flags = actions.flags[n];
    let restorer = actions.restorers[n];
    if handler == 0 { return 128 + n; }
    if (flags & abi::SA_RESTORER) == 0 || !knix_x64_code::permits_entry(code,handler) ||
       !knix_x64_code::permits_entry(code,restorer) || frame[0] < 1152 { return 139; }
    let fx = (frame[0] - abi::RED_ZONE - 512) & ~15;
    let base = ((fx - (abi::SIZE as u64) - 8) & ~15) + 8;
    if mem::accessible(memory,mem::GuestAddress {base},mem::CAN_WRITE) < fx+512-base { return 139; }
    var data: u8[abi::SIZE] = [0;abi::SIZE];
    knix_stat::put_field(data[..],0,restorer,8);
    knix_stat::put_field(data[..],abi::USER_CONTEXT,6,8);
    abi::write_stack(data[abi::USER_STACK..],state.stack);
    for reg,i in REGISTERS { knix_stat::put_field(data[..],abi::GENERAL_REGISTERS+i*8,frame[reg],8); }
    knix_stat::put_field(data[..],abi::GENERAL_REGISTERS+128,ip,8);
    let rflags = (frame[8] >> 32) | (if backward {abi::DIRECTION_FLAG} else {0});
    knix_stat::put_field(data[..],abi::EFLAGS,rflags,8);
    knix_stat::put_field(data[..],abi::SELECTORS,0x002b000000000033,8);
    knix_stat::put_field(data[..],abi::OLD_MASK,mask,8);
    knix_stat::put_field(data[..],abi::SIGNAL_MASK,mask,8);
    knix_stat::put_field(data[..],abi::FP_STATE,fx,8);
    abi::write_info(data[abi::SIGNAL_INFO..],signal);
    var fp: u8[512] = [0;512];
    for i in legacy.len { fp[i] = legacy[i]; }
    knix_stat::put_field(fp[..],24,frame[6] >> 32,4);
    knix_stat::put_field(fp[..],28,0xffbf,4);
    for i in 32 { knix_stat::put_field(fp[..],160+i*8,frame[52+i],8); }
    if !io::copy_out(memory,base,data[..]) || !io::copy_out(memory,fx,fp[..]) { return 139; }
    frame[0] = base;
    frame[15] = 0;
    frame[22] = n as u64;
    frame[21] = base + (abi::SIGNAL_INFO as u64);
    frame[17] = base + (abi::USER_CONTEXT as u64);
    frame[6] = (0x1f80 as u64) << 32;
    backward = false;
    ip = handler;
    state.blocked |= actions.masks[n];
    if (flags & abi::SA_NODEFER) == 0 { state.blocked |= mem::signal_bit(n); }
    mem::deliver_signal(actions,n);
    return 0;
}

fn restore(memory: const mem::GuestMemory&, code: const knix_x64_code::CodeMap&,
           state: mem::SignalState&, frame: u64[:], legacy: u8[:], backward: bool&, ip: u64&) -> bool {
    if frame[0] <= 8 { return false; }
    let base = frame[0]-8;
    if mem::accessible(memory,mem::GuestAddress {base},mem::CAN_READ) < (abi::SIZE as u64) { return false; }
    var data: u8[abi::SIZE] = [0;abi::SIZE];
    let _ = rt::knix_darwin_read_mem(data[0],io::backing(base),abi::SIZE as u64);
    let next = knix_elf::le64(data[..],abi::GENERAL_REGISTERS+128);
    if !knix_x64_code::permits_entry(code,next) || knix_elf::le64(data[..],abi::GENERAL_REGISTERS+120) >= mem::USER_END {
        return false;
    }
    let fx = knix_elf::le64(data[..],abi::FP_STATE);
    var fp: u8[416] = [0;416];
    if fx != 0 {
        if mem::accessible(memory,mem::GuestAddress {fx},mem::CAN_READ) < 416 { return false; }
        let _ = rt::knix_darwin_read_mem(fp[0],io::backing(fx),416);
    } else {
        knix_stat::put_field(fp[..],0,0x37f,2);
        knix_stat::put_field(fp[..],24,0x1f80,4);
    }
    let control = knix_elf::le32(fp[..],24) as u64;
    if (control & ~0xffbf) != 0 { return false; }
    for i in legacy.len { legacy[i] = fp[i]; }
    for i in 32 { frame[52+i] = knix_elf::le64(fp[..],160+i*8); }
    frame[6] = control << 32;
    for reg,i in REGISTERS { frame[reg] = knix_elf::le64(data[..],abi::GENERAL_REGISTERS+i*8); }
    let flags = knix_elf::le64(data[..],abi::EFLAGS);
    frame[8] = (frame[8] & 0xffffffff) | (((flags & abi::ARITHMETIC_FLAGS) | abi::FIXED_FLAGS) << 32);
    backward = (flags & abi::DIRECTION_FLAG) != 0;
    state.blocked = mem::signal_mask_after(0,knix_elf::le64(data[..],abi::SIGNAL_MASK),mem::SET_MASK);
    ip = next;
    return true;
}

// Split long waits when another process can signal the guest. The deadline
// uses monotonic nanoseconds so a retry never restarts a relative sleep.
fn sleep(memory: const mem::GuestMemory&, state: mem::SignalState&, actions: const mem::SignalActions&,
         inbox: const knix_darwin_x64_mail::Inbox&, alarm: timer::Schedule&,
         id: u64, mode: u64, request: u64, remainder: u64, deadline: i64&, cooperative: bool) -> i64 {
    if id != clock::REALTIME && id != clock::MONOTONIC && id != clock::BOOTTIME { return -22; }
    if mode > clock::TIMER_ABSTIME { return -22; }
    let absolute = mode == clock::TIMER_ABSTIME;
    var bytes: u8[16] = [0;16];
    if deadline == 0 {
        if mem::accessible(memory,mem::GuestAddress {request},mem::CAN_READ) < 16 { return -14; }
        let _ = rt::knix_darwin_read_mem(bytes[0],io::backing(request),16);
        var delay = clock::decode_duration(bytes[..]);
        if delay < 0 { return -22; }
        if absolute {
            var time = rt::DarwinTimespec {};
            if rt::sys_clock_gettime(if id == 0 {rt::D_CLOCK_REALTIME} else {rt::D_CLOCK_MONOTONIC},time) < 0 { return -5; }
            delay -= time.sec*clock::NANOS_PER_SECOND + time.nsec;
        }
        if delay <= 0 { return 0; }
        let start = now();
        deadline = start + min(delay,clock::MAX_TIME-start);
    }
    while true {
        let current = now();
        let left = deadline-current;
        if left <= 0 { deadline = 0; return 0; }
        knix_darwin_x64_mail::drain(inbox,state,actions);
        expire(alarm,state,actions);
        if (mem::pending_mask(state) & ~state.blocked) != 0 {
            deadline = 0;
            if !absolute && remainder != 0 {
                clock::encode_time(bytes[..],left);
                if !io::copy_out(memory,remainder,bytes[..]) { return -14; }
            }
            return -4;
        }
        if cooperative { return 1; }
        var chunk = if inbox.shared {min(left,10000000)} else {left};
        if alarm.deadline >= 0 { chunk = min(chunk,alarm.deadline-current); }
        if chunk > 0 {
            let wait = rt::DarwinTimespec {chunk/clock::NANOS_PER_SECOND,chunk%clock::NANOS_PER_SECOND};
            if rt::sys_nanosleep(wait,0) < 0 {
                let err = rt::last_linux_errno();
                if err != -4 { deadline = 0; return err; }
            }
        }
    }
    return 0;
}
