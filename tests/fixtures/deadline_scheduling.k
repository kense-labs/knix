import knix_core from "../../src";
import fixtures from ".";
import fixtures.fair_scheduling_calls;
import fixtures.futex_waitv_calls;
import fixtures.pthread_api;
import knix_core.shim.linux_clock;
import knix_core.shim.linux_scheduling;

namespace fair = knix_fixture_fair;
namespace raw = knix_fixture_waitv;
namespace abi = knix_sched_abi;

let MS: u64 = 1_000_000;
let THR: u64 = 16;
let XCPU: u64 = (1 as u64) << 23;

extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);

fn set_deadline(runtime: u64, deadline: u64, period: u64, flags: u64 = 0, tid: u64 = 0) -> i64 {
    var data: u8[abi::ATTR_BYTES] = [0; abi::ATTR_BYTES];
    let attr = abi::Attributes { policy: abi::DEADLINE, flags: flags, runtime: runtime, deadline: deadline, period: period };
    abi::encode_attributes(data[..], abi::ATTR_BYTES, attr);
    return raw::call(314, 274, tid, raw::address(data[..]));
}

fn get_deadline(tid: u64 = 0, flags: u64 = 0) -> abi::Attributes, i64 {
    var data: u8[abi::ATTR_BYTES] = [0; abi::ATTR_BYTES];
    let status = raw::call(315, 275, tid, raw::address(data[..]), abi::ATTR_BYTES as u64, flags);
    return abi::decode_attributes(data[..]), status;
}

fn monotonic() -> i64 {
    var data: u8[16] = [0; 16];
    if raw::call(228, 113, 1, raw::address(data[..])) != 0 { return -1; }
    return knix_linux_clock::decode_duration(data[..]);
}

fn denied() -> i32 {
    if set_deadline(0, 10 * MS, 20 * MS) != -22 || set_deadline(1023, 10 * MS, 20 * MS) != -22 ||
       set_deadline(15 * MS, 10 * MS, 20 * MS) != -22 || set_deadline(5 * MS, 20 * MS, 10 * MS) != -22 ||
       set_deadline(5 * MS, 20 * MS, (1 as u64) << 63) != -22 { return 101; }
    if set_deadline(1 * MS, 10 * MS, 20 * MS) != -1 || set_deadline(1 * MS, 10 * MS, 0) != -1 { return 102; }
    let priority: u32[1] = [0];
    if raw::call(144, 119, 0, abi::DEADLINE, raw::address(bytes_of(priority))) != -22 { return 103; }
    return 0;
}

fn release_and_clone() -> i32 {
    if set_deadline(9 * MS, 65 * MS, 0) != 0 { return 110; }
    let configured, status = get_deadline();
    if status != 0 || configured.policy != abi::DEADLINE || configured.priority != 0 || configured.runtime != 9 * MS ||
       configured.deadline != 65 * MS || configured.period != 65 * MS { return 111; }

    if set_deadline(12 * MS, 60 * MS, 100 * MS) != 0 { return 112; }
    let before, before_status = get_deadline(0, abi::GETATTR_DL_DYNAMIC);
    let now = monotonic();
    if before_status != 0 || now < 0 || before.deadline <= (now as u64) || before.runtime == 0 ||
       before.runtime > 12 * MS || before.period != 100 * MS { return 113; }
    if raw::call(24, 124) != 0 { return 114; }
    let after = monotonic();
    if after < ((before.deadline + 40 * MS) as i64) { return 115; }
    let next, next_status = get_deadline(0, abi::GETATTR_DL_DYNAMIC);
    if next_status != 0 || next.deadline < before.deadline + 100 * MS || next.runtime == 0 { return 116; }

    var thread: u64 = 0;
    let worker = knix_pthread::knix_fixture_worker_address();
    if knix_pthread::pthread_create(thread, 0, worker, 0) != 11 { return 117; }
    if set_deadline(12 * MS, 60 * MS, 100 * MS, abi::ATTR_RESET_ON_FORK) != 0 { return 118; }
    if knix_pthread::pthread_create(thread, 0, worker, 0) != 0 { return 119; }
    var exit_value: u64 = 1;
    if knix_pthread::pthread_join(thread, exit_value) != 0 || exit_value != 0 { return 120; }
    return 0;
}

fn peer(state: u64) -> i32 {
    fair::store(state + THR, raw::call(186, 178) as u32);
    fair::store(state + fair::READY, 1);
    raw::futex(state + fair::READY, raw::WAKE, 1);
    while fair::read(state + fair::START) == 0 { raw::futex(state + fair::START, 0, 0); }
    if raw::call(145, 120) != 6 { return 131; }
    fair::store(state + fair::WORK, 1);
    while fair::read(state + fair::STOP) == 0 {}
    return 0;
}

fn edf(separate_process: bool, reclaim: bool = false) -> i32 {
    var words: u32[5] = [0; 5];
    let mapping = if separate_process { raw::call(9, 222, 0, 4096, 3, 0x21, 0xffffffffffffffff) }
                  else { raw::address(bytes_of(words)) as i64 };
    if mapping < 0 { return 132; }
    let state = mapping as u64;
    var thread: u64 = 0;
    var child: i64 = 0;
    if separate_process {
        child = raw::call(56, 220, 17);
        if child == 0 { return peer(state); }
        if child < 0 { return 133; }
    } else if !knix_pthread::create(thread, state) { return 134; }
    let futex_flags = if separate_process { 0 } else { raw::PRIVATE };
    while fair::read(state + fair::READY) == 0 { raw::futex(state + fair::READY, futex_flags, 0); }
    let tid: u64 = fair::read(state + THR);
    let flags = if reclaim { abi::ATTR_RECLAIM } else { 0 };
    if set_deadline(5 * MS, 20 * MS, 100 * MS, 0, tid) != 0 ||
       set_deadline(40 * MS, 80 * MS, 100 * MS, flags) != 0 { return 135; }
    if set_deadline(70 * MS, 80 * MS, 100 * MS, 0, tid) != -16 { return 136; }
    let preserved, result = get_deadline(tid);
    if result != 0 || preserved.runtime != 5 * MS { return 137; }
    fair::store(state + fair::START, 1);
    if raw::futex(state + fair::START, futex_flags | raw::WAKE, 1) < 0 || fair::read(state + fair::WORK) != 1 { return 138; }
    fair::store(state + fair::STOP, 1);
    if separate_process {
        var outcome: u32[1] = [0xffffffff];
        if raw::call(61, 260, child as u64, raw::address(bytes_of(outcome))) != child || outcome[0] != 0 { return 139; }
    } else {
        var outcome: u64 = 1;
        if knix_pthread::pthread_join(thread, outcome) != 0 || outcome != 0 { return 140; }
    }
    if set_deadline(90 * MS, 100 * MS, 100 * MS) != 0 { return 141; }
    return 0;
}

fn bandwidth() -> i32 {
    var words: u32[4] = [0; 4];
    let address = raw::address(bytes_of(words));
    var counts: u32[2] = [0, 0];
    for trial in 2 {
        let flags = if trial == 0 { 0 } else { abi::ATTR_RECLAIM };
        if set_deadline(8 * MS, 100 * MS, 0, flags) != 0 { return 161; }
        let attr, result = get_deadline();
        if result != 0 || attr.flags != flags { return 162; }
        let start = fair::milliseconds();
        if start < 0 { return 163; }
        counts[trial] = fair::work(address, start + 450);
        if fair::set_attributes(abi::OTHER, 0, 0) != 0 { return 164; }
    }
    let control: u64 = counts[0];
    let reclaimed: u64 = counts[1];
    if control == 0 || reclaimed < 3 * control { return 165; }
    return 0;
}

fn reclaim_exec() -> i32 {
    if set_deadline(8 * MS, 100 * MS, 0, abi::ATTR_RECLAIM) != 0 { return 166; }
    let image = "/deadline-self\0";
    let args: u64[3] = [raw::address(image), raw::address("verify-reclaim\0"), 0];
    let env: u64[1] = [0];
    raw::call(59, 221, raw::address(image), raw::address(bytes_of(args)), raw::address(bytes_of(env)));
    return 167;
}

fn overrun() -> i32 {
    let blocked: u64[1] = [XCPU];
    if raw::call(14, 135, 0, raw::address(bytes_of(blocked)), 0, 8) != 0 ||
       set_deadline(3 * MS, 25 * MS, 60 * MS, abi::ATTR_DL_OVERRUN) != 0 { return 150; }
    var words: u32[4] = [0; 4];
    let state = raw::address(bytes_of(words));
    let start = fair::milliseconds();
    if start < 0 || fair::work(state, start + 250) == 0 { return 151; }
    var pending: u64[1] = [0];
    if raw::call(127, 136, raw::address(bytes_of(pending)), 8) != 0 || (pending[0] & XCPU) == 0 { return 152; }
    return 0;
}

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    if argc == 1 { return denied(); }
    var mode: u8[1] = [0];
    knix_fixture_copy_memory(raw::address(mode[..]), argv[1], 1);
    if mode[0] == 'b' { return bandwidth(); }
    if mode[0] == 't' || mode[0] == 'g' { return edf(mode[0] == 'g', true); }
    if mode[0] == 'x' { return reclaim_exec(); }
    if mode[0] == 'v' {
        let after, result = get_deadline();
        return if result == 0 && after.policy == abi::DEADLINE && after.flags == abi::ATTR_RECLAIM &&
                  after.runtime == 8 * MS && after.period == 100 * MS { 0 } else { 168 };
    }
    if mode[0] == 'o' { return overrun(); }
    if mode[0] == 'e' || mode[0] == 'p' { return edf(mode[0] == 'p'); }
    return release_and_clone();
}
