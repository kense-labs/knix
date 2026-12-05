import knix_core from "../../src";
import deadline_pi_calls;
import fair_scheduling_calls;
import futex_waitv_calls;
import pthread_api;

namespace pi = knix_fixture_deadline_pi;
namespace fair = knix_fixture_fair;
namespace raw = knix_fixture_waitv;

extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);

fn spawn(argument: u64, processes: bool) -> u64 {
    if processes {
        let child = raw::call(56, 220, 17);
        if child == 0 { raw::call(231, 94, pi::run_worker(argument) as u64); }
        return if child > 0 { child as u64 } else { 0 };
    }
    var thread: u64 = 0;
    return if knix_pthread::create(thread, argument) { thread } else { 0 };
}

fn join(worker: u64, processes: bool) -> bool {
    if processes {
        var status: u32[1] = [0xffffffff];
        return raw::call(61, 260, worker, raw::address(bytes_of(status))) == (worker as i64) && status[0] == 0;
    }
    var status: u64 = 1;
    return knix_pthread::pthread_join(worker, status) == 0 && status == 0;
}

fn check_order(state: u64, requeue: bool) -> i32 {
    if requeue { fair::store(state + pi::REQUEUE, 1); }
    let later = spawn(state + pi::LATER, true);
    if later == 0 { return 51; }
    pi::await_change(state + pi::DONOR_READY, 0);
    if !requeue && (fair::read(state) & pi::WAITERS) == 0 { return 52; }
    let earlier = spawn(state + pi::EARLIER, true);
    if earlier == 0 { return 53; }
    pi::await_change(state + pi::DONOR_READY, pi::LATER as u32);
    if requeue && pi::futex(state + pi::CONDITION, pi::CMP_REQUEUE_PI, 1, 1, state) != 2 { return 54; }
    if pi::futex(state, pi::UNLOCK_PI, 0) != 0 { return 55; }
    if !join(later, true) || !join(earlier, true) { return 56; }
    return if fair::read(state + pi::FIRST) == pi::EARLIER { 0 } else { 57 };
}

fn check_boost(state: u64) -> i32 {
    let limit: u64[2] = [40, 40];
    if raw::call(302, 261, 0, 14, raw::address(bytes_of(limit))) != 0 { return 61; }
    let fifo = spawn(state + pi::FIFO, true);
    if fifo == 0 { return 62; }
    pi::await_change(state + pi::FIFO_READY, 0);
    let donor = spawn(state + pi::EARLIER, true);
    if donor == 0 { return 63; }
    pi::await_change(state + pi::DONOR_READY, 0);
    if (fair::read(state) & pi::WAITERS) == 0 { return 64; }
    if raw::call(145, 120) != 0 { return 65; }
    pi::mark(state + pi::FIFO_START, 1);
    if raw::call(24, 124) != 0 || fair::read(state + pi::FIFO_RAN) != 0 { return 66; }
    if pi::futex(state, pi::UNLOCK_PI, 0) != 0 || fair::read(state + pi::FIFO_RAN) != 1 { return 67; }
    return if join(donor, true) && join(fifo, true) { 0 } else { 68 };
}

fn check_thread(state: u64, requeue: bool) -> i32 {
    if requeue { fair::store(state + pi::REQUEUE, 1); }
    let donor = spawn(state + pi::EARLIER, false);
    if donor == 0 { return 72; }
    pi::await_change(state + pi::DONOR_READY, 0);
    if requeue && pi::futex(state + pi::CONDITION, pi::CMP_REQUEUE_PI, 1, 0, state) != 1 { return 73; }
    if (fair::read(state) & pi::WAITERS) == 0 || raw::call(145, 120) != 0 { return 74; }
    if pi::futex(state, pi::UNLOCK_PI, 0) != 0 { return 75; }
    return if join(donor, false) && fair::read(state + pi::FIRST) == pi::EARLIER { 0 } else { 76 };
}

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    if argc != 2 { return 69; }
    var mode: u8[3] = [0; 3];
    knix_fixture_copy_memory(raw::address(mode[..]), argv[1], 3);
    let processes = mode[0] == 'p';
    let kind = if processes { mode[2] } else { mode[0] };
    let map = raw::call(9, 222, 0, 4096, 3, if processes { 0x21 } else { 0x22 }, 0xffffffffffffffff);
    if map < 0 { return 70; }
    let state = map as u64;
    if processes { fair::store(state + pi::SHARED, 1); }
    if pi::futex(state, pi::LOCK_PI, 0) != 0 { return 71; }
    if !processes { return check_thread(state, kind == 'r'); }
    return if kind == 'b' { check_boost(state) } else { check_order(state, kind == 'r') };
}
