import knix_core from "../../src";
import fixtures from ".";
import fixtures.futex_waitv_calls;
import fixtures.pthread_api;

namespace waitv = knix_fixture_waitv;

struct SignalAction {
    handler: u64 = 0,
    mask: u64[16] = [0; 16],
    flags: i32 = 0,
    pad 4,
    restorer: u64 = 0,
}

extern fn sigaction(signal: i32, action: const SignalAction&, previous: u64) -> i32;
extern fn knix_fixture_futex_handler() -> u64;
extern fn knix_fixture_futex_handled() -> i32;

fn exited_successfully(pid: i64) -> bool {
    var status: u32[1] = [0];
    return waitv::call(61, 260, pid as u64, waitv::address(bytes_of(status))) == pid && status[0] == 42 * 256;
}

fn exit_child(success: bool) {
    waitv::call(231, 94, if success { 42 } else { 2 });
}

fn wakes_second(base: u64, moved: bool, wake_both: bool = false, duplicate: bool = false) -> i32 {
    let second = if duplicate { base } else { base + 4 };
    let target = if moved { base + 8 } else { second };
    let records: u64[6] = [0, base, waitv::SIZE32, 0, second, waitv::SIZE32];
    let at = waitv::address(bytes_of(records));
    let pid = waitv::call(56, 220, 17);
    if pid == 0 {
        exit_child(waitv::wait_vector(at, 2) == 1);
        return 230;
    }
    if pid < 0 || !waitv::queued(base, 0, if duplicate { 2 } else { 1 }) ||
       (!duplicate && !waitv::queued(second)) { return 231; }
    if moved && (waitv::futex(second, waitv::REQUEUE, 0, 1, target) != 1 || waitv::futex(second, waitv::WAKE, 1) != 0) { return 232; }
    if wake_both {
        if waitv::call(202, 98, base, 5, 1, 1, target, 1 << 12) != 2 { return 233; }
    } else {
        let count: u64 = if duplicate { 2 } else { 1 };
        if waitv::futex(target, waitv::WAKE, count) != count as i64 { return 233; }
    }
    return if exited_successfully(pid) && waitv::futex(base, waitv::WAKE, 1) == 0 &&
              waitv::futex(target, waitv::WAKE, 1) == 0 { 0 } else { 234 };
}

fn full_vector(base: u64) -> bool {
    var records: u64[128 * 3] = [0; 128 * 3];
    for i in 128 {
        records[i * 3 + 1] = base + (i as u64) * 4;
        records[i * 3 + 2] = waitv::SIZE32;
    }
    // The first key is private to the child even though its mapping is shared.
    records[2] |= waitv::PRIVATE;
    let pid = waitv::call(56, 220, 17);
    if pid == 0 {
        exit_child(waitv::wait_vector(waitv::address(bytes_of(records)), 128) == 127);
        return false;
    }
    let last = base + 127 * 4;
    return pid > 0 && waitv::queued(last) && waitv::futex(base, waitv::WAKE, 1) == 0 &&
           waitv::futex(last, waitv::WAKE, 1) == 1 && exited_successfully(pid) &&
           waitv::futex(base + 4, waitv::WAKE, 1) == 0;
}

fn expires(base: u64, clock: u64) -> bool {
    var time: u64[2] = [0, 0];
    let deadline = waitv::address(bytes_of(time));
    if waitv::call(228, 113, clock, deadline) != 0 { return false; }
    let delay = time[1] + 30_000_000;
    time[0] += delay / 1_000_000_000;
    time[1] = delay % 1_000_000_000;
    let expected = time;
    let records: u64[6] = [0, base, waitv::SIZE32, 0, base + 4, waitv::SIZE32];
    return waitv::wait_vector(waitv::address(bytes_of(records)), 2, 0, deadline, clock) == -110 &&
           waitv::call(228, 113, clock, deadline) == 0 &&
           (time[0] > expected[0] || (time[0] == expected[0] && time[1] >= expected[1])) &&
           waitv::futex(base, waitv::WAKE, 1) == 0 && waitv::futex(base + 4, waitv::WAKE, 1) == 0;
}

fn interrupted(base: u64, restart: bool) -> bool {
    let second = base + 4;
    let target = base + 8;
    let pid = waitv::call(56, 220, 17);
    if pid == 0 {
        let action = SignalAction { handler: knix_fixture_futex_handler(), flags: if restart { 0x10000000 } else { 0 } };
        var time: u64[2] = [0, 0];
        let deadline = waitv::address(bytes_of(time));
        if sigaction(10, action, 0) != 0 || waitv::call(228, 113, 1, deadline) != 0 { exit_child(false); return false; }
        time[0] += 2;
        let records: u64[6] = [0, base, waitv::SIZE32, 0, second, waitv::SIZE32];
        let result = waitv::wait_vector(waitv::address(bytes_of(records)), 2, 0, deadline);
        exit_child(knix_fixture_futex_handled() == 1 && result == (if restart { 1 } else { -4 }));
        return false;
    }
    if pid < 0 || !waitv::queued(second) || waitv::futex(second, waitv::REQUEUE, 0, 1, target) != 1 ||
       waitv::call(62, 129, pid as u64, 10) != 0 { return false; }
    // Only a fresh registration can be visible at the original second key.
    if restart && (!waitv::queued(second) || waitv::futex(target, waitv::WAKE, 1) != 0 ||
                   waitv::futex(second, waitv::WAKE, 1) != 1) { return false; }
    return exited_successfully(pid) && waitv::futex(base, waitv::WAKE, 1) == 0 && waitv::futex(target, waitv::WAKE, 1) == 0;
}

fn wait_private() -> i32 {
    let state = knix_pthread::knix_fixture_thread_state();
    var thread: u64 = 0;
    if !knix_pthread::create(thread, state) { return 241; }
    let flags = waitv::SIZE32 | waitv::PRIVATE;
    let records: u64[6] = [0, state, flags, 0, state + 4, flags];
    var time: u64[2] = [0, 0];
    let deadline = waitv::address(bytes_of(time));
    if waitv::call(228, 113, 1, deadline) != 0 { return 242; }
    time[0] += 2;
    let result = waitv::wait_vector(waitv::address(bytes_of(records)), 2, 0, deadline);
    var status: u64 = 0;
    return if knix_pthread::pthread_join(thread, status) == 0 && status == 0 && result == 1 &&
              waitv::futex(state, waitv::WAKE | waitv::PRIVATE, 1) == 0 { 0 } else { 243 };
}

fn validates_write_only() -> bool {
    let write_only = waitv::call(9, 222, 0, 4096, 2, 0x22, 0xffffffffffffffff);
    if write_only < 0 { return false; }
    let write_key: u64[3] = [1, write_only as u64, waitv::SIZE32 | waitv::PRIVATE];
    return waitv::wait_vector(waitv::address(bytes_of(write_key)), 1) == -11 && waitv::call(11, 215, write_only as u64, 4096) == 0;
}

export fn knix_fixture_main(argc: i32) -> i32 {
    if !validates_write_only() { return 240; }
    if argc > 1 { return wait_private(); }
    let mapping = waitv::call(9, 222, 0, 4096, 3, 0x21, 0xffffffffffffffff);
    if mapping < 0 { return 226; }
    let base = mapping as u64;
    var records: u64[6] = [0, base, waitv::SIZE32, 1, base + 4, waitv::SIZE32];
    let at = waitv::address(bytes_of(records));
    if waitv::wait_vector(at, 2) != -11 || waitv::futex(base, waitv::WAKE, 1) != 0 || waitv::wait_vector(at, 0) != -22 ||
       waitv::wait_vector(at, 129) != -22 || waitv::wait_vector(at, 2, 1) != -22 || waitv::wait_vector(at, 2, 0, 0, 99) != -11 { return 228; }
    records[5] = waitv::SIZE32 | (1 as u64) << 32;
    if waitv::wait_vector(at, 2) != -22 { return 229; }
    records[3] = 0;
    records[5] = waitv::SIZE32;
    let expired: u64[2] = [0, 1];
    let deadline = waitv::address(bytes_of(expired));
    if waitv::wait_vector(at, 2, 0, deadline, 99) != -22 || waitv::wait_vector(at, 2, 0, deadline) != -110 ||
       waitv::futex(base + 4, waitv::WAKE, 1) != 0 { return 235; }
    if !expires(base, 0) || !expires(base, 1) { return 236; }
    if !full_vector(base) { return 237; }
    if !interrupted(base, false) { return 238; }
    if !interrupted(base, true) { return 239; }
    let direct = wakes_second(base, false);
    if direct != 0 { return direct; }
    let requeued = wakes_second(base, true);
    if requeued != 0 { return requeued; }
    let duplicate = wakes_second(base, false, false, true);
    return if duplicate == 0 { wakes_second(base, false, true) } else { duplicate };
}
