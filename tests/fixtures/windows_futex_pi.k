import knix_core from "../../src";
import fixtures from ".";
import fixtures.futex_pi_state;
import fixtures.futex_waitv_calls;
import fixtures.pthread_api;

namespace pi = knix_fixture_pi;
namespace raw = knix_fixture_waitv;
namespace pthread = knix_pthread;

fn create(thread: u64&, at: u64, role: u32) -> bool {
    pthread::knix_fixture_write_word(at + pi::ROLE, role);
    return pthread::create(thread, at);
}

fn join(thread: u64) -> i32 {
    var value: u64 = 0;
    return if pthread::pthread_join(thread, value) == 0 { value as i32 } else { 200 };
}

fn start(at: u64) -> bool {
    pthread::knix_fixture_write_word(at + pi::PARK, 1);
    return raw::futex(at + pi::PARK, raw::WAKE, 1) == 1;
}

fn child_at(base: u64, at: u64, role: u32) -> i64 {
    let child = raw::call(56, 220, 17);
    if child == 0 {
        let status = pi::chain_role(base, at, role);
        raw::call(231, 94, status);
        return -1;
    }
    return child;
}

fn join_child(child: i64) -> bool {
    var status: u32[1] = [0];
    return raw::call(61, 260, child as u64, raw::address(bytes_of(status))) == child && status[0] == 0;
}

fn contended(word: u64) -> bool {
    for _ in 2000 {
        if (pthread::knix_fixture_read_word(word) & pi::WAITERS) != 0 { return true; }
        pi::pause();
    }
    return false;
}

fn monotonic_ns() -> i64 {
    var time: u64[2] = [0, 0];
    if raw::call(228, 113, 1, raw::address(bytes_of(time))) != 0 { return -1; }
    return (time[0] * 1_000_000_000 + time[1]) as i64;
}

fn wait_direct_queue(base: u64, tid: u32) -> i32 {
    let start = monotonic_ns();
    if start < 0 { return 221; }
    let deadline = start + 1_000_000_000;
    let interval: u64[2] = [0, 1_000_000];
    var missing: i32 = 224;
    while true {
        let word = pthread::knix_fixture_read_word(base);
        if word == (tid | pi::WAITERS) {
            // Linux can set WAITERS during TRYLOCK before LOCK_PI2 queues.
            let wake = raw::futex(base, raw::PRIVATE | raw::WAKE, 1);
            if wake == -22 { return 0; }
            if wake != 0 { return 225; }
            missing = 225;
        } else if word != tid { return 224; }
        // sched_yield is not a handoff under SCHED_OTHER. Give the worker
        // time to run without making the budget depend on syscall speed.
        let now = monotonic_ns();
        if now < 0 { return 221; }
        if now >= deadline { break; }
        let slept = raw::call(35, 101, raw::address(bytes_of(interval)));
        if slept != 0 && slept != -4 { return 221; }
    }
    return missing;
}

fn direct(base: u64) -> i32 {
    let tid = pi::tid();
    let lock = pi::operation(base, pi::TRYLOCK);
    if lock != 0 || pthread::knix_fixture_read_word(base) != tid { return 220; }
    if pi::operation(base, pi::TRYLOCK) != -35 || pi::operation(base + 1, pi::TRYLOCK) != -22 { return 222; }
    var worker: u64 = 0;
    if !create(worker, base, pi::ROLE_DIRECT) { return 223; }
    let queued = wait_direct_queue(base, tid);
    if queued != 0 { return queued; }
    if pi::operation(base, pi::UNLOCK) != 0 { return 225; }
    let result = join(worker);
    if result != 0 { return 226 + result; }
    if pthread::knix_fixture_read_word(base) != 0 || pi::operation(base, pi::UNLOCK) != -1 { return 239; }
    return 0;
}

fn owner_death(base: u64) -> i32 {
    var worker: u64 = 0;
    if !create(worker, base, pi::ROLE_DEATH) { return 201; }
    var ready = false;
    for _ in 2000 {
        if pthread::knix_fixture_read_word(base + pi::STARTED) != 0 { ready = true; break; }
        pi::pause();
    }
    if !ready || pi::acquire(base) != 0 { return 202; }
    let word = pthread::knix_fixture_read_word(base);
    if (word & pi::TID_MASK) != pi::tid() || (word & pi::OWNER_DIED) == 0 { return 203; }
    return if pi::operation(base, pi::UNLOCK) == 0 { 0 } else { 204 };
}

fn shared_handoff() -> i32 {
    let mapped = raw::call(9, 222, 0, 4096, 3, 0x21, 0xffffffffffffffff);
    if mapped < 0 { return 207; }
    let word = mapped as u64;
    if pi::operation(word, pi::TRYLOCK, 0, 0) != 0 { return 208; }
    let child = raw::call(56, 220, 17);
    if child == 0 {
        let acquired = pi::acquire(word, 0) == 0;
        let owns = acquired && (pthread::knix_fixture_read_word(word) & pi::TID_MASK) == pi::tid();
        raw::call(231, 94, if owns && pi::operation(word, pi::UNLOCK, 0, 0) == 0 { 42 } else { 1 });
        return 209;
    }
    if child < 0 || !contended(word) || pi::operation(word, pi::UNLOCK, 0, 0) != 0 { return 210; }
    var status: u32[1] = [0];
    return if raw::call(61, 260, child as u64, raw::address(bytes_of(status))) == child &&
              status[0] == 42 * 256 && pthread::knix_fixture_read_word(word) == 0 { 0 } else { 211 };
}

fn shared_owner_death() -> i32 {
    let mapped = raw::call(9, 222, 0, 4096, 3, 0x21, 0xffffffffffffffff);
    if mapped < 0 { return 212; }
    let word = mapped as u64;
    let started = word + pi::STARTED;
    let child = raw::call(56, 220, 17);
    if child == 0 {
        if pi::operation(word, pi::TRYLOCK, 0, 0) != 0 { raw::call(231, 94, 1); }
        pthread::knix_fixture_write_word(started, 1);
        raw::futex(started, raw::WAKE, 1);
        raw::call(231, 94, if contended(word) { 0 } else { 2 });
        return 213;
    }
    if child < 0 { return 214; }
    let delay: u64[2] = [1, 0];
    let armed = raw::futex(started, 0, 0, raw::address(bytes_of(delay)));
    if armed != 0 && armed != -11 { return 215; }
    let acquired = pi::acquire(word, 0);
    if acquired < 0 { return 100 - acquired as i32; }
    let state = pthread::knix_fixture_read_word(word);
    if (state & pi::TID_MASK) != pi::tid() || (state & pi::OWNER_DIED) == 0 { return 216; }
    return if pi::operation(word, pi::UNLOCK, 0, 0) == 0 && join_child(child) { 0 } else { 217 };
}

fn inherits_through_chain() -> i32 {
    let mapping = raw::call(9, 222, 0, 4096, 3, 0x21, 0xffffffffffffffff);
    if mapping < 0 { return 179; }
    let base = mapping as u64;
    if raw::call(147, 126, 2) != 1 || raw::call(146, 125, 2) != 99 ||
       raw::call(145, 120) != 0 || pi::operation(base, pi::TRYLOCK, 0, 0) != 0 { return 180; }
    pthread::knix_fixture_write_word(base + pi::OWNER, pi::tid());
    let chain = base + pi::ROLE_DISTANCE;
    let high = chain + pi::ROLE_DISTANCE;
    let medium = high + pi::ROLE_DISTANCE;
    let linker = child_at(base, chain, pi::ROLE_CHAIN);
    if linker < 0 || !raw::queued(chain + pi::PARK) { return 181; }
    let contender = child_at(base, medium, pi::ROLE_MEDIUM);
    if contender < 0 || !raw::queued(medium + pi::PARK) { return 182; }
    let leader = child_at(base, high, pi::ROLE_HIGH);
    if leader < 0 || !raw::queued(high + pi::PARK) { return 183; }
    if pi::priority(20, pthread::knix_fixture_read_word(chain + pi::OWNER)) != 0 ||
       pi::priority(40, pthread::knix_fixture_read_word(medium + pi::OWNER)) != 0 ||
       pi::priority(60, pthread::knix_fixture_read_word(high + pi::OWNER)) != 0 { return 190; }
    if !start(chain) || !contended(base) || !start(high) || !contended(base + pi::MUTEX_B) { return 184; }
    if !start(medium) { return 185; }
    if pthread::knix_fixture_read_word(base + pi::MARKER) != 0 { return 186; }
    if pi::operation(base, pi::UNLOCK, 0, 0) != 0 { return 187; }
    if pthread::knix_fixture_read_word(base + pi::MARKER) != 1 { return 188; }
    return if join_child(linker) && join_child(leader) && join_child(contender) { 0 } else { 189 };
}

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    let base = pthread::knix_fixture_thread_state();
    if argc == 1 { return direct(base); }
    var mode: u8[1] = [0];
    pi::knix_fixture_copy_memory(raw::address(mode[..]), argv[1], 1);
    if mode[0] == 'o' { return owner_death(base); }
    if mode[0] == 's' { return shared_handoff(); }
    if mode[0] == 'd' { return shared_owner_death(); }
    return inherits_through_chain();
}
