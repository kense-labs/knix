import knix_core from "../../src";
import fixtures from ".";
import fixtures.fair_scheduling_calls;
import fixtures.futex_waitv_calls;
import fixtures.pthread_api;
import knix_core.shim.linux_scheduling;

namespace fair = knix_fixture_fair;
namespace raw = knix_fixture_waitv;
namespace abi = knix_sched_abi;

extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);

fn attributes(native: bool) -> i32 {
    let tid = raw::call(186, 178) as u64;
    if fair::get_nice(0, tid) != 20 || fair::get_nice(3) != -22 || fair::get_nice(0, 0x7fffffff) != -3 { return 61; }
    if fair::set_nice(5) != 0 || fair::get_nice() != 15 || fair::get_nice(1) < 15 || fair::get_nice(2) < 15 { return 62; }
    if fair::set_nice(4) != -13 || fair::set_nice(5, 0, 0x7fffffff) != -3 || fair::set_nice(5, 3) != -22 { return 63; }
    if fair::set_attributes(abi::OTHER, 4, 0) != -1 || fair::set_attributes(abi::OTHER, 6, 3_000_000) != 0 { return 64; }
    let normal, status = fair::read_attributes();
    if status != 0 || normal.policy != abi::OTHER || normal.nice != 6 ||
       (!native && normal.runtime != 3_000_000) || fair::get_nice() != 14 { return 65; }
    if fair::set_attributes(abi::BATCH, 7, 4_000_000) != 0 || raw::call(145, 120) != 3 { return 66; }
    let batch, batch_status = fair::read_attributes();
    if batch_status != 0 || batch.policy != abi::BATCH || batch.nice != 7 ||
       (!native && batch.runtime != 4_000_000) { return 67; }
    if fair::set_attributes(abi::IDLE, 7, 0) != 0 || raw::call(145, 120) != 5 || fair::get_nice() != 13 { return 68; }
    if fair::set_attributes(abi::OTHER, 7, 0) != -1 || fair::set_nice(300, if native { 0 } else { 1 }) != 0 ||
       fair::get_nice() != 1 { return 69; }
    return 0;
}

fn reset_on_fork() -> i32 {
    let initial, first_status = fair::read_attributes();
    if first_status != 0 || initial.runtime == 0 { return 77; }
    if fair::set_attributes(abi::BATCH, 5, 40_000_000, abi::ATTR_RESET_ON_FORK) != 0 { return 78; }
    var words: u32[4] = [0, 2, 0, initial.runtime as u32];
    let state = raw::address(bytes_of(words));
    var worker: u64 = 0;
    if !knix_pthread::create(worker, state) { return 79; }
    var status: u64 = 0;
    if knix_pthread::pthread_join(worker, status) != 0 || status != 0 { return 80; }
    let parent, parent_status = fair::read_attributes();
    if parent_status != 0 || parent.policy != abi::BATCH || parent.nice != 5 || parent.flags != abi::ATTR_RESET_ON_FORK { return 81; }
    return 0;
}

fn weighted() -> i32 {
    if fair::set_attributes(abi::OTHER, 0, 3_000_000) != 0 { return 71; }
    var words: u32[4] = [0; 4];
    let state = raw::address(bytes_of(words));
    var worker: u64 = 0;
    if !knix_pthread::create(worker, state) { return 72; }
    raw::futex(state + fair::READY, raw::PRIVATE, 0);
    if fair::read(state + fair::READY) != 1 { return 73; }
    let start = fair::milliseconds();
    if start < 0 { return 74; }
    fair::store(state + fair::START, 1);
    raw::futex(state + fair::START, raw::PRIVATE | raw::WAKE, 1);
    let main: u64 = fair::work(state, start + 600);
    fair::store(state + fair::STOP, 1);
    var status: u64 = 0;
    if knix_pthread::pthread_join(worker, status) != 0 || status != 0 { return 75; }
    let other: u64 = fair::read(state + fair::WORK);
    var counts: u8[22] = [0; 22];
    counts[10] = ' ';
    counts[21] = '\n';
    var left = main;
    var right = other;
    for digit in 10 {
        counts[9 - digit] = '0' + (left % 10) as u8;
        counts[20 - digit] = '0' + (right % 10) as u8;
        left /= 10;
        right /= 10;
    }
    raw::call(1, 64, 1, raw::address(counts[..]), 22);
    if other == 0 || main * 10 < other * 16 || main > other * 6 { return 76; }
    return 0;
}

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    if argc == 1 { return attributes(false); }
    var mode: u8[1] = [0];
    knix_fixture_copy_memory(raw::address(mode[..]), argv[1], 1);
    if mode[0] == 'r' { return reset_on_fork(); }
    return if mode[0] == 'w' { weighted() } else { attributes(mode[0] == 'n') };
}
