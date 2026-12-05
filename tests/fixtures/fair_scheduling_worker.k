import knix_core from "../../src";
import fixtures from ".";
import fixtures.fair_scheduling_calls;
import fixtures.futex_waitv_calls;
import knix_core.shim.linux_scheduling;

namespace fair = knix_fixture_fair;
namespace raw = knix_fixture_waitv;

export fn knix_fixture_worker(state: u64) -> u64 {
    if fair::read(state + fair::START) == 2 {
        let child, status = fair::read_attributes();
        return if status == 0 && child.policy == knix_sched_abi::BATCH && child.nice == 5 && child.flags == 0 &&
                  child.runtime == fair::read(state + fair::WORK) { 0 } else { 1 };
    }
    let status = fair::set_attributes(knix_sched_abi::BATCH, 5, 3_000_000);
    fair::store(state + fair::READY, if status == 0 && fair::get_nice() == 15 { 1 } else { 2 });
    raw::futex(state + fair::READY, raw::PRIVATE | raw::WAKE, 1);
    if fair::read(state + fair::READY) != 1 { return 1; }
    while fair::read(state + fair::START) == 0 { raw::futex(state + fair::START, raw::PRIVATE, 0); }
    fair::store(state + fair::WORK, fair::work(state));
    return 0;
}
