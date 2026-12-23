import platform.optee_timer;
import shim.optee;

namespace knix_tee_deadline;

let DEADLINE_MS: u64 = 50;

struct Deadline {
    end: u64 = 0,
    exception_mask: u32 = 0,
    native_interrupt: u32 = 0,
    foreign_interrupts: bool = false,
}

fn timer_ticks(frequency: u32, retry: u32&) -> u64 {
    retry = frequency / 1000;
    return retry * DEADLINE_MS;
}

fn restore_exceptions(deadline: const Deadline&) {
    knix_tee_timer::set_foreign_interrupts(deadline.foreign_interrupts);
    knix_tee_timer::set_exceptions(deadline.exception_mask);
}

fn start(deadline: Deadline&, continuation: u64, ticks: u64, retry_ticks: u32,
         native_interrupt: u32, foreign_interrupt: u32) -> u32 {
    if !knix_tee_timer::ready() || ticks == 0 { return knix_tee_abi::BAD_STATE; }

    deadline.exception_mask = knix_tee_timer::get_exceptions();
    deadline.native_interrupt = native_interrupt;
    knix_tee_timer::restore_foreign_interrupts();
    deadline.foreign_interrupts = (knix_tee_timer::get_exceptions() & foreign_interrupt) == 0;
    // Keep this thread on the CPU whose secure timer it owns.
    knix_tee_timer::set_foreign_interrupts(false);
    knix_tee_timer::mask_exceptions(native_interrupt);
    if !knix_tee_timer::claim(continuation, retry_ticks) {
        restore_exceptions(deadline);
        return knix_tee_abi::BUSY;
    }

    deadline.end = knix_tee_timer::counter() + ticks;
    knix_tee_timer::program(deadline.end);
    knix_tee_timer::set_exceptions((deadline.exception_mask | foreign_interrupt) & ~native_interrupt);
    return 0;
}

fn stop(deadline: const Deadline&) -> u64 {
    knix_tee_timer::mask_exceptions(deadline.native_interrupt);
    let counter = knix_tee_timer::counter();
    knix_tee_timer::disarm();
    knix_tee_timer::release();
    restore_exceptions(deadline);
    return counter;
}

fn deadline_reached(counter: u64, deadline: u64) -> bool {
    // The budget spans less than half the counter range, including across a wrap.
    return counter - deadline < ((1 as u64) << 63);
}

fn finish(counter: u64, deadline: u64, fault: bool) -> u32 {
    if deadline_reached(counter, deadline) { return knix_tee_abi::CANCELLED; }
    if fault { return knix_tee_abi::TARGET_DEAD; }
    return 0;
}
