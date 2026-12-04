import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import fixtures from ".";
import fixtures.futex_interrupt_state;
import fixtures.pthread_api;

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

export fn knix_fixture_main(argc: i32) -> i32 {
    let restart = argc > 1;
    let action = SignalAction { handler: knix_fixture_futex_handler(), flags: if restart { 0x10000000 } else { 0 } };
    if sigaction(knix_futex_interrupt::SIGUSR1, action, 0) < 0 { return 91; }
    let state = knix_pthread::knix_fixture_thread_state();
    let main: u64[1] = [knix_pthread::pthread_self()];
    knix_futex_interrupt::knix_fixture_copy_memory(state + knix_futex_interrupt::MAIN_THREAD,
                                                  knix_linux_kernel::buffer_address(bytes_of(main)), 8);
    var other: u64 = 0;
    if !knix_pthread::create(other, state) { return 92; }
    knix_pthread::knix_fixture_write_word(state + knix_futex_interrupt::READY, 1);
    let result = knix_futex_interrupt::futex(state + knix_futex_interrupt::WORD, knix_futex_interrupt::WAIT_PRIVATE, 0);
    var response: u64 = 0;
    if knix_pthread::pthread_join(other, response) != 0 || response != 0 || knix_fixture_futex_handled() == 0 { return 93; }
    if restart && result != 0 { return 94; }
    if !restart && result != -4 { return 95; }
    return 42;
}
