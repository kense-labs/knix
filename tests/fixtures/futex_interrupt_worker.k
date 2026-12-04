import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import fixtures from ".";
import fixtures.futex_interrupt_state;
import fixtures.pthread_api;

export fn knix_fixture_worker(state: u64) -> u64 {
    while knix_pthread::knix_fixture_read_word(state + knix_futex_interrupt::READY) == 0 {}
    var timer: u32[1] = [0];
    let timeout: u64[2] = [0, 30000000];
    let timer_address = knix_linux_kernel::buffer_address(bytes_of(timer));
    let deadline = knix_linux_kernel::buffer_address(bytes_of(timeout));
    knix_futex_interrupt::futex(timer_address, knix_futex_interrupt::WAIT_PRIVATE, 0, deadline);
    var main: u64[1] = [0];
    knix_futex_interrupt::knix_fixture_copy_memory(knix_linux_kernel::buffer_address(bytes_of(main)),
                                                  state + knix_futex_interrupt::MAIN_THREAD, 8);
    let error = knix_pthread::pthread_kill(main[0], knix_futex_interrupt::SIGUSR1);
    knix_futex_interrupt::futex(timer_address, knix_futex_interrupt::WAIT_PRIVATE, 0, deadline);
    let word = state + knix_futex_interrupt::WORD;
    knix_pthread::knix_fixture_write_word(word, 1);
    knix_futex_interrupt::futex(word, knix_futex_interrupt::WAKE_PRIVATE, 1);
    return error as! u64;
}
