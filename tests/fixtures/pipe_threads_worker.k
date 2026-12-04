import knix_core from "../../src";
import knix_core.shim.linux_x86_64.syscall;
import fixtures from ".";
import fixtures.pipe_threads_state;
import fixtures.pthread_api;

export fn knix_fixture_worker(state: u64) -> u64 {
    let mode = knix_pthread::knix_fixture_read_word(state + knix_pipe_fixture::MODE);
    let reader = knix_pthread::knix_fixture_read_word(state + knix_pipe_fixture::READER);
    let writer = knix_pthread::knix_fixture_read_word(state + knix_pipe_fixture::WRITER);
    let tid = knix_pipe_fixture::call(knix_abi::SYS_GETTID, 0);
    knix_pthread::knix_fixture_write_word(state + knix_pipe_fixture::STARTED, tid as u32);
    if mode == knix_pipe_fixture::VECTOR || mode == knix_pipe_fixture::BROKEN {
        let sent = knix_pipe_fixture::call(knix_abi::SYS_WRITEV, writer, state + knix_pipe_fixture::VECTORS, 2);
        if mode == knix_pipe_fixture::BROKEN {
            return if sent == 65536 && knix_pipe_fixture::knix_fixture_pipe_handled() == 1 { 0 } else { 17 };
        }
        if sent != knix_pipe_fixture::FIRST + knix_pipe_fixture::SECOND { return 11; }
        return if knix_pipe_fixture::call(knix_abi::SYS_CLOSE, writer) == 0 { 0 } else { 12 };
    }

    var buffer: u8[1] = [0];
    let destination = knix_pipe_fixture::address(buffer[..]);
    let got = knix_pipe_fixture::call(knix_abi::SYS_READ, reader, destination, 1);
    if mode == knix_pipe_fixture::EOF { return if got == 0 { 0 } else { 13 }; }
    if mode == knix_pipe_fixture::INTERRUPT {
        return if got == knix_abi::ERR_INTR && knix_pipe_fixture::knix_fixture_pipe_handled() == 1 { 0 } else { 14 };
    }
    if mode == knix_pipe_fixture::RESTART && knix_pipe_fixture::knix_fixture_pipe_handled() != 1 { return 15; }
    return if got == 1 && buffer[0] == 120 { 0 } else { 16 };
}
