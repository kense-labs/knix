import knix_core from "../../src";
import knix_core.shim.linux_x86_64.syscall;
import fixtures from ".";
import fixtures.pipe_threads_state;
import fixtures.pthread_api;

struct Action {
    handler: u64,
    mask: u64[16] = [0; 16],
    flags: i32 = 0,
    pad 4,
    restorer: u64 = 0,
}

extern fn sigaction(number: i32, action: const Action&, previous: u64) -> i32;
extern fn knix_fixture_compare(argument: u64, expected: const u8&) -> i32;

fn mode_of(argument: u64) -> u32 {
    let eof = "eof\0";
    let vector = "vector\0";
    let interrupt = "interrupt\0";
    let restart = "restart\0";
    let broken = "broken\0";
    if knix_fixture_compare(argument, eof[0]) == 0 { return knix_pipe_fixture::EOF; }
    if knix_fixture_compare(argument, vector[0]) == 0 { return knix_pipe_fixture::VECTOR; }
    if knix_fixture_compare(argument, interrupt[0]) == 0 { return knix_pipe_fixture::INTERRUPT; }
    if knix_fixture_compare(argument, restart[0]) == 0 { return knix_pipe_fixture::RESTART; }
    if knix_fixture_compare(argument, broken[0]) == 0 { return knix_pipe_fixture::BROKEN; }
    return knix_pipe_fixture::REUSE;
}

fn allow_worker_to_park() -> bool {
    var scratch: u32[1] = [0];
    let interval: u64[2] = [0, 20000000];
    return knix_pipe_fixture::call(knix_abi::SYS_FUTEX, knix_pipe_fixture::address(bytes_of(scratch)), 128, 0,
                                  knix_pipe_fixture::address(bytes_of(interval))) == knix_abi::ERR_TIMEDOUT;
}

fn check_vector(state: u64, reader: u64) -> bool {
    // The parked write must use the iovec snapshot taken on syscall entry.
    let changed: u64[4] = [0, 1, 0, 1];
    knix_pipe_fixture::knix_fixture_copy_memory(state + knix_pipe_fixture::VECTORS,
                                                knix_pipe_fixture::address(bytes_of(changed)), 32);
    var bytes: u8[knix_pipe_fixture::BLOCK] = [0; knix_pipe_fixture::BLOCK];
    let destination = knix_pipe_fixture::address(bytes[..]);
    var total: i64 = 0;
    let length = knix_pipe_fixture::FIRST + knix_pipe_fixture::SECOND;
    while total < length {
        let count = knix_pipe_fixture::call(knix_abi::SYS_READ, reader, destination, knix_pipe_fixture::BLOCK as u64);
        if count != knix_pipe_fixture::BLOCK { return false; }
        let expected: u32 = if total < knix_pipe_fixture::FIRST { 0x41414141 } else { 0x42424242 };
        let end = destination + (knix_pipe_fixture::BLOCK as u64) - 4;
        if knix_pthread::knix_fixture_read_word(destination) != expected ||
           knix_pthread::knix_fixture_read_word(end) != expected { return false; }
        total += count;
    }
    return knix_pipe_fixture::call(knix_abi::SYS_READ, reader, destination, 1) == 0;
}

fn check_reuse(reader: u64, writer: u64, thread: u64) -> bool {
    var second: u32[2] = [0; 2];
    if knix_pipe_fixture::call(knix_abi::SYS_CLOSE, reader) != 0 ||
       knix_pipe_fixture::call(knix_abi::SYS_PIPE2, knix_pipe_fixture::address(bytes_of(second)), 0x800) != 0 ||
       second[0] != reader || knix_pipe_fixture::call(knix_abi::SYS_WRITE, writer, knix_pipe_fixture::address("x"), 1) != 1 {
        return false;
    }
    var result: u64 = 0;
    var scratch: u8[1] = [0];
    let destination = knix_pipe_fixture::address(scratch[..]);
    return knix_pthread::pthread_join(thread, result) == 0 && result == 0 &&
           knix_pipe_fixture::call(knix_abi::SYS_READ, second[0], destination, 1) == knix_abi::ERR_AGAIN &&
           knix_pipe_fixture::call(knix_abi::SYS_WRITE, second[1], knix_pipe_fixture::address("y"), 1) == 1 &&
           knix_pipe_fixture::call(knix_abi::SYS_READ, second[0], destination, 1) == 1 && scratch[0] == 121;
}

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    let mode = if argc == 1 { knix_pipe_fixture::REUSE } else { mode_of(argv[1]) };
    if mode == knix_pipe_fixture::INTERRUPT || mode == knix_pipe_fixture::RESTART || mode == knix_pipe_fixture::BROKEN {
        let handler = Action { handler: knix_pipe_fixture::knix_fixture_pipe_handler(),
                               flags: if mode == knix_pipe_fixture::RESTART { 0x10000000 } else { 0 } };
        let signal: i32 = if mode == knix_pipe_fixture::BROKEN { 13 } else { 10 };
        if sigaction(signal, handler, 0) != 0 { return 91; }
    }
    var endpoints: u32[2] = [0; 2];
    if knix_pipe_fixture::call(knix_abi::SYS_PIPE2, knix_pipe_fixture::address(bytes_of(endpoints)), 0) != 0 { return 92; }

    let reader = endpoints[0] as u64;
    let writer = endpoints[1] as u64;
    let state = knix_pthread::knix_fixture_thread_state();
    knix_pthread::knix_fixture_write_word(state + knix_pipe_fixture::MODE, mode);
    knix_pthread::knix_fixture_write_word(state + knix_pipe_fixture::READER, reader as u32);
    knix_pthread::knix_fixture_write_word(state + knix_pipe_fixture::WRITER, writer as u32);
    if mode == knix_pipe_fixture::VECTOR || mode == knix_pipe_fixture::BROKEN {
        let payload = knix_pipe_fixture::knix_fixture_pipe_payload();
        let first = knix_pipe_fixture::FIRST as u64;
        let vectors: u64[4] = [payload, first, payload + first, knix_pipe_fixture::SECOND as u64];
        knix_pipe_fixture::knix_fixture_copy_memory(state + knix_pipe_fixture::VECTORS,
                                                    knix_pipe_fixture::address(bytes_of(vectors)), 32);
    }
    var thread: u64 = 0;
    if !knix_pthread::create(thread, state) { return 93; }
    var tid = knix_pthread::knix_fixture_read_word(state + knix_pipe_fixture::STARTED);
    while tid == 0 { tid = knix_pthread::knix_fixture_read_word(state + knix_pipe_fixture::STARTED); }
    if !allow_worker_to_park() { return 94; }
    if mode == knix_pipe_fixture::REUSE { return if check_reuse(reader, writer, thread) { 42 } else { 95 }; }
    if mode == knix_pipe_fixture::EOF {
        if knix_pipe_fixture::call(knix_abi::SYS_CLOSE, writer) != 0 { return 96; }
    } else if mode == knix_pipe_fixture::VECTOR {
        if !check_vector(state, reader) { return 97; }
    } else if mode == knix_pipe_fixture::BROKEN {
        if knix_pipe_fixture::call(knix_abi::SYS_CLOSE, reader) != 0 { return 101; }
    } else {
        let pid = knix_pipe_fixture::call(knix_abi::SYS_GETPID, 0);
        if knix_pipe_fixture::call(knix_abi::SYS_TGKILL, pid as u64, tid, 10) != 0 { return 98; }
        if mode == knix_pipe_fixture::RESTART &&
           knix_pipe_fixture::call(knix_abi::SYS_WRITE, writer, knix_pipe_fixture::address("x"), 1) != 1 { return 99; }
    }
    var result: u64 = 0;
    if knix_pthread::pthread_join(thread, result) != 0 { return 100; }
    return if result == 0 { 42 } else { result as i32 };
}
