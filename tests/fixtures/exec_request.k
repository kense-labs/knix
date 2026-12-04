import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;
import fixtures from ".";
import fixtures.exec_state;

struct Action {
    handler: u64,
    mask: u64[16] = [0; 16],
    flags: i32 = 0,
    pad 4,
    restorer: u64 = 0,
}

extern fn sigaction(number: i32, action: const Action&, previous: u64) -> i32;
extern fn knix_fixture_caught_signal() -> u64;

fn verify_errors(path: u64, argv: u64, env: u64) -> bool {
    if knix_exec_fixture::call(knix_abi::SYS_EXECVE, 1, argv, env) != knix_abi::ERR_FAULT ||
       knix_exec_fixture::call(knix_abi::SYS_EXECVE, path, 1, env) != knix_abi::ERR_FAULT ||
       knix_exec_fixture::call(knix_abi::SYS_EXECVE, path, argv, 1) != knix_abi::ERR_FAULT ||
       knix_exec_fixture::call(knix_abi::SYS_EXECVE, knix_exec_fixture::address("/missing\0"), argv, env) != knix_abi::ERR_NOENT ||
       knix_exec_fixture::call(knix_abi::SYS_EXECVE, knix_exec_fixture::address("/data\0"), argv, env) != knix_abi::ERR_NOEXEC ||
       knix_exec_fixture::call(knix_abi::SYS_EXECVE, knix_exec_fixture::address("/data/child\0"), argv, env) != knix_abi::ERR_NOTDIR ||
       knix_exec_fixture::call(knix_abi::SYS_EXECVE, knix_exec_fixture::address("/\0"), argv, env) != knix_abi::ERR_ACCES {
        return false;
    }
    let value = knix_exec_fixture::address("arg\0");
    let too_many: u64[257] = [value; 257];
    return knix_exec_fixture::call(knix_abi::SYS_EXECVE, path, knix_exec_fixture::address(bytes_of(too_many)), env) == knix_abi::ERR_2BIG;
}

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    let path = knix_exec_fixture::address(knix_exec_fixture::PATH);
    let empty = "empty\0";
    if argc == 2 && knix_exec_fixture::knix_fixture_compare(argv[1], empty[0]) == 0 {
        knix_exec_fixture::call(knix_abi::SYS_EXECVE, path, 0, 0);
        return 80;
    }
    let repeat_arg = "loop\0";
    if argc == 2 && knix_exec_fixture::knix_fixture_compare(argv[1], repeat_arg[0]) == 0 {
        let next: u64[3] = [path, knix_exec_fixture::address(repeat_arg), 0];
        knix_exec_fixture::call(knix_abi::SYS_EXECVE, path, knix_exec_fixture::address(bytes_of(next)), 0);
        return 89;
    }
    let arguments: u64[3] = [knix_exec_fixture::address("alias\0"), knix_exec_fixture::address("argument\0"), 0];
    let environment: u64[3] = [knix_exec_fixture::address("KNIX_MODE=replaced\0"),
                             knix_exec_fixture::address("KNIX_VALUE=preserved\0"), 0];
    let arg_pointer = knix_exec_fixture::address(bytes_of(arguments));
    let env_pointer = knix_exec_fixture::address(bytes_of(environment));

    let file = knix_exec_fixture::call(knix_abi::SYS_OPEN, knix_exec_fixture::address("/data\0"), 0);
    let alias = knix_exec_fixture::call(knix_abi::SYS_FCNTL, 0, 1030, 3);
    var pipe: u32[2] = [0; 2];
    if file != 0 || alias != 3 ||
       knix_exec_fixture::call(knix_abi::SYS_PIPE2, knix_exec_fixture::address(bytes_of(pipe)), 0x80000) != 0 ||
       pipe[0] != 4 || pipe[1] != 5 || knix_exec_fixture::call(knix_abi::SYS_FCNTL, pipe[0], 2, 0) != 0 {
        return 81;
    }
    var scratch: u8[2] = [0; 2];
    let buffer = knix_exec_fixture::address(scratch[..]);
    if knix_exec_fixture::call(knix_abi::SYS_READ, file as u64, buffer, 2) != 2 || scratch[..] != "ab" ||
       knix_exec_fixture::call(knix_abi::SYS_WRITE, pipe[1], knix_exec_fixture::address("x"), 1) != 1 {
        return 82;
    }
    let mapped = knix_linux_kernel::invoke(knix_abi::SYS_MMAP as u32, knix_exec_fixture::ARENA, 4096, 3, 0x100022,
                                          0xffffffffffffffff);
    if mapped != (knix_exec_fixture::ARENA as i64) { return 83; }

    let handler = knix_fixture_caught_signal();
    let action = Action { handler };
    let ignore: u64[4] = [1, 0x10000000, 0, 0x10];
    let blocked: u64[1] = [knix_exec_fixture::SIGNAL_MASK];
    if sigaction(10, action, 0) != 0 ||
       knix_exec_fixture::call(knix_abi::SYS_RT_SIGACTION, 12, knix_exec_fixture::address(bytes_of(ignore)), 0, 8) != 0 ||
       knix_exec_fixture::call(knix_abi::SYS_RT_SIGPROCMASK, 0, knix_exec_fixture::address(bytes_of(blocked)), 0, 8) != 0 ||
       knix_exec_fixture::call(knix_abi::SYS_KILL, 1, 10) != 0 { return 84; }

    if !verify_errors(path, arg_pointer, env_pointer) { return 85; }
    var old_action: u64[4] = [0; 4];
    if knix_exec_fixture::call(knix_abi::SYS_FCNTL, 3, 1) != 1 ||
       knix_exec_fixture::call(knix_abi::SYS_FCNTL, 5, 1) != 1 ||
       knix_exec_fixture::call(knix_abi::SYS_RT_SIGACTION, 10, 0, knix_exec_fixture::address(bytes_of(old_action)), 8) != 0 ||
       old_action[0] != handler { return 86; }
    let message = "before exec\n";
    if knix_exec_fixture::call(knix_abi::SYS_WRITE, 1, knix_exec_fixture::address(message), message.len as u64) != message.len {
        return 87;
    }
    knix_exec_fixture::call(knix_abi::SYS_EXECVE, path, arg_pointer, env_pointer);
    return 88;
}
