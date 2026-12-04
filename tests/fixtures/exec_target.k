import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;
import fixtures from ".";
import fixtures.exec_state;

extern fn getauxval(kind: u64) -> u64;
extern fn knix_fixture_getenv(key: const u8&) -> u64;

fn print_result(bytes: const u8[:]) -> i32 {
    let written = knix_exec_fixture::call(knix_abi::SYS_WRITE, 1, knix_exec_fixture::address(bytes), bytes.len as u64);
    return if written == bytes.len { 42 } else { 79 };
}

fn check_signals() -> bool {
    var actual: u64[4] = [0; 4];
    let pointer = knix_exec_fixture::address(bytes_of(actual));
    if knix_exec_fixture::call(knix_abi::SYS_RT_SIGACTION, 10, 0, pointer, 8) != 0 ||
       actual[0] != 0 || actual[1] != 0 || actual[2] != 0 || actual[3] != 0 { return false; }
    if knix_exec_fixture::call(knix_abi::SYS_RT_SIGACTION, 12, 0, pointer, 8) != 0 ||
       actual[0] != 1 || actual[1] != 0 || actual[2] != 0 || actual[3] != 0 { return false; }
    if knix_exec_fixture::call(knix_abi::SYS_RT_SIGPROCMASK, 0, 0, pointer, 8) != 0 ||
       actual[0] != knix_exec_fixture::SIGNAL_MASK { return false; }
    return knix_exec_fixture::call(knix_abi::SYS_RT_SIGPENDING, pointer, 8) == 0 && actual[0] == 0x200;
}

fn check_descriptors() -> bool {
    var scratch: u8[2] = [0; 2];
    let buffer = knix_exec_fixture::address(scratch[..]);
    if knix_exec_fixture::call(knix_abi::SYS_READ, 3, buffer, 1) != knix_abi::ERR_BADF ||
       knix_exec_fixture::call(knix_abi::SYS_WRITE, 5, buffer, 1) != knix_abi::ERR_BADF { return false; }
    if knix_exec_fixture::call(knix_abi::SYS_READ, 0, buffer, 2) != 2 || scratch[..] != "cd" { return false; }
    if knix_exec_fixture::call(knix_abi::SYS_READ, 4, buffer, 1) != 1 || scratch[0] != 120 { return false; }
    return knix_exec_fixture::call(knix_abi::SYS_READ, 4, buffer, 1) == 0;
}

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    let executable = "/target\0";
    let actual = getauxval(31);
    if actual == 0 || knix_exec_fixture::knix_fixture_compare(actual, executable[0]) != 0 ||
       knix_exec_fixture::call(knix_abi::SYS_GETPID, 0) != 1 ||
       knix_exec_fixture::call(knix_abi::SYS_GETTID, 0) != 1 { return 70; }
    let blank = "\0";
    let mode = "KNIX_MODE\0";
    if argc == 1 && knix_exec_fixture::knix_fixture_compare(argv[0], blank[0]) == 0 {
        return if knix_fixture_getenv(mode[0]) == 0 { print_result("exec empty vectors passed\n") } else { 71 };
    }
    let bash = "bash\0";
    if argc == 2 && knix_exec_fixture::knix_fixture_compare(argv[1], bash[0]) == 0 {
        return print_result("KNIX_BASH_EXEC_PASS\n");
    }
    let chain = "chain\0";
    let final = "final\0";
    if argc == 2 && knix_exec_fixture::knix_fixture_compare(argv[1], chain[0]) == 0 {
        if print_result("exec from sibling thread passed\n") != 42 { return 77; }
        let path = knix_exec_fixture::address(knix_exec_fixture::PATH);
        let next: u64[3] = [path, knix_exec_fixture::address(final), 0];
        knix_exec_fixture::call(knix_abi::SYS_EXECVE, path, knix_exec_fixture::address(bytes_of(next)), 0);
        return 78;
    }
    if argc == 2 && knix_exec_fixture::knix_fixture_compare(argv[1], final[0]) == 0 {
        return print_result("repeated exec passed\n");
    }
    let repeat_arg = "loop\0";
    if argc == 2 && knix_exec_fixture::knix_fixture_compare(argv[1], repeat_arg[0]) == 0 {
        let path = knix_exec_fixture::address(knix_exec_fixture::PATH);
        let next: u64[3] = [path, knix_exec_fixture::address(repeat_arg), 0];
        knix_exec_fixture::call(knix_abi::SYS_EXECVE, path, knix_exec_fixture::address(bytes_of(next)), 0);
        return 89;
    }
    let alias = "alias\0";
    let argument = "argument\0";
    if argc != 2 || knix_exec_fixture::knix_fixture_compare(argv[0], alias[0]) != 0 ||
       knix_exec_fixture::knix_fixture_compare(argv[1], argument[0]) != 0 { return 72; }
    let key = "KNIX_VALUE\0";
    let expected_mode = "replaced\0";
    let expected_value = "preserved\0";
    let mode_value = knix_fixture_getenv(mode[0]);
    let value = knix_fixture_getenv(key[0]);
    if mode_value == 0 || value == 0 ||
       knix_exec_fixture::knix_fixture_compare(mode_value, expected_mode[0]) != 0 ||
       knix_exec_fixture::knix_fixture_compare(value, expected_value[0]) != 0 { return 73; }
    if !check_descriptors() { return 74; }
    if !check_signals() { return 75; }
    let mapped = knix_linux_kernel::invoke(knix_abi::SYS_MMAP as u32, knix_exec_fixture::ARENA, 4096, 3, 0x100022,
                                          0xffffffffffffffff);
    if mapped != (knix_exec_fixture::ARENA as i64) { return 76; }
    return print_result("exec image replacement passed\n");
}
