import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_cpu_time;
import knix_core.shim.linux_x86_64.syscall;

let CHILDREN: u64 = 0xffffffffffffffff;
let USAGE_WORDS: i64 = knix_cpu_abi::RUSAGE_WORDS;

extern fn knix_fixture_burn_cpu();
extern fn knix_fixture_cpu_thread(stack: u64, clear: u64, usage: u64) -> i64;

fn address(data: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(data); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, 0);
}

fn usage(who: u64, record: u64[USAGE_WORDS]&) -> i64 {
    return call(knix_abi::SYS_GETRUSAGE, who, address(bytes_of(record)));
}

fn micros(record: const u64[USAGE_WORDS]&) -> u64 {
    return (record[0] + record[2]) * 1_000_000 + record[1] + record[3];
}

fn self_checks() -> i32 {
    var clock: u64[4] = [0xffffffff; 4];
    var record: u64[USAGE_WORDS] = [0xffffffff; USAGE_WORDS];
    let before = call(knix_abi::SYS_TIMES);
    knix_fixture_burn_cpu();
    let after = call(knix_abi::SYS_TIMES, address(bytes_of(clock)));
    if before < 0 || after < before || clock[2] != 0 || clock[3] != 0 ||
       call(knix_abi::SYS_TIMES, 1) != knix_abi::ERR_FAULT { return 160; }
    if usage(0, record) != 0 || record[1] >= 1_000_000 || record[3] >= 1_000_000 ||
       micros(record) == 0 || record[17] != 0 || micros(record) < (clock[0] + clock[1]) * 10000 ||
       call(knix_abi::SYS_GETRUSAGE, 2, 1) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_GETRUSAGE, 0, 0) != knix_abi::ERR_FAULT { return 161; }
    var wall: u64[2] = [0; 2];
    var zone: u64[1] = [1];
    if call(knix_abi::SYS_GETTIMEOFDAY, address(bytes_of(wall)), address(bytes_of(zone))) != 0 ||
       wall[0] < 1_700_000_000 || wall[1] >= 1_000_000 || zone[0] != 0 ||
       call(knix_abi::SYS_GETTIMEOFDAY) != 0 ||
       call(knix_abi::SYS_GETTIMEOFDAY, 1) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_GETTIMEOFDAY, 0, 1) != knix_abi::ERR_FAULT { return 175; }
    return 0;
}

fn child_work() -> i32 {
    let pid = call(knix_abi::SYS_GETPID);
    if call(knix_abi::SYS_KILL, pid as u64, 19) != 0 { return 162; }
    let grandchild = call(knix_abi::SYS_FORK);
    if grandchild < 0 { return 163; }
    if grandchild == 0 {
        knix_fixture_burn_cpu();
        return 9;
    }
    var usage_of_child: u64[USAGE_WORDS] = [0; USAGE_WORDS];
    var status: u32[1] = [0];
    if call(knix_abi::SYS_WAIT4, grandchild as u64, address(bytes_of(status)), 0, address(bytes_of(usage_of_child))) != grandchild ||
       status[0] != 0x900 || micros(usage_of_child) == 0 { return 164; }
    return 7;
}

fn child_checks() -> i32 {
    let child = call(knix_abi::SYS_FORK);
    if child == 0 { return child_work(); }
    if child < 0 { return 165; }
    var report: u64[USAGE_WORDS] = [0xffffffff; USAGE_WORDS];
    var collected: u64[USAGE_WORDS] = [0xffffffff; USAGE_WORDS];
    var status: u32[1] = [0];
    let word = address(bytes_of(status));
    let reported = address(bytes_of(report));
    if call(knix_abi::SYS_WAIT4, child as u64, word, 2, reported) != child || status[0] != 0x137f ||
       report[17] != 0 || usage(CHILDREN, collected) != 0 || micros(collected) != 0 ||
       call(knix_abi::SYS_WAIT4, child as u64, 1, 1, 1) != 0 { return 166; }
    let stopped_cpu = micros(report);
    if call(knix_abi::SYS_KILL, child as u64, 18) != 0 ||
       call(knix_abi::SYS_WAIT4, child as u64, word, 0, reported) != child { return 167; }
    if status[0] != 0x700 { return 176; }
    if micros(report) <= stopped_cpu { return 173; }
    if usage(CHILDREN, collected) != 0 || bytes_of(collected) != bytes_of(report) { return 174; }

    let invalid = call(knix_abi::SYS_FORK);
    if invalid == 0 { return 11; }
    if invalid < 0 || call(knix_abi::SYS_WAIT4, invalid as u64, word, 0, 1) != knix_abi::ERR_FAULT ||
       status[0] != 0xb00 || call(knix_abi::SYS_WAIT4, invalid as u64, word) != knix_abi::ERR_CHILD { return 168; }
    return 0;
}

fn thread_checks() -> i32 {
    let stack = call(knix_abi::SYS_MMAP, 0, 4096, 3, 0x22, CHILDREN);
    if stack < 0 { return 169; }
    var clear: u32[1] = [1];
    let clear_address = address(bytes_of(clear));
    var thread: u64[USAGE_WORDS] = [0xffffffff; USAGE_WORDS];
    if knix_fixture_cpu_thread((stack as u64) + 4096, clear_address, address(bytes_of(thread))) <= 0 { return 170; }
    let wait = call(knix_abi::SYS_FUTEX, clear_address, 0, 1);
    if wait != 0 && wait != knix_abi::ERR_AGAIN { return 171; }
    var process: u64[USAGE_WORDS] = [0; USAGE_WORDS];
    var caller: u64[USAGE_WORDS] = [0; USAGE_WORDS];
    if usage(0, process) != 0 || usage(1, caller) != 0 || thread[17] != 0 { return 172; }
    if micros(thread) == 0 { return 177; }
    if micros(process) < micros(thread) || micros(process) < micros(caller) { return 178; }
    if usage(CHILDREN, process) != 0 || micros(process) != 0 { return 179; }
    return 0;
}

export fn knix_fixture_main(argc: i32) -> i32 {
    if argc == 1 { return self_checks(); }
    if argc == 2 { return child_checks(); }
    return thread_checks();
}
