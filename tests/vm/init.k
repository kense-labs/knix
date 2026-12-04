import std;
import os;
import knix_core from "../../src";
import knix_core.platform.host_file;
import knix_core.platform.linux_file;
import knix_core.platform.linux_kernel;

const guest = "/knix\0run\0--\0";
const input_guest = "/knix\0run\0--ro\0/input\0/data\0--\0";
const directory_grants = "--ro\0/tree/top\0/tree/top\0--ro\0/tree/sub/one\0/tree/sub/one\0--ro\0/tree/sub/two\0/tree/sub/two\0";

extern fn libc_fork() -> i32 = "fork";
extern fn exit_child(status: i32) = "_Exit";
extern fn knix_linux_environment() -> u64;
extern fn reboot(command: i32) -> i32;

fn call(x86: u32, arm: u32, a: u64, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0) -> i64 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(x86, arm), a, b, c, d, e);
}

fn address(data: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(data); }

fn launch(command: const u8[:], output: i32 = -1) -> i32 {
    var argv: u64[>..] = [];
    var start: i64 = 0;
    for i in command.len {
        if command[i] == 0 {
            argv.push(address(command[start..]));
            start = i + 1;
        }
    }
    if start != command.len || argv.len == 0 { return -1; }
    argv.push(0);
    let path = argv[0];
    let arguments = address(bytes_of(argv[..]));
    let environment = knix_linux_environment();
    let pid = libc_fork();
    if pid != 0 { return pid; }
    if (output >= 0 && output != 1 && knix_linux_kernel::duplicate(output, 1, 0) < 0) ||
       call(106, 144, 1000) < 0 || call(105, 146, 1000) < 0 { exit_child(127); }
    call(59, 221, path, arguments, environment);
    exit_child(127);
    return -1;
}

fn wait_pid(pid: i32, status: u64 = 0, options: u64 = 0) -> i64 {
    var result = call(61, 260, pid as! u64, status, options, 0);
    while result == -4 { result = call(61, 260, pid as! u64, status, options, 0); }
    return result;
}

fn check(name: const u8[:], command: const u8[:], expected: i32, output: i32 = -1) -> bool {
    var status: i32[1] = [0];
    let pid = launch(command, output);
    if pid < 0 || wait_pid(pid, address(bytes_of(status))) != pid { return false; }
    let signal = status[0] & 127;
    let result = if signal == 0 { (status[0] >> 8) & 255 } else if signal != 127 { 128 + signal } else { -1 };
    write_stdout(str("VM ", name, " exit=", result, " expected=", expected, "\n"));
    flush_stdout();
    return result == expected;
}

fn pair(name: const u8[:], native: const u8[:], managed: const u8[:], status: i32) -> bool {
    let first = check(str(name, " native"), native, status);
    return check(str(name, " guest"), managed, status) && first;
}

fn plain(name: const u8[:], path: const u8[:], status: i32) -> bool {
    return pair(name, path, str(guest, path), status);
}

fn with_file(name: const u8[:], path: const u8[:], status: i32, tail: const u8[:] = "") -> bool {
    return pair(name, str(path, "/data\0", tail), str(input_guest, path, "/input\0", tail), status);
}

fn blocked_sigchld(command: const u8[:]) -> bool {
    let mask: u64[1] = [1 << 16];
    var previous: u64[1] = [0];
    let restore = address(bytes_of(previous));
    if call(14, 135, 0, address(bytes_of(mask)), restore, 8) < 0 { return false; }
    let ok = check("guest with inherited SIGCHLD mask", command, 42);
    return call(14, 135, 2, restore, 0, 8) == 0 && ok;
}

fn read_number(text: const u8[:]) -> i32 {
    var result: i32 = 0;
    var started = false;
    for byte in text {
        if byte < '0' || byte > '9' {
            if started { break; }
            if byte != ' ' && byte != '\t' { return 0; }
            continue;
        }
        result = result * 10 + (byte - '0');
        started = true;
    }
    return result;
}

fn threads(pid: i32) -> i32 {
    var contents: u8[>..] = [];
    if !read_file(str("/proc/", pid, "/status"), contents) { return 0; }
    let label = "Threads:";
    for line in split(contents[..], '\n') {
        if starts_with(line, label) { return read_number(line[label.len..]); }
    }
    return 0;
}

fn check_cleanup(command: const u8[:], expected: i32) -> bool {
    let controller = launch(command);
    if controller < 0 { return false; }
    let path = str("/proc/", controller, "/task/", controller, "/children");
    var worker: i32 = 0;
    var found = false;
    for _ in 200 {
        if worker == 0 {
            var children: u8[>..] = [];
            if read_file(path, children) { worker = read_number(children[..]); }
        }
        if worker > 0 && threads(worker) >= expected {
            found = true;
            break;
        }
        sleep_ms(10);
    }
    let fd = if worker > 0 { call(434, 434, worker as u64) } else { -1 };
    call(62, 129, controller as u64, 9);
    wait_pid(controller);
    if fd < 0 { return false; }
    var event: i32[2] = [fd as i32, 1]; // POLLIN and an initially empty revents field.
    let timeout: i64[2] = [3, 0];
    let exited = call(271, 73, address(bytes_of(event)), 1, address(bytes_of(timeout)), 0, 0) == 1;
    knix_host_file::close(fd as i32);
    if exited { wait_pid(worker, 0, 1); }
    write_stdout(str("VM controller crash cleanup (", expected, " worker tasks) ", if exited && found { "pass\n" } else { "fail\n" }));
    return exited && found;
}

fn libraries(arm: bool) -> u8[>..] {
    let loader = if arm { "/lib/ld-linux-aarch64.so.1\0" } else { "/lib64/ld-linux-x86-64.so.2\0" };
    let libc = if arm { "/lib/aarch64-linux-gnu/libc.so.6\0" } else { "/lib/x86_64-linux-gnu/libc.so.6\0" };
    return str("/knix\0run\0--ro\0", loader, loader, "--ro\0", libc, libc, "--ro\0/usr", libc, libc);
}

fn directories(arm: bool) -> bool {
    var ok = pair("musl directory", "/directories\0/tree\0",
                  str("/knix\0run\0", directory_grants, "--\0/directories\0/tree\0guest\0"), 42);
    if file_exists("/directories-glibc") {
        ok = pair("glibc directory", "/directories-glibc\0/tree\0",
                   str(libraries(arm), directory_grants, "--\0/directories-glibc\0/tree\0guest\0"), 42) && ok;
    }
    return ok;
}

fn glibc(arm: bool) -> bool {
    if !file_exists("/dynamic-glibc") { return true; }
    let grants = libraries(arm);
    var ok = pair("dynamic glibc", "/dynamic-glibc\0", str(grants, "--\0/dynamic-glibc\0"), 42);
    if arm { ok = check("interpreter denied", str(guest, "/dynamic-glibc\0"), 126) && ok; }
    ok = pair("glibc pthread", "/pthread-glibc\0", str(grants, "--\0/pthread-glibc\0"), 42) && ok;
    ok = pair("glibc robust mutex", "/robust-glibc\0", str(grants, "--\0/robust-glibc\0"), 42) && ok;
    if arm { ok = pair("glibc signals", "/signals-glibc\0", str(grants, "--\0/signals-glibc\0"), 42) && ok; }
    return ok;
}

fn arm_profile() -> bool {
    let run = str(input_guest, "/hello-arm64\0/input\0");
    let looping = str(guest, "/loop-arm64\0");
    var ok = check("AArch64 inspect", "/knix\0inspect\0/hello-arm64\0", 0);
    ok = with_file("AArch64 hello", "/hello-arm64\0", 42) && ok;
    ok = blocked_sigchld(run) && ok;
    ok = check("file without grant", str(guest, "/hello-arm64\0/data\0"), 98) && ok;
    ok = check("network native", "/network-arm64\0", 0) && ok;
    ok = check("network denied", str(guest, "/network-arm64\0"), 42) && ok;
    ok = check("architecture mismatch", str(guest, "/hello-x86\0"), 126) && ok;
    ok = check("fault", str(guest, "/fault-arm64\0"), 132) && ok;
    ok = check("deadline", looping, 124) && ok;
    ok = check_cleanup(looping, 1) && ok;
    ok = plain("static TLS", "/static-c\0", 42) && ok;
    ok = with_file("stat and pages", "/pages-c\0", 42) && ok;
    ok = with_file("page protection", "/pages-c\0", 139, "readonly\0") && ok;
    ok = plain("musl signals", "/signals-musl\0", 42) && ok;
    ok = plain("musl pthread", "/pthread-musl\0", 42) && ok;
    ok = check_cleanup(str(guest, "/pthread-musl\0spin\0"), 2) && ok;
    ok = plain("futex interruption", "/futex-signals-c\0", 42) && ok;
    ok = plain("futex restart", "/futex-signals-c\0restart\0", 42) && ok;
    return ok;
}

fn output_deadlines() -> bool {
    let quota = str(guest, "/quota\0");
    let discard = knix_linux_file::open("/dev/null\0", 1 | knix_linux_kernel::CLOSE_ON_EXEC);
    let drained = discard >= 0 && check("output quota", quota, 0, discard);
    if discard >= 0 { knix_host_file::close(discard); }

    var pipe: i32[2] = [-1; 2];
    if call(293, 59, address(bytes_of(pipe)), knix_linux_kernel::CLOSE_ON_EXEC) != 0 { return false; }
    let blocked = check("blocked output deadline", quota, 124, pipe[1]);
    knix_host_file::close(pipe[0]);
    knix_host_file::close(pipe[1]);
    return drained && blocked;
}

fn x86_profile() -> bool {
    let hello = str(guest, "/hello\0x\0");
    let looping = str(guest, "/loop\0");
    var ok = check("inspect", "/knix\0inspect\0/hello\0", 0);
    ok = check("hello", hello, 42) && ok;
    ok = blocked_sigchld(hello) && ok;
    ok = check("fault", str(guest, "/fault\0"), 132) && ok;
    let exceptions = ["/divide_zero", "/breakpoint", "/single_step", "/sync_invalid_opcode", "/sync_divide",
                      "/sync_protection", "/sync_unmapped_page", "/sync_repair_page", "/sync_missing_stack",
                      "/sync_blocked_fault", "/sync_ignored_fault"];
    let statuses: i32[11] = [136, 133, 133, 42, 42, 42, 42, 42, 42, 132, 132];
    for i in exceptions.len { ok = plain(exceptions[i][1..], str(exceptions[i], "\0"), statuses[i]) && ok; }
    ok = with_file("caught file fault", "/sync_file_hole\0", 42) && ok;
    ok = check("deadline", looping, 124) && ok;
    ok = check("malformed", str(guest, "/bad\0"), 126) && ok;
    ok = check("SNP invalid challenge", "/knix-snp-report\0/data\0/tmp/report\0", 2) && ok;
    ok = check("SNP unavailable in ordinary VM", "/knix-snp-report\0/challenge\0/tmp/report\0", 125) && ok;
    ok = !file_exists("/tmp/report") && ok;
    ok = with_file("files", "/files\0", 0) && ok;
    ok = check("policy", str(input_guest, "/policy\0"), 0) && ok;
    ok = plain("static TLS", "/static-c\0", 42) && ok;
    ok = output_deadlines() && ok;
    ok = check_cleanup(looping, 1) && ok;
    ok = pair("interpreter", "/dynamic-entry\0",
               "/knix\0run\0--ro\0/interpreter\0/interpreter\0--\0/dynamic-entry\0", 42) && ok;
    ok = check("interpreter denied", str(guest, "/dynamic-entry\0"), 126) && ok;
    ok = with_file("cross-page", "/short_read\0", 0) && ok;
    ok = plain("page operations", "/pages\0", 0) && ok;
    ok = plain("page protection", "/protected_page\0", 139) && ok;
    ok = with_file("file mapping", "/file_pages\0", 0) && ok;
    ok = with_file("file page beyond EOF", "/file_eof\0", 135) && ok;
    ok = with_file("forbidden file write beyond EOF", "/file_eof_write\0", 139) && ok;
    ok = plain("signals", "/signals\0", 42) && ok;
    ok = plain("threads", "/threads\0", 42) && ok;
    ok = plain("thread leader exit", "/thread_exit\0", 17) && ok;
    ok = check_cleanup(str(guest, "/thread_exit\0loop\0"), 2) && ok;
    ok = plain("futex", "/futex\0", 42) && ok;
    ok = plain("futex interruption", "/futex_signal\0", 42) && ok;
    ok = plain("futex restart", "/futex_signal\0restart\0", 42) && ok;
    ok = plain("musl pthread", "/pthread-musl\0", 42) && ok;
    return ok;
}

fn main() {
    let arm = knix_linux_kernel::machine() == knix_linux_kernel::AARCH64;
    let proc = address("proc\0");
    var ok = call(165, 40, proc, address("/proc\0"), proc, 0, 0) == 0;
    ok = knix_linux_kernel::set_limit(knix_linux_kernel::number(302, 261), 4, 0) && ok;
    ok = directories(arm) && ok;
    ok = plain("clone3", "/clone3\0", 42) && ok;
    ok = plain("musl robust mutex", "/robust-musl\0", 42) && ok;
    ok = plain("robust pending lock", "/robust-musl\0pending\0", 42) && ok;
    ok = plain("robust pending unlock", "/robust-musl\0unlocked\0", 42) && ok;
    ok = (if arm { arm_profile() } else { x86_profile() }) && ok;
    ok = glibc(arm) && ok;
    write_stdout(if ok { "KNIX_VM_PASS\n" } else { "KNIX_VM_FAIL\n" });
    flush_stdout();
    reboot(0x4321fedc);
    exit(1);
}
