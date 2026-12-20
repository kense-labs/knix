import knix_core from "../src";
import knix_core.application.windows_exec;
import knix_core.application.windows_pages;
import knix_core.application.windows_space;
import knix_core.domain.execution.address_space;
import knix_core.domain.resources.virtual_files;
import knix_core.platform.windows_api;
import knix_core.shim.elf64;
import knix_core.shim.linux_stat;
import knix_core.shim.x86_64.code_map;
import fixtures.windows_host_terminal;
import os;
import std;

fn check(knix: const u8[:], operation: const u8[:], input: const u8[:], expected: i32,
         stdout: const u8[:] = "", grant: const u8[:] = "", argument: const u8[:] = "x") -> bool {
    var packed: u8[>..] = [];
    packed.append(knix);
    packed.push(0);
    packed.append(operation);
    packed.push(0);
    if operation == "run" {
        packed.append(grant);
        packed.append("--\0");
    }
    if input.len != 0 {
        packed.append(input);
        packed.push(0);
    }
    if operation == "run" && argument.len != 0 { packed.append(argument); packed.push(0); }
    packed.push(0);
    let child = spawn(packed[..], stdout, "", 10000);
    if child < 0 {
        write_stderr("cannot start Windows user-mode command\n");
        return false;
    }
    let result = wait(child as u64);
    child_close(child as u64);
    if result != expected {
        write_stderr(str("unexpected exit status for ", operation, " ", input, ": ", result, " expected ", expected, "\n"));
        return false;
    }
    return true;
}

fn check_output(knix: const u8[:], input: const u8[:], expected: const u8[:], status: i32 = 42,
                grant: const u8[:] = "", argument: const u8[:] = "x") -> bool {
    var directory: u8[>..] = [];
    if !temp_dir(directory) { return false; }
    let output = str(directory[..], "/knix-guest-", getpid(), "-", random_seed(), ".stdout");
    defer delete_file(output);
    var observed: u8[>..] = [];
    if !check(knix, "run", input, status, output, grant, argument) || !read_file(output, observed) || observed[..] != expected {
        write_stderr(str("unexpected Windows guest output from ", input, "\n"));
        return false;
    }
    return true;
}

fn check_linking(knix: const u8[:], program: const u8[:], loader: const u8[:], wrong_machine: const u8[:]) -> bool {
    let grant = str("--ro\0/interpreter\0", loader, "\0");
    let wrong_path = str("--ro\0/another-interpreter\0", loader, "\0");
    let wrong_image = str("--ro\0/interpreter\0", wrong_machine, "\0");
    return check(knix, "run", program, 126) && check(knix, "run", program, 126, "", wrong_path) &&
           check(knix, "run", program, 126, "", wrong_image) &&
           check_output(knix, program, "ELF interpreter handoff passed\n", 42, grant, "");
}

fn check_snapshot(knix: const u8[:], program: const u8[:]) -> bool {
    var directory: u8[>..] = [];
    if !temp_dir(directory) { return false; }
    let path = str(directory[..], "/knix-guest-", getpid(), "-", random_seed(), ".input");
    if !write_file(path, "abcdef") { return false; }
    defer delete_file(path);
    let grant = str("--ro\0/input\0", path, "\0");
    return check_output(knix, program, "file contracts passed\n", 0, grant, "/input") &&
           check(knix, "run", program, 99, "", "", "/input");
}

fn beside(path: const u8[:], name: const u8[:]) -> u8[>..] {
    var split: i64 = 0;
    for byte, index in path { if byte == 47 || byte == 92 { split = index + 1; } }
    return str(path[..split], name);
}

fn check_workspace(knix: const u8[:], fixture: const u8[:]) -> bool {
    var directory: u8[>..] = [];
    if !temp_dir(directory) { return false; }
    let path = str(directory[..], "/knix-workspace-", getpid(), "-", random_seed());
    var native: u16[32768] = [0; 32768];
    let security = knix_win::SecurityAttributes {};
    if knix_win::utf8_to_wide(65001, 8, path[0], path.len as i32, native[..], native.len - 1) == 0 ||
       knix_win::create_directory(native[..], security) == 0 { return false; }
    defer knix_win::remove_directory(native[..]);
    let result = str(path, "/result.txt");
    defer delete_file(result);
    let program = beside(fixture, "workspace-x86-64.elf");
    let grant = str("--rw\0", path, "\0");
    var contents: u8[>..] = [];
    if !check(knix, "run", program, 51, "", "", "") ||
       !check(knix, "run", program, 0, "", grant, "") ||
       !read_file(result, contents) || contents[..] != "workspace passed\n" {
        write_stderr("Windows workspace did not persist the expected bytes\n");
        return false;
    }
    let mapped = str(path, "/mapped.bin");
    defer delete_file(mapped);
    let pages = beside(fixture, "workspace-pages-x86-64.elf");
    var mapped_bytes: u8[>..] = [];
    if !check(knix, "run", pages, 0, "", grant, "") ||
       !read_file(mapped, mapped_bytes) || mapped_bytes.len != 69636 ||
       mapped_bytes[4096..4104] != "original" || mapped_bytes[69632..] != "late" {
        write_stderr("Windows private workspace mapping changed the file or failed\n");
        return false;
    }
    let shared_start = str(path, "/shared-start.bin");
    let shared_end = str(path, "/shared-end.bin");
    defer delete_file(shared_start);
    defer delete_file(shared_end);
    let namespace_program = beside(fixture, "namespace-x86-64.elf");
    let namespace_grants = str(grant, "--ro\0/tools/probe\0", namespace_program, "\0");
    if !check(knix, "run", namespace_program, 0, "", "", "") ||
       !check(knix, "run", namespace_program, 0, "", namespace_grants, "workspace") { return false; }
    let metadata_program = beside(fixture, "metadata-x86-64.elf");
    let executable_grant = str("--ro\0/tools/probe\0", metadata_program, "\0");
    let metadata_saved = str(path, "/metadata-saved.bin");
    defer delete_file(metadata_saved);
    if !check(knix, "run", metadata_program, 0, "", executable_grant, "") ||
       !check(knix, "run", metadata_program, 0, "", grant, "workspace") ||
       !check(knix, "run", metadata_program, 0, "", grant, "workspace\0persist") { return false; }
    let ownership = beside(fixture, "ownership-x86-64.elf");
    let owned_path = str(path, "/owned");
    var owned_native: u16[32768] = [0; 32768];
    if knix_win::utf8_to_wide(65001, 8, owned_path[0], owned_path.len as i32, owned_native[..], owned_native.len - 1) == 0 {
        return false;
    }
    defer knix_win::remove_directory(owned_native[..]);
    defer delete_file(str(owned_path, "/record"));
    let root = str(grant, "--uid\0", "0\0--gid\0", "0\0");
    let owner = str(grant, "--uid\0", "4242\0--gid\0", "702\0");
    let group = str(grant, "--uid\0", "4243\0--gid\0", "700\0");
    let outside = str(grant, "--uid\0", "4243\0--gid\0", "702\0");
    if !check(knix, "run", ownership, 0, "", root, "") || !check(knix, "run", ownership, 0, "", owner, "") ||
       !check(knix, "run", ownership, 0, "", group, "") || !check(knix, "run", ownership, 0, "", outside, "") ||
       !check(knix, "run", ownership, 0, "", root, "runtime") { return false; }
    let symlinks = beside(fixture, "symlinks-x86-64.elf");
    let snapshot = str(path, "/link-snapshot.txt");
    if !write_file(snapshot, "guest snapshot") { return false; }
    defer delete_file(snapshot);
    let symlink_grant = str(grant, "--ro\0/granted.txt\0", snapshot, "\0");
    if !check(knix, "run", symlinks, 0, "", symlink_grant, "") ||
       !check(knix, "run", symlinks, 0, "", symlink_grant, "paths") ||
       !check(knix, "run", symlinks, 0, "", symlink_grant, "paths\0persist") { return false; }
    let hard_links = beside(fixture, "hard-links-x86-64.elf");
    if !check(knix, "run", hard_links, 0, "", symlink_grant, "") ||
       !check(knix, "run", hard_links, 0, "", grant, "persist") ||
       !check(knix, "run", hard_links, 0, "", root, "root\0fd") ||
       !check(knix, "run", hard_links, 0, "", grant, "user\0protected\0links") { return false; }
    let time_program = beside(fixture, "filetimes-x86-64.elf");
    let saved_time = str(path, "/timestamps-saved.bin");
    defer delete_file(saved_time);
    if !check(knix, "run", time_program, 0, "", grant, "") ||
       !check(knix, "run", time_program, 0, "", grant, "persist") { return false; }
    let xattrs = beside(fixture, "xattrs-x86-64.elf");
    defer delete_file(str(path, "/attrs.bin"));
    defer delete_file(str(path, "/attrs-alias.bin"));
    defer delete_file(str(path, "/attrs-link"));
    if !check(knix, "run", xattrs, 0, "", symlink_grant, "") ||
       !check(knix, "run", xattrs, 0, "", root, "root\0check") ||
       !check(knix, "run", xattrs, 0, "", outside, "user\0outside\0check") ||
       !check(knix, "run", xattrs, 0, "", grant, "persist") { return false; }
    let statfs = beside(fixture, "statfs-x86-64.elf");
    let snapshot_grant = str("--ro\0/snapshot/probe\0", snapshot, "\0");
    defer delete_file(str(path, "/fs-volume.bin"));
    defer delete_file(str(path, "/fs-volume-link"));
    if !check(knix, "run", statfs, 0, "", snapshot_grant, "") ||
       !check(knix, "run", statfs, 0, "", str(grant, snapshot_grant), "workspace") { return false; }
    let limits = beside(fixture, "limits-x86-64.elf");
    let limits_grant = str("--ro\0/tools/limits\0", limits, "\0");
    defer delete_file(str(path, "/limits.bin"));
    defer delete_file(str(path, "/limit-signal.bin"));
    if !check(knix, "run", limits, 0, "", "", "") ||
       !check(knix, "run", limits, 0, "", grant, "file") ||
       !check(knix, "run", limits, 0, "", limits_grant, "stack\0exec") ||
       !check(knix, "run", limits, 153, "", grant, "file\0size\0default\0signal") { return false; }
    let unix_sockets = beside(fixture, "unix-sockets-x86-64.elf");
    if !check(knix, "run", unix_sockets, 0, "", grant, "workspace") { return false; }
    let shared_program = beside(fixture, "workspace-shared-x86-64.elf");
    var shared_bytes: u8[>..] = [];
    if !check(knix, "run", shared_program, 0, "", grant, "") ||
       !read_file(shared_end, shared_bytes) || shared_bytes.len != 12288 ||
       knix_elf::le64(shared_bytes[..], 4096) != 0 || knix_elf::le64(shared_bytes[..], 8192) != 0x47463524 {
        write_stderr("Windows shared workspace mapping persistence failed\n");
        return false;
    }
    let futex_file = str(path, "/shared-futex.bin");
    defer delete_file(futex_file);
    let requeue_file = str(path, "/requeue.bin");
    defer delete_file(requeue_file);
    let wake_op_file = str(path, "/wake-op.bin");
    defer delete_file(wake_op_file);
    if !check(knix, "run", beside(fixture, "shared-futex-x86-64.elf"), 0, "", grant, "workspace") { return false; }
    if !check(knix, "run", beside(fixture, "futex-requeue-x86-64.elf"), 0, "", grant, "workspace") { return false; }
    if !check(knix, "run", beside(fixture, "futex-wake-op-x86-64.elf"), 0, "", grant, "/work/wake-op.bin") { return false; }
    let parity_o16 = beside(fixture, "parity-o16-x86-64.elf");
    let p_src = str(path, "/o16-granted.txt");
    let p_sh = str(path, "/o16-run.sh");
    let p_loop = str(path, "/o16-loop.sh");
    if !write_file(p_src, "012345knix-range-tail") ||
       !write_file(p_sh, "#!/tools/parity-o16 shebang-ok\n") ||
       !write_file(p_loop, "#!/tools/loop-shebang\n") { return false; }
    defer delete_file(p_src);
    defer delete_file(p_sh);
    defer delete_file(p_loop);
    defer delete_file(str(path, "/o16-flock.bin"));
    defer delete_file(str(path, "/o16-sf.out"));
    defer delete_file(str(path, "/o16-cfr.out"));
    defer delete_file(str(path, "/o16-noexec.sh"));
    defer delete_file(str(path, "/o18-utime.bin"));
    let parity_grants = str(grant, "--cwd\0/work\0--env\0KNIX_O18=verified\0--timeout\012000\0--output-limit\08\0",
                            "--ro\0/granted.txt\0", p_src, "\0--ro\0/tools/parity-o16\0", parity_o16,
                            "\0--ro\0/tools/run-shebang\0", p_sh, "\0--ro\0/tools/loop-shebang\0", p_loop, "\0");
    if !check(knix, "run", parity_o16, 0, "", parity_grants, "") { return false; }
    if !check(knix, "run", parity_o16, 126, "", "--cwd\0/no-such-dir\0", "") { return false; }
    defer delete_file(str(path, "/o19-locks.bin"));
    if !check(knix, "run", beside(fixture, "file-locks-x86-64.elf"), 0, "", grant, "") { return false; }
    let o20 = beside(fixture, "syscalls-o20-x86-64.elf");
    let o20_grants = str(grant, "--ro\0/tools/o20-self\0", o20, "\0");
    if !check(knix, "run", o20, 0, "", o20_grants, "") { return false; }
    return true;
}

fn check_exec(knix: const u8[:], fixture: const u8[:]) -> bool {
    var directory: u8[>..] = [];
    if !temp_dir(directory) { return false; }
    let path = str(directory[..], "/knix-exec-", getpid(), "-", random_seed(), ".input");
    if !write_file(path, "abcdef") { return false; }
    defer delete_file(path);
    let request = beside(fixture, "exec-request-x86-64.elf");
    let thread = beside(fixture, "exec-thread-x86-64.elf");
    let target = beside(fixture, "exec-target-x86-64.elf");
    let grants = str("--ro\0/target\0", target, "\0--ro\0/data\0", path, "\0");
    return check_output(knix, request, "before exec\nexec image replacement passed\n", 42, grants, "") &&
           check_output(knix, request, "exec empty vectors passed\n", 42, grants, "empty") &&
           check_output(knix, thread, "exec from sibling thread passed\nrepeated exec passed\n", 42, grants, "") &&
           check(knix, "run", request, 124, "", grants, "loop");
}

fn check_processes(knix: const u8[:], fixture: const u8[:]) -> bool {
    var directory: u8[>..] = [];
    if !temp_dir(directory) { return false; }
    let path = str(directory[..], "/knix-processes-", getpid(), "-", random_seed(), ".input");
    if !write_file(path, "abcdef") { return false; }
    defer delete_file(path);
    let grants = str("--ro\0/input\0", path, "\0--ro\0/target\0", fixture, "\0");
    return check_output(knix, beside(fixture, "processes-x86-64.elf"),
                        "hello from knix\na guest process and pipe contracts passed\n", 42, grants, "");
}

fn check_timers(knix: const u8[:], fixture: const u8[:]) -> bool {
    let program = beside(fixture, "timers-x86-64.elf");
    let exec_grant = str("--ro\0/timers\0", program, "\0");
    return check(knix, "run", program, 0, "", "", "") &&
           check(knix, "run", program, 0, "", "", "queued") &&
           check(knix, "run", program, 0, "", "", "periodic\0overrun") &&
           check(knix, "run", program, 0, "", "", "busy\0native\0loop") &&
           check(knix, "run", program, 0, "", "", "timer\0for\0one\0thread") &&
           check(knix, "run", program, 0, "", "", "legacy\0real\0interval\0and\0alarm") &&
           check(knix, "run", program, 137, "", "", "kill\0a\0parked\0guest\0with\0timer") &&
           check(knix, "run", program, 0, "", exec_grant, "exec\0preserves\0alarm\0but\0clears\0posix\0timers") &&
           check(knix, "run", program, 0, "", "", "synchronous\0timer\0wait\0delivers\0data\0and\0overrun\0with\0deadline") &&
           check(knix, "run", program, 0, "", "", "thread\0queue\0precedes\0shared\0queue\0and\0consumes\0faulting\0output\0pointer") &&
           check(knix, "run", program, 0, "", "", "signal\0wait\0reports\0interruption\0as\0well\0as\0elapsed\0deadline\0with\0separate\0errno") &&
           check(knix, "run", program, 0, "", "", "realtime\0signals\0preserve\0each\0payload\0and\0standard\0signals\0retain\0the\0first\0payload") &&
           check(knix, "run", program, 0, "", "", "queued\0signals\0respect\0process\0and\0thread\0addresses\0and\0reserved\0code\0rules\0for\0children") &&
           check(knix, "run", program, 0, "", "", "a\0directed\0queued\0signal\0reaches\0the\0named\0guest\0thread\0and\0its\0installed\0handler\0unchanged") &&
           check(knix, "run", program, 0, "", "", "user\0records\0with\0the\0timer\0code\0keep\0their\0payload\0independently\0of\0the\0actual\0timer\0state");
}

fn check_signal_stack(knix: const u8[:], fixture: const u8[:]) -> bool {
    let program = beside(fixture, "signal-stack-x86-64.elf");
    let exec_grant = str("--ro\0/signal-stack\0", program, "\0");
    return check(knix, "run", program, 0, "", "", "") &&
           check(knix, "run", program, 0, "", "", "nested") &&
           check(knix, "run", program, 0, "", "", "nested\0autodisarm") &&
           check(knix, "run", program, 0, "", "", "fork\0and\0thread") &&
           check(knix, "run", program, 0, "", exec_grant, "/signal-stack\0exec\0clears\0registration") &&
           check(knix, "run", program, 139, "", "", "nested\0overflow\0within\0the\0writable\0mapping") &&
           check(knix, "run", program, 139, "", "", "delivery\0after\0the\0registered\0stack\0loses\0write\0access");
}

fn check_synchronous_faults(knix: const u8[:], fixture: const u8[:]) -> bool {
    let program = beside(fixture, "guest-faults-x86-64.elf");
    var directory: u8[>..] = [];
    if !temp_dir(directory) { return false; }
    let host = str(directory[..], "/knix-fault-file-", getpid(), "-", random_seed(), ".data");
    defer delete_file(host);
    if !write_file(host, "x") { return false; }
    let grant = str("--ro\0/fault-data\0", host, "\0");
    return check(knix, "run", program, 0, "", "", "") &&
           check(knix, "run", program, 0, "", "", "floating") &&
           check(knix, "run", program, 0, "", "", "page\0faults") &&
           check(knix, "run", program, 0, "", "", "explicit\0CPU\0traps") &&
           check(knix, "run", program, 0, "", grant, "/fault-data\0file\0backing\0fault") &&
           check(knix, "run", program, 136, "", "", "blocked\0synchronous\0arithmetic\0fault\0terminates") &&
           check(knix, "run", program, 136, "", "", "ignored\0synchronous\0arithmetic\0fault\0still\0terminates") &&
           check(knix, "run", program, 132, "", "", "the\0guest\0decoder\0rejects\0instructions\0outside\0its\0profile");
}

fn check_sleep(knix: const u8[:], fixture: const u8[:]) -> bool {
    let program = beside(fixture, "readiness-x86-64.elf");
    return check(knix, "run", program, 0, "", "", "sleep") &&
           check(knix, "run", program, 0, "", "", "sleep\0relative") &&
           check(knix, "run", program, 0, "", "", "sleep\0absolute\0signal") &&
           check(knix, "run", program, 0, "", "", "sleep\0relative\0bad\0remainder") &&
           check(knix, "run", program, 0, "", "", "sleep\0stop\0wait\0and\0continue") &&
           check(knix, "run", program, 0, "", "", "sleep\0on\0two\0threads\0at\0once");
}

fn check_cpu_time(knix: const u8[:], fixture: const u8[:]) -> bool {
    let program = beside(fixture, "cpu-time-x86-64.elf");
    return check(knix, "run", program, 0, "", "", "") &&
           check(knix, "run", program, 0, "", "", "child") &&
           check(knix, "run", program, 0, "", "", "guest\0thread");
}

fn check_division(knix: const u8[:], fixture: const u8[:]) -> bool {
    let program = beside(fixture, "divide-x86-64.elf");
    return check(knix, "run", program, 42, "", "", "") &&
           check(knix, "run", program, 136, "", "", "zero") &&
           check(knix, "run", program, 136, "", "", "quotient\0overflow") &&
           check(knix, "run", program, 139, "", "", "bad\0memory\0operand");
}

fn check_job_control(knix: const u8[:], fixture: const u8[:]) -> bool {
    let job = beside(fixture, "job-control-x86-64.elf");
    let grant = str("--ro\0/job\0", job, "\0");
    return check_output(knix, job, "guest process group and signals passed\n", 42, grant, "");
}

fn check_vfork(knix: const u8[:], fixture: const u8[:]) -> bool {
    let program = beside(fixture, "vfork-x86-64.elf");
    let grant = str("--ro\0/target\0", program, "\0");
    return check_output(knix, program, "guest vfork shared memory and exec passed\n", 42, grant, "");
}

fn check_address_space_replacement(fixture: const u8[:]) -> bool {
    let start: u64 = 0x510000000000;
    let page = knix_execution::PAGE_SIZE;
    let hidden = start + page * 2;
    let executable = hidden + page;
    var mappings = knix_windows_space::Mappings {};
    defer knix_windows_space::release(mappings);
    if !knix_windows_space::reserve(mappings, knix_execution::PageRange { start, start + page * 4 }) ||
       !knix_windows_space::commit(start, page) || !knix_windows_space::commit(hidden, page * 2) { return false; }
    let value: u64 = 0x123456789abcdef0;
    knix_win::copy_native_words(start, value, 8);
    knix_win::copy_native_words(hidden, value, 8);
    knix_win::copy_native_words(executable, value, 8);
    let hidden_page = knix_execution::PageRange { hidden, executable };
    let executable_page = knix_execution::PageRange { executable, executable + page };
    if !knix_windows_pages::protect(hidden_page, 0) ||
       !knix_windows_pages::protect(executable_page, knix_execution::CAN_READ | knix_execution::CAN_EXEC) { return false; }

    var candidate = knix_windows_exec::Executable {};
    var code = knix_x64_code::CodeMap {};
    let files = knix_resources::VirtualFiles {};
    var args: u8[4] = [97, 114, 103, 0];
    if !read_file(fixture, candidate.image) || knix_windows_exec::prepare(candidate, code, files, args[..], []) != 0 {
        return false;
    }
    // Deliberately fail the new arena reservation after the candidate image has been mapped.
    let arena = knix_execution::ARENA_START;
    let blocker = knix_win::virtual_alloc(arena, page, knix_windows_space::MEM_RESERVE, 1);
    if blocker == 0 { return false; }
    defer knix_win::virtual_free(blocker, 0, knix_windows_space::MEM_RELEASE);
    if blocker != arena || knix_windows_space::replace(mappings, candidate, code) != .Unavailable { return false; }

    var info = knix_win::MemoryInfo {};
    let info_size = knix_windows_space::MEMORY_INFO_BYTES;
    if knix_win::query_memory(start + page, info, info_size) != info_size ||
       info.state != knix_windows_space::MEM_RESERVE || info.allocation != start ||
       knix_win::query_memory(hidden, info, info_size) != info_size || info.protection != 1 ||
       knix_win::query_memory(executable, info, info_size) != info_size || info.protection != 2 { return false; }
    if !knix_windows_pages::protect(hidden_page, knix_execution::CAN_READ) { return false; }
    var actual: u64 = 0;
    for address in [start, hidden, executable] {
        knix_win::read_native_words(actual, address, 8);
        if actual != value { return false; }
    }
    return true;
}

fn check_directories(knix: const u8[:], fixture: const u8[:]) -> bool {
    var directory: u8[>..] = [];
    if !temp_dir(directory) { return false; }
    let path = str(directory[..], "/knix-dir-", getpid(), "-", random_seed(), ".input");
    if !write_file(path, "a") { return false; }
    defer delete_file(path);
    let grants = str("--ro\0/tree/top\0", path, "\0--ro\0/tree/sub/one\0", path, "\0--ro\0/tree/sub/two\0", path, "\0");
    return check_output(knix, beside(fixture, "directories-x86-64.elf"), "guest directory snapshots passed\n",
                        42, grants, "/tree\0guest");
}

fn check_stdin(knix: const u8[:], fixture: const u8[:]) -> bool {
    var directory: u8[>..] = [];
    if !temp_dir(directory) { return false; }
    let path = str(directory[..], "/knix-stdin-", getpid(), "-", random_seed(), ".input");
    defer delete_file(path);
    let guest = beside(fixture, "stdin-x86-64.elf");
    let input = str("--stdin\0", path, "\0");
    let grants = str(input, "--ro\0/input\0", path, "\0");
    return check(knix, "run", guest, 42, "", "", "") && write_file(path, "") &&
           check(knix, "run", guest, 42, "", input, "empty") && write_file(path, "abcde") &&
           check(knix, "run", guest, 42, "", grants, "descriptor\0checks");
}

fn check_pages(knix: const u8[:], fixture: const u8[:]) -> bool {
    var directory: u8[>..] = [];
    if !temp_dir(directory) { return false; }
    let path = str(directory[..], "/knix-pages-", getpid(), "-", random_seed(), ".input");
    if !write_file(path, "abcdef") { return false; }
    defer delete_file(path);
    let grant = str("--ro\0/input\0", path, "\0");
    return check_output(knix, beside(fixture, "pages-x86-64.elf"), "ok", 0) &&
           check_output(knix, beside(fixture, "file-pages-x86-64.elf"), "private file mapping passed\n", 0, grant, "/input") &&
           check(knix, "run", beside(fixture, "file-bus-x86-64.elf"), 135, "", grant, "/input") &&
           check(knix, "run", beside(fixture, "protected-page-x86-64.elf"), 139);
}

fn entry_segment(image: const u8[:]) -> knix_execution::LoadSegment {
    var plan = knix_execution::LoadPlan {};
    var link = knix_elf::LinkInfo {};
    if knix_elf::plan_elf(image, plan, link, knix_elf::EXECUTABLE_BIAS) != 0 { return knix_execution::LoadSegment {}; }
    for segment in plan.segments {
        if (segment.permissions & knix_execution::CAN_EXEC) != 0 && segment.address.value == plan.entry.value { return segment; }
    }
    return knix_execution::LoadSegment {};
}

fn replace_text(image: u8[:], segment: knix_execution::LoadSegment, code: const u8[:]) -> bool {
    if segment.file_size < ((code.len + 2) as u64) { return false; }
    let start = segment.file_offset as i64;
    let size = segment.file_size as i64;
    for i in size { image[start + i] = 0x90; }
    for byte, i in code { image[start + i] = byte; }
    image[start + size - 2] = 0x0f;
    image[start + size - 1] = 0x0b;
    return true;
}

fn check_deferred_code(knix: const u8[:], template: const u8[:]) -> bool {
    var directory: u8[>..] = [];
    var program: u8[>..] = [];
    if !temp_dir(directory) || !read_file(template, program) { return false; }
    let text = entry_segment(program[..]);
    // Jump over UD1, then use write to read its original bytes through the ELF mapping.
    var code: u8[>..] = [];
    code.append("\xeb\x03\x0f\xb9\xc0\xb8\x01\x00\x00\x00\xbf\x01\x00\x00\x00");
    code.append("\x48\x8d\x35\xec\xff\xff\xff\xba\x03\x00\x00\x00\x0f\x05");
    code.append("\xbf\x2a\x00\x00\x00\xb8\x3c\x00\x00\x00\x0f\x05\x0f\x0b");
    let path = str(directory[..], "/knix-deferred-", getpid(), "-", random_seed(), ".elf");
    defer delete_file(path);
    if !replace_text(program[..], text, code[..]) || !write_file(path, program[..]) ||
       !check_output(knix, path, "\x0f\xb9\xc0") { return false; }
    // Reaching the unsupported instruction or entering the jump operand must stop execution.
    let displacement = (text.file_offset as i64) + 1;
    program[displacement] = 0;
    if !write_file(path, program[..]) || !check(knix, "run", path, 132) { return false; }
    program[displacement] = 255;
    return write_file(path, program[..]) && check(knix, "run", path, 139);
}

fn check_vector_memory(knix: const u8[:], template: const u8[:]) -> bool {
    var directory: u8[>..] = [];
    var program: u8[>..] = [];
    if !temp_dir(directory) || !read_file(template, program) { return false; }
    let text = entry_segment(program[..]);
    var code: u8[>..] = [];
    // RDSSP preserves RAX with guest shadow stacks disabled. Write its bytes beside a sentinel.
    code.append("\x48\xb8abcdefgh\xf3\x48\x0f\x1e\xc8\x66\x48\x0f\x6e\xc0\x48\x83\xec\x40");
    code.append("\xc6\x44\x24\x09\x7a\x66\x0f\xd6\x44\x24\x01");
    // Compare XMM0 with the same bytes and a zero upper word stored on the stack.
    code.append("\x48\x89\x44\x24\x10\x48\xc7\x44\x24\x18\x00\x00\x00\x00");
    code.append("\x66\x0f\x74\x44\x24\x10\x66\x0f\xd7\xc0\x3d\xff\xff\x00\x00\x75\x00");
    let compare_failed = code.len - 1;
    // Restore the original vector, then select the smaller byte at each lane.
    code.append("\x66\x0f\x6f\x44\x24\x10\xc6\x44\x24\x10\x41\x66\x0f\xda\x44\x24\x10");
    code.append("\x66\x0f\xd6\x44\x24\x01");
    // Use writev with separate vectors for the stored bytes and the sentinel.
    code.append("\x48\x8d\x74\x24\x01\x48\x89\x74\x24\x20\x48\xc7\x44\x24\x28\x08\x00\x00\x00");
    code.append("\x48\x8d\x74\x24\x09\x48\x89\x74\x24\x30\x48\xc7\x44\x24\x38\x01\x00\x00\x00");
    code.append("\xbf\x01\x00\x00\x00\x48\x8d\x74\x24\x20\xba\x02\x00\x00\x00\xb8\x14\x00\x00\x00\x0f\x05");
    code.append("\xbf\x2a\x00\x00\x00\xb8\x3c\x00\x00\x00\x0f\x05\x0f\x0b");
    code[compare_failed] = (code.len - 3 - compare_failed) as u8;
    let path = str(directory[..], "/knix-vector-", getpid(), "-", random_seed(), ".elf");
    defer delete_file(path);
    return replace_text(program[..], text, code[..]) && write_file(path, program[..]) &&
           check_output(knix, path, "Abcdefghz");
}

fn check_atomic_memory(knix: const u8[:], template: const u8[:]) -> bool {
    var directory: u8[>..] = [];
    var program: u8[>..] = [];
    if !temp_dir(directory) || !read_file(template, program) { return false; }
    let text = entry_segment(program[..]);
    var code: u8[>..] = [];
    var failures: i64[..9] = [];
    // Memory begins at 7, the proposed value is 9, and the first comparison expects 3.
    code.append("\x48\x83\xec\x10\xc7\x04\x24\x07\x00\x00\x00\xba\x09\x00\x00\x00\xb8\x03\x00\x00\x00");
    code.append("\xf0\x0f\xb1\x14\x24\x74\x00");
    failures.push(code.len - 1);
    code.append("\x83\xf8\x07\x75\x00");
    failures.push(code.len - 1);
    code.append("\xf0\x0f\xb1\x14\x24\x75\x00");
    failures.push(code.len - 1);
    code.append("\x87\x04\x24\x83\xf8\x09\x75\x00");
    failures.push(code.len - 1);
    code.append("\x83\x3c\x24\x07\x75\x00");
    failures.push(code.len - 1);
    // XADD returns the old word and sets carry and zero when the sum wraps.
    code.append("\xb8\xf9\xff\xff\xff\xf0\x0f\xc1\x04\x24\x75\x00");
    failures.push(code.len - 1);
    code.append("\x73\x00");
    failures.push(code.len - 1);
    code.append("\x83\xf8\x07\x75\x00");
    failures.push(code.len - 1);
    code.append("\x83\x3c\x24\x00\x75\x00");
    failures.push(code.len - 1);
    code.append("\xbf\x2a\x00\x00\x00\xeb\x05");
    let failed = code.len;
    code.append("\xbf\x63\x00\x00\x00\xb8\x3c\x00\x00\x00\x0f\x05\x0f\x0b");
    for jump in failures { code[jump] = (failed - jump - 1) as u8; }
    let path = str(directory[..], "/knix-atomic-", getpid(), "-", random_seed(), ".elf");
    defer delete_file(path);
    return replace_text(program[..], text, code[..]) && write_file(path, program[..]) && check(knix, "run", path, 42);
}

fn check_memory_multiply(knix: const u8[:], template: const u8[:]) -> bool {
    var directory: u8[>..] = [];
    var program: u8[>..] = [];
    if !temp_dir(directory) || !read_file(template, program) { return false; }
    let text = entry_segment(program[..]);
    var code: u8[>..] = [];
    var failures: i64[..9] = [];
    // Signed overflow of a 32-bit memory value multiplied by an 8-bit immediate.
    code.append("\x48\x83\xec\x10\xc7\x04\x24\xff\xff\xff\x7f\x6b\x04\x24\x02\x71\x00");
    failures.push(code.len - 1);
    code.append("\x73\x00");
    failures.push(code.len - 1);
    code.append("\x83\xf8\xfe\x75\x00");
    failures.push(code.len - 1);
    // A negative 32-bit immediate sign-extends before the 64-bit multiplication.
    code.append("\x48\xc7\x04\x24\xfe\xff\xff\xff\x48\x69\x1c\x24\xfd\xff\xff\xff\x70\x00");
    failures.push(code.len - 1);
    code.append("\x72\x00");
    failures.push(code.len - 1);
    code.append("\x48\x83\xfb\x06\x75\x00");
    failures.push(code.len - 1);
    // The 16-bit form preserves the upper bits of its destination.
    code.append("\xb8\x00\x00\x34\x12\x66\xc7\x04\x24\xff\x7f\x66\x69\x04\x24\x02\x00\x71\x00");
    failures.push(code.len - 1);
    code.append("\x73\x00");
    failures.push(code.len - 1);
    code.append("\x3d\xfe\xff\x34\x12\x75\x00");
    failures.push(code.len - 1);
    code.append("\xbf\x2a\x00\x00\x00\xeb\x05");
    let failed = code.len;
    code.append("\xbf\x63\x00\x00\x00\xb8\x3c\x00\x00\x00\x0f\x05\x0f\x0b");
    for jump in failures { code[jump] = (failed - jump - 1) as u8; }
    let path = str(directory[..], "/knix-imul-", getpid(), "-", random_seed(), ".elf");
    defer delete_file(path);
    if !replace_text(program[..], text, code[..]) || !write_file(path, program[..]) || !check(knix, "run", path, 42) {
        return false;
    }
    // imul eax,[rdi],2 with a null source must raise a guest memory fault.
    let fault = "\x31\xff\x6b\x07\x02\xbf\x2a\x00\x00\x00\xb8\x3c\x00\x00\x00\x0f\x05";
    return replace_text(program[..], text, fault) && write_file(path, program[..]) && check(knix, "run", path, 139);
}

fn check_fx_state(knix: const u8[:], template: const u8[:]) -> bool {
    var directory: u8[>..] = [];
    var program: u8[>..] = [];
    if !temp_dir(directory) || !read_file(template, program) { return false; }
    let text = entry_segment(program[..]);
    var code: u8[>..] = [];
    code.append("\x48\x81\xec\x10\x02\x00\x00\x48\xb8abcdefgh\x66\x48\x0f\x6e\xc0");
    // Save XMM0 with a sentinel in the software-owned part of the FX area, clobber it, and restore it.
    code.append("\xc6\x84\x24\xff\x01\x00\x00\x7a\x0f\xae\x04\x24\x66\x0f\xef\xc0\x0f\xae\x0c\x24");
    code.append("\x66\x48\x0f\x7e\xc0\x48\xbaabcdefgh\x48\x39\xd0\x75\x00");
    let register_failed = code.len - 1;
    code.append("\x80\xbc\x24\xff\x01\x00\x00\x7a\x75\x00");
    let sentinel_failed = code.len - 1;
    code.append("\xbf\x2a\x00\x00\x00\xeb\x05");
    let failed = code.len;
    code.append("\xbf\x63\x00\x00\x00\xb8\x3c\x00\x00\x00\x0f\x05\x0f\x0b");
    code[register_failed] = (failed - register_failed - 1) as u8;
    code[sentinel_failed] = (failed - sentinel_failed - 1) as u8;
    let path = str(directory[..], "/knix-fx-", getpid(), "-", random_seed(), ".elf");
    defer delete_file(path);
    return replace_text(program[..], text, code[..]) && write_file(path, program[..]) && check(knix, "run", path, 42);
}

fn mapped_call(program: u8[>..]&, text_offset: u64, revoke: bool) {
    program.clear();
    // Open argv[1] and keep the descriptor in R8D for mmap.
    program.append("\x48\x8b\x74\x24\x10\xb8\x01\x01\x00\x00\xbf\x9c\xff\xff\xff\x31\xd2\x0f\x05\x85\xc0\x78\x00");
    let open_failed = program.len - 1;
    // Map the executable file page using PROT_READ | PROT_EXEC and MAP_PRIVATE.
    program.append("\x41\x89\xc0\xb8\x09\x00\x00\x00\x31\xff\xbe\x00\x10\x00\x00\xba\x05\x00\x00\x00\x41\xba\x02\x00\x00\x00\x41\xb9\x00\x00\x00\x00");
    knix_stat::put_field(program[..], program.len - 4, text_offset & ~4095, 4);
    program.append("\x0f\x05\x48\x85\xc0\x78\x00");
    let map_failed = program.len - 1;
    var unmap_failed: i64 = 0;
    if revoke {
        // Preserve the mapping address in R12 while munmap runs.
        program.append("\x49\x89\xc4\x4c\x89\xe7\xb8\x0b\x00\x00\x00\xbe\x00\x10\x00\x00\x0f\x05\x85\xc0\x75\x00");
        unmap_failed = program.len - 1;
        program.append("\x4c\x89\xe0");
    }
    program.append("\x48\x05\x00\x00\x00\x00"); // Add the entry offset within the file page.
    knix_stat::put_field(program[..], program.len - 4, text_offset & 4095, 4);
    program.append("\x3e\xff\xd0\x89\xc7\xeb\x05"); // Call with NOTRACK and use the library result as the status.
    let fail = program.len;
    program.append("\xbf\x63\x00\x00\x00\xb8\x3c\x00\x00\x00\x0f\x05\x0f\x0b");
    program[open_failed] = (fail - open_failed - 1) as u8;
    program[map_failed] = (fail - map_failed - 1) as u8;
    if revoke { program[unmap_failed] = (fail - unmap_failed - 1) as u8; }
}

fn add_standalone_interpreter(library: u8[>..]&) -> bool {
    let headers = knix_elf::le64(library[..], 32) as i64;
    let count = knix_elf::le16(library[..], 56) as i64;
    for index in count {
        let header = headers + index * knix_elf::PROGRAM_HEADER_SIZE;
        if knix_elf::le32(library[..], header) != 0x6474e551 { continue; }
        let path = "/standalone-loader\0";
        let offset = library.len as u64;
        library.append(path);
        knix_stat::put_field(library[..], header, 3, 4);
        knix_stat::put_field(library[..], header + 4, 4, 4);
        knix_stat::put_field(library[..], header + 8, offset, 8);
        knix_stat::put_field(library[..], header + 32, path.len as u64, 8);
        knix_stat::put_field(library[..], header + 40, path.len as u64, 8);
        return true;
    }
    return false;
}

fn check_mapped_library(knix: const u8[:], program_template: const u8[:], library_template: const u8[:]) -> bool {
    var directory: u8[>..] = [];
    var program: u8[>..] = [];
    var library: u8[>..] = [];
    if !temp_dir(directory) || !read_file(program_template, program) || !read_file(library_template, library) { return false; }
    let program_text = entry_segment(program[..]);
    let library_text = entry_segment(library[..]);
    if !replace_text(library[..], library_text, "\xb8\x2a\x00\x00\x00\xc3") || !add_standalone_interpreter(library) { return false; }
    // A mapped shared object may have no process entry point.
    knix_stat::put_field(library[..], 24, 0, 8);
    let prefix = str(directory[..], "/knix-library-", getpid(), "-", random_seed());
    let program_path = str(prefix, ".elf");
    let library_path = str(prefix, ".so");
    defer delete_file(program_path);
    defer delete_file(library_path);
    if !write_file(library_path, library[..]) || !check(knix, "inspect", library_path, 2) { return false; }
    let grant = str("--ro\0/library.so\0", library_path, "\0");
    var code: u8[>..] = [];
    mapped_call(code, library_text.file_offset, false);
    if !replace_text(program[..], program_text, code[..]) || !write_file(program_path, program[..]) ||
       !check(knix, "run", program_path, 42, "", grant, "/library.so") { return false; }
    mapped_call(code, library_text.file_offset, true);
    if !replace_text(program[..], program_text, code[..]) || !write_file(program_path, program[..]) ||
       !check(knix, "run", program_path, 139, "", grant, "/library.so") { return false; }
    return replace_text(library[..], library_text, "\xeb\xff") && write_file(library_path, library[..]) &&
           check(knix, "run", program_path, 99, "", grant, "/library.so");
}

fn check_ro_dir(knix: const u8[:], program_template: const u8[:], library_template: const u8[:], files_program: const u8[:]) -> bool {
    var directory: u8[>..] = [];
    var program: u8[>..] = [];
    var library: u8[>..] = [];
    if !temp_dir(directory) || !read_file(program_template, program) || !read_file(library_template, library) { return false; }
    let root = str(directory[..], "/knix-ro-dir-", getpid(), "-", random_seed());
    let sub = str(root, "/sub");
    var root_wide: u16[32768] = [0; 32768];
    var sub_wide: u16[32768] = [0; 32768];
    let security = knix_win::SecurityAttributes {};
    if knix_win::utf8_to_wide(65001, 8, root[0], root.len as i32, root_wide[..], root_wide.len - 1) == 0 ||
       knix_win::utf8_to_wide(65001, 8, sub[0], sub.len as i32, sub_wide[..], sub_wide.len - 1) == 0 ||
       knix_win::create_directory(root_wide[..], security) == 0 { return false; }
    defer knix_win::remove_directory(root_wide[..]);
    if knix_win::create_directory(sub_wide[..], security) == 0 { return false; }
    defer knix_win::remove_directory(sub_wide[..]);

    let input_file = str(sub, "/input");
    let top_file = str(root, "/top");
    let one_file = str(sub, "/one");
    let two_file = str(sub, "/two");
    let lib_file = str(sub, "/lib.so");
    let probe_path = str(directory[..], "/knix-ro-probe-", getpid(), "-", random_seed(), ".elf");
    defer delete_file(input_file);
    defer delete_file(top_file);
    defer delete_file(one_file);
    defer delete_file(two_file);
    defer delete_file(lib_file);
    defer delete_file(probe_path);

    let program_text = entry_segment(program[..]);
    let library_text = entry_segment(library[..]);
    if !write_file(input_file, "abcdef") || !write_file(top_file, "a") ||
       !write_file(one_file, "a") || !write_file(two_file, "a") ||
       !replace_text(library[..], library_text, "\xb8\x2a\x00\x00\x00\xc3") || !add_standalone_interpreter(library) {
        return false;
    }
    knix_stat::put_field(library[..], 24, 0, 8);
    if !write_file(lib_file, library[..]) { return false; }

    // 1. Nested --ro-dir read/pread/seek/dup/fstat without --rw (broker-only RO mode + virtual ancestor /a).
    let grant = str("--ro-dir\0/a/b\0", root, "\0");
    if !check_output(knix, files_program, "file contracts passed\n", 0, grant, "/a/b/sub/input") { return false; }

    // 2. Directory listing, traversal, missing/../top -> ENOENT, and statfs over --ro-dir.
    if !check_output(knix, beside(program_template, "directories-x86-64.elf"), "guest directory snapshots passed\n",
                     42, str("--ro-dir\0/a/tree\0", root, "\0"), "/a/tree") { return false; }

    // 3. Executable .so mmap(PROT_READ | PROT_EXEC) inside a --ro-dir subdirectory.
    var code: u8[>..] = [];
    mapped_call(code, library_text.file_offset, false);
    if !replace_text(program[..], program_text, code[..]) || !write_file(probe_path, program[..]) ||
       !check(knix, "run", probe_path, 42, "", grant, "/a/b/sub/lib.so") { return false; }

    // 4. Write open on --ro-dir must fail with -EROFS (-30).
    let rofs_probe = "\x48\x8b\x74\x24\x10\xb8\x01\x01\x00\x00\xbf\x9c\xff\xff\xff\xba\x01\x00\x00\x00\x45\x31\xd2\x0f\x05\x48\x83\xf8\xe2\x75\x07\xbf\x2a\x00\x00\x00\xeb\x05\xbf\x63\x00\x00\x00\xb8\x3c\x00\x00\x00\x0f\x05\x0f\x0b";
    if !replace_text(program[..], program_text, rofs_probe) || !write_file(probe_path, program[..]) ||
       !check(knix, "run", probe_path, 42, "", grant, "/a/b/top") { return false; }

    // 5. Overlapping --ro-dir / --ro / --rw / /dev mounts must be rejected with exit 126.
    return check(knix, "run", program_template, 126, "", str(grant, "--ro-dir\0/a/b/c\0", sub, "\0"), "") &&
           check(knix, "run", program_template, 126, "", str(grant, "--ro\0/a/b/x\0", top_file, "\0"), "") &&
           check(knix, "run", program_template, 126, "", str("--rw\0", root, "\0--ro-dir\0/work\0", sub, "\0"), "") &&
           check(knix, "run", program_template, 126, "", str("--ro-dir\0/dev/sub\0", root, "\0"), "");
}

fn check_guest_stops(knix: const u8[:], input: const u8[:]) -> bool {
    var image: u8[>..] = [];
    var directory: u8[>..] = [];
    if !read_file(input, image) || !temp_dir(directory) { return false; }
    var plan = knix_execution::LoadPlan {};
    var link = knix_elf::LinkInfo {};
    if knix_elf::plan_elf(image[..], plan, link, knix_elf::EXECUTABLE_BIAS) != 0 { return false; }
    for segment in plan.segments {
        if (segment.permissions & knix_execution::CAN_EXEC) == 0 { continue; }
        if segment.file_size < 12 || plan.entry.value != segment.address.value { return false; }
        let begin = segment.file_offset as i64;
        let end = begin + (segment.file_size as i64);
        for i in end - begin { image[begin + i] = 0x90; }
        image[end - 2] = 0x0f;
        image[end - 1] = 0x0b;
        let path = str(directory[..], "/knix-guest-", getpid(), "-", random_seed(), ".elf");
        defer delete_file(path);
        // A short jump into an operand, an original UD2, and a native self-loop.
        let direct = ["\xeb\xff", "\x0f\x0b", "\xeb\xfe"];
        let statuses: i32[3] = [126, 132, 124];
        for i in direct.len {
            image[begin] = direct[i][0];
            image[begin + 1] = direct[i][1];
            if !write_file(path, image[..]) || !check(knix, "run", path, statuses[i]) { return false; }
        }
        // LEA RAX,[RIP+1]; JMP RAX. The computed target falls inside the JMP.
        let indirect: const u8[:] = "\x48\x8d\x05\x01\x00\x00\x00\xff\xe0";
        for byte, i in indirect { image[begin + i] = byte; }
        if !write_file(path, image[..]) || !check(knix, "run", path, 139) { return false; }
        // MOV byte ptr [RIP-7],0x90. The first byte of text is read-execute.
        let text_write: const u8[:] = "\xc6\x05\xf9\xff\xff\xff\x90";
        for byte, i in text_write { image[begin + i] = byte; }
        // Remove the indirect jump after this test instruction.
        image[begin + 7] = 0x90;
        image[begin + 8] = 0x90;
        return write_file(path, image[..]) && check(knix, "run", path, 139);
    }
    return false;
}

fn check_pi_requeue(knix: const u8[:], seed: const u8[:]) -> bool {
    let fixture = beside(seed, "futex-pi-requeue-x86-64.elf");
    let modes = ["", "free", "clocks", "before", "after", "timeout", "shared", "partial", "owner", "idle"];
    for mode in modes {
        if !check(knix, "run", fixture, 0, "", "", mode) { return false; }
    }
    return true;
}

fn check_scheduling(knix: const u8[:], seed: const u8[:]) -> bool {
    let fixture = beside(seed, "scheduling-x86-64.elf");
    let root = str("--uid\0", "0\0");
    return check(knix, "run", fixture, 0, "", "", "") &&
           check(knix, "run", fixture, 0, "", "", "denied") &&
           check(knix, "run", fixture, 0, "", root, "fifo") &&
           check(knix, "run", fixture, 0, "", root, "round-robin") &&
           check(knix, "run", fixture, 0, "", root, "clone") &&
           check(knix, "run", fixture, 0, "", root, "priority-wake") &&
           check(knix, "run", fixture, 0, "", str(root, "--ro\0/sched-self\0", fixture, "\0"), "exec");
}

fn check_cpu_placement(knix: const u8[:], seed: const u8[:]) -> bool {
    let fixture = beside(seed, "cpu-placement-x86-64.elf");
    return check(knix, "run", fixture, 0, "", "", "guest-placement") &&
           check(knix, "run", fixture, 0, "", "", "") &&
           check(knix, "run", fixture, 0, "", "", "utilization") &&
           check(knix, "run", fixture, 0, "", str("--uid\0", "0\0"), "realtime");
}

fn check_deadline_inheritance(knix: const u8[:], seed: const u8[:]) -> bool {
    let fixture = beside(seed, "deadline-pi-x86-64.elf");
    let grants = str("--rlimit-rtprio\0", "40\0", "--sched-deadline\0");
    let modes = ["thread", "requeue", "p-order", "p-boost", "p-requeue"];
    for mode in modes {
        if !check(knix, "run", fixture, 0, "", grants, mode) { return false; }
    }
    return true;
}

fn check_guest_identity(knix: const u8[:], seed: const u8[:]) -> bool {
    let fixture = beside(seed, "identity-x86-64.elf");
    let runtime = beside(seed, "runtime-credentials-x86-64.elf");
    let custom = str("--uid\0", "4242\0", "--gid\0", "702\0");
    let root = str("--uid\0", "0\0", "--gid\0", "0\0");
    let runtime_root = str("--uid\0", "0\0", "--gid\0", "41\0");
    return check(knix, "run", fixture, 0, "", "", "") && check(knix, "run", fixture, 0, "", custom, "custom") &&
           check(knix, "run", fixture, 0, "", root, "root") &&
           check(knix, "run", runtime, 0, "", runtime_root, "");
}

fn main() {
    let argv = args();
    if argv.len != 8 {
        write_stderr("Usage: windows-admission-test KNIX STATIC_X86_64 STATIC_AARCH64 DYNAMIC_X86_64 MUSL_X86_64 INTERPRETER FILES_X86_64\n");
        exit(2);
    }
    let knix = argv[1];
    if !check_address_space_replacement(argv[2]) {
        write_stderr("Windows address space rollback failed\n");
        exit(1);
    }
    let terminal = beside(argv[2], "live-terminal-x86-64.elf");
    if !knix_fixture_host_terminal::check(knix, terminal, false) ||
       !knix_fixture_host_terminal::check(knix, terminal, false, true) ||
       !knix_fixture_host_terminal::check(knix, terminal, true) {
        write_stderr("Windows live terminal transport failed\n");
        exit(1);
    }
    if !check(knix, "inspect", argv[2], 0) || !check(knix, "admit", argv[2], 0) ||
       !check(knix, "admit", argv[3], 126) || !check(knix, "admit", argv[4], 126) ||
       !check(knix, "admit", knix, 126) || !check(knix, "--admission-worker", "", 125) ||
       !check_output(knix, argv[2], "hello from knix\n") ||
       !check_output(knix, argv[2], "hello from knix\n", 42, "--mem-limit\0128\0--max-fds\0128\0--max-procs\012\0") ||
       !check_linking(knix, argv[4], argv[6], argv[3]) ||
       !check_output(knix, argv[5], "static ELF with TLS passed\n") ||
       !check_output(knix, beside(argv[2], "clocks-x86-64.elf"), "clock contracts passed\n", 42, "", "") ||
       !check_cpu_time(knix, argv[2]) ||
       !check_output(knix, beside(argv[2], "entropy-x86-64.elf"), "entropy contracts passed\n", 42, "", "") ||
       !check_output(knix, beside(argv[2], "cwd-x86-64.elf"), "/", 42, "", "") ||
       !check_stdin(knix, argv[2]) ||
       !check(knix, "run", beside(argv[2], "pipes-x86-64.elf"), 42, "", "", "") ||
       !check(knix, "run", beside(argv[2], "pipes-x86-64.elf"), 124, "", "", "block") ||
       !check(knix, "run", beside(argv[2], "pipes-x86-64.elf"), 124, "", "", "block\0full\0writer") ||
       !check(knix, "run", beside(argv[2], "pipes-x86-64.elf"), 141, "", "", "default\0SIGPIPE") ||
       !check(knix, "run", beside(argv[2], "pipe-threads-x86-64.elf"), 42, "", "", "") ||
       !check(knix, "run", beside(argv[2], "pipe-threads-x86-64.elf"), 42, "", "", "eof") ||
       !check(knix, "run", beside(argv[2], "pipe-threads-x86-64.elf"), 42, "", "", "vector") ||
       !check(knix, "run", beside(argv[2], "pipe-threads-x86-64.elf"), 42, "", "", "interrupt") ||
       !check(knix, "run", beside(argv[2], "pipe-threads-x86-64.elf"), 42, "", "", "restart") ||
       !check(knix, "run", beside(argv[2], "pipe-threads-x86-64.elf"), 42, "", "", "broken") ||
       !check(knix, "run", beside(argv[2], "signals-x86-64.elf"), 42, "", "", "") ||
       !check(knix, "run", beside(argv[2], "signals-x86-64.elf"), 139, "", "", "invalid-context") ||
       !check_output(knix, beside(argv[2], "clone3-x86-64.elf"), "guest clone3 threads and ABI passed\n", 42, "", "") ||
       !check_output(knix, beside(argv[2], "pthread-x86-64.elf"), "guest pthread condition and join passed\n", 42, "", "") ||
       !check_output(knix, beside(argv[2], "robust-mutex-x86-64.elf"), "guest robust futex recovery passed\n", 42, "", "") ||
       !check_output(knix, beside(argv[2], "robust-mutex-x86-64.elf"), "guest robust futex recovery passed\n", 42, "", "pending") ||
       !check_output(knix, beside(argv[2], "robust-mutex-x86-64.elf"), "guest robust futex recovery passed\n", 42, "", "pending-unlock") ||
       !check(knix, "run", beside(argv[2], "futex-interrupt-x86-64.elf"), 42, "", "", "") ||
       !check(knix, "run", beside(argv[2], "futex-interrupt-x86-64.elf"), 42, "", "", "restart") ||
       !check(knix, "run", beside(argv[2], "thread-slice-x86-64.elf"), 42, "", "", "") ||
       !check_exec(knix, argv[2]) || !check_processes(knix, argv[2]) || !check_job_control(knix, argv[2]) ||
       !check_vfork(knix, argv[2]) ||
       !check_output(knix, beside(argv[2], "terminal-x86-64.elf"),
                     "guest pseudoterminal and job control passed\n", 42, "", "") ||
       !check_output(knix, beside(argv[2], "readiness-x86-64.elf"),
                     "guest descriptor readiness, epoll and signal masks passed\n", 42, "", "") ||
       !check_sleep(knix, argv[2]) ||
       !check_timers(knix, argv[2]) || !check_signal_stack(knix, argv[2]) || !check_synchronous_faults(knix, argv[2]) ||
       !check(knix, "run", beside(argv[2], "signalfd-x86-64.elf"), 0, "", "", "") ||
       !check(knix, "run", beside(argv[2], "eventfd-x86-64.elf"), 0, "", "", "") ||
       !check(knix, "run", beside(argv[2], "timerfd-x86-64.elf"), 0, "", "", "") ||
       !check(knix, "run", beside(argv[2], "unix-sockets-x86-64.elf"), 0, "", "", "") ||
       !check(knix, "run", beside(argv[2], "netlink-x86-64.elf"), 0, "", "", "") ||
       !check(knix, "run", beside(argv[2], "netlink-x86-64.elf"), 0, "", "--net\0loopback\0", "loopback") ||
       !check(knix, "run", beside(argv[2], "netlink-x86-64.elf"), 0, "", "--net\0online\0", "online") ||
       !check(knix, "run", beside(argv[2], "netlink-x86-64.elf"), 0, "", "--net\0online\0--block-private\0", "restricted") ||
       !check(knix, "run", beside(argv[2], "pidfd-x86-64.elf"), 0, "", "", "") ||
       !check(knix, "run", beside(argv[2], "clone-pidfd-x86-64.elf"), 0, "", "", "") ||
       !check(knix, "run", beside(argv[2], "pidfd-getfd-x86-64.elf"), 0, "", "", "") ||
       !check(knix, "run", beside(argv[2], "futex-requeue-x86-64.elf"), 0, "", "", "") ||
       !check(knix, "run", beside(argv[2], "futex-wake-op-x86-64.elf"), 0, "", "", "") ||
       !check(knix, "run", beside(argv[2], "futex-waitv-x86-64.elf"), 0, "", "", "") ||
       !check(knix, "run", beside(argv[2], "futex-waitv-x86-64.elf"), 0, "", "", "private") ||
       !check(knix, "run", beside(argv[2], "futex2-x86-64.elf"), 0, "", "", "") ||
       !check(knix, "run", beside(argv[2], "futex2-x86-64.elf"), 0, "", "", "thread") ||
       !check(knix, "run", beside(argv[2], "futex2-x86-64.elf"), 0, "", "", "interrupt") ||
       !check(knix, "run", beside(argv[2], "futex2-x86-64.elf"), 0, "", "", "restart") ||
       !check(knix, "run", beside(argv[2], "futex2-x86-64.elf"), 0, "", "", "flags") ||
       !check(knix, "run", beside(argv[2], "futex2-x86-64.elf"), 0, "", "", "legacy") ||
       !check(knix, "run", beside(argv[2], "futex2-x86-64.elf"), 0, "", "", "absolute") ||
       !check(knix, "run", beside(argv[2], "futex2-x86-64.elf"), 0, "", "", "wake-count") ||
       !check(knix, "run", beside(argv[2], "futex-pi-x86-64.elf"), 0, "", "", "") ||
       !check(knix, "run", beside(argv[2], "futex-pi-x86-64.elf"), 0, "", "", "owner") ||
       !check(knix, "run", beside(argv[2], "futex-pi-x86-64.elf"), 0, "", "", "shared") ||
       !check(knix, "run", beside(argv[2], "futex-pi-x86-64.elf"), 0, "", "", "dead-shared") ||
       !check(knix, "run", beside(argv[2], "futex-pi-x86-64.elf"), 0, "", str("--uid\0", "0\0"), "chain") ||
       !check_pi_requeue(knix, argv[2]) ||
       !check_scheduling(knix, argv[2]) ||
       !check_cpu_placement(knix, argv[2]) ||
       !check_deadline_inheritance(knix, argv[2]) || !check_guest_identity(knix, argv[2]) ||
       !check(knix, "run", beside(argv[2], "shared-futex-x86-64.elf"), 0, "", "", "") ||
       !check_snapshot(knix, argv[7]) || !check_directories(knix, argv[2]) || !check_workspace(knix, argv[2]) ||
       !check_ro_dir(knix, argv[2], argv[6], argv[7]) ||
       !check_pages(knix, argv[2]) || !check_mapped_library(knix, argv[2], argv[6]) ||
       !check_deferred_code(knix, argv[2]) || !check_vector_memory(knix, argv[2]) ||
       !check(knix, "run", beside(argv[2], "sse-x86-64.elf"), 42, "", "", "") ||
       !check(knix, "run", beside(argv[2], "sse-x86-64.elf"), 139, "", "", "fault") ||
       !check(knix, "run", beside(argv[2], "sse-x86-64.elf"), 136, "", "", "unmasked\0exception") ||
       !check_atomic_memory(knix, argv[2]) || !check_memory_multiply(knix, argv[2]) || !check_division(knix, argv[2]) ||
       !check(knix, "run", beside(argv[2], "isa-o20-x86-64.elf"), 42, "", "", "") ||
       !check(knix, "run", beside(argv[2], "isa-o20-x86-64.elf"), 139, "", "", "unaligned") ||
       !check_fx_state(knix, argv[2]) ||
       !check_guest_stops(knix, argv[2]) { exit(1); }
    print("Windows AppContainer ELF admission and execution passed");
}
