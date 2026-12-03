import platform.host_file;
import os;
import platform.linux_file;
import platform.linux_host_signal;
import platform.linux_kernel;
import platform.linux_signal;
import platform.linux_syscall;
import platform.linux_trace;

namespace knix_linux_startup;

// The startup memfd contains this fixed header, followed by image, stack, and files.
let MAX_MAPPINGS: i64 = 32;
let MAX_BACKINGS: i64 = 16;
let INPUT_FD: i32 = 3;
let BACKING_FD: u64 = 4;
let MAX_IMAGE: i64 = 16 * 1024 * 1024;
let MAX_FILE_BYTES: i64 = 8 * 1024 * 1024;
let PATH_BYTES: i64 = 4096;
let ERR_NAME_TOO_LONG: i32 = -36;
let ERR_NOEXEC: i32 = -8;
let WORKER_ERROR: i32 = 125;
let SET_FD_FLAGS: u64 = 2;
let RLIMIT_CORE: u64 = 4;

struct Mapping {
    address: u64 = 0,
    memory_size: u64 = 0,
    file_offset: u64 = 0,
    file_size: u64 = 0,
    flags: u64 = 0,
}

struct Backing {
    offset: u64 = 0,
    length: u64 = 0,
}

struct Startup {
    parent: u64 = 0,
    stack_base: u64 = 0,
    stack_size: u64 = 0,
    stack_pointer: u64 = 0,
    stack_bytes: u64 = 0,
    image_bytes: u64 = 0,
    count: u64 = 0,
    file_bytes: u64 = 0,
    file_count: u64 = 0,
    mappings: Mapping[MAX_MAPPINGS] = [Mapping {}; MAX_MAPPINGS],
    files: Backing[MAX_BACKINGS] = [Backing {}; MAX_BACKINGS],
}

extern fn knix_linux_worker_fork() -> i32;
extern fn exit_child(code: i32) = "_Exit";

fn worker_path(path: u8[:]) -> i32 {
    let executable = knix_linux_kernel::buffer_address("/proc/self/exe\x00");
    let output = knix_linux_kernel::buffer_address(path);
    let length = knix_linux_kernel::invoke(knix_linux_kernel::number(267, 78), knix_linux_file::AT_FDCWD as! u64,
                                          executable, output, (path.len - 1) as u64);
    if length < 0 { return length as i32; }
    if length >= path.len - 1 { return ERR_NAME_TOO_LONG; }
    var directory = length;
    while directory > 0 && path[directory - 1] != 47 { directory -= 1; }
    let name = "knix-bootstrap";
    let end = directory + name.len;
    if directory == 0 || end >= path.len { return ERR_NAME_TOO_LONG; }
    for i in name.len { path[directory + i] = name[i]; }
    path[end] = 0;
    return (end + 1) as i32;
}

fn setup_descriptors(input: i32) -> bool {
    if input == INPUT_FD {
        if knix_linux_kernel::invoke(knix_linux_kernel::number(72, 25), input as u64, SET_FD_FLAGS) < 0 { return false; }
    } else if knix_linux_kernel::duplicate(input, INPUT_FD, 0) < 0 { return false; }
    let close_call = knix_linux_kernel::number(3, 57);
    for fd in INPUT_FD { knix_linux_kernel::invoke(close_call, fd as u64); }
    return knix_linux_kernel::invoke(knix_linux_kernel::number(436, 436), (INPUT_FD + 1) as u64, 0xffffffff) == 0;
}

// Between fork and exec the child uses fixed-size values and direct syscalls.
fn exec_child(path: const u8[:], input: i32) {
    if knix_linux_kernel::invoke(knix_linux_kernel::number(109, 154), 0, 0) < 0 || !setup_descriptors(input) ||
       knix_linux_host_signal::clear_mask() < 0 { return; }
    for number in 1..(knix_linux_signal::SIGNALS + 1) {
        if number == knix_linux_signal::KILL || number == knix_linux_signal::STOP { continue; }
        let reset = knix_linux_host_signal::reset(number);
        if reset < 0 && reset != knix_linux_trace::ERR_INVAL { return; }
    }
    if !knix_linux_kernel::set_limit(knix_linux_kernel::number(302, 261), RLIMIT_CORE, 0) ||
       !knix_linux_kernel::set_no_new_privileges(knix_linux_kernel::number(157, 167)) { return; }

    let executable = knix_linux_kernel::buffer_address(path);
    let arguments: u64[2] = [executable, 0];
    let environment: u64[1] = [0];
    let argv = knix_linux_kernel::buffer_address(bytes_of(arguments));
    let envp = knix_linux_kernel::buffer_address(bytes_of(environment));
    knix_linux_kernel::invoke(knix_linux_kernel::number(59, 221), executable, argv, envp);
}

fn spawn<Fork>(path: const u8[:], request: const Startup&, image: const u8[:], stack: const u8[:],
                files: const u8[:], fork: Fork) -> i32 {
    let input = knix_linux_file::memfd("knix-startup\x00");
    if input < 0 { return input; }
    defer knix_host_file::close(input);

    let header: Startup[1] = [request];
    for data in [bytes_of(header), image, stack, files] {
        let written = knix_linux_file::write_all(input, data);
        if written < 0 { return written; }
    }
    let sealed = knix_linux_file::add_seals(input, knix_linux_file::SNAPSHOT_SEALS);
    if sealed < 0 { return sealed; }
    let pid = fork();
    if pid == 0 {
        exec_child(path, input);
        exit_child(WORKER_ERROR);
    }
    return pid;
}

fn start<Fork>(request: Startup&, arm64: bool, entry: u64, image: const u8[:], stack: const u8[:],
                files: const u8[:], deadline: i64, fork: Fork) -> i64 {
    if image.len == 0 || image.len > MAX_IMAGE || files.len > MAX_FILE_BYTES || stack.len == 0 {
        return knix_linux_trace::ERR_INVAL;
    }
    request.parent = getpid() as u64;
    request.image_bytes = image.len as u64;
    request.stack_bytes = stack.len as u64;
    request.file_bytes = files.len as u64;

    var path: u8[PATH_BYTES] = [0; PATH_BYTES];
    let length = worker_path(path[..]);
    if length < 0 { return length; }
    let pid = spawn(path[..length], request, image, stack, files, fork);
    if pid < 0 { return pid; }

    var status: i32 = 0;
    var result = knix_linux_trace::wait(pid, deadline, status);
    // wait has already reaped a worker that exited before reaching the trap.
    if result == 0 && knix_linux_trace::terminated(status) { return ERR_NOEXEC; }
    if result == 0 {
        if knix_linux_trace::stopped(status) && knix_linux_trace::trace_event(status) == 0 &&
           knix_linux_trace::stop_signal(status) == knix_linux_signal::TRAP &&
           knix_linux_signal::is_bootstrap_trap(pid, arm64) {
            result = knix_linux_syscall::start(pid, arm64, entry, request.stack_pointer);
        } else {
            result = ERR_NOEXEC;
        }
    }
    if result < 0 {
        knix_linux_trace::stop(pid);
        return result;
    }
    return pid;
}
