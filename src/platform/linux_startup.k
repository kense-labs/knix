import os;
import platform.linux_file;
import platform.linux_signal;
import platform.linux_syscall;
import platform.linux_trace;
import platform.native;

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
let SIGNAL_TRAP: i32 = 5;
let WORKER_ERROR: i32 = 125;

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

extern fn knix_linux_worker_executable(path: u8[:]) -> i32;
extern fn knix_linux_worker_fork() -> i32;
extern fn knix_linux_worker_set_group() -> i32;
extern fn knix_linux_worker_keep_input(fd: i32) -> i32;
extern fn knix_linux_worker_dup_input(fd: i32, target: i32) -> i32;
extern fn knix_linux_worker_close_from(first: i32) -> i32;
extern fn knix_linux_worker_unmask_signals() -> i32;
extern fn knix_linux_worker_reset_signal(number: i32) -> i32;
extern fn knix_linux_worker_limit_cores(limit: u64) -> i32;
extern fn knix_linux_worker_lock_privileges() -> i32;
extern fn knix_linux_worker_exec(path: const u8[:]);
extern fn exit_child(code: i32) = "_Exit";

fn worker_path(path: u8[:]) -> i32 {
    let length = knix_linux_worker_executable(path[..path.len - 1]);
    if length < 0 { return length; }
    if length >= path.len - 1 { return ERR_NAME_TOO_LONG; }
    var directory = length as i64;
    while directory > 0 && path[directory - 1] != 47 { directory -= 1; }
    let name = "knix-bootstrap";
    let end = directory + name.len;
    if directory == 0 || end >= path.len { return ERR_NAME_TOO_LONG; }
    for i in name.len { path[directory + i] = name[i]; }
    path[end] = 0;
    return (end + 1) as i32;
}

// Between fork and exec this path uses fixed-size values and direct Linux bindings.
fn exec_child(path: const u8[:], input: i32) {
    if knix_linux_worker_set_group() < 0 { return; }
    let installed = if input == INPUT_FD { knix_linux_worker_keep_input(input) }
                    else { knix_linux_worker_dup_input(input, INPUT_FD) };
    if installed < 0 { return; }
    for fd in INPUT_FD { knix_platform::knix_host_close(fd); }
    if knix_linux_worker_close_from(INPUT_FD + 1) < 0 || knix_linux_worker_unmask_signals() < 0 { return; }
    for number in 1..(knix_linux_signal::SIGNALS + 1) {
        if number == knix_linux_signal::KILL || number == knix_linux_signal::STOP { continue; }
        let reset = knix_linux_worker_reset_signal(number);
        if reset < 0 && reset != knix_linux_trace::ERR_INVAL { return; }
    }
    if knix_linux_worker_limit_cores(0) < 0 || knix_linux_worker_lock_privileges() < 0 { return; }
    knix_linux_worker_exec(path);
}

fn spawn(path: const u8[:], request: const Startup&, image: const u8[:], stack: const u8[:],
         files: const u8[:]) -> i32 {
    let input = knix_linux_file::knix_linux_memfd("knix-startup\x00");
    if input < 0 { return input; }
    defer knix_platform::knix_host_close(input);

    let header: Startup[1] = [request];
    for data in [bytes_of(header), image, stack, files] {
        let written = knix_linux_file::write_all(input, data);
        if written < 0 { return written; }
    }
    let sealed = knix_linux_file::knix_linux_add_seals(input, knix_linux_file::SNAPSHOT_SEALS);
    if sealed < 0 { return sealed; }
    let pid = knix_linux_worker_fork();
    if pid == 0 {
        exec_child(path, input);
        exit_child(WORKER_ERROR);
    }
    return pid;
}

fn start(request: Startup&, arm64: bool, entry: u64, image: const u8[:], stack: const u8[:],
         files: const u8[:], deadline: i64) -> i64 {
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
    let pid = spawn(path[..length], request, image, stack, files);
    if pid < 0 { return pid; }

    var status: i32 = 0;
    var result = knix_linux_trace::wait(pid, deadline, status);
    // wait has already reaped a worker that exited before reaching the trap.
    if result == 0 && knix_linux_trace::terminated(status) { return ERR_NOEXEC; }
    if result == 0 {
        if knix_linux_trace::stopped(status) && knix_linux_trace::stop_signal(status) == SIGNAL_TRAP {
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
