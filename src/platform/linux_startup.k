import platform.host_file;
import os;
import platform.linux_fast;
import platform.linux_file;
import platform.linux_host_signal;
import platform.linux_kernel;
import platform.linux_signal;
import platform.linux_syscall;
import platform.linux_trace;

namespace knix_linux_startup;

// The startup memfd contains this fixed header, followed by image, stack, and files.
let MAX_MAPPINGS: i64 = 32;
let MAX_BACKINGS: i64 = 256;
let INPUT_FD: i32 = 3;
let FAST_FD: i32 = 4;
let BACKING_FD: u64 = 4;
let MAX_IMAGE: i64 = 64 * 1024 * 1024;
let MAX_FILE_BYTES: i64 = 64 * 1024 * 1024;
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
    arena_size: u64 = 0,
    fast_base: u64 = 0,
    cpu_seconds: u64 = 0,
    mappings: Mapping[MAX_MAPPINGS] = [Mapping {}; MAX_MAPPINGS],
    files: Backing[MAX_BACKINGS] = [Backing {}; MAX_BACKINGS],
}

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

fn setup_descriptors(input: i32, fast_fd: i32) -> bool {
    var fast = fast_fd;
    if fast == INPUT_FD {
        let moved = knix_linux_kernel::invoke(knix_linux_kernel::number(72, 25), fast as u64, 0, (FAST_FD + 1) as u64) as i32;
        if moved < 0 { return false; }
        fast = moved;
    }
    if input == INPUT_FD {
        if knix_linux_kernel::invoke(knix_linux_kernel::number(72, 25), input as u64, SET_FD_FLAGS) < 0 { return false; }
    } else if knix_linux_kernel::duplicate(input, INPUT_FD, 0) < 0 { return false; }
    if fast >= 0 {
        if fast == FAST_FD {
            if knix_linux_kernel::invoke(knix_linux_kernel::number(72, 25), fast as u64, SET_FD_FLAGS) < 0 { return false; }
        } else if knix_linux_kernel::duplicate(fast, FAST_FD, 0) < 0 { return false; }
    }
    let close_call = knix_linux_kernel::number(3, 57);
    for fd in INPUT_FD { knix_linux_kernel::invoke(close_call, fd as u64); }
    let first_close = if fast >= 0 { (FAST_FD + 1) as u64 } else { (INPUT_FD + 1) as u64 };
    return knix_linux_kernel::invoke(knix_linux_kernel::number(436, 436), first_close, 0xffffffff) == 0;
}

// Between fork and exec the child uses fixed-size values and direct syscalls.
fn exec_child(path: const u8[:], input: i32, fast_fd: i32) {
    if knix_linux_kernel::invoke(knix_linux_kernel::number(109, 154), 0, 0) < 0 || !setup_descriptors(input, fast_fd) ||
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

fn unmap_fast(fast_map: u64) {
    if fast_map != 0 {
        knix_linux_kernel::invoke(knix_linux_kernel::number(11, 215), fast_map, knix_linux_fast::SHARED_BYTES);
    }
}

fn spawn<Fork>(path: const u8[:], request: const Startup&, image: const u8[:], stack: const u8[:],
                files: const u8[:], fast_map: u64&, fork: Fork) -> i32 {
    fast_map = 0;
    let input = knix_linux_file::memfd("knix-startup\x00");
    if input < 0 { return input; }
    defer knix_host_file::close(input);

    var fast_fd: i32 = -1;
    var mapped: u64 = 0;
    defer { if fast_fd >= 0 { knix_host_file::close(fast_fd); } }
    if request.fast_base != 0 {
        fast_fd = knix_linux_file::memfd("knix-fast\x00");
        if fast_fd < 0 { return fast_fd; }
        if knix_linux_kernel::invoke(knix_linux_kernel::number(77, 46), fast_fd as u64, knix_linux_fast::SHARED_BYTES) < 0 {
            return knix_linux_trace::ERR_IO;
        }
        let addr = knix_linux_kernel::invoke(knix_linux_kernel::number(9, 222), 0, knix_linux_fast::SHARED_BYTES,
                                             3, 1, fast_fd as u64, 0); // PROT_READ|PROT_WRITE, MAP_SHARED
        if addr < 0 && addr >= -4095 { return addr as i32; }
        mapped = addr as! u64;
    }

    let header: Startup[1] = [request];
    for data in [bytes_of(header), image, stack, files] {
        let written = knix_linux_file::write_all(input, data);
        if written < 0 {
            unmap_fast(mapped);
            return written;
        }
    }
    let sealed = knix_linux_file::add_seals(input, knix_linux_file::SNAPSHOT_SEALS);
    if sealed < 0 {
        unmap_fast(mapped);
        return sealed;
    }
    let pid = fork();
    if pid == 0 {
        exec_child(path, input, fast_fd);
        exit_child(WORKER_ERROR);
    }
    if pid < 0 {
        unmap_fast(mapped);
        return pid;
    }
    fast_map = mapped;
    return pid;
}

fn start<Fork>(request: Startup&, arm64: bool, entry: u64, image: const u8[:], stack: const u8[:],
                files: const u8[:], deadline: i64, fast_map: u64&, fork: Fork) -> i64 {
    fast_map = 0;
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
    let pid = spawn(path[..length], request, image, stack, files, fast_map, fork);
    if pid < 0 { return pid; }

    var status: i32 = 0;
    var result = knix_linux_trace::wait(pid, deadline, status);
    // wait has already reaped a worker that exited before reaching the trap.
    if result == 0 && knix_linux_trace::terminated(status) {
        unmap_fast(fast_map);
        fast_map = 0;
        return ERR_NOEXEC;
    }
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
        unmap_fast(fast_map);
        fast_map = 0;
        return result;
    }
    return pid;
}
