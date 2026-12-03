import os;
import platform.linux_syscall;
import platform.linux_trace;
import platform.native;

namespace knix_linux_startup;

// Payload layout consumed by the Linux worker (startup.h).
let MAX_MAPPINGS: i64 = 32;
let MAX_BACKINGS: i64 = 16;
let BACKING_FD: u64 = 4;
let MAX_IMAGE: i64 = 16 * 1024 * 1024;
let MAX_FILE_BYTES: i64 = 8 * 1024 * 1024;
let ERR_NOEXEC: i32 = -8;
let SIGNAL_TRAP: i32 = 5;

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

extern fn knix_linux_worker_spawn(request: const Startup&, image: const u8[:],
                                 stack: const u8[:], files: const u8[:]) -> i32;
fn start(request: Startup&, arm64: bool, entry: u64, image: const u8[:], stack: const u8[:],
         files: const u8[:], deadline: i64) -> i64 {
    if image.len == 0 || image.len > MAX_IMAGE || files.len > MAX_FILE_BYTES || stack.len == 0 {
        return knix_linux_trace::ERR_INVAL;
    }
    request.parent = getpid() as u64;
    request.image_bytes = image.len as u64;
    request.stack_bytes = stack.len as u64;
    request.file_bytes = files.len as u64;

    let pid = knix_linux_worker_spawn(request, image, stack, files);
    if pid < 0 { return pid; }

    var status: i32 = 0;
    var result = knix_linux_trace::knix_trace_wait(pid, deadline, status);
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
        knix_platform::knix_native_stop(pid);
        return result;
    }
    return pid;
}
