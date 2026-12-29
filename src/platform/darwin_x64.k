import platform.darwin_runtime;

namespace knix_darwin_x64;

// The shared SFI emitter expects its private frame at native RSP. The
// SysV adapter saves the host context and copies that frame on entry/exit.
extern fn run_block(frame: u64[96]&, entry: u64, table: const u64[8192]&) = "knix_darwin_x64_block";

// Darwin itimerval consists of two 16-byte timevals. The interval is
// zero so that the child inherits a single wall-clock deadline.
struct RealTimer {
    interval_sec: i64 = 0,
    interval_usec: i32 = 0,
    padding: i32 = 0,
    sec: i64 = 0,
    usec: i32 = 0,
    reserved: i32 = 0,
}

extern fn set_timer(which: i32, timer: const RealTimer&, old: u64) -> i32 = "knix_darwin_setitimer";

extern fn adjust_quota(address: u64, delta: i64) -> i64 = "knix_darwin_adjust_quota";
extern fn wait_child(pid: i32, status: i32&, options: i32, usage: u8&) -> i32 = "knix_darwin_wait_child";
extern fn pipe_bytes(fd: i32, request: u64, size: i32&) -> i32 = "knix_darwin_pipe_bytes";

extern fn self_port() -> u32 = "knix_darwin_self_port";
extern fn remap(task: u32, dest: u64&, size: u64, mask: u64, flags: i32,
                source: u32, address: u64, copy: i32, current: i32&, maximum: i32&,
                inheritance: i32) -> i32 = "knix_darwin_remap";

extern fn clock_resolution(clock: i32, time: knix_darwin_rt::DarwinTimespec&) -> i32 = "knix_darwin_clock_getres";
// Aligned storage for the complete Darwin statfs64. Only its numerical
// capacity fields are exported, never the host device or mount names.
extern fn filesystem_info(fd: i32, fields: u64[512]&) -> i32 = "knix_darwin_fstatfs";

extern fn compare_exchange(address: u64, old: u64, value: u64) -> u64 = "knix_darwin_compare_exchange";
extern fn load_word(address: u64) -> u64 = "knix_darwin_load_word";

extern fn child_event(kind: i32, pid: i32, info: i32[32]&, options: i32) -> i32 = "knix_darwin_child_event";
