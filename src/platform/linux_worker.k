import platform.host_file;
import platform.linux_audit;
import platform.linux_file;
import platform.linux_kernel;
import platform.linux_ptrace;
import platform.linux_seccomp;
import platform.linux_signal;
import platform.linux_startup;

namespace knix_linux_worker;

let PAGE_BYTES: u64 = 4096;
let PAGE_MASK: u64 = PAGE_BYTES - 1;
let MAX_STACK_BYTES: u64 = 1024 * 1024;
let ADDRESS_SPACE_LIMIT: u64 = 128 * 1024 * 1024;
let CPU_SECONDS: u64 = 6;
let RLIMIT_CPU: u64 = 0;
let RLIMIT_NOFILE: u64 = 7;
let RLIMIT_AS: u64 = 9;
let READ: u32 = 1;
let WRITE: u32 = 2;
let MAP_FLAGS: u64 = 2 | 0x20 | 0x100000; // MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE.
let SET_PARENT_DEATH_SIGNAL: u64 = 1;
let SET_SECCOMP: u64 = 22;
let SECCOMP_FILTER: u64 = 2;
let STACK_DISABLED: i32 = 2;
let MAX_FILTER_INSTRUCTIONS: i64 = 4096;

struct BootstrapAbi {
    filter: knix_seccomp::LinuxAbi = knix_seccomp::LinuxAbi {},
    pread: u32 = 0,
    sendfile: u32 = 0,
    prlimit: u32 = 0,
    prctl: u32 = 0,
}

// Linux sock_fprog is a 16-bit count followed by an aligned instruction pointer.
struct FilterProgram {
    count: u16 = 0,
    pad 6,
    instructions: u64 = 0,
}

// Linux stack_t on both supported architectures.
struct SignalStack {
    base: u64 = 0,
    flags: i32 = 0,
    pad 4,
    size: u64 = 0,
}

// These records stay in program storage while the handoff releases K's data stacks.
let disabled_stack: SignalStack[1] = [SignalStack { flags: STACK_DISABLED }];
var launch_filter: knix_seccomp::Instruction[..knix_seccomp::FILTER_CAPACITY] = [];
var launch_program: FilterProgram[1] = [FilterProgram {}];

extern fn get_parent_pid() -> i32 = "getppid";
extern fn stop_runtime() = "k_rt_stop";
extern fn knix_worker_breakpoint();

fn handoff(altstack: u32, stack: u64, prctl: u32, program: u64) {
    // After teardown only scalar values and native calls may use the host stack.
    stop_runtime();
    if knix_linux_kernel::invoke(altstack, stack) < 0 ||
       knix_linux_kernel::invoke(prctl, SET_SECCOMP, SECCOMP_FILTER, program) < 0 {
        knix_linux_startup::exit_child(knix_linux_startup::WORKER_ERROR);
    }
    knix_worker_breakpoint();
    knix_linux_startup::exit_child(knix_linux_startup::WORKER_ERROR);
}

fn bootstrap_abi(machine: i32) -> BootstrapAbi {
    if machine == knix_linux_kernel::X86_64 {
        return BootstrapAbi {
            filter: knix_seccomp::linux_abi(knix_linux_audit::X86_64), pread: 17, sendfile: 40, prlimit: 302, prctl: 157,
        };
    }
    if machine == knix_linux_kernel::AARCH64 {
        return BootstrapAbi {
            filter: knix_seccomp::linux_abi(knix_linux_audit::AARCH64), pread: 67, sendfile: 71, prlimit: 261, prctl: 167,
        };
    }
    return BootstrapAbi {};
}

fn install_backing(number: u32, target: i32, source: i32, offset: u64, length: u64) -> bool {
    var fd = knix_linux_file::memfd("knix-backing\x00");
    if fd < 0 { return false; }
    defer { if fd >= 0 { knix_host_file::close(fd); } }

    let copy = fn[number: u32, fd: i32, source: i32, offset: u64](position: u64, size: u64) -> i64 {
        var position_in_source: u64[1] = [offset + position];
        let address = knix_linux_kernel::buffer_address(bytes_of(position_in_source));
        return knix_linux_kernel::invoke(number, fd as u64, source as u64, address, size);
    };
    if !knix_host_file::transfer_all(length, copy) { return false; }
    if knix_linux_file::add_seals(fd, knix_linux_file::SNAPSHOT_SEALS) < 0 { return false; }
    if fd == target { fd = -1; return true; }
    if knix_linux_kernel::duplicate(fd, target, knix_linux_kernel::CLOSE_ON_EXEC) < 0 { return false; }
    let source_fd = fd;
    fd = -1;
    return knix_host_file::close(source_fd) == 0;
}

fn map_pages(abi: const BootstrapAbi&, input: i32, address: u64, length: u64, protection: u32,
             destination: u64, source: u64, bytes: u64) -> bool {
    if destination < address || destination - address > length ||
       bytes > length - (destination - address) { return false; }
    let mapped = knix_linux_kernel::invoke(abi.filter.mmap, address, length, READ | WRITE,
                                          MAP_FLAGS, 0xffffffffffffffff);
    if (mapped as! u64) != address { return false; }
    let read = fn[number: u32 = abi.pread, input: i32, destination: u64, source: u64](position: u64, size: u64) -> i64 {
        return knix_linux_kernel::invoke(number, input as u64, destination + position, size, source + position);
    };
    return knix_host_file::transfer_all(bytes, read) &&
           knix_linux_kernel::invoke(abi.filter.mprotect, address, length, protection) == 0;
}

fn map_image(abi: const BootstrapAbi&, startup: const knix_linux_startup::Startup&, input: i32,
             image: u64, user_limit: u64, windows: knix_seccomp::Window[..knix_linux_startup::MAX_MAPPINGS]&) -> bool {
    for i in startup.count as i64 {
        let mapping = startup.mappings[i];
        let prefix = mapping.address & PAGE_MASK;
        let aligned = mapping.address - prefix;
        if mapping.address >= user_limit || mapping.memory_size > user_limit - mapping.address ||
           mapping.file_offset < prefix || mapping.file_offset > startup.image_bytes ||
           mapping.file_size > startup.image_bytes - mapping.file_offset ||
           mapping.file_size > mapping.memory_size { return false; }
        let length = (prefix + mapping.memory_size + PAGE_MASK) & ~PAGE_MASK;
        if length == 0 { return false; }
        let copied_prefix = if mapping.file_size != 0 { prefix } else { 0 };
        let protection = ((mapping.flags & 4) >> 2) | (mapping.flags & 2) | ((mapping.flags & 1) << 2);
        if !map_pages(abi, input, aligned, length, protection as u32, aligned,
                      image + mapping.file_offset - copied_prefix,
                      copied_prefix + mapping.file_size) { return false; }
        if protection == (READ | WRITE) && length <= 0xffffffff && aligned >> 32 == (aligned + length - 1) >> 32 {
            windows.push(knix_seccomp::Window {
                (aligned >> 32) as u32, aligned as! u32, length as u32,
            });
        }
    }
    return true;
}

fn prepare(abi: const BootstrapAbi&, startup: const knix_linux_startup::Startup&, input: i32,
           image: u64, payload: u64, user_limit: u64,
           windows: knix_seccomp::Window[..knix_linux_startup::MAX_MAPPINGS]&) -> bool {
    if startup.count == 0 || startup.count > knix_linux_startup::MAX_MAPPINGS as u64 ||
       startup.file_count > knix_linux_startup::MAX_BACKINGS as u64 ||
       startup.image_bytes > knix_linux_startup::MAX_IMAGE as u64 || startup.image_bytes > payload ||
       startup.stack_bytes > payload - startup.image_bytes || startup.stack_bytes > startup.stack_size ||
       startup.stack_size > MAX_STACK_BYTES || startup.stack_base >= user_limit ||
       startup.stack_size > user_limit - startup.stack_base ||
       startup.stack_pointer != startup.stack_base + startup.stack_size - startup.stack_bytes ||
       startup.file_bytes > knix_linux_startup::MAX_FILE_BYTES as u64 ||
       startup.file_bytes != payload - startup.image_bytes - startup.stack_bytes { return false; }

    if !map_image(abi, startup, input, image, user_limit, windows) { return false; }
    let stack = image + startup.image_bytes;
    if !map_pages(abi, input, startup.stack_base, startup.stack_size, READ | WRITE,
                  startup.stack_pointer, stack, startup.stack_bytes) { return false; }
    let files = stack + startup.stack_bytes;
    for i in startup.file_count as i64 {
        let backing = startup.files[i];
        let target = (knix_linux_startup::BACKING_FD + (i as u64)) as i32;
        if backing.offset > startup.file_bytes || backing.length > startup.file_bytes - backing.offset ||
           !install_backing(abi.sendfile, target, input, files + backing.offset, backing.length) { return false; }
    }
    return true;
}

fn run(user_limit: u64, arena: u64, arena_size: u32) {
    let abi = bootstrap_abi(knix_linux_kernel::machine());
    if abi.filter.architecture == 0 ||
       knix_linux_kernel::invoke(abi.prctl, SET_PARENT_DEATH_SIGNAL, knix_linux_signal::KILL as u64) < 0 { return; }
    let parent = get_parent_pid();
    if parent <= 0 { return; }
    let input = knix_linux_startup::INPUT_FD;
    let seals = knix_linux_file::get_seals(input);
    if seals < 0 || (seals & knix_linux_file::SNAPSHOT_SEALS) != knix_linux_file::SNAPSHOT_SEALS { return; }

    var header: knix_linux_startup::Startup[1] = [knix_linux_startup::Startup {}];
    let header_bytes = bytes_of(header).len;
    let maximum_payload = (knix_linux_startup::MAX_IMAGE + knix_linux_startup::MAX_FILE_BYTES) as u64 + MAX_STACK_BYTES;
    var mode: u32 = 0;
    var source_size: i64 = 0;
    if knix_host_file::fstat(input, mode, source_size) < 0 || source_size < header_bytes { return; }
    let payload = (source_size - header_bytes) as u64;
    if payload > maximum_payload { return; }
    let header_address = knix_linux_kernel::buffer_address(bytes_of(header));
    let read = fn[number: u32 = abi.pread, input: i32, header_address: u64](offset: u64, size: u64) -> i64 {
        return knix_linux_kernel::invoke(number, input as u64, header_address + offset, size, offset);
    };
    if !knix_host_file::transfer_all(header_bytes as u64, read) || header[0].parent != (parent as u64) { return; }

    var windows: knix_seccomp::Window[..knix_linux_startup::MAX_MAPPINGS] = [];
    if !prepare(abi, header[0], input, header_bytes as u64, payload, user_limit, windows) ||
       knix_host_file::close(input) < 0 { return; }

    let requested_arena = header[0].arena_size;
    if requested_arena > (arena_size as u64) || (requested_arena & PAGE_MASK) != 0 { return; }
    let effective_arena: u32 = if requested_arena == 0 { arena_size } else { requested_arena as u32 };
    let as_limit = max(ADDRESS_SPACE_LIMIT, (effective_arena as u64) + 128 * 1024 * 1024);
    knix_seccomp::build(abi.filter, arena, effective_arena, windows[..], launch_filter);
    if !knix_linux_kernel::set_limit(abi.prlimit, RLIMIT_AS, as_limit) ||
       !knix_linux_kernel::set_limit(abi.prlimit, RLIMIT_CPU, CPU_SECONDS) ||
       !knix_linux_kernel::set_limit(abi.prlimit, RLIMIT_NOFILE, 0) { return; }
    if launch_filter.len == 0 || launch_filter.len > MAX_FILTER_INSTRUCTIONS { return; }
    launch_program[0] = FilterProgram {
        count: launch_filter.len as u16,
        instructions: knix_linux_kernel::buffer_address(bytes_of(launch_filter)),
    };
    let program = knix_linux_kernel::buffer_address(bytes_of(launch_program));
    if !knix_linux_kernel::set_no_new_privileges(abi.prctl) || knix_ptrace::call(knix_ptrace::TRACEME, 0, 0, 0) < 0 {
        return;
    }
    handoff(abi.filter.sigaltstack, knix_linux_kernel::buffer_address(bytes_of(disabled_stack)), abi.prctl, program);
}
