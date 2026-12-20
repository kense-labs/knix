import platform.host_file;
import platform.linux_audit;
import platform.linux_fast;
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
let EXEC: u32 = 4;
let MAP_FLAGS: u64 = 2 | 0x20 | 0x100000; // MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE.
let MAP_PRIVATE_FIXED: u64 = 2 | 0x100000; // MAP_PRIVATE | MAP_FIXED_NOREPLACE (shared clean file-backed pages).
let MAP_SHARED_FIXED: u64 = 1 | 0x100000; // MAP_SHARED | MAP_FIXED_NOREPLACE.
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
var fast_scratch: u8[4096] = [0; 4096];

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

fn patch_executable(arm64: bool, start: u64, bytes: u64, fast_base: u64) {
    if fast_base == 0 || bytes < 8 { return; }
    let scratch_addr = knix_linux_kernel::buffer_address(fast_scratch[..]);
    var pos: u64 = 0;
    while pos < bytes {
        let count = min(fast_scratch.len, bytes - pos);
        if count < 8 { break; }
        knix_linux_kernel::copy_bytes(scratch_addr, start + pos, count);
        let hits = if arm64 { knix_linux_fast::patch_arm64(fast_scratch[..count as i64], start + pos, fast_base) }
                   else { knix_linux_fast::patch_x64(fast_scratch[..count as i64], start + pos, fast_base) };
        if hits > 0 { knix_linux_kernel::copy_bytes(start + pos, scratch_addr, count); }
        if pos + count >= bytes { break; }
        // Step by 4080 (4-byte aligned, 16-byte overlap so an 8-byte pattern never splits across chunks).
        pos += 4080;
    }
    knix_linux_kernel::flush_icache(start, bytes);
}

fn setup_fast_region(abi: const BootstrapAbi&, arm64: bool, fast_base: u64, user_limit: u64, file_bytes: u64) -> bool {
    if fast_base == 0 { return true; }
    let total = knix_linux_fast::total_bytes(file_bytes);
    if (fast_base & PAGE_MASK) != 0 || fast_base < PAGE_BYTES * 16 || fast_base > user_limit - total { return false; }
    let code_va = fast_base + knix_linux_fast::CODE_OFFSET;
    let state_va = fast_base + knix_linux_fast::STATE_OFFSET;
    let offsets_va = fast_base + knix_linux_fast::OFFSETS_OFFSET;
    let mapped_code = knix_linux_kernel::invoke(abi.filter.mmap, code_va, PAGE_BYTES, READ | WRITE, MAP_FLAGS, 0xffffffffffffffff);
    if (mapped_code as! u64) != code_va { return false; }
    let code_len = if arm64 { knix_linux_fast::emit_arm64(fast_scratch[..]) }
                   else { knix_linux_fast::emit_x64(fast_scratch[..]) };
    if code_len <= 0 { return false; }
    knix_linux_kernel::copy_bytes(code_va, knix_linux_kernel::buffer_address(fast_scratch[..]), code_len as u64);
    knix_linux_kernel::flush_icache(code_va, PAGE_BYTES);
    if knix_linux_kernel::invoke(abi.filter.mprotect, code_va, PAGE_BYTES, READ | EXEC) != 0 { return false; }

    let fast_fd = knix_linux_startup::FAST_FD;
    let mapped_state = knix_linux_kernel::invoke(abi.filter.mmap, state_va, PAGE_BYTES, READ, MAP_SHARED_FIXED, fast_fd as u64, 0);
    let mapped_offsets = knix_linux_kernel::invoke(abi.filter.mmap, offsets_va, PAGE_BYTES, READ | WRITE, MAP_SHARED_FIXED, fast_fd as u64, PAGE_BYTES);
    if (mapped_state as! u64) != state_va || (mapped_offsets as! u64) != offsets_va { return false; }
    return knix_host_file::close(fast_fd) == 0;
}

fn map_pages(abi: const BootstrapAbi&, input: i32, address: u64, length: u64, protection: u32,
             destination: u64, source: u64, bytes: u64, arm64: bool = false, fast_base: u64 = 0) -> bool {
    if destination < address || destination - address > length ||
       bytes > length - (destination - address) { return false; }
    let mapped = knix_linux_kernel::invoke(abi.filter.mmap, address, length, READ | WRITE,
                                          MAP_FLAGS, 0xffffffffffffffff);
    if (mapped as! u64) != address { return false; }
    let read = fn[number: u32 = abi.pread, input: i32, destination: u64, source: u64](position: u64, size: u64) -> i64 {
        return knix_linux_kernel::invoke(number, input as u64, destination + position, size, source + position);
    };
    if !knix_host_file::transfer_all(bytes, read) { return false; }
    if (protection & EXEC) != 0 && fast_base != 0 {
        patch_executable(arm64, destination, bytes, fast_base);
    }
    return knix_linux_kernel::invoke(abi.filter.mprotect, address, length, protection) == 0;
}

// Map page-aligned full pages directly from immutable shared IMAGE_FD (MAP_PRIVATE -> shared clean page cache),
// falling back to anonymous pread only for the trailing partial page or unaligned offset.
fn map_pages_cached(abi: const BootstrapAbi&, img_fd: i32, address: u64, length: u64,
                    protection: u32, file_offset: u64, bytes: u64) -> bool {
    if bytes > length { return false; }
    let full_pages = if (file_offset & PAGE_MASK) == 0 { bytes & ~PAGE_MASK } else { 0 };
    if full_pages > 0 {
        let mapped = knix_linux_kernel::invoke(abi.filter.mmap, address, full_pages, protection,
                                              MAP_PRIVATE_FIXED, img_fd as u64, file_offset);
        if (mapped as! u64) != address { return false; }
    }
    let rem_len = length - full_pages;
    if rem_len > 0 {
        let tail_addr = address + full_pages;
        let tail_bytes = bytes - full_pages;
        let mapped = knix_linux_kernel::invoke(abi.filter.mmap, tail_addr, rem_len, READ | WRITE,
                                              MAP_FLAGS, 0xffffffffffffffff);
        if (mapped as! u64) != tail_addr { return false; }
        if tail_bytes > 0 {
            let read = fn[number: u32 = abi.pread, img_fd: i32, dst: u64 = tail_addr, src: u64 = file_offset + full_pages](position: u64, size: u64) -> i64 {
                return knix_linux_kernel::invoke(number, img_fd as u64, dst + position, size, src + position);
            };
            if !knix_host_file::transfer_all(tail_bytes, read) { return false; }
        }
        if (protection & EXEC) != 0 {
            knix_linux_kernel::flush_icache(tail_addr, rem_len);
        }
        if knix_linux_kernel::invoke(abi.filter.mprotect, tail_addr, rem_len, protection) != 0 { return false; }
    }
    return true;
}

fn map_image(abi: const BootstrapAbi&, startup: const knix_linux_startup::Startup&, input: i32,
             image: u64, user_limit: u64, windows: knix_seccomp::Window[..knix_linux_startup::MAX_MAPPINGS]&,
             arm64: bool) -> bool {
    let cached = startup.image_cached != 0;
    let img_fd = knix_linux_startup::IMAGE_FD;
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
        let mapped_ok = if cached {
            map_pages_cached(abi, img_fd, aligned, length, protection as u32,
                             mapping.file_offset - copied_prefix, copied_prefix + mapping.file_size)
        } else {
            map_pages(abi, input, aligned, length, protection as u32, aligned,
                      image + mapping.file_offset - copied_prefix,
                      copied_prefix + mapping.file_size, arm64, startup.fast_base)
        };
        if !mapped_ok { return false; }
        if protection == (READ | WRITE) && length <= 0xffffffff && aligned >> 32 == (aligned + length - 1) >> 32 {
            windows.push(knix_seccomp::Window {
                (aligned >> 32) as u32, aligned as! u32, length as u32,
            });
        }
    }
    if cached && knix_host_file::close(img_fd) != 0 { return false; }
    return true;
}

fn prepare(abi: const BootstrapAbi&, startup: const knix_linux_startup::Startup&, input: i32,
           image: u64, payload: u64, user_limit: u64,
           windows: knix_seccomp::Window[..knix_linux_startup::MAX_MAPPINGS]&, arm64: bool) -> bool {
    let in_memfd_image = if startup.image_cached != 0 { 0 } else { startup.image_bytes };
    if startup.image_cached != 0 {
        var img_mode: u32 = 0;
        var img_size: i64 = 0;
        if knix_host_file::fstat(knix_linux_startup::IMAGE_FD, img_mode, img_size) < 0 ||
           knix_host_file::file_type(img_mode) != knix_host_file::REGULAR ||
           (img_mode & 0x92) != 0 || img_size != (startup.image_bytes as i64) { return false; }
    }
    if startup.count == 0 || startup.count > knix_linux_startup::MAX_MAPPINGS as u64 ||
       startup.file_count > knix_linux_startup::MAX_BACKINGS as u64 ||
       startup.image_bytes > knix_linux_startup::MAX_IMAGE as u64 || in_memfd_image > payload ||
       startup.stack_bytes > payload - in_memfd_image || startup.stack_bytes > startup.stack_size ||
       startup.stack_size > MAX_STACK_BYTES || startup.stack_base >= user_limit ||
       startup.stack_size > user_limit - startup.stack_base ||
       startup.stack_pointer != startup.stack_base + startup.stack_size - startup.stack_bytes ||
       startup.file_bytes > knix_linux_startup::MAX_FILE_BYTES as u64 ||
       startup.file_bytes != payload - in_memfd_image - startup.stack_bytes { return false; }

    if !setup_fast_region(abi, arm64, startup.fast_base, user_limit, startup.file_bytes) { return false; }
    if !map_image(abi, startup, input, image, user_limit, windows, arm64) { return false; }
    let stack = image + in_memfd_image;
    if !map_pages(abi, input, startup.stack_base, startup.stack_size, READ | WRITE,
                  startup.stack_pointer, stack, startup.stack_bytes) { return false; }
    let files = stack + startup.stack_bytes;
    if startup.fast_base != 0 && startup.file_bytes > 0 {
        let snap_va = startup.fast_base + knix_linux_fast::SNAPSHOT_OFFSET;
        let snap_len = knix_linux_fast::page_align(startup.file_bytes);
        if !map_pages(abi, input, snap_va, snap_len, READ, snap_va, files, startup.file_bytes) { return false; }
    }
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

    let arm64 = abi.filter.architecture == knix_linux_audit::AARCH64;
    var windows: knix_seccomp::Window[..knix_linux_startup::MAX_MAPPINGS] = [];
    if !prepare(abi, header[0], input, header_bytes as u64, payload, user_limit, windows, arm64) ||
       knix_host_file::close(input) < 0 { return; }

    let requested_arena = header[0].arena_size;
    if requested_arena > arena_size || (requested_arena & PAGE_MASK) != 0 { return; }
    let effective_arena: u32 = arena_size;
    let fast_extra = if header[0].fast_base != 0 { knix_linux_fast::total_bytes(header[0].file_bytes) } else { 0 };
    let as_limit = max(ADDRESS_SPACE_LIMIT, (effective_arena as u64) + 512 * 1024 * 1024) + fast_extra;
    let cpu_limit = max(CPU_SECONDS, header[0].cpu_seconds);
    knix_seccomp::build(abi.filter, arena, effective_arena, windows[..], launch_filter);
    if !knix_linux_kernel::set_limit(abi.prlimit, RLIMIT_AS, as_limit) ||
       !knix_linux_kernel::set_limit(abi.prlimit, RLIMIT_CPU, cpu_limit) ||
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
