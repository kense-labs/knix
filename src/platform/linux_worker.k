import platform.host_file;
import platform.linux_audit;
import platform.linux_file;
import platform.linux_seccomp;
import platform.linux_signal;
import platform.linux_startup;
import platform.native;

namespace knix_linux_worker;

let PAGE_BYTES: u64 = 4096;
let PAGE_MASK: u64 = PAGE_BYTES - 1;
let MAX_STACK_BYTES: u64 = 1024 * 1024;
let ADDRESS_SPACE_LIMIT: u64 = 128 * 1024 * 1024;
let CPU_SECONDS: u64 = 6;
let RLIMIT_CPU: u64 = 0;
let RLIMIT_NOFILE: u64 = 7;
let RLIMIT_AS: u64 = 9;
let CLOSE_ON_EXEC: i32 = 0x80000;
let READ: u32 = 1;
let WRITE: u32 = 2;
let MAP_FLAGS: u64 = 2 | 0x20 | 0x100000; // MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE.
let SET_PARENT_DEATH_SIGNAL: u64 = 1;

struct BootstrapAbi {
    filter: knix_seccomp::LinuxAbi = knix_seccomp::LinuxAbi {},
    pread: u32 = 0,
    sendfile: u32 = 0,
    prlimit: u32 = 0,
    prctl: u32 = 0,
}

// The filter remains in program storage after the handoff releases K's data stacks.
var launch_filter: knix_seccomp::Instruction[..knix_seccomp::FILTER_CAPACITY] = [];

extern fn get_parent_pid() -> i32 = "getppid";
extern fn dup3(fd: i32, target: i32, flags: i32) -> i32;
extern fn knix_worker_syscall(number: u32, first: u64, second: u64, third: u64,
                             fourth: u64, fifth: u64, sixth: u64) -> i64;
extern fn knix_worker_restrict(filter: const knix_seccomp::Instruction[:]);

fn bootstrap_abi(machine: i32) -> BootstrapAbi {
    if machine == knix_linux_file::X86_64 {
        return BootstrapAbi {
            filter: knix_seccomp::linux_abi(knix_linux_audit::X86_64), pread: 17, sendfile: 40, prlimit: 302, prctl: 157,
        };
    }
    if machine == knix_linux_file::AARCH64 {
        return BootstrapAbi {
            filter: knix_seccomp::linux_abi(knix_linux_audit::AARCH64), pread: 67, sendfile: 71, prlimit: 261, prctl: 167,
        };
    }
    return BootstrapAbi {};
}

fn set_limit(number: u32, resource: u64, limit: u64) -> bool {
    let limits: u64[2] = [limit, limit];
    let address = knix_host_file::knix_host_buffer_address(bytes_of(limits));
    return knix_worker_syscall(number, 0, resource, address, 0, 0, 0) == 0;
}

fn install_backing(number: u32, target: i32, source: i32, offset: u64, length: u64) -> bool {
    var fd = knix_linux_file::knix_linux_memfd("knix-backing\x00");
    if fd < 0 { return false; }
    defer { if fd >= 0 { knix_platform::knix_host_close(fd); } }

    let copy = fn[number: u32, fd: i32, source: i32, offset: u64](position: u64, size: u64) -> i64 {
        var position_in_source: u64[1] = [offset + position];
        let address = knix_host_file::knix_host_buffer_address(bytes_of(position_in_source));
        return knix_worker_syscall(number, fd as u64, source as u64, address, size, 0, 0);
    };
    if !knix_host_file::transfer_all(length, copy) { return false; }
    if knix_linux_file::knix_linux_add_seals(fd, knix_linux_file::SNAPSHOT_SEALS) < 0 { return false; }
    if fd == target { fd = -1; return true; }
    if dup3(fd, target, CLOSE_ON_EXEC) < 0 { return false; }
    let source_fd = fd;
    fd = -1;
    return knix_platform::knix_host_close(source_fd) == 0;
}

fn map_pages(abi: const BootstrapAbi&, input: i32, address: u64, length: u64, protection: u32,
             destination: u64, source: u64, bytes: u64) -> bool {
    if destination < address || destination - address > length ||
       bytes > length - (destination - address) { return false; }
    let mapped = knix_worker_syscall(abi.filter.mmap, address, length, READ | WRITE,
                                    MAP_FLAGS, 0xffffffffffffffff, 0);
    if (mapped as! u64) != address { return false; }
    let read = fn[number: u32 = abi.pread, input: i32, destination: u64, source: u64](position: u64, size: u64) -> i64 {
        return knix_worker_syscall(number, input as u64, destination + position, size, source + position, 0, 0);
    };
    return knix_host_file::transfer_all(bytes, read) &&
           knix_worker_syscall(abi.filter.mprotect, address, length, protection, 0, 0, 0) == 0;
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
    let abi = bootstrap_abi(knix_linux_file::knix_linux_machine());
    if abi.filter.architecture == 0 ||
       knix_worker_syscall(abi.prctl, SET_PARENT_DEATH_SIGNAL, knix_linux_signal::KILL as u64, 0, 0, 0, 0) < 0 { return; }
    let parent = get_parent_pid();
    if parent <= 0 { return; }
    let input = knix_linux_startup::INPUT_FD;
    let seals = knix_linux_file::knix_linux_get_seals(input);
    if seals < 0 || (seals & knix_linux_file::SNAPSHOT_SEALS) != knix_linux_file::SNAPSHOT_SEALS { return; }

    var header: knix_linux_startup::Startup[1] = [knix_linux_startup::Startup {}];
    let header_bytes = bytes_of(header).len;
    let maximum_payload = (knix_linux_startup::MAX_IMAGE + knix_linux_startup::MAX_FILE_BYTES) as u64 + MAX_STACK_BYTES;
    var mode: u32 = 0;
    var source_size: i64 = 0;
    if knix_host_file::knix_host_fstat(input, mode, source_size) < 0 || source_size < header_bytes { return; }
    let payload = (source_size - header_bytes) as u64;
    if payload > maximum_payload { return; }
    let header_address = knix_host_file::knix_host_buffer_address(bytes_of(header));
    let read = fn[number: u32 = abi.pread, input: i32, header_address: u64](offset: u64, size: u64) -> i64 {
        return knix_worker_syscall(number, input as u64, header_address + offset, size, offset, 0, 0);
    };
    if !knix_host_file::transfer_all(header_bytes as u64, read) || header[0].parent != (parent as u64) { return; }

    var windows: knix_seccomp::Window[..knix_linux_startup::MAX_MAPPINGS] = [];
    if !prepare(abi, header[0], input, header_bytes as u64, payload, user_limit, windows) ||
       knix_platform::knix_host_close(input) < 0 { return; }

    knix_seccomp::build(abi.filter, arena, arena_size, windows[..], launch_filter);
    if !set_limit(abi.prlimit, RLIMIT_AS, ADDRESS_SPACE_LIMIT) ||
       !set_limit(abi.prlimit, RLIMIT_CPU, CPU_SECONDS) ||
       !set_limit(abi.prlimit, RLIMIT_NOFILE, 0) { return; }
    knix_worker_restrict(launch_filter[..]);
}
