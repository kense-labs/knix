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
let RLIMIT_CPU: i32 = 0;
let RLIMIT_NOFILE: i32 = 7;
let RLIMIT_AS: i32 = 9;
let CLOSE_ON_EXEC: i32 = 0x80000;
let READ: u32 = 1;
let WRITE: u32 = 2;

// The filter remains in program storage after the handoff releases K's data stacks.
var launch_filter: knix_seccomp::Instruction[..knix_seccomp::FILTER_CAPACITY] = [];

extern fn knix_worker_set_parent_death_signal(signal_number: i32) -> i32;
extern fn get_parent_pid() -> i32 = "getppid";
extern fn knix_worker_source_size(fd: i32) -> i64;
extern fn knix_worker_read_header(fd: i32, header: knix_linux_startup::Startup&, offset: u64, size: u64) -> i64;
extern fn knix_worker_read_pages(fd: i32, address: u64, offset: u64, size: u64) -> i64;
extern fn knix_worker_reserve_pages(address: u64, length: u64) -> u64;
extern fn knix_worker_protect_pages(address: u64, length: u64, protection: u32) -> i32;
extern fn knix_worker_copy_backing(target: i32, source: i32, offset: u64, size: u64) -> i64;
extern fn dup3(fd: i32, target: i32, flags: i32) -> i32;
extern fn knix_worker_architecture() -> u32;
extern fn knix_worker_set_limit(resource: i32, limit: u64) -> i32;
extern fn knix_worker_restrict(filter: const knix_seccomp::Instruction[:]);

fn transfer_all<Transfer>(length: u64, transfer: Transfer) -> bool {
    var offset: u64 = 0;
    while offset < length {
        let count = transfer(offset, length - offset);
        if count == knix_linux_file::ERR_INTR { continue; }
        if count <= 0 || (count as u64) > length - offset { return false; }
        offset += count as u64;
    }
    return true;
}

fn install_backing(target: i32, source: i32, offset: u64, length: u64) -> bool {
    var fd = knix_linux_file::knix_linux_memfd("knix-backing\x00");
    if fd < 0 { return false; }
    defer { if fd >= 0 { knix_platform::knix_host_close(fd); } }

    let copy = fn[fd: i32, source: i32, offset: u64](position: u64, size: u64) -> i64 {
        return knix_worker_copy_backing(fd, source, offset + position, size);
    };
    if !transfer_all(length, copy) { return false; }
    if knix_linux_file::knix_linux_add_seals(fd, knix_linux_file::SNAPSHOT_SEALS) < 0 { return false; }
    if fd == target { fd = -1; return true; }
    if dup3(fd, target, CLOSE_ON_EXEC) < 0 { return false; }
    let source_fd = fd;
    fd = -1;
    return knix_platform::knix_host_close(source_fd) == 0;
}

fn map_pages(input: i32, address: u64, length: u64, protection: u32,
             destination: u64, source: u64, bytes: u64) -> bool {
    if destination < address || destination - address > length ||
       bytes > length - (destination - address) { return false; }
    if knix_worker_reserve_pages(address, length) != address { return false; }
    let read = fn[input: i32, destination: u64, source: u64](position: u64, size: u64) -> i64 {
        return knix_worker_read_pages(input, destination + position, source + position, size);
    };
    return transfer_all(bytes, read) && knix_worker_protect_pages(address, length, protection) == 0;
}

fn map_image(startup: const knix_linux_startup::Startup&, input: i32, image: u64, user_limit: u64,
             windows: knix_seccomp::Window[..knix_linux_startup::MAX_MAPPINGS]&) -> bool {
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
        if !map_pages(input, aligned, length, protection as u32, aligned,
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

fn prepare(startup: const knix_linux_startup::Startup&, input: i32, image: u64, payload: u64, user_limit: u64,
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

    if !map_image(startup, input, image, user_limit, windows) { return false; }
    let stack = image + startup.image_bytes;
    if !map_pages(input, startup.stack_base, startup.stack_size, READ | WRITE,
                  startup.stack_pointer, stack, startup.stack_bytes) { return false; }
    let files = stack + startup.stack_bytes;
    for i in startup.file_count as i64 {
        let backing = startup.files[i];
        let target = (knix_linux_startup::BACKING_FD + (i as u64)) as i32;
        if backing.offset > startup.file_bytes || backing.length > startup.file_bytes - backing.offset ||
           !install_backing(target, input, files + backing.offset, backing.length) { return false; }
    }
    return true;
}

fn run(user_limit: u64, arena: u64, arena_size: u32) {
    if knix_worker_set_parent_death_signal(knix_linux_signal::KILL) < 0 { return; }
    let parent = get_parent_pid();
    if parent <= 0 { return; }
    let input = knix_linux_startup::INPUT_FD;
    let seals = knix_linux_file::knix_linux_get_seals(input);
    if seals < 0 || (seals & knix_linux_file::SNAPSHOT_SEALS) != knix_linux_file::SNAPSHOT_SEALS { return; }

    var header: knix_linux_startup::Startup[1] = [knix_linux_startup::Startup {}];
    let header_bytes = bytes_of(header).len;
    let maximum_payload = (knix_linux_startup::MAX_IMAGE + knix_linux_startup::MAX_FILE_BYTES) as u64 + MAX_STACK_BYTES;
    let source_size = knix_worker_source_size(input);
    if source_size < header_bytes { return; }
    let payload = (source_size - header_bytes) as u64;
    if payload > maximum_payload { return; }
    let read = fn[input: i32, startup: knix_linux_startup::Startup& = header[0]](offset: u64, size: u64) -> i64 {
        return knix_worker_read_header(input, startup, offset, size);
    };
    if !transfer_all(header_bytes as u64, read) || header[0].parent != (parent as u64) { return; }

    var windows: knix_seccomp::Window[..knix_linux_startup::MAX_MAPPINGS] = [];
    if !prepare(header[0], input, header_bytes as u64, payload, user_limit, windows) ||
       knix_platform::knix_host_close(input) < 0 { return; }

    let abi = knix_seccomp::linux_abi(knix_worker_architecture());
    if abi.architecture == 0 { return; }
    knix_seccomp::build(abi, arena, arena_size, windows[..], launch_filter);
    if knix_worker_set_limit(RLIMIT_AS, ADDRESS_SPACE_LIMIT) < 0 ||
       knix_worker_set_limit(RLIMIT_CPU, CPU_SECONDS) < 0 ||
       knix_worker_set_limit(RLIMIT_NOFILE, 0) < 0 { return; }
    knix_worker_restrict(launch_filter[..]);
}
