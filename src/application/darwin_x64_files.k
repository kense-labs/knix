import application.darwin_x64_mail;
import domain.execution.thread_group;
import std;
import application.darwin_fs;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.signal_mask;
import domain.resources.virtual_files;
import domain.resources.descriptor_table;
import domain.resources.device_nodes;
import platform.darwin_runtime;
import shim.elf64;
import shim.linux_clock;
import shim.linux_stat;
import shim.linux_x86_64.signal_frame;
import shim.x86_64.code_map;

namespace knix_darwin_x64_files;
namespace rt = knix_darwin_rt;
namespace mail = knix_darwin_x64_mail;
namespace mem = knix_execution;
namespace fs = knix_resources;


// Mach-O reserves the first 4 GiB for __PAGEZERO. Only a validated
// low main image can live here. The guest keeps its Linux ELF addresses.
let LOW_END: u64 = 0x100000000;
let LOW_BIAS: u64 = 0x380000000000;

fn backing(address: u64) -> u64 {
    return if address < LOW_END { LOW_BIAS + address } else { address };
}

fn uname(memory: const mem::GuestMemory&, address: u64) -> i64 {
    var bytes: u8[390] = [0; 390];
    let fields = ["Linux", "knix", "6.6.0", "#1 SMP", "x86_64", "(none)"];
    for name, i in fields {
        for byte, j in name { bytes[65 * i + j] = byte; }
    }
    return if copy_out(memory, address, bytes[..]) { 0 } else { -14 };
}

fn copy_out(memory: const mem::GuestMemory&, address: u64, data: const u8[:]) -> bool {
    if data.len == 0 { return true; }
    if mem::accessible(memory, mem::GuestAddress { address }, mem::CAN_WRITE) < (data.len as u64) { return false; }
    let _ = rt::knix_darwin_write_mem(backing(address), data[0], data.len as u64);
    return true;
}

fn path_at(memory: const mem::GuestMemory&, address: u64, path: u8[>..]&) -> bool {
    let limit = min(mem::accessible(memory, mem::GuestAddress { address }, mem::CAN_READ), fs::MAX_PATH as u64);
    if limit == 0 { return false; }
    var buf: u8[fs::MAX_PATH] = [0; fs::MAX_PATH];
    let _ = rt::knix_darwin_read_mem(buf[0], backing(address), limit);
    for i in limit as i64 {
        if buf[i] == 0 { path.append(buf[..i]); return true; }
    }
    return false;
}

// Outside the index range of both user grants and runtime files.
let NULL_ID: i64 = fs::MAX_FILES + fs::MAX_RUNTIME_FILES;

let DIR_ID: i64 = NULL_ID + 10;

fn lookup(memory: const mem::GuestMemory&, files: const fs::VirtualFiles&, handles: const fs::DescriptorTable&,
          address: u64, dirfd: u64) -> i64 {
    var path: u8[>..] = [];
    if !path_at(memory, address, path) { return -14; }
    var key: u8[>..] = [];
    if path.len == 0 { return -2; }
    var base = fs::DirectoryId {};
    if path[0] != 47 && (dirfd & 0xffffffff) != 0xffffff9c {
        let dir, found = fs::describe(handles, fs::GuestFd { (dirfd & 0xffffffff) as i64 });
        if !found { return -9; }
        if dir.kind != .Directory { return -20; }
        base.value = dir.resource;
    }
    if base.value == 0 && fs::path_key(path[..], key) && key.len > 5 && key[..5] == "/dev/" {
        let minor = knix_devices::find(key[5..]);
        if minor >= 0 { return NULL_ID + minor; }
    }
    let entry, status = fs::resolve_path(files, base, path[..]);
    if status == .NotDirectory { return -20; }
    if status != .Found { return -2; }
    return if entry.kind == .Directory { DIR_ID + entry.resource } else { entry.resource };
}

fn file_call(memory: const mem::GuestMemory&, files: const fs::VirtualFiles&, handles: fs::DescriptorTable&,
             number: u64, a: u64, b: u64, c: u64, d: u64) -> i64 {
    if number == 2 || number == 257 || number == 21 {
        let at = number == 257;
        let id = lookup(memory, files, handles, if at { b } else { a }, if at { a } else { 0xffffff9c });
        if id < 0 { return id; }
        if number == 21 {
            if b > 7 { return -22; }
            if (id >= NULL_ID && id < DIR_ID) { return if (b & 1) == 0 { 0 } else { -13 }; }
            return if (b & 2) == 0 { 0 } else { -30 };
        }
        let flags = if at { c } else { b };
        if id >= DIR_ID {
            if (flags & 0x243) != 0 { return -21; }
            let result = fs::open_resource(handles, .Directory, id - DIR_ID, (flags & 0x80000) != 0, 0x18000);
            return if result < 0 { -24 } else { result };
        }
        if (flags & 0x10000) != 0 { return -20; }
        if (id >= NULL_ID && id < DIR_ID) {
            if (flags & 0xc0) == 0xc0 { return -17; }
            let result = fs::open_resource(handles, .Character, id-NULL_ID,
                                           (flags & 0x80000) != 0, 0x8000 | (flags & 0x803));
            return if result < 0 { -24 } else { result };
        }
        if (flags & 0x243) != 0 { return -30; }
        let result = fs::open_resource(handles, .File, id, (flags & 0x80000) != 0, 0x8000);
        return if result < 0 { -24 } else { result };
    }
    let fd = fs::GuestFd { (a & 0xffffffff) as i64 };
    let description, found = fs::describe(handles, fd);
    var id = if found && description.kind == .File { description.resource } else { -1 as i64 };
    if found && description.kind == .Directory { id = DIR_ID + description.resource; }
    if number == 262 {
        var path: u8[>..] = [];
        if !path_at(memory, b, path) { return -14; }
        if path.len != 0 || (d & knix_stat::AT_EMPTY_PATH) == 0 {
            id = lookup(memory, files, handles, b, a);
            if id < 0 { return id; }
        }
    }
    if !found && id < 0 { return -9; }
    if number == 3 { return if fs::close_descriptor(handles, fd) { 0 } else { -9 }; }
    if number == 33 || number == 292 {
        if number == 292 && (c & ~0x80000) != 0 { return -22; }
        let target = fs::GuestFd { (b & 0xffffffff) as i64 };
        if target.value == fd.value { return if number == 33 { fd.value } else { -22 }; }
        let dup = fs::duplicate_to(handles, fd, target, number == 292 && c != 0);
        return if dup < 0 { -9 } else { dup };
    }
    if number == 32 || number == 72 {
        if number == 32 || b == 0 || b == 1030 {
            let minimum = if number == 32 { 0 as i64 } else { (c & 0xffffffff) as i64 };
            if minimum >= handles.allocation_limit { return -22; }
            let dup = fs::duplicate(handles, fd, minimum, number == 72 && b == 1030);
            return if dup < 0 { -24 } else { dup };
        }
        if b == 1 { return if fs::get_close_on_exec(handles, fd) { 1 } else { 0 }; }
        if b == 2 { fs::set_close_on_exec(handles, fd, (c & 1) != 0); return 0; }
        if b == 3 { return description.status_flags as i64; }
        if b == 4 && (fs::is_pipe(description.kind) || description.kind == .EventCounter) {
            if fs::is_pipe(description.kind) && rt::knix_darwin_fcntl_arg(description.resource as i32,rt::D_F_SETFL,
                if (c & 0x800) != 0 {rt::D_O_NONBLOCK} else {0}) < 0 { return rt::last_linux_errno(); }
            fs::set_status_flags(handles, fd, (description.status_flags & ~0x800) | (c & 0x800));
            return 0;
        }
        return -22;
    }
    if number == 217 {
        if description.kind != .Directory { return -20; }
        let directory = fs::DirectoryId { description.resource };
        var offset = description.offset;
        var written: u64 = 0;
        var record: u8[fs::MAX_PATH + 32] = [0; fs::MAX_PATH + 32];
        while true {
            let entry, name, next = fs::next_entry(files, directory, offset);
            if entry.resource < 0 { break; }
            let size = knix_stat::directory_record_size(name);
            if (size as u64) > (c & 0xffffffff) - written {
                if written == 0 { return -22; }
                break;
            }
            knix_stat::encode_dirent64(record[..size], fs::inode(entry.kind, entry.resource), next, entry.kind == .Directory, name);
            if b + written < b || !copy_out(memory, b + written, record[..size]) {
                if written == 0 { return -14; }
                break;
            }
            offset = next;
            written += size as u64;
        }
        let _ = fs::seek(handles, fd, offset);
        return written as i64;
    }
    if id >= DIR_ID {
        if number == 8 && c == 0 && b <= (fs::directory_end(files) as u64) {
            let _ = fs::seek(handles, fd, b);
            return b as i64;
        }
        if number != 5 && number != 262 { return -21; }
        var stat: u8[144] = [0; 144];
        let _ = knix_stat::encode(stat[..], knix_elf::X86_64, fs::inode(.Directory, id - DIR_ID), 0x416d, 4096);
        return if copy_out(memory, if number == 5 { b } else { c }, stat[..]) { 0 } else { -14 };
    }
    if (id >= NULL_ID && id < DIR_ID) || (id < 0 && description.kind == .Character) {
        let minor = if id < 0 {description.resource} else {id-NULL_ID};
        if number == 0 || number == 17 {
            if (description.status_flags & 3) == 1 { return -9; }
            if minor == knix_devices::NULL || c == 0 { return 0; }
            var data: u8[256] = [0;256];
            let size = min(min(c,256),mem::accessible(memory,mem::GuestAddress {b},mem::CAN_WRITE));
            if size == 0 { return -14; }
            if (minor == knix_devices::RANDOM || minor == knix_devices::URANDOM) &&
               rt::sys_getentropy(data[0],size) != 0 { return -5; }
            return if copy_out(memory,b,data[..size as i64]) {size as i64} else {-14};
        }
        if number == 8 { return 0; }
        if number == 5 || number == 262 {
            var stat: u8[144] = [0; 144];
            let _ = knix_stat::encode(stat[..], knix_elf::X86_64, 0x2000 + (minor as u64), 0x21b6, 0);
            knix_stat::put_field(stat[..], 40, 0x100 + (minor as u64), 8);
            return if copy_out(memory, if number == 5 { b } else { c }, stat[..]) { 0 } else { -14 };
        }
        return -22;
    }
    if id < 0 {
        if number == 0 && description.resource == 0 { return 0; }
        if number == 8 { return -29; }
        if number == 5 || number == 262 {
            var stat: u8[144] = [0; 144];
            let mode: u64 = if fs::is_pipe(description.kind) { 0x1180 } else { 0x21b6 };
            let _ = knix_stat::encode(stat[..], knix_elf::X86_64, 0x1000 + (description.resource as u64), mode, 0);
            return if copy_out(memory, if number == 5 { b } else { c }, stat[..]) { 0 } else { -14 };
        }
        return -9;
    }
    let file = fs::FileId { id };
    let length = fs::file_size(files, file);
    if number == 5 || number == 262 {
        var stat: u8[144] = [0; 144];
        let _ = knix_stat::encode(stat[..], knix_elf::X86_64, (id + 1) as u64, 0x8124, length as u64);
        return if copy_out(memory, if number == 5 { b } else { c }, stat[..]) { 0 } else { -14 };
    }
    if number == 8 {
        if c > 2 { return -22; }
        let origin: u64 = if c == 0 { 0 } else if c == 1 { description.offset } else { length as u64 };
        let offset = origin + b;
        if offset > 0x7fffffffffffffff || !fs::seek(handles, fd, offset) { return -22; }
        return offset as i64;
    }
    if number == 0 || number == 17 {
        let offset = if number == 0 { description.offset } else { d };
        let bytes = fs::file_bytes(files, file, offset, min(c, length as u64) as i64);
        if !copy_out(memory, b, bytes) { return -14; }
        if number == 0 { let _ = fs::seek(handles, fd, description.offset + (bytes.len as u64)); }
        return bytes.len;
    }
    return -38;
}

fn permissions(prot: u64) -> u32 {
    return (((prot & 1) << 2) | (prot & 2) | ((prot & 4) >> 2)) as u32;
}

// The host mapping stays non-executable. Executable file snapshots are
// decoded into the SFI map and cannot be replaced by data pages.
fn map_pages(memory: mem::GuestMemory&, code: knix_x64_code::CodeMap&, files: const fs::VirtualFiles&,
             handles: const fs::DescriptorTable&, tree: const knix_darwin_fs::DarwinFs&, address: u64, count: u64, prot: u64, flags: u64, fd: u64, offset: u64) -> i64 {
    let shared_map = (flags & 3) == 1;
    if prot > 7 || (!shared_map && (flags & 3) != 2) || (offset & 4095) != 0 { return -22; }
    let fixed = (flags & 16) != 0;
    let anonymous = (flags & 32) != 0;
    let executable = (prot & 4) != 0;
    if executable && (anonymous || prot != 5) { return -13; }
    let description, found = fs::describe(handles, fs::GuestFd { (fd & 0xffffffff) as i64 });
    let mounted = !anonymous && found && description.kind == .WorkspaceFile;
    if !anonymous && !mounted && (!found || description.kind != .File) { return -9; }
    if mounted && ((description.status_flags & 3) == 1 || (executable && !tree.fds[description.resource].read_only)) { return -13; }
    if shared_map && !anonymous {
        if !mounted || executable { return -13; }
        if tree.fds[description.resource].read_only || (description.status_flags & 3) != 2 {
            // Only a read-write grant and open description can supply a
            // live file mapping that might later be made writable.
            return -13;
        }
    }
    let id = description.resource;
    let range = if fixed { mem::arena_range(address, count, mem::arena_end(memory)) }
                else { mem::next_range(memory.arena, address, count, mem::arena_end(memory)) };
    if range.limit == 0 { return -12; }
    let size = range.limit - range.start;
    for shared in memory.shared_ranges.entries {
        if mem::overlaps(shared.pages,range) { return -13; }
    }
    for region in memory.arena.regions {
        if mem::overlaps(region.pages, range) && (region.permissions & mem::CAN_EXEC) != 0 { return -13; }
    }
    var retained = mem::PageArena {};
    var next = mem::PageArena {};
    if !mem::with_page_change(memory.arena, range, 0, true, retained, mem::arena_end(memory)) ||
       !mem::with_mapping(retained,range,permissions(prot),next,mem::arena_end(memory),
                          false,0,anonymous && !shared_map) { return -12; }
    var buf: u8[>..] = [];
    if mounted {
        let h = tree.fds[id].host_fd;
        var st = rt::DarwinStat {};
        if rt::sys_fstat(h,st) < 0 { return rt::last_linux_errno(); }
        if offset > 0x7fffffffffffffff { return -22; }
        if shared_map {
            if st.size < 0 || offset > (st.size as u64) || count > (st.size as u64)-offset { return -22; }
            let base = rt::sys_mmap(range.start,size,prot as i32,rt::MAP_SHARED | rt::MAP_FIXED,h,offset as i64);
            if base == rt::MAP_FAILED { return rt::last_linux_errno(); }
            if base != range.start { rt::sys_fast_exit(125); }
            memory.arena = next;
            return range.start as i64;
        }
        if offset < (st.size as u64) {
            let n = min(size,(st.size as u64)-offset);
            buf.resize(n as i64,0);
            var done: i64 = 0;
            while done < buf.len {
                let got = rt::sys_pread(h,buf[done],n-(done as u64),(offset as i64)+done);
                if got <= 0 { return -5; }
                done += got;
            }
        }
    }
    // Only replace pages inside the reserved arena after validating the
    // complete change. A fresh mapping also detaches any old shared backing.
    let kind = if shared_map {rt::MAP_SHARED} else {rt::MAP_PRIVATE};
    let mapping = rt::sys_mmap(range.start,size,rt::PROT_READ | rt::PROT_WRITE,
                               rt::MAP_ANON | rt::MAP_FIXED | kind,-1,0);
    if mapping != range.start { rt::sys_fast_exit(125); }
    if !anonymous {
        let bytes: const u8[:] = if mounted {buf[..]} else {fs::file_bytes(files, fs::FileId { id }, offset, size as i64)};
        if bytes.len != 0 { let _ = rt::knix_darwin_write_mem(range.start, bytes[0], bytes.len as u64); }
        if executable && !knix_x64_code::index(code, range.start, bytes) {
            let _ = rt::sys_mprotect(range.start, size, rt::PROT_NONE);
            return -8;
        }
    }
    if rt::sys_mprotect(range.start, size, (prot & 3) as i32) != 0 { rt::sys_fast_exit(125); }
    memory.arena = next;
    return range.start as i64;
}

fn change_pages(memory: mem::GuestMemory&, code: knix_x64_code::CodeMap&, address: u64,
                count: u64, requested: u64, release: bool, invalidate: bool&) -> i64 {
    let range = mem::arena_range(address,count,mem::arena_end(memory));
    if range.limit == 0 {
        if release || requested != 1 { return -12; }
        let image = mem::seal_image(memory,address,count);
        if image.limit == 0 { return -12; }
        if rt::sys_mprotect(backing(image.start),image.limit-image.start,rt::PROT_READ) != 0 { rt::sys_fast_exit(125); }
        return 0;
    }
    let size = range.limit-range.start;
    if !release && mem::arena_access(memory.arena,range.start,0) < size { return -12; }
    for shared in memory.shared_ranges.entries {
        if mem::overlaps(shared.pages,range) && (release || (shared.read_only && (requested & 2) != 0)) { return -13; }
    }
    let private_data = mem::private_anonymous(memory.arena,range);
    // Same staging contract as Windows. RWX requests on private anonymous
    // pages permit writing only. Only a separate RX transition publishes
    // a snapshot, whose guest instructions still require SFI translation.
    let prot = if requested == 7 && private_data {3 as u64} else {requested};
    if prot > 3 && !(private_data && prot == 5) { return -13; }
    let existing = knix_x64_code::count_after_removal(code,range);
    if existing < 0 { return -13; }
    let removing = existing != code.regions.len;
    if removing && !private_data { return -13; }
    if prot == 5 && mem::arena_access(memory.arena,range.start,mem::CAN_EXEC) >= size { return 0; }
    var next = mem::PageArena {};
    if !mem::with_page_change(memory.arena,range,permissions(prot),release,next,mem::arena_end(memory)) { return -12; }
    var addition = knix_x64_code::CodeMap { time_slicing: code.time_slicing };
    if prot == 5 {
        if mem::arena_access(memory.arena,range.start,mem::CAN_READ) < size { return -13; }
        if size > (mem::MAX_IMAGE_BYTES as u64) || existing >= knix_x64_code::MAX_CODE_REGIONS { return -12; }
        var bytes: u8[>..] = [];
        bytes.resize(size as i64,0);
        let _ = rt::knix_darwin_read_mem(bytes[0],range.start,size);
        if !knix_x64_code::index_generated(addition,range.start,bytes[..]) { return -13; }
    }
    if release {
        if rt::sys_mmap(range.start,size,rt::PROT_NONE,rt::MAP_ANON | rt::MAP_PRIVATE | rt::MAP_FIXED,-1,0) != range.start {
            rt::sys_fast_exit(125);
        }
    } else if rt::sys_mprotect(range.start,size,(prot & 3) as i32) != 0 { return rt::last_linux_errno(); }
    if removing || prot == 5 {
        knix_x64_code::replace(code,range,addition);
        invalidate = removing;
    }
    memory.arena = next;
    return 0;
}

fn make_pipe(memory: const mem::GuestMemory&, handles: fs::DescriptorTable&, address: u64, flags: u64) -> i64 {
    if (flags & ~0x80800) != 0 { return -22; }
    var pair: i32[2] = [-1,-1];
    if rt::sys_pipe(pair) != 0 { return rt::last_linux_errno(); }
    let cloexec = (flags & 0x80000) != 0;
    var installed = false;
    defer {
        if !installed {
            let _ = rt::sys_close(pair[0]);
            let _ = rt::sys_close(pair[1]);
        }
    }
    for fd in pair {
        if (flags & 0x800) != 0 && rt::knix_darwin_fcntl_arg(fd,rt::D_F_SETFL,rt::D_O_NONBLOCK) != 0 {
            return rt::last_linux_errno();
        }
    }
    let r = fs::open_resource(handles,.PipeRead,pair[0],cloexec,flags & 0x800);
    if r < 0 { return -24; }
    let w = fs::open_resource(handles,.PipeWrite,pair[1],cloexec,(flags & 0x800) | 1);
    if w >= 0 {
        var data: u8[8] = [0;8];
        knix_stat::put_field(data[..],0,r as u64,4);
        knix_stat::put_field(data[..],4,w as u64,4);
        if copy_out(memory,address,data[..]) { installed = true; return 0; }
        let _ = fs::close_descriptor(handles,fs::GuestFd {w});
    }
    let _ = fs::close_descriptor(handles,fs::GuestFd {r});
    return if w < 0 {-24} else {-14};
}

fn pipe_io(memory: const mem::GuestMemory&, end: fs::OpenFileDescription,
           reading: bool, address: u64, count: u64) -> i64 {
    if reading != (end.kind == .PipeRead) { return -9; }
    if count == 0 { return 0; }
    let access = if reading { mem::CAN_WRITE } else { mem::CAN_READ };
    let n = min(min(count,65536),mem::accessible(memory,mem::GuestAddress {address},access));
    if n == 0 { return -14; }
    var buf: u8[65536] = [0;65536];
    if !reading { let _ = rt::knix_darwin_read_mem(buf[0],backing(address),n); }
    let fd = end.resource as i32;
    let rc = if reading { rt::sys_read(fd,buf[0],n) } else { rt::sys_write(fd,buf[0],n) };
    if rc < 0 { return rt::last_linux_errno(); }
    if reading && !copy_out(memory,address,buf[..rc]) { return -14; }
    return rc;
}

fn futex(group: mem::ThreadGroup&, slot: i64, inbox: const mail::Inbox&, state: mem::SignalState&,
         actions: const mem::SignalActions&, memory: const mem::GuestMemory&, address: u64, flags: u64, value: u64, timeout: u64, mask: u64) -> i64 {
    let command = flags & 0xfffffe7f;
    let realtime = (flags & 0x100) != 0;
    if command != 0 && command != 1 && command != 9 && command != 10 { return -38; }
    if realtime && command != 9 { return -38; }
    if address % 4 != 0 || (command >= 9 && (mask & 0xffffffff) == 0) { return -22; }
    if mem::accessible(memory, mem::GuestAddress { address }, mem::CAN_READ) < 4 { return -14; }
    let key = mem::FutexKey { address: address, process_private: (flags & 128) != 0 };
    let bitset = if command >= 9 { mask as! u32 } else { 0xffffffff as u32 };
    let shared = inbox.shared && !key.process_private && address >= mem::ARENA_START &&
                 address < mem::arena_end(memory) &&
                 !mem::private_anonymous(memory.arena,mem::PageRange {address,address+4});
    if command == 1 || command == 10 {
        let limit = (value & 0xffffffff) as i64;
        let local = mem::wake_futex(group,key,bitset,limit);
        return if shared && limit > local {local+mail::wake(inbox,address,bitset,limit-local)} else {local};
    }
    var bytes: u8[16] = [0; 16];
    var duration: i64 = 0;
    if timeout != 0 {
        if mem::accessible(memory, mem::GuestAddress { timeout }, mem::CAN_READ) < 16 { return -14; }
        let _ = rt::knix_darwin_read_mem(bytes[0], backing(timeout), 16);
        duration = knix_linux_clock::decode_duration(bytes[..]);
        if duration < 0 { return -22; }
    }
    let _ = rt::knix_darwin_read_mem(bytes[0], backing(address), 4);
    if knix_elf::le32(bytes[..], 0) != (value & 0xffffffff) { return -11; }
    if timeout == 0 {
        if group.active == 1 {
            if shared { return mail::wait(inbox,state,actions,address,backing(address),bitset,value,-1); }
            return -35;
        }
        mem::park_futex(group,slot,key,bitset,-1);
        return 0;
    }
    let billion = knix_linux_clock::NANOS_PER_SECOND;
    if command == 9 {
        var now = rt::DarwinTimespec {};
        let clock = if realtime { rt::D_CLOCK_REALTIME } else { rt::D_CLOCK_MONOTONIC };
        if rt::sys_clock_gettime(clock, now) != 0 { return -5; }
        duration -= now.sec * billion + now.nsec;
    }
    if duration > 0 && shared && group.active == 1 {
        return mail::wait(inbox,state,actions,address,backing(address),bitset,value,duration);
    }
    if duration > 0 && group.active > 1 {
        let ms = (duration-1)/1000000 + 1;
        mem::park_futex(group,slot,key,bitset,rt::monotonic_ms()+ms);
        return 0;
    }
    if duration > 0 {
        let time = rt::DarwinTimespec { duration / billion, duration % billion };
        if rt::sys_nanosleep(time, 0) != 0 { return -4; }
    }
    return -110;
}

// Linux dispositions and blocked signals are guest state. Never install a
// guest address as a Darwin signal handler.
fn signal_state(memory: const mem::GuestMemory&, actions: mem::SignalActions&, state: mem::SignalState&,
                number: u64, arg: u64, input: u64, output: u64, size: u64) -> i64 {
    if size != 8 { return -22; }
    if number == 13 && (arg == 0 || arg > mem::SIGNAL_COUNT || (input != 0 && !mem::can_catch(arg))) { return -22; }
    if number == 14 && input != 0 && arg > mem::SET_MASK { return -22; }
    let bytes: u64 = if number == 13 { 32 } else { 8 };
    var requested: u8[32] = [0; 32];
    var previous: u8[32] = [0; 32];
    if input != 0 {
        if mem::accessible(memory, mem::GuestAddress { input }, mem::CAN_READ) < bytes { return -14; }
        let _ = rt::knix_darwin_read_mem(requested[0], backing(input), bytes);
    }
    if output != 0 {
        if number == 14 { knix_stat::put_field(previous[..], 0, state.blocked, 8); }
        else {
            let slot = arg as i64;
            knix_stat::put_field(previous[..], 0, actions.handlers[slot], 8);
            knix_stat::put_field(previous[..], 8, actions.flags[slot], 8);
            knix_stat::put_field(previous[..], 16, actions.restorers[slot], 8);
            knix_stat::put_field(previous[..], 24, actions.masks[slot], 8);
        }
        if !copy_out(memory, output, previous[..bytes as i64]) { return -14; }
    }
    if input != 0 {
        let first = knix_elf::le64(requested[..], 0);
        if number == 14 { state.blocked = mem::signal_mask_after(state.blocked, first, arg); }
        else {
            let flags = knix_elf::le64(requested[..], 8) & knix_x64_signal_frame::ACTION_FLAGS;
            let restorer = knix_elf::le64(requested[..], 16);
            let mask = mem::signal_mask_after(0, knix_elf::le64(requested[..], 24), mem::SET_MASK);
            mem::set_signal_action(actions, arg, first, flags, restorer, mask);
            if mem::discard_signal(actions, arg as i64) { mem::clear_pending(state, arg as i32); }
        }
    }
    return 0;
}
