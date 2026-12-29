import domain.execution.page_arena;
import domain.execution.address_space;
import domain.policy.identity;
import application.darwin_x64_files;
import platform.darwin_runtime;
import platform.darwin_x64;
import shim.linux_stat;

namespace knix_darwin_x64_shm;
namespace mem = knix_execution;
namespace rt = knix_darwin_rt;

struct Segment {
    id: u64 = 0,
    key: u64 = 0,
    bytes: u64 = 0,
    size: u64 = 0,
    host: u64 = 0,
    creator: i32 = 0,
    mode: u64 = 0,
    removed: bool = false,
}

struct Segments {
    items: Segment[64] = [Segment {};64],
    serial: u64 = 0,
}

fn allocate(segments: Segments&, key: u64, bytes: u64, flags: u64, pid: i32, budget: u64) -> i64 {
    if (flags & ~0x7ff) != 0 { return -22; }
    var allocated: u64 = 0;
    var free: i64 = -1;
    for item,i in segments.items {
        if item.id == 0 { free = i; continue; }
        allocated += item.size;
        if key != 0 && !item.removed && item.key == key {
            if (flags & 0x600) == 0x600 { return -17; }
            if bytes > item.bytes { return -22; }
            let needs = (flags | (flags >> 3) | (flags >> 6)) & 7;
            if ((item.mode >> 6) & needs) != needs { return -13; }
            return item.id as i64;
        }
    }
    if key != 0 && (flags & 0x200) == 0 { return -2; }
    if bytes == 0 || bytes > budget { return -22; }
    let size = (bytes+4095) & ~4095;
    if free < 0 || allocated + size > budget || segments.serial == 0x7fffffff { return -28; }
    let host = rt::sys_mmap(0,size,rt::PROT_READ | rt::PROT_WRITE,rt::MAP_SHARED | rt::MAP_ANON,-1,0);
    if host == rt::MAP_FAILED { return -12; }
    segments.serial += 1;
    segments.items[free] = Segment { segments.serial, key, bytes, size, host, pid, flags & 511, false };
    return segments.serial as i64;
}

fn attachment_count(memory: const mem::GuestMemory&, id: u64) -> u64 {
    var n: u64 = 0;
    for view in memory.shared_ranges.entries { if view.lease == id { n += 1; } }
    return n;
}

fn drop(item: Segment&) {
    let _ = rt::sys_munmap(item.host,item.size);
    item = Segment {};
}

fn attach(memory: mem::GuestMemory&, item: Segment, address: u64, flags: u64) -> i64 {
    if (flags & ~0x3000) != 0 { return -22; }
    let ro = (flags & 0x1000) != 0;
    if (item.mode & 256) == 0 || (!ro && (item.mode & 128) == 0) { return -13; }
    let end = mem::arena_end(memory);
    let hint = if (flags & 0x2000) != 0 {address & ~4095} else {address};
    let range = if hint == 0 {mem::next_range(memory.arena,0,item.size,end)}
                else {mem::arena_range(hint,item.size,end)};
    if range.limit == 0 || !mem::free_range(memory.arena,range) { return -22; }
    if memory.shared_ranges.entries.len >= 256 { return -12; }
    var next = mem::PageArena {};
    let access = if ro {mem::CAN_READ} else {mem::CAN_READ | mem::CAN_WRITE};
    if !mem::with_mapping(memory.arena,range,access,next,end) { return -12; }
    // Only replace free pages inside the previously reserved guest arena.
    // The source is a private runtime allocation, never a guest pointer.
    let task = knix_darwin_x64::self_port();
    var dest = range.start;
    var current: i32 = 0;
    var maximum: i32 = 0;
    if knix_darwin_x64::remap(task,dest,item.size,0,0x4000,task,item.host,0,current,maximum,0) != 0 { return -12; }
    if dest != range.start || rt::sys_mprotect(dest,item.size,if ro {rt::PROT_READ} else {rt::PROT_READ | rt::PROT_WRITE}) != 0 {
        rt::sys_fast_exit(125);
    }
    memory.arena = next;
    memory.shared_ranges.entries.push(mem::SharedRange { range,item.id,0,ro });
    return dest as i64;
}

fn detach(memory: mem::GuestMemory&, segments: Segments&, address: u64) -> i64 {
    for view in memory.shared_ranges.entries {
        if view.pages.start != address { continue; }
        var next = mem::PageArena {};
        var kept = mem::SharedRanges {};
        if !mem::with_page_change(memory.arena,view.pages,0,true,next,mem::arena_end(memory)) ||
           !mem::retain_shared_ranges(memory.shared_ranges,view.pages,kept) { return -12; }
        let id = view.lease;
        let size = view.pages.limit-address;
        if rt::sys_mmap(address,size,rt::PROT_NONE,rt::MAP_FIXED | rt::MAP_ANON | rt::MAP_PRIVATE,-1,0) != address { return -12; }
        memory.arena = next;
        memory.shared_ranges = kept;
        if attachment_count(memory,id) == 0 {
            for i in segments.items.len {
                if segments.items[i].id == id && segments.items[i].removed { drop(segments.items[i]); }
            }
        }
        return 0;
    }
    return -22;
}

fn request(memory: mem::GuestMemory&, segments: Segments&, user: knix_policy::Identity, pid: i32,
           op: u64, a: u64, b: u64, c: u64) -> i64 {
    if op == 29 { return allocate(segments,a & 0xffffffff,b,c & 0xffffffff,pid,memory.arena_limit); }
    if op == 67 { return detach(memory,segments,a); }
    let id = a & 0xffffffff;
    for item,i in segments.items {
        if id == 0 || item.id != id { continue; }
        if op == 30 { return attach(memory,item,b,c & 0xffffffff); }
        let count = attachment_count(memory,id);
        if b == 0 {
            if count == 0 { drop(segments.items[i]); }
            else { segments.items[i].removed = true; }
            return 0;
        }
        if b != 2 { return -22; }
        if (item.mode & 256) == 0 { return -13; }
        var data: u8[112] = [0;112];
        knix_stat::put_field(data[..],0,if item.removed {0} else {item.key},4);
        for offset in [4,12] {
            knix_stat::put_field(data[..],offset,user.uid,4);
            knix_stat::put_field(data[..],offset+4,user.gid,4);
        }
        knix_stat::put_field(data[..],20,item.mode | (if item.removed {0x200} else {0}),4);
        knix_stat::put_field(data[..],48,item.bytes,8);
        knix_stat::put_field(data[..],80,item.creator as u64,4);
        knix_stat::put_field(data[..],88,count,8);
        return if knix_darwin_x64_files::copy_out(memory,c,data[..]) {0} else {-14};
    }
    return -22;
}
