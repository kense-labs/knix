import application.windows_workspace_files;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.thread_group;
import platform.windows_api;
import platform.windows_workspace_transport;
import shim.elf64;
import shim.linux_stat;
import shim.linux_x86_64.syscall;

namespace knix_windows_shared_memory;
namespace workspace = knix_workspace_files;
namespace wire = knix_workspace_transport;

let LEASE_LIMIT: i64 = wire::SHARED_LEASES;
let LOCAL_ID_BASE: u64 = 0x4000000000000000;
let PAGE: u64 = knix_execution::PAGE_SIZE;

// SysV objects have a session-local key namespace and survive shmdt
// until IPC_RMID. A removed object stays mapped until the last detach.
struct Segment {
    key: u64 = 0,
    size: u64 = 0,
    mode: u64 = 0,
    uid: u32 = 0,
    gid: u32 = 0,
    creator: i32 = 0,
    last: i32 = 0,
    created: i64 = 0,
    attached: i64 = 0,
    detached: i64 = 0,
    removed: bool = false,
}

struct Lease {
    ipc: Segment = Segment {},
    token: u64 = 0,
    identity: u64 = 0,
    file: u64 = 0,
    slots: u64 = 0,
    pages: u64 = 0,
    offset: u64 = 0,
    writable: bool = false,
    local_section: u64 = 0,
    local_view: u64 = 0,
}

struct Backings {
    section: u64 = 0,
    view: u64 = 0,
    next_local: u64 = LOCAL_ID_BASE,
    active: i64 = 0,
    leases: Lease[LEASE_LIMIT] = [Lease {}; LEASE_LIMIT],
}

fn lease_index(backings: const Backings&, token: u64) -> i64 {
    if token != 0 {
        for lease, index in backings.leases {
            if lease.token == token { return index; }
        }
    }
    return -1;
}

fn free_slot(backings: const Backings&) -> i64 {
    for lease, index in backings.leases {
        if lease.token == 0 { return index; }
    }
    return -1;
}

fn map_file(backings: Backings&, mount: const workspace::Mount&, file: u64, offset: u64, pages: u64, writable: bool) -> i64 {
    let length = wire::mapping_bytes(pages);
    if length == 0 { return knix_abi::ERR_NOMEM; }
    let slot = free_slot(backings);
    if slot < 0 { return knix_abi::ERR_NOMEM; }
    var wire_bytes: u8[wire::IO_LIMIT] = [0; wire::IO_LIMIT];
    let reply = workspace::acquire_mapping(mount, file, offset, writable, wire_bytes[..length]);
    if reply.result < 0 { return reply.result; }
    var accepted = false;
    defer { if !accepted && reply.inode != 0 { workspace::drop_mapping(mount, reply.inode); } }
    if reply.result != length || reply.inode == 0 || reply.inode >= LOCAL_ID_BASE ||
       reply.links == 0 || reply.links >= LOCAL_ID_BASE || reply.device == 0 ||
       reply.attributes >= (wire::SHARED_FILES as u64) { return knix_abi::ERR_IO; }
    if backings.section == 0 { backings.section = reply.device; }
    if backings.section != reply.device { return knix_abi::ERR_IO; }
    if backings.view == 0 {
        backings.view = knix_win::map_view(backings.section, 2, 0, 0, 0);
        if backings.view == 0 { return knix_abi::ERR_NOMEM; }
    }
    let positions = knix_win::heap_alloc(knix_win::heap(), 0, length as u64);
    if positions == 0 { return knix_abi::ERR_NOMEM; }
    knix_win::copy_native_bytes(positions, wire_bytes[0], length as u64);
    backings.leases[slot] = Lease { token: reply.inode, identity: reply.links, file: reply.attributes, slots: positions,
                                    pages: pages, offset: offset, writable: writable };
    backings.active += 1;
    accepted = true;
    return reply.inode as i64;
}

fn map_anonymous(backings: Backings&, size: u64, writable: bool) -> i64 {
    let slot = free_slot(backings);
    if slot < 0 || backings.next_local > 0x7fffffffffffffff { return knix_abi::ERR_NOMEM; }
    let section = knix_win::create_file_mapping(0xffffffffffffffff, 0, 4, 0, size as u32, 0);
    if section == 0 { return knix_abi::ERR_NOMEM; }
    let view = knix_win::map_view(section, 2, 0, 0, size);
    if view == 0 {
        knix_win::close_handle(section);
        return knix_abi::ERR_NOMEM;
    }
    let token = backings.next_local;
    backings.next_local += 1;
    backings.leases[slot] = Lease { token: token, identity: token, pages: size / PAGE, writable: writable,
                                    local_section: section, local_view: view };
    backings.active += 1;
    return token as i64;
}

fn release_storage(lease: Lease) {
    if lease.slots != 0 { knix_win::heap_free(knix_win::heap(), 0, lease.slots); }
    if lease.local_view != 0 { knix_win::unmap_view(lease.local_view); }
    if lease.local_section != 0 { knix_win::close_handle(lease.local_section); }
}

fn release(backings: Backings&, mount: const workspace::Mount&, index: i64) {
    let lease = backings.leases[index];
    if lease.token == 0 { return; }
    if lease.local_section == 0 && workspace::drop_mapping(mount, lease.token) < 0 { return; }
    release_storage(lease);
    backings.leases[index] = Lease {};
    backings.active -= 1;
}

fn close(backings: const Backings&) {
    for lease in backings.leases { release_storage(lease); }
    if backings.view != 0 { knix_win::unmap_view(backings.view); }
    if backings.section != 0 { knix_win::close_handle(backings.section); }
}

fn file_size(backings: const Backings&, lease: Lease) -> u64 {
    if lease.local_section != 0 { return lease.pages * PAGE; }
    var size: u64 = 0;
    knix_win::read_native_words(size, backings.view + 8 + lease.file * 8, 8);
    return size;
}

fn epoch(backings: const Backings&) -> u64 {
    var current: u64 = 0;
    if backings.view != 0 { knix_win::read_native_words(current, backings.view, 8); }
    return current;
}

fn section(backings: const Backings&, lease: Lease) -> u64 {
    return if lease.local_section != 0 { lease.local_section } else { backings.section };
}

fn section_offset(lease: Lease, page: u64) -> u64 {
    if lease.local_section != 0 { return page * PAGE; }
    var word: u8[4] = [0; 4];
    knix_win::read_native_bytes(word[0], lease.slots + page * 4, 4);
    let slot = knix_elf::le32(word[..], 0);
    return wire::SHARED_HEADER + slot * PAGE;
}

fn view_byte(backings: const Backings&, lease: Lease, page: u64, offset: u64) -> u64 {
    let view = if lease.local_view != 0 { lease.local_view } else { backings.view };
    return view + section_offset(lease, page) + offset;
}

fn futex_location(backings: const Backings&, memory: const knix_execution::GuestMemory&, address: u64,
                  private: bool, address_space_id: u64) -> knix_execution::FutexLocation {
    if !private {
        for binding in memory.shared_ranges.entries {
            if address < binding.pages.start || address >= binding.pages.limit { continue; }
            let index = lease_index(backings, binding.lease);
            if index < 0 { break; }
            let lease = backings.leases[index];
            let offset = lease.offset + binding.first * PAGE + address - binding.pages.start;
            return knix_execution::FutexLocation {
                key: knix_execution::FutexKey { address: offset + 1, backing: lease.identity },
                lease: binding.lease
            };
        }
    }
    let key = knix_execution::FutexKey { address: address, process_private: private, address_space_id: address_space_id };
    return knix_execution::FutexLocation { key: key };
}

fn segment_id(lease: Lease) -> u64 {
    return lease.token - LOCAL_ID_BASE + 1;
}

fn segment_index(backings: const Backings&, id: u64) -> i64 {
    if id == 0 || id > 0x7fffffff { return -1; }
    let slot = lease_index(backings, LOCAL_ID_BASE + id - 1);
    if slot < 0 || backings.leases[slot].ipc.size == 0 { return -1; }
    return slot;
}

fn permits(seg: Segment, uid: u32, gid: u32, needs: u64) -> bool {
    let mask = if uid == seg.uid { seg.mode >> 6 } else if gid == seg.gid { seg.mode >> 3 } else { seg.mode };
    return (mask & needs) == needs;
}

fn shmget(backings: Backings&, key: u64, size: u64, flags: u64, uid: u32, gid: u32, pid: i32,
          now: i64, budget: u64) -> i64 {
    if (flags & ~0x7ff) != 0 { return knix_abi::ERR_INVAL; }
    var allocated: u64 = 0;
    for lease in backings.leases {
        let seg = lease.ipc;
        if seg.size == 0 { continue; }
        allocated += lease.pages * PAGE;
        if key != 0 && key == seg.key && !seg.removed {
            if (flags & 0x600) == 0x600 { return knix_abi::ERR_EXIST; }
            if size > seg.size { return knix_abi::ERR_INVAL; }
            let needs = (flags | (flags >> 3) | (flags >> 6)) & 7;
            if !permits(seg, uid, gid, needs) { return knix_abi::ERR_ACCES; }
            return segment_id(lease) as i64;
        }
    }
    if key != 0 && (flags & 0x200) == 0 { return knix_abi::ERR_NOENT; }
    if size == 0 || size > knix_execution::MAX_MAPPED_BYTES { return knix_abi::ERR_INVAL; }
    let bytes = (size + PAGE - 1) & ~(PAGE - 1);
    if bytes > budget || allocated > budget - bytes || backings.next_local >= LOCAL_ID_BASE + 0x7fffffff {
        return knix_abi::ERR_NOSPC;
    }
    let token = map_anonymous(backings, bytes, true);
    if token < 0 { return token; }
    let slot = lease_index(backings, token as u64);
    backings.leases[slot].ipc = Segment { key: key, size: size, mode: flags & 0x1ff,
        uid: uid, gid: gid, creator: pid, created: now };
    return segment_id(backings.leases[slot]) as i64;
}

// x86-64 Linux shmid_ds. Padding and unused fields must remain zero.
fn encode_segment(seg: Segment, count: u64, bytes: u8[:]) {
    knix_stat::put_field(bytes, 0, if seg.removed { 0 } else { seg.key }, 4);
    knix_stat::put_field(bytes, 4, seg.uid, 4);
    knix_stat::put_field(bytes, 8, seg.gid, 4);
    knix_stat::put_field(bytes, 12, seg.uid, 4);
    knix_stat::put_field(bytes, 16, seg.gid, 4);
    knix_stat::put_field(bytes, 20, seg.mode | (if seg.removed { 0x200 } else { 0 }), 4);
    knix_stat::put_field(bytes, 48, seg.size, 8);
    knix_stat::put_field(bytes, 56, seg.attached as u64, 8);
    knix_stat::put_field(bytes, 64, seg.detached as u64, 8);
    knix_stat::put_field(bytes, 72, seg.created as u64, 8);
    knix_stat::put_field(bytes, 80, seg.creator as u64, 4);
    knix_stat::put_field(bytes, 84, seg.last as u64, 4);
    knix_stat::put_field(bytes, 88, count, 8);
}
