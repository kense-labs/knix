import std;
import application.windows_exec;
import application.windows_pages;
import domain.execution.address_space;
import platform.windows_api;
import platform.windows_page_reservation;
import shim.x86_64.code_map;

namespace knix_windows_space;

let MEM_RESERVE: u32 = 0x2000;
let MEM_RELEASE: u32 = 0x8000;
let MEMORY_INFO_BYTES: u64 = 48;
let MEM_PRIVATE: u32 = 0x20000;
let SNAPSHOT_SPANS: i64 = 512;
let MAX_COMMITTED_BYTES: u64 = knix_execution::MAX_MAPPED_BYTES +
                               knix_execution::ARENA_END - knix_execution::ARENA_START + knix_execution::STACK_SIZE;

enum LoadError { None, Image, Arena, Stack }
enum ReplaceResult { Replaced, Unavailable, Inconsistent }

struct Mappings {
    reservations: knix_execution::PageRange[..4] = [],
}

struct CommittedSpan {
    address: u64 = 0,
    size: u64 = 0,
    access: u32 = 0,
}

struct Snapshot {
    mappings: Mappings = Mappings {},
    spans: CommittedSpan[..SNAPSHOT_SPANS] = [],
    storage: u64 = 0,
    size: u64 = 0,
}

fn release(mappings: Mappings&) -> bool {
    var released = true;
    for reservation in mappings.reservations {
        let freed = if knix_execution::inside_arena(reservation) {
            knix_windows_page_reservation::release(reservation.start, reservation.limit)
        } else { knix_win::virtual_free(reservation.start, 0, MEM_RELEASE) != 0 };
        if !freed { released = false; }
    }
    mappings.reservations.clear();
    return released;
}

fn reserve(mappings: Mappings&, range: knix_execution::PageRange) -> bool {
    if knix_execution::inside_arena(range) {
        if !knix_windows_page_reservation::reserve(range.start, range.limit - range.start) { return false; }
    } else {
        let address = knix_win::virtual_alloc(range.start, range.limit - range.start, MEM_RESERVE, 1);
        if address == 0 { return false; }
        if address != range.start {
            knix_win::virtual_free(address, 0, MEM_RELEASE);
            return false;
        }
    }
    mappings.reservations.push(range);
    return true;
}

fn commit(address: u64, size: u64) -> bool {
    if knix_execution::inside_arena(knix_execution::PageRange { address, address + size }) {
        return knix_windows_page_reservation::commit(address, size);
    }
    return knix_win::virtual_alloc(address, size, knix_windows_pages::MEM_COMMIT, knix_windows_pages::PAGE_READWRITE) == address;
}

fn map_image(mappings: Mappings&, image: const u8[:], segments: const knix_execution::LoadSegment[:],
             code: const knix_x64_code::CodeMap&) -> bool {
    var lower = knix_execution::USER_END;
    var upper: u64 = 0;
    for segment in segments {
        let range = knix_execution::page_range(segment.address, segment.memory_size);
        lower = min(lower, range.start & ~65535);
        upper = max(upper, range.limit);
    }
    if lower >= upper || upper - lower > knix_execution::MAX_MAPPED_BYTES ||
       !reserve(mappings, knix_execution::PageRange { lower, upper }) { return false; }
    for segment in segments {
        let range = knix_execution::page_range(segment.address, segment.memory_size);
        if !commit(range.start, range.limit - range.start) { return false; }
        if segment.file_size != 0 {
            let prefix = segment.address.value - range.start;
            knix_win::copy_native_bytes(range.start, image[(segment.file_offset - prefix) as i64], prefix + segment.file_size);
        }
        if (segment.permissions & knix_execution::CAN_EXEC) != 0 {
            let region = knix_x64_code::region_at(code, segment.address.value);
            if region.size == 0 { return false; }
            knix_win::copy_native_bytes(segment.address.value, code.prepared[region.offset], region.size as u64);
        }
        if !knix_windows_pages::protect(range, segment.permissions) { return false; }
    }
    return true;
}

fn load(mappings: Mappings&, executable: const knix_windows_exec::Executable&, code: const knix_x64_code::CodeMap&) -> LoadError {
    let program = executable.program;
    let plan = program.plan;
    let split = program.main_segment_count;
    let image = executable.image[..];
    if !map_image(mappings, image, plan.segments[..split], code) ||
       (split < plan.segments.len && !map_image(mappings, image, plan.segments[split..], code)) { return .Image; }
    if !reserve(mappings, knix_execution::PageRange { knix_execution::ARENA_START, knix_execution::ARENA_END }) { return .Arena; }
    if !reserve(mappings, knix_execution::PageRange { knix_execution::STACK_BASE, knix_execution::STACK_TOP }) ||
       !commit(knix_execution::STACK_BASE, knix_execution::STACK_SIZE) { return .Stack; }
    knix_win::copy_native_bytes(executable.stack_pointer, executable.stack[0], executable.stack.len as u64);
    return .None;
}

fn discard(snapshot: Snapshot&) {
    if snapshot.storage != 0 { knix_win::heap_free(knix_win::heap(), 0, snapshot.storage); }
    snapshot = Snapshot {};
}

fn snapshot_offset(snapshot: const Snapshot&, address: u64) -> i64 {
    var offset: u64 = 0;
    for span in snapshot.spans {
        if address >= span.address && address - span.address < span.size { return (offset + address - span.address) as i64; }
        offset += span.size;
    }
    return -1;
}

fn clear_snapshot_word(snapshot: const Snapshot&, address: u64) -> bool {
    var offsets: u64[4] = [0; 4];
    for i in offsets.len {
        let offset = snapshot_offset(snapshot, address + (i as u64));
        if offset < 0 { return false; }
        offsets[i] = offset as u64;
    }
    let zero: u8 = 0;
    for offset in offsets { knix_win::copy_native_bytes(snapshot.storage + offset, zero, 1); }
    return true;
}

fn guest_access(protection: u32) -> i64 {
    if protection == 1 { return 0; }
    if protection == 2 { return knix_execution::CAN_READ; }
    if protection == 4 { return knix_execution::CAN_READ | knix_execution::CAN_WRITE; }
    if protection == 0x10 { return knix_execution::CAN_EXEC; }
    if protection == 0x20 { return knix_execution::CAN_READ | knix_execution::CAN_EXEC; }
    return -1;
}

// Capture only pages belonging to the active guest's own reservations. The carrier stays parked.
// A failed capture leaves the current bank intact unless protection could not be restored.
fn capture(mappings: const Mappings&, snapshot: Snapshot&, budget: u64) -> bool, bool {
    var copied = false;
    defer { if !copied { discard(snapshot); } }
    snapshot.mappings = mappings;
    for range in mappings.reservations {
        let runtime = knix_execution::inside_arena(range);
        let first_span = snapshot.spans.len;
        var address = range.start;
        while address < range.limit {
            var info = knix_win::MemoryInfo {};
            if knix_win::query_memory(address, info, MEMORY_INFO_BYTES) != MEMORY_INFO_BYTES ||
               info.base != address || info.kind != MEM_PRIVATE || info.size == 0 ||
               info.size > range.limit - address { return false, false; }
            if info.allocation != (if runtime { address } else { range.start }) { return false, false; }
            if info.state == knix_windows_pages::MEM_COMMIT {
                let access = guest_access(info.protection);
                if access < 0 { return false, false; }
                if info.size > budget - snapshot.size { return false, true; }
                let last = snapshot.spans.len - 1;
                if last >= first_span && snapshot.spans[last].access == (access as u32) &&
                   snapshot.spans[last].address + snapshot.spans[last].size == address {
                    snapshot.spans[last].size += info.size;
                } else {
                    if snapshot.spans.len == SNAPSHOT_SPANS { return false, true; }
                    snapshot.spans.push(CommittedSpan { address, info.size, access as u32 });
                }
                snapshot.size += info.size;
            } else if info.state != MEM_RESERVE { return false, false; }
            address += info.size;
        }
    }
    if snapshot.size == 0 { return false, false; }
    snapshot.storage = knix_win::heap_alloc(knix_win::heap(), 0, snapshot.size);
    if snapshot.storage == 0 { return false, true; }
    var offset: u64 = 0;
    for span in snapshot.spans {
        let needs_read = (span.access & knix_execution::CAN_READ) == 0;
        let range = knix_execution::PageRange { span.address, span.address + span.size };
        if needs_read && !knix_windows_pages::protect(range, knix_execution::CAN_READ) { return false, true; }
        knix_win::copy_native_range(snapshot.storage + offset, span.address, span.size);
        if needs_read && !knix_windows_pages::protect(range, span.access) { return false, false; }
        offset += span.size;
    }
    copied = true;
    return true, true;
}

fn restore(mappings: Mappings&, snapshot: const Snapshot&) -> bool {
    for range in snapshot.mappings.reservations {
        if !reserve(mappings, range) { return false; }
    }
    var offset: u64 = 0;
    for span in snapshot.spans {
        if !commit(span.address, span.size) { return false; }
        knix_win::copy_native_range(span.address, snapshot.storage + offset, span.size);
        let range = knix_execution::PageRange { span.address, span.address + span.size };
        if !knix_windows_pages::protect(range, span.access) { return false; }
        offset += span.size;
    }
    return true;
}

fn replace(mappings: Mappings&, executable: const knix_windows_exec::Executable&,
           code: const knix_x64_code::CodeMap&) -> ReplaceResult {
    var previous = Snapshot {};
    defer discard(previous);
    return exchange(mappings, executable, code, previous, MAX_COMMITTED_BYTES);
}

// On success the caller owns the previous mappings as a snapshot.
fn exchange(mappings: Mappings&, executable: const knix_windows_exec::Executable&,
            code: const knix_x64_code::CodeMap&, previous: Snapshot&, budget: u64) -> ReplaceResult {
    let captured, consistent = capture(mappings, previous, budget);
    if !consistent { return .Inconsistent; }
    if !captured { return .Unavailable; }
    if !release(mappings) { return .Inconsistent; }
    if load(mappings, executable, code) == .None { return .Replaced; }
    if !release(mappings) || !restore(mappings, previous) { return .Inconsistent; }
    discard(previous);
    return .Unavailable;
}
