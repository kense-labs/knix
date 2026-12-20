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
let SNAPSHOT_SPANS: i64 = knix_execution::MAX_ARENA_REGIONS + knix_execution::MAX_SEGMENTS + 1;
let MAX_COMMITTED_BYTES: u64 = (knix_windows_exec::MAX_PROGRAM_BYTES as u64) +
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
    immutable: u64 = 0,
}

// One session may have many forked copies of a large read-only ELF image.
// Only byte-identical spans share storage, never writable or runtime pages.
let MIN_SHARED_IMAGE: u64 = 64 * 1024 * 1024;

struct Image {
    storage: u64 = 0,
    size: u64 = 0,
    owners: i64 = 0,
}

struct ImagePool {
    entries: Image[16] = [Image {}; 16],
    bytes: u64 = 0,
}

fn retain_image<Equal, Copy>(images: ImagePool&, span: CommittedSpan, available: u64,
                            equal: Equal, copy: Copy) -> u64 {
    if span.access != knix_execution::CAN_READ || span.size < MIN_SHARED_IMAGE ||
       knix_execution::inside_arena(knix_execution::PageRange { span.address, span.address + span.size }) {
        return 0;
    }
    var free: i64 = -1;
    for item, i in images.entries {
        if item.storage == 0 { free = i; continue; }
        if item.size == span.size && equal(item.storage, span.address, span.size) {
            images.entries[i].owners += 1;
            return item.storage;
        }
    }
    if free < 0 || available < span.size { return 0; }
    let storage = copy(span.address, span.size);
    if storage == 0 { return 0; }
    images.entries[free] = Image { storage, span.size, 1 };
    images.bytes += span.size;
    return storage;
}

fn release_image(images: ImagePool&, storage: u64) -> bool {
    for item, i in images.entries {
        if item.storage != storage { continue; }
        assert(item.owners > 0);
        if item.owners > 1 { images.entries[i].owners -= 1; return false; }
        images.bytes -= item.size;
        images.entries[i] = Image {};
        return true;
    }
    abort("Unknown parked image");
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
             code: const knix_x64_code::CodeMap&, span_limit: u64) -> bool {
    var lower = knix_execution::USER_END;
    var upper: u64 = 0;
    for segment in segments {
        let range = knix_execution::page_range(segment.address, segment.memory_size);
        lower = min(lower, range.start & ~65535);
        upper = max(upper, range.limit);
    }
    if lower >= upper || upper - lower > span_limit ||
       !reserve(mappings, knix_execution::PageRange { lower, upper }) { return false; }
    for segment in segments {
        let range = knix_execution::page_range(segment.address, segment.memory_size);
        if !commit(range.start, range.limit - range.start) { return false; }
        if segment.file_size != 0 {
            let prefix = segment.address.value - range.start;
            knix_win::copy_native_bytes(range.start, image[(segment.file_offset - prefix) as i64], prefix + segment.file_size);
        }
        if (segment.permissions & knix_execution::CAN_EXEC) != 0 &&
           knix_x64_code::region_at(code, segment.address.value).size == 0 {
            return false;
        }
        if !knix_windows_pages::protect(range, segment.permissions) { return false; }
    }
    return true;
}

fn load(mappings: Mappings&, executable: const knix_windows_exec::Executable&, code: const knix_x64_code::CodeMap&,
        image_override: const u8[:] = "") -> LoadError {
    let program = executable.program;
    let plan = program.plan;
    let split = program.main_segment_count;
    let image = if image_override.len > 0 { image_override } else { executable.image[..] };
    let span_limit = max(knix_execution::MAX_MAPPED_BYTES, knix_windows_exec::program_budget(image.len) as u64);
    if !map_image(mappings, image, plan.segments[..split], code, span_limit) ||
       (split < plan.segments.len && !map_image(mappings, image, plan.segments[split..], code, knix_execution::MAX_MAPPED_BYTES)) { return .Image; }
    if !reserve(mappings, knix_execution::PageRange { knix_execution::ARENA_START, knix_execution::ARENA_END }) { return .Arena; }
    if !reserve(mappings, knix_execution::PageRange { knix_execution::STACK_BASE, knix_execution::STACK_TOP }) ||
       !commit(executable.stack_base, knix_execution::STACK_TOP - executable.stack_base) { return .Stack; }
    knix_win::copy_native_bytes(executable.stack_pointer, executable.stack[0], executable.stack.len as u64);
    return .None;
}

fn discard(snapshot: Snapshot&, images: ImagePool&) {
    for span in snapshot.spans {
        if span.immutable != 0 && release_image(images, span.immutable) {
            knix_win::heap_free(knix_win::heap(), 0, span.immutable);
        }
    }
    if snapshot.storage != 0 { knix_win::heap_free(knix_win::heap(), 0, snapshot.storage); }
    snapshot = Snapshot {};
}

fn snapshot_offset(snapshot: const Snapshot&, address: u64) -> i64 {
    var offset: u64 = 0;
    for span in snapshot.spans {
        if span.immutable != 0 { continue; }
        if address >= span.address && address - span.address < span.size { return (offset + address - span.address) as i64; }
        offset += span.size;
    }
    return -1;
}

fn guest_access(protection: u32) -> i64 {
    if protection == 1 { return 0; }
    if protection == 2 { return knix_execution::CAN_READ; }
    if protection == 4 { return knix_execution::CAN_READ | knix_execution::CAN_WRITE; }
    if protection == 0x10 { return knix_execution::CAN_EXEC; }
    if protection == 0x20 { return knix_execution::CAN_READ | knix_execution::CAN_EXEC; }
    return -1;
}

// budget excludes existing private snapshots, but includes all shared images.
// Fork needs enough room to park the parent too, including future arena growth.
fn plan_snapshot<Equal, Copy>(snapshot: Snapshot&, images: ImagePool&, budget: u64,
                             reserve_for_parent: u64, equal: Equal, copy: Copy) -> bool {
    if images.bytes > budget { return false; }
    var reserve = reserve_for_parent;
    for i in snapshot.spans.len {
        let span = snapshot.spans[i];
        let remaining = budget - images.bytes - snapshot.size;
        let storage = retain_image(images, span, remaining, equal, copy);
        if storage != 0 {
            snapshot.spans[i].immutable = storage;
            reserve -= min(reserve, span.size);
        } else {
            if span.size > remaining { return false; }
            snapshot.size += span.size;
        }
    }
    return reserve <= budget - images.bytes - snapshot.size;
}

// Capture only pages belonging to the active guest's own reservations. The carrier stays parked.
// A failed capture leaves the current bank intact unless protection could not be restored.
fn capture(mappings: const Mappings&, snapshot: Snapshot&, images: ImagePool&, budget: u64,
           reserve_for_parent: u64 = 0) -> bool, bool {
    var copied = false;
    defer { if !copied { discard(snapshot, images); } }
    snapshot.mappings = mappings;
    var total: u64 = 0;
    for range in mappings.reservations {
        let runtime = knix_execution::inside_arena(range);
        let first_span = snapshot.spans.len;
        var address = range.start;
        while address < range.limit {
            var info = knix_win::MemoryInfo {};
            if knix_win::query_memory(address, info, MEMORY_INFO_BYTES) != MEMORY_INFO_BYTES ||
               info.base != address || info.size == 0 ||
               info.size > range.limit - address { return false, false; }
            if info.allocation != (if runtime { address } else { range.start }) { return false, false; }
            if runtime && info.kind == knix_windows_page_reservation::MEM_MAPPED &&
               info.state == knix_windows_pages::MEM_COMMIT && info.size == knix_execution::PAGE_SIZE {
                // Shared pages are rebound to the broker's section when their space is restored.
                address += info.size;
                continue;
            }
            if info.kind != MEM_PRIVATE { return false, false; }
            if info.state == knix_windows_pages::MEM_COMMIT {
                let access = guest_access(info.protection);
                if access < 0 { return false, false; }
                if info.size > MAX_COMMITTED_BYTES - total { return false, true; }
                let last = snapshot.spans.len - 1;
                if last >= first_span && snapshot.spans[last].access == (access as u32) &&
                   snapshot.spans[last].address + snapshot.spans[last].size == address {
                    snapshot.spans[last].size += info.size;
                } else {
                    if snapshot.spans.len == SNAPSHOT_SPANS { return false, true; }
                    snapshot.spans.push(CommittedSpan { address, info.size, access as u32, 0 });
                }
                total += info.size;
            } else if info.state != MEM_RESERVE { return false, false; }
            address += info.size;
        }
    }
    if total == 0 { return false, false; }
    let equal = fn(left: u64, right: u64, size: u64) -> bool {
        return knix_win::compare_native(left, right, size) == 0;
    };
    let copy = fn(source: u64, size: u64) -> u64 {
        let storage = knix_win::heap_alloc(knix_win::heap(), 0, size);
        if storage != 0 { knix_win::copy_native_range(storage, source, size); }
        return storage;
    };
    if !plan_snapshot(snapshot, images, budget, reserve_for_parent, equal, copy) { return false, true; }
    if snapshot.size == 0 { copied = true; return true, true; }
    snapshot.storage = knix_win::heap_alloc(knix_win::heap(), 0, snapshot.size);
    if snapshot.storage == 0 { return false, true; }
    var offset: u64 = 0;
    for span in snapshot.spans {
        if span.immutable != 0 { continue; }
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
        let source = if span.immutable != 0 { span.immutable } else { snapshot.storage + offset };
        knix_win::copy_native_range(span.address, source, span.size);
        let range = knix_execution::PageRange { span.address, span.address + span.size };
        if !knix_windows_pages::protect(range, span.access) { return false; }
        if span.immutable == 0 { offset += span.size; }
    }
    return true;
}

fn replace(mappings: Mappings&, executable: const knix_windows_exec::Executable&,
           code: const knix_x64_code::CodeMap&) -> ReplaceResult {
    var previous = Snapshot {};
    var images = ImagePool {};
    defer discard(previous, images);
    return exchange(mappings, executable, code, previous, images, MAX_COMMITTED_BYTES);
}

// On success the caller owns the previous mappings as a snapshot.
fn exchange(mappings: Mappings&, executable: const knix_windows_exec::Executable&,
            code: const knix_x64_code::CodeMap&, previous: Snapshot&, images: ImagePool&, budget: u64) -> ReplaceResult {
    let captured, consistent = capture(mappings, previous, images, budget);
    if !consistent { return .Inconsistent; }
    if !captured { return .Unavailable; }
    if !release(mappings) { return .Inconsistent; }
    if load(mappings, executable, code) == .None { return .Replaced; }
    if !release(mappings) || !restore(mappings, previous) { return .Inconsistent; }
    discard(previous, images);
    return .Unavailable;
}
