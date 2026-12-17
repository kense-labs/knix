import std;
import platform.windows_api;
import platform.windows_workspace_transport;

namespace knix_workspace_cache;
namespace wire = knix_workspace_transport;

let PAGE_LIMIT: i64 = wire::SHARED_SLOTS;
let FILE_LIMIT: i64 = wire::SHARED_FILES;
let LEASE_LIMIT: i64 = wire::SHARED_LEASES;
let INDEX_SIZE: i64 = 2 * PAGE_LIMIT;
let PAGE: u64 = wire::SHARED_PAGE;

struct File {
    handle: u64 = 0,
    identity: u64 = 0,
    device: u64 = 0,
    inode: u64 = 0,
    size: u64 = 0,
    writable: bool = false,
    leases: i64 = 0,
}

struct Page {
    file: i64 = -1,
    offset: u64 = 0,
    references: i64 = 0,
}

struct Lease {
    token: u64 = 0,
    file: i64 = -1,
    offset: u64 = 0,
    pages: i64 = 0,
}

struct Cache {
    section: u64 = 0,
    view: u64 = 0,
    baseline: u64 = 0,
    worker_section: u64 = 0,
    epoch: u64 = 0,
    files: File[FILE_LIMIT] = [File {}; FILE_LIMIT],
    leases: Lease[LEASE_LIMIT] = [Lease {}; LEASE_LIMIT],
    next_token: u64 = 1,
    next_file_identity: u64 = 1,
    index: u32[INDEX_SIZE] = [0; INDEX_SIZE],
    free_head: i64 = -1,
    pages: Page[>..] = [],
}

fn start(cache: Cache&, worker: u64) -> bool {
    if cache.section != 0 { return true; }
    let data_size = (PAGE_LIMIT as u64) * PAGE;
    let total = wire::SHARED_HEADER + data_size;
    let section = knix_win::create_file_mapping(0xffffffffffffffff, 0, 4, 0, total as u32, 0);
    if section == 0 { return false; }
    let view = knix_win::map_view(section, 6, 0, 0, total);
    let baseline = knix_win::virtual_alloc(0, data_size, 0x3000, 4);
    var remote: u64 = 0;
    if view == 0 || baseline == 0 ||
       knix_win::duplicate_handle(knix_win::current_process(), section, worker, remote, 6, 0, 0) == 0 {
        if view != 0 { knix_win::unmap_view(view); }
        if baseline != 0 { knix_win::virtual_free(baseline, 0, 0x8000); }
        knix_win::close_handle(section);
        return false;
    }
    cache.section = section;
    cache.view = view;
    cache.baseline = baseline;
    cache.worker_section = remote;
    return true;
}

fn dispose(cache: Cache&) {
    for file in cache.files {
        if file.handle != 0 { knix_win::close_handle(file.handle); }
    }
    if cache.view != 0 { knix_win::unmap_view(cache.view); }
    if cache.baseline != 0 { knix_win::virtual_free(cache.baseline, 0, 0x8000); }
    if cache.section != 0 { knix_win::close_handle(cache.section); }
}

fn contents(cache: const Cache&, slot: i64) -> u64 {
    return cache.view + wire::SHARED_HEADER + (slot as u64) * PAGE;
}

fn clean_copy(cache: const Cache&, slot: i64) -> u64 {
    return cache.baseline + (slot as u64) * PAGE;
}

fn publish_size(cache: Cache&, file: i64, size: u64) {
    cache.files[file].size = size;
    cache.epoch += 1;
    knix_win::copy_native_words(cache.view + 8 + (file as u64) * 8, size, 8);
    knix_win::copy_native_words(cache.view, cache.epoch, 8);
}

fn find_file(cache: const Cache&, device: u64, inode: u64) -> i64 {
    if cache.view == 0 { return -1; }
    for file, index in cache.files {
        if file.handle != 0 && file.inode == inode && file.device == device { return index; }
    }
    return -1;
}

fn lease_index(cache: const Cache&, token: u64) -> i64 {
    if token != 0 {
        for lease, index in cache.leases {
            if lease.token == token { return index; }
        }
    }
    return -1;
}

fn bucket(file: i64, offset: u64) -> i64 {
    let page = offset / PAGE;
    // A display buffer pins and drops thousands of consecutive pages.
    // Spread those pages around the power-of-two table with an odd stride
    // so backward-shift deletion does not scan the rest of the frame.
    let folded = page ^ (page >> 15) ^ (page >> 30) ^ (page >> 45);
    let mixed = (folded & ((INDEX_SIZE - 1) as u64)) * 40503 + (file as u64) * 2654435761;
    return (mixed & ((INDEX_SIZE - 1) as u64)) as i64;
}

fn index_offset(cache: const Cache&, file: i64, offset: u64) -> i64, bool {
    var index = bucket(file, offset);
    for _ in INDEX_SIZE {
        let raw = cache.index[index];
        if raw == 0 { return index, false; }
        let entry = cache.pages[(raw as i64) - 1];
        if entry.file == file && entry.offset == offset { return index, true; }
        index = (index + 1) & (INDEX_SIZE - 1);
    }
    return -1, false;
}

fn erase_index(cache: Cache&, position: i64) {
    var hole = position;
    var next = (hole + 1) & (INDEX_SIZE - 1);
    while cache.index[next] != 0 {
        let entry = cache.pages[(cache.index[next] as i64) - 1];
        let origin = bucket(entry.file, entry.offset);
        if ((hole - origin) & (INDEX_SIZE - 1)) < ((next - origin) & (INDEX_SIZE - 1)) {
            cache.index[hole] = cache.index[next];
            hole = next;
        }
        next = (next + 1) & (INDEX_SIZE - 1);
    }
    cache.index[hole] = 0;
}

fn find_page(cache: const Cache&, file: i64, offset: u64) -> i64 {
    let position, present = index_offset(cache, file, offset);
    return if present { (cache.index[position] as i64) - 1 } else { -1 };
}

fn pin(cache: Cache&, file: i64, offset: u64) -> i64, bool {
    let position, present = index_offset(cache, file, offset);
    if present {
        let slot = (cache.index[position] as i64) - 1;
        cache.pages[slot].references += 1;
        return slot, false;
    }
    if position < 0 || (cache.free_head < 0 && cache.pages.len == PAGE_LIMIT) { return -1, false; }
    var slot: i64 = 0;
    if cache.free_head >= 0 {
        slot = cache.free_head;
        cache.free_head = cache.pages[slot].offset as! i64;
        cache.pages[slot] = Page { file, offset, 1 };
    } else {
        slot = cache.pages.len;
        cache.pages.push(Page { file, offset, 1 });
    }
    cache.index[position] = (slot + 1) as u32;
    return slot, true;
}

fn unpin(cache: Cache&, file: i64, offset: u64) {
    let position, present = index_offset(cache, file, offset);
    if !present { return; }
    let slot = (cache.index[position] as i64) - 1;
    cache.pages[slot].references -= 1;
    if cache.pages[slot].references == 0 {
        erase_index(cache, position);
        cache.pages[slot] = Page { offset: cache.free_head as! u64 };
        cache.free_head = slot;
    }
}
