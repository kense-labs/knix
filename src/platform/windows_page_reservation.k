import std;
import platform.windows_api;

namespace knix_windows_page_reservation;

let PAGE_SIZE: u64 = 4096;
let MEM_COMMIT: u32 = 0x1000;
let MEM_RESERVE: u32 = 0x2000;
let MEM_REPLACE_PLACEHOLDER: u32 = 0x4000;
let MEM_RELEASE: u32 = 0x8000;
let MEM_MAPPED: u32 = 0x40000;
let MEM_RESERVE_PLACEHOLDER: u32 = 0x40000;
let MEM_PRESERVE_PLACEHOLDER: u32 = 2;
let MEMORY_INFO_BYTES: u64 = 48;
let PAGE_NOACCESS: u32 = 1;
let PAGE_READWRITE: u32 = 4;

extern "kernelbase.dll" {
    fn allocate(process: u64, address: u64, size: u64, flags: u32, protection: u32,
                parameters: u64, count: u32) -> u64 = "VirtualAlloc2";
    fn map_view(section: u64, process: u64, address: u64, offset: u64, size: u64,
                flags: u32, protection: u32, parameters: u64, count: u32) -> u64 = "MapViewOfFile3";
    fn unmap_view(process: u64, address: u64, flags: u32) -> i32 = "UnmapViewOfFile2";
}

fn reserve(address: u64, size: u64) -> bool {
    return allocate(knix_win::current_process(), address, size, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER,
                    PAGE_NOACCESS, 0, 0) == address;
}

fn query(address: u64, info: knix_win::MemoryInfo&) -> bool {
    return knix_win::query_memory(address, info, MEMORY_INFO_BYTES) == MEMORY_INFO_BYTES &&
           info.base <= address && info.size > address - info.base;
}

fn preserve(address: u64, size: u64) -> bool {
    return knix_win::virtual_free(address, size, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) != 0;
}

fn isolate_page(address: u64) -> bool {
    var info = knix_win::MemoryInfo {};
    if !query(address, info) || info.state != MEM_RESERVE || info.allocation > address ||
       info.size - (address - info.base) < PAGE_SIZE { return false; }
    if info.allocation != address && !preserve(info.allocation, address - info.allocation) { return false; }
    return info.size - (address - info.base) == PAGE_SIZE || preserve(address, PAGE_SIZE);
}

fn commit(address: u64, size: u64) -> bool {
    let process = knix_win::current_process();
    for offset in (size / PAGE_SIZE) as i64 {
        let page = address + (offset as u64) * PAGE_SIZE;
        if !isolate_page(page) ||
           allocate(process, page, PAGE_SIZE, MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER,
                    PAGE_READWRITE, 0, 0) != page { return false; }
    }
    return true;
}

fn map_shared(address: u64, section: u64, offset: u64, writable: bool) -> bool {
    if !isolate_page(address) { return false; }
    let initial: u32 = if writable { PAGE_READWRITE } else { 2 };
    return map_view(section, knix_win::current_process(), address, offset, PAGE_SIZE,
                    MEM_REPLACE_PLACEHOLDER, initial, 0, 0) == address;
}

fn clear(start: u64, limit: u64) -> bool {
    var page = start;
    while page < limit {
        var info = knix_win::MemoryInfo {};
        if !query(page, info) { return false; }
        if info.state == MEM_RESERVE {
            page = min(limit, info.base + info.size);
            continue;
        }
        if info.state != MEM_COMMIT || page != info.allocation || page != info.base ||
           info.size != PAGE_SIZE { return false; }
        let cleared = if info.kind == MEM_MAPPED {
            unmap_view(knix_win::current_process(), page, MEM_PRESERVE_PLACEHOLDER) != 0
        } else { preserve(page, PAGE_SIZE) };
        if !cleared { return false; }
        page += PAGE_SIZE;
    }
    return true;
}

fn release(start: u64, limit: u64) -> bool {
    var address = start;
    while address < limit {
        var info = knix_win::MemoryInfo {};
        if !query(address, info) || info.base != address || info.allocation != address ||
           info.size > limit - address || (info.state != MEM_RESERVE && info.state != MEM_COMMIT) { return false; }
        let released = if info.kind == MEM_MAPPED {
            unmap_view(knix_win::current_process(), address, 0) != 0
        } else { knix_win::virtual_free(address, 0, MEM_RELEASE) != 0 };
        if !released { return false; }
        address += info.size;
    }
    return true;
}
