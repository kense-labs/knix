import std;
import application.windows_instructions;
import application.windows_space;
import application.windows_threads;
import application.windows_time;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import domain.resources.virtual_files;
import platform.windows_api;
import platform.windows_gate;
import shim.linux_x86_64.syscall;
import shim.linux_x86_64.workspace;
import shim.x86_64.code_map;
import shim.x86_64.sfi_emit;
import shim.x86_64.user_mode;

namespace knix_windows_sfi;

// Keep the loader and busy application paths resident together. Reserve
// address space up front, but charge code and trap metadata in 64 KiB chunks.
let CACHE_BYTES: u64 = 32 * 1024 * 1024;
let COMMIT_CHUNK: u64 = 65536;
let TABLE_BYTES: u64 = (knix_x64_sfi::CODE_TABLE_ENTRIES as u64) * 16;
let DIR_SLOTS: i64 = 65536;
let DIR_MASK: u64 = (DIR_SLOTS - 1) as u64;
let DIR_LIMIT: i64 = DIR_SLOTS * 3 / 4;
let MAX_TRAPS: i64 = 262144;
let TRAP_ENTRY_BYTES: u64 = 16;
let TRAP_TABLE_BYTES: u64 = (MAX_TRAPS as u64) * TRAP_ENTRY_BYTES;
let SLICE_QUANTUM: i64 = 4096;
let FAST_FILE_SLOTS: i64 = 4;
let MAX_FAST_IO: u64 = 65536;

struct FastFile {
    fd: i32 = -1,
    desc_idx: i64 = -1,
    data_ptr: u64 = 0,
    size: u64 = 0,
    offset: u64 = 0,
    dirty: bool = false,
}

// Carrier-thread SFI runtime state. Touched by main thread only while carrier is parked.
var g_cache_base: u64 = 0;
var g_cache_committed: u64 = 0;
var g_cache_used: u64 = 0;
var g_table_base: u64 = 0;
var g_exit_stub: u64 = 0;
var g_finish: u64 = 0;
var g_mailbox: u64 = 0;
var g_ready: u64 = 0;
var g_resume: u64 = 0;

var g_flush_pending: bool = false;
var g_persistent: bool = false;
var g_cache_time_slicing: bool = false;
var g_yielded: bool = false;
var g_faulted: bool = false;
var g_armed: bool = false;
var g_until_ms: i64 = 0;
var g_steps: i64 = 0;

var g_windows: u64[8] = [0; 8];
var g_ids: u64[6] = [0; 6];
var g_fast_files: FastFile[FAST_FILE_SLOTS] = [FastFile {}; FAST_FILE_SLOTS];

var g_memory = knix_execution::GuestMemory {};
var g_state = knix_windows_instructions::State {};
var g_code = knix_x64_code::CodeMap {};

var g_traps_base: u64 = 0;
var g_traps_committed: u64 = 0;
var g_traps_len: i64 = 0;
var g_dir_guest: u64[DIR_SLOTS] = [0; DIR_SLOTS];
var g_dir_host: u32[DIR_SLOTS] = [0; DIR_SLOTS];
var g_dir_used: i64 = 0;

fn read_u64(address: u64) -> u64 {
    var value: u64 = 0;
    knix_win::read_native_words(value, address, 8);
    return value;
}

fn write_u64(address: u64, value: u64) {
    knix_win::copy_native_words(address, value, 8);
}

fn clear_table() {
    if g_table_base == 0 { return; }
    var zeros: u64[256] = [0; 256];
    var offset: u64 = 0;
    while offset < TABLE_BYTES {
        let chunk = min(TABLE_BYTES - offset, 2048);
        knix_win::copy_native_word_slice(g_table_base + offset, zeros[..], chunk);
        offset += chunk;
    }
}

fn clear_dir() {
    for i in DIR_SLOTS {
        g_dir_guest[i] = 0;
        g_dir_host[i] = 0;
    }
    g_dir_used = 0;
}

fn flush_cache() {
    g_cache_used = 0;
    g_traps_len = 0;
    clear_dir();
    clear_table();
    g_cache_time_slicing = g_code.time_slicing;
    g_flush_pending = false;
}

fn open_persistent() -> bool {
    g_persistent = false;
    if !open() { return false; }
    g_persistent = true;
    return true;
}

fn close_persistent() {
    g_persistent = false;
    close();
}

fn open() -> bool {
    if g_persistent && g_cache_base != 0 && g_table_base != 0 && g_traps_base != 0 {
        if g_flush_pending || g_cache_time_slicing != g_code.time_slicing { flush_cache(); }
        g_yielded = false;
        g_faulted = false;
        g_armed = false;
        g_steps = 0;
        clear_fast_files();
        return true;
    }
    close();
    g_cache_base = knix_win::virtual_alloc(0, CACHE_BYTES, 0x2000, 1); // MEM_RESERVE, PAGE_NOACCESS
    g_table_base = knix_win::virtual_alloc(0, TABLE_BYTES, 0x3000, 4); // MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE
    g_traps_base = knix_win::virtual_alloc(0, TRAP_TABLE_BYTES, 0x2000, 1); // MEM_RESERVE, PAGE_NOACCESS
    g_traps_committed = 0;
    if g_cache_base == 0 || g_table_base == 0 || g_traps_base == 0 {
        close();
        return false;
    }
    g_cache_committed = 0;
    g_cache_used = 0;
    g_traps_len = 0;
    clear_dir();
    g_flush_pending = false;
    g_cache_time_slicing = g_code.time_slicing;
    g_yielded = false;
    g_faulted = false;
    g_armed = false;
    g_steps = 0;
    clear_fast_files();
    return true;
}

fn close() {
    g_armed = false;
    clear_fast_files();
    if g_persistent { return; }
    if g_cache_base != 0 {
        knix_win::virtual_free(g_cache_base, 0, 0x8000);
        g_cache_base = 0;
    }
    if g_table_base != 0 {
        knix_win::virtual_free(g_table_base, 0, 0x8000);
        g_table_base = 0;
    }
    if g_traps_base != 0 {
        knix_win::virtual_free(g_traps_base, 0, 0x8000);
        g_traps_base = 0;
    }
    g_cache_committed = 0;
    g_cache_used = 0;
    g_traps_len = 0;
    g_dir_used = 0;
}

fn clear_fast_files() {
    for i in FAST_FILE_SLOTS { g_fast_files[i] = FastFile {}; }
}

fn arm_fast_files(table: const knix_resources::DescriptorTable&, files: const knix_resources::VirtualFiles&) {
    clear_fast_files();
    var count: i64 = 0;
    for fd_val in knix_resources::FD_LIMIT {
        if count == FAST_FILE_SLOTS { break; }
        let desc_idx = table.entries[fd_val];
        if desc_idx < 0 { continue; }
        let desc = table.descriptions[desc_idx];
        if desc.kind != .File || desc.references != 1 || (desc.status_flags & knix_workspace_abi::O_PATH) != 0 {
            continue;
        }
        let id = knix_resources::FileId { desc.resource };
        let size = knix_resources::file_size(files, id);
        var ptr: u64 = 0;
        if size > 0 {
            let slice = knix_resources::file_bytes(files, id, 0, size);
            ptr = knix_win::knix_windows_byte_address(slice[0]);
        }
        g_fast_files[count] = FastFile { fd_val as i32, desc_idx, ptr, size as u64, desc.offset, false };
        count += 1;
    }
}

fn flush_fast_files(table: knix_resources::DescriptorTable&) {
    for i in FAST_FILE_SLOTS {
        if g_fast_files[i].dirty && g_fast_files[i].desc_idx >= 0 {
            table.descriptions[g_fast_files[i].desc_idx].offset = g_fast_files[i].offset;
            g_fast_files[i].dirty = false;
        }
    }
}

fn sync_windows(mappings: const knix_windows_space::Mappings&, memory: const knix_execution::GuestMemory&) {
    g_windows[0] = memory.stack_base;
    g_windows[1] = knix_execution::STACK_TOP - memory.stack_base;
    g_windows[2] = knix_execution::ARENA_START;
    g_windows[3] = knix_execution::arena_end(memory) - knix_execution::ARENA_START;
    g_windows[4] = 0;
    g_windows[5] = 0;
    g_windows[6] = 0;
    g_windows[7] = 0;
    for range in mappings.reservations {
        if knix_execution::inside_arena(range) || range.start == knix_execution::STACK_BASE { continue; }
        if g_windows[5] == 0 {
            g_windows[4] = range.start;
            g_windows[5] = range.limit - range.start;
        } else if g_windows[7] == 0 {
            g_windows[6] = range.start;
            g_windows[7] = range.limit - range.start;
        }
    }
}

fn write_frame_windows(frame: u64) {
    write_u64(frame + knix_x64_sfi::OFF_STACK_BASE, g_windows[0]);
    write_u64(frame + knix_x64_sfi::OFF_STACK_LEN, g_windows[1]);
    write_u64(frame + knix_x64_sfi::OFF_ARENA_START, g_windows[2]);
    write_u64(frame + knix_x64_sfi::OFF_ARENA_LEN, g_windows[3]);
    write_u64(frame + knix_x64_sfi::OFF_IMG0_START, g_windows[4]);
    write_u64(frame + knix_x64_sfi::OFF_IMG0_LEN, g_windows[5]);
    write_u64(frame + knix_x64_sfi::OFF_IMG1_START, g_windows[6]);
    write_u64(frame + knix_x64_sfi::OFF_IMG1_LEN, g_windows[7]);
}

fn dir_find(guest_ip: u64) -> i64 {
    var slot = ((guest_ip ^ (guest_ip >> 4) ^ (guest_ip >> 12)) & DIR_MASK) as i64;
    for _ in DIR_SLOTS {
        let key = g_dir_guest[slot];
        if key == 0 { return -1; }
        if key == guest_ip { return (g_dir_host[slot] as i64) - 1; }
        slot = (slot + 1) & (DIR_MASK as i64);
    }
    return -1;
}

fn dir_insert(guest_ip: u64, host_offset: u32) {
    var slot = ((guest_ip ^ (guest_ip >> 4) ^ (guest_ip >> 12)) & DIR_MASK) as i64;
    for _ in DIR_SLOTS {
        let key = g_dir_guest[slot];
        if key == 0 || key == guest_ip {
            if key == 0 { g_dir_used += 1; }
            g_dir_guest[slot] = guest_ip;
            g_dir_host[slot] = host_offset + 1;
            break;
        }
        slot = (slot + 1) & (DIR_MASK as i64);
    }
    let ibt_slot = ((guest_ip >> 4) ^ guest_ip) & knix_x64_sfi::CODE_TABLE_MASK;
    let entry_addr = g_table_base + ibt_slot * 16;
    let pair: u64[2] = [guest_ip, g_cache_base + host_offset];
    knix_win::copy_native_word_slice(entry_addr, pair[..], 16);
}

fn patch_jump_site(patch_offset: u64, target_offset: u64) {
    if patch_offset == 0 || patch_offset + 4 > g_cache_used { return; }
    let addr = g_cache_base + patch_offset;
    let rel = ((target_offset as i64) - ((patch_offset as i64) + 4)) as! u32;
    let page_start = addr & ~4095;
    let page_end = (addr + 4 + 4095) & ~4095;
    var old_prot: u32 = 0;
    if knix_win::virtual_protect(page_start, page_end - page_start, 4, old_prot) == 0 { return; }
    var rel_word: u64 = rel;
    knix_win::copy_native_words(addr, rel_word, 4);
    var rw_prot: u32 = 0;
    knix_win::virtual_protect(page_start, page_end - page_start, 0x20, rw_prot);
    knix_win::flush_instructions(knix_win::current_process(), addr, 4);
}

fn is_valid_code_target(guest_ip: u64) -> bool {
    return knix_x64_code::permits_entry(g_code, guest_ip) &&
           knix_execution::accessible(g_memory, knix_execution::GuestAddress { guest_ip }, knix_execution::CAN_EXEC) != 0;
}

fn resolve_block(guest_ip: u64, patch_arg: u64) -> u64 {
    if guest_ip == 0 || !is_valid_code_target(guest_ip) { return 0; }
    var patch = patch_arg;
    if g_cache_time_slicing != g_code.time_slicing {
        flush_cache();
        patch = 0;
    }
    let existing = dir_find(guest_ip);
    if existing >= 0 {
        let ibt_slot = ((guest_ip >> 4) ^ guest_ip) & knix_x64_sfi::CODE_TABLE_MASK;
        let pair: u64[2] = [guest_ip, g_cache_base + (existing as u64)];
        knix_win::copy_native_word_slice(g_table_base + ibt_slot * 16, pair[..], 16);
        if patch != 0 { patch_jump_site(patch - 1, existing as u64); }
        return g_cache_base + (existing as u64);
    }

    // Deferred code preparation mutates g_code on the main thread to avoid cross-thread data-stack faults.
    if knix_x64_code::pending_at(g_code, guest_ip) { return 0; }

    if g_dir_used >= DIR_LIMIT {
        flush_cache();
        patch = 0;
    }

    var blk = knix_x64_sfi::BlockResult {};
    knix_x64_sfi::translate_block(g_code, guest_ip, g_code.time_slicing, blk, g_cache_used);
    if !blk.ok || blk.code.len == 0 { return 0; }
    let size = blk.code.len as u64;
    if size > CACHE_BYTES || blk.traps.len > MAX_TRAPS { return 0; }

    if g_cache_used + size > CACHE_BYTES || g_traps_len + blk.traps.len > MAX_TRAPS {
        flush_cache();
        patch = 0;
        knix_x64_sfi::translate_block(g_code, guest_ip, g_code.time_slicing, blk, 0);
        if !blk.ok || blk.code.len == 0 { return 0; }
    }

    let trap_bytes = ((g_traps_len + blk.traps.len) as u64) * TRAP_ENTRY_BYTES;
    if trap_bytes > TRAP_TABLE_BYTES { return 0; }
    while g_traps_committed < trap_bytes {
        let chunk = min(COMMIT_CHUNK, TRAP_TABLE_BYTES - g_traps_committed);
        if knix_win::virtual_alloc(g_traps_base + g_traps_committed, chunk, 0x1000, 4) == 0 { return 0; }
        g_traps_committed += chunk;
    }
    let base_off = g_cache_used;
    let needed = base_off + (blk.code.len as u64);
    while g_cache_committed < needed {
        let chunk = min(COMMIT_CHUNK, CACHE_BYTES - g_cache_committed);
        if knix_win::virtual_alloc(g_cache_base + g_cache_committed, chunk, 0x1000, 4) == 0 {
            return 0;
        }
        var dummy: u32 = 0;
        if knix_win::virtual_protect(g_cache_base + g_cache_committed, chunk, 0x20, dummy) == 0 { return 0; }
        g_cache_committed += chunk;
    }

    let write_addr = g_cache_base + base_off;
    let write_len = blk.code.len as u64;
    let page_start = write_addr & ~4095;
    let page_end = (write_addr + write_len + 4095) & ~4095;
    var old_prot: u32 = 0;
    if knix_win::virtual_protect(page_start, page_end - page_start, 4, old_prot) == 0 { return 0; }
    knix_win::copy_native_bytes(write_addr, blk.code[0], write_len);
    // Patch any inter-block jumps inside this newly-compiled block whose targets are already compiled!
    for p_idx in blk.patch_offsets.len {
        let target_off = dir_find(blk.patch_targets[p_idx]);
        if target_off >= 0 {
            let site = base_off + blk.patch_offsets[p_idx];
            let rel = (target_off - ((site as i64) + 4)) as! u32;
            var rel_word: u64 = rel;
            knix_win::copy_native_words(g_cache_base + site, rel_word, 4);
        }
    }
    var rw_prot: u32 = 0;
    if knix_win::virtual_protect(page_start, page_end - page_start, 0x20, rw_prot) == 0 { return 0; }
    knix_win::flush_instructions(knix_win::current_process(), write_addr, write_len);

    g_cache_used = (needed + 15) & ~15;
    for trap in blk.traps {
        let host_off = (base_off as u32) + trap.host_offset;
        let meta = host_off | ((trap.spilled_reg as u64) << 32) | ((trap.spilled_reg2 as u64) << 40);
        let entry: u64[2] = [meta, trap.guest_ip];
        knix_win::copy_native_word_slice(g_traps_base + (g_traps_len as u64) * TRAP_ENTRY_BYTES, entry[..], TRAP_ENTRY_BYTES);
        g_traps_len += 1;
    }
    dir_insert(guest_ip, base_off as u32);
    if patch != 0 { patch_jump_site(patch - 1, base_off); }
    return write_addr;
}

fn find_trap_site(host_offset: u32) -> i64 {
    var low: i64 = 0;
    var high = g_traps_len;
    while low < high {
        let mid = low + (high - low) / 2;
        let off = (read_u64(g_traps_base + (mid as u64) * TRAP_ENTRY_BYTES) & 0xffffffff) as u32;
        if off == host_offset { return mid; }
        if off < host_offset { low = mid + 1; }
        else { high = mid; }
    }
    return -1;
}

export raw fn knix_windows_sfi_veh(packet: u64) -> i32 {
    if packet == 0 || g_cache_base == 0 || g_traps_base == 0 { return 0; }
    var pointers: u64[2] = [0; 2];
    knix_win::read_native_word_slice(pointers[..], packet, 16);
    let record = pointers[0];
    let context = pointers[1];
    if record == 0 || context == 0 { return 0; }
    var code_word: u64 = 0;
    var host_ip: u64 = 0;
    knix_win::read_native_words(code_word, record, 4);
    knix_win::read_native_words(host_ip, record + 16, 8);
    if host_ip < g_cache_base || host_ip - g_cache_base >= g_cache_used { return 0; }
    let idx = find_trap_site((host_ip - g_cache_base) as u32);
    if idx < 0 { return 0; }
    var entry: u64[2] = [0; 2];
    knix_win::read_native_word_slice(entry[..], g_traps_base + (idx as u64) * TRAP_ENTRY_BYTES, TRAP_ENTRY_BYTES);
    let spilled_reg = ((entry[0] >> 32) & 255) as u8;
    let spilled_reg2 = ((entry[0] >> 40) & 255) as u8;
    let guest_ip = entry[1];
    let host_rsp = read_u64(context + knix_windows_gate::CONTEXT_REGISTER_OFFSET + 4 * 8);
    if host_rsp == 0 { return 0; }
    if spilled_reg != knix_x64_sfi::NO_SPILL {
        let orig = read_u64(host_rsp + knix_x64_sfi::OFF_SAVE_SCRATCH);
        write_u64(context + knix_windows_gate::CONTEXT_REGISTER_OFFSET + (spilled_reg as u64) * 8, orig);
    }
    if spilled_reg2 != knix_x64_sfi::NO_SPILL {
        let orig2 = read_u64(host_rsp + knix_x64_sfi::OFF_SAVE_SCRATCH2);
        write_u64(context + knix_windows_gate::CONTEXT_REGISTER_OFFSET + (spilled_reg2 as u64) * 8, orig2);
    }
    write_u64(host_rsp + knix_x64_sfi::OFF_EXIT_REASON, knix_x64_sfi::EXIT_HW_FAULT);
    write_u64(host_rsp + knix_x64_sfi::OFF_EXIT_GUEST_IP, guest_ip);
    write_u64(host_rsp + knix_x64_sfi::OFF_EXIT_TARGET, code_word & 0xffffffff);
    write_u64(context + knix_windows_gate::CONTEXT_REGISTER_OFFSET + 16 * 8, g_exit_stub);
    return -1; // EXCEPTION_CONTINUE_EXECUTION
}

fn try_fast_syscall(frame: u64, guest_ip: u64) -> bool {
    if !g_armed { return false; }
    g_steps += 1;
    if (g_steps & 255) == 0 && knix_windows_threads::monotonic_ms() >= g_until_ms { return false; }
    let regs_base = frame + knix_windows_gate::CONTEXT_REGISTER_OFFSET;
    let op = read_u64(regs_base + (knix_windows_gate::RAX as u64) * 8);
    var result: i64 = 0;
    var handled = false;

    if op == knix_abi::SYS_GETPID { result = g_ids[0] as i64; handled = true; }
    else if op == knix_abi::SYS_GETTID { result = g_ids[1] as i64; handled = true; }
    else if op == knix_abi::SYS_GETUID { result = g_ids[2] as i64; handled = true; }
    else if op == knix_abi::SYS_GETEUID { result = g_ids[3] as i64; handled = true; }
    else if op == knix_abi::SYS_GETGID { result = g_ids[4] as i64; handled = true; }
    else if op == knix_abi::SYS_GETEGID { result = g_ids[5] as i64; handled = true; }
    else if op == knix_abi::SYS_CLOCK_GETTIME {
        let a0 = read_u64(regs_base + (knix_windows_gate::RDI as u64) * 8);
        let a1 = read_u64(regs_base + (knix_windows_gate::RSI as u64) * 8);
        result = knix_windows_time::clock_gettime(g_memory, a0, a1);
        handled = true;
    } else if op == knix_abi::SYS_GETTIMEOFDAY {
        let a0 = read_u64(regs_base + (knix_windows_gate::RDI as u64) * 8);
        let a1 = read_u64(regs_base + (knix_windows_gate::RSI as u64) * 8);
        result = knix_windows_time::gettimeofday(g_memory, a0, a1);
        handled = true;
    } else if op == knix_abi::SYS_LSEEK || op == knix_abi::SYS_PREAD64 || op == knix_abi::SYS_READ {
        let a0 = read_u64(regs_base + (knix_windows_gate::RDI as u64) * 8);
        let fd = (a0 & 0xffffffff) as! i32;
        var slot: i64 = -1;
        for i in FAST_FILE_SLOTS {
            if g_fast_files[i].fd == fd { slot = i; break; }
        }
        if slot >= 0 {
            let a1 = read_u64(regs_base + (knix_windows_gate::RSI as u64) * 8);
            let a2 = read_u64(regs_base + (knix_windows_gate::RDX as u64) * 8);
            if op == knix_abi::SYS_LSEEK {
                let whence = a2 & 0xffffffff;
                let delta = a1 as! i64;
                if whence <= 2 {
                    let base: i64 = if whence == 0 { 0 }
                                    else if whence == 1 { g_fast_files[slot].offset as i64 }
                                    else { g_fast_files[slot].size as i64 };
                    if (delta >= 0 && delta <= 0x7fffffffffffffff - base) || (delta < 0 && base + delta >= 0) {
                        let next = base + delta;
                        g_fast_files[slot].offset = next as u64;
                        g_fast_files[slot].dirty = true;
                        result = next;
                        handled = true;
                    }
                }
            } else {
                let pos = if op == knix_abi::SYS_READ { g_fast_files[slot].offset }
                          else { read_u64(regs_base + (knix_windows_gate::R10 as u64) * 8) };
                if pos <= 0x7fffffffffffffff {
                    let req = min(a2, MAX_FAST_IO);
                    let avail = if pos < g_fast_files[slot].size { min(req, g_fast_files[slot].size - pos) } else { 0 };
                    if avail == 0 {
                        result = 0;
                        handled = true;
                    } else if knix_execution::accessible(g_memory, knix_execution::GuestAddress { a1 },
                                                         knix_execution::CAN_WRITE) >= avail {
                        knix_win::copy_native_range(a1, g_fast_files[slot].data_ptr + pos, avail);
                        if op == knix_abi::SYS_READ {
                            g_fast_files[slot].offset = pos + avail;
                            g_fast_files[slot].dirty = true;
                        }
                        result = avail as i64;
                        handled = true;
                    }
                }
            }
        }
    }

    if !handled { return false; }
    var flags: u64 = 0;
    knix_win::read_native_words(flags, frame + knix_windows_gate::CONTEXT_EFLAGS_OFFSET, 4);
    let next_ip = guest_ip + 2;
    write_u64(regs_base + (knix_windows_gate::RAX as u64) * 8, result as! u64);
    write_u64(regs_base + (knix_windows_gate::RCX as u64) * 8, next_ip);
    write_u64(regs_base + (knix_windows_gate::R11 as u64) * 8, flags);
    write_u64(regs_base + (knix_windows_gate::RIP as u64) * 8, next_ip);
    return true;
}

fn trap_code_for(guest_ip: u64, reason: u64, hw_code: u64) -> u32 {
    let mark = knix_x64_code::mark_at(g_code, guest_ip);
    if reason == knix_x64_sfi::EXIT_HW_FAULT && mark == knix_x64_user::INSTRUCTION {
        return (hw_code & 0xffffffff) as u32;
    }
    if knix_x64_code::pending_at(g_code, guest_ip) { return 0x80000003; }
    if !is_valid_code_target(guest_ip) { return 0xc0000005; }
    let insn = knix_x64_code::instruction_at(g_code, guest_ip);
    if insn.intercept { return if insn.length == 1 { 0x80000003 } else { 0xc000001d }; }
    if reason == knix_x64_sfi::EXIT_HW_FAULT { return (hw_code & 0xffffffff) as u32; }
    return 0xc000001d;
}

fn park_to_main(frame: u64, guest_ip: u64, trap_code: u32, is_yield: bool) -> bool {
    g_state.stack_pointer = read_u64(frame + knix_x64_sfi::OFF_GUEST_RSP);
    g_state.fs_base = read_u64(frame + knix_x64_sfi::OFF_FS_BASE);
    write_u64(frame + knix_windows_gate::CONTEXT_REGISTER_OFFSET + 16 * 8, guest_ip);
    g_yielded = is_yield;
    let packet: u64[3] = [frame, trap_code, guest_ip];
    knix_win::copy_native_word_slice(g_mailbox, packet[..], 24);
    if knix_win::signal_and_wait(g_ready, g_resume, 0xffffffff, 0) != 0 { return false; }
    if g_flush_pending { flush_cache(); }
    write_u64(frame + knix_x64_sfi::OFF_GUEST_RSP, g_state.stack_pointer);
    write_u64(frame + knix_x64_sfi::OFF_FS_BASE, g_state.fs_base);
    write_frame_windows(frame);
    write_u64(frame + knix_x64_sfi::OFF_SLICE_BUDGET, SLICE_QUANTUM as u64);
    return true;
}

export raw fn knix_windows_sfi_step(frame: u64) -> u64 {
    var reason = read_u64(frame + knix_x64_sfi::OFF_EXIT_REASON);
    var guest_ip = read_u64(frame + knix_x64_sfi::OFF_EXIT_GUEST_IP);
    var target = read_u64(frame + knix_x64_sfi::OFF_EXIT_TARGET);
    var patch = read_u64(frame + knix_x64_sfi::OFF_EXIT_PATCH);

    while true {
        if reason == knix_x64_sfi::EXIT_INIT {
            write_u64(frame + knix_x64_sfi::OFF_GUEST_RSP, g_state.stack_pointer);
            write_u64(frame + knix_x64_sfi::OFF_FS_BASE, g_state.fs_base);
            write_frame_windows(frame);
            write_u64(frame + knix_x64_sfi::OFF_SLICE_BUDGET, SLICE_QUANTUM as u64);
            let host = resolve_block(guest_ip, 0);
            if host != 0 { return host; }
            if !park_to_main(frame, guest_ip, trap_code_for(guest_ip, reason, 0), false) { return 0; }
        } else if reason == knix_x64_sfi::EXIT_BLOCK_MISS {
            let host = resolve_block(target, patch);
            if host != 0 { return host; }
            if !park_to_main(frame, target, trap_code_for(target, reason, 0), false) { return 0; }
        } else if reason == knix_x64_sfi::EXIT_INDIRECT {
            let host = resolve_block(target, 0);
            if host != 0 { return host; }
            if knix_x64_code::pending_at(g_code, target) &&
               knix_execution::accessible(g_memory, knix_execution::GuestAddress { target }, knix_execution::CAN_EXEC) != 0 {
                if !park_to_main(frame, target, 0x80000003, false) { return 0; }
            } else {
                // Restore guest RSP if `ret` popped an invalid return address.
                let insn = knix_x64_code::instruction_at(g_code, guest_ip);
                if insn.flow == .Return {
                    let sp = read_u64(frame + knix_x64_sfi::OFF_GUEST_RSP);
                    write_u64(frame + knix_x64_sfi::OFF_GUEST_RSP, sp - 8 - insn.immediate);
                }
                if !park_to_main(frame, guest_ip, trap_code_for(guest_ip, reason, 0), false) { return 0; }
            }
        } else if reason == knix_x64_sfi::EXIT_YIELD {
            write_u64(frame + knix_x64_sfi::OFF_SLICE_BUDGET, SLICE_QUANTUM as u64);
            if g_armed && knix_windows_threads::monotonic_ms() < g_until_ms {
                let host = resolve_block(guest_ip, 0);
                if host != 0 { return host; }
            }
            if !park_to_main(frame, guest_ip, 0, true) { return 0; }
        } else if reason == knix_x64_sfi::EXIT_FALLBACK {
            let insn = knix_x64_code::instruction_at(g_code, guest_ip);
            var stepped = false;
            if g_armed && insn.intercept && insn.flow != .Syscall && insn.flow != .Fault {
                g_steps += 1;
                if (g_steps & 63) != 0 || knix_windows_threads::monotonic_ms() < g_until_ms {
                    var regs: u64[knix_windows_gate::REGISTER_WORDS] = [0; knix_windows_gate::REGISTER_WORDS];
                    var flags: u64 = 0;
                    knix_win::read_native_word_slice(regs[..], frame + knix_windows_gate::CONTEXT_REGISTER_OFFSET, 136);
                    knix_win::read_native_words(flags, frame + knix_windows_gate::CONTEXT_EFLAGS_OFFSET, 4);
                    let saved_sp = read_u64(frame + knix_x64_sfi::OFF_GUEST_RSP);
                    let saved_flags = flags;
                    g_state.stack_pointer = saved_sp;
                    g_state.fs_base = read_u64(frame + knix_x64_sfi::OFF_FS_BASE);
                    g_state.fault = knix_execution::SynchronousFault {};
                    let native_sp = regs[knix_windows_gate::RSP];
                    regs[knix_windows_gate::RSP] = saved_sp;
                    let ok = knix_windows_instructions::step(g_memory, g_state, insn, regs[..], guest_ip, frame, flags, g_code);
                    if ok {
                        let new_sp = regs[knix_windows_gate::RSP];
                        regs[knix_windows_gate::RSP] = native_sp;
                        g_state.stack_pointer = new_sp;
                        write_u64(frame + knix_x64_sfi::OFF_GUEST_RSP, new_sp);
                        write_u64(frame + knix_x64_sfi::OFF_FS_BASE, g_state.fs_base);
                        knix_win::copy_native_words(frame + knix_windows_gate::CONTEXT_EFLAGS_OFFSET, flags, 4);
                        knix_win::copy_native_word_slice(frame + knix_windows_gate::CONTEXT_REGISTER_OFFSET, regs[..], 136);
                        let next_ip = regs[knix_windows_gate::RIP];
                        let host = resolve_block(next_ip, 0);
                        if host != 0 { return host; }
                        if !park_to_main(frame, next_ip, trap_code_for(next_ip, knix_x64_sfi::EXIT_FALLBACK, 0), false) { return 0; }
                        stepped = true;
                    } else {
                        g_state.stack_pointer = saved_sp;
                        write_u64(frame + knix_x64_sfi::OFF_GUEST_RSP, saved_sp);
                        knix_win::copy_native_words(frame + knix_windows_gate::CONTEXT_EFLAGS_OFFSET, saved_flags, 4);
                        g_faulted = true;
                        if !park_to_main(frame, guest_ip, trap_code_for(guest_ip, reason, 0), false) { return 0; }
                        stepped = true;
                    }
                }
            }
            if !stepped {
                if !park_to_main(frame, guest_ip, trap_code_for(guest_ip, reason, 0), false) { return 0; }
            }
        } else if reason == knix_x64_sfi::EXIT_SYSCALL {
            if try_fast_syscall(frame, guest_ip) {
                let next_ip = guest_ip + 2;
                let host = resolve_block(next_ip, 0);
                if host != 0 { return host; }
                if !park_to_main(frame, next_ip, trap_code_for(next_ip, knix_x64_sfi::EXIT_FALLBACK, 0), false) { return 0; }
            } else {
                if !park_to_main(frame, guest_ip, 0xc000001d, false) { return 0; }
            }
        } else {
            // EXIT_HW_FAULT or EXIT_OOB_FAULT
            if !park_to_main(frame, guest_ip, trap_code_for(guest_ip, reason, target), false) { return 0; }
        }

        // Main thread resumed us: check for exit or resolve next guest RIP!
        let next_ip = read_u64(frame + knix_windows_gate::CONTEXT_REGISTER_OFFSET + 16 * 8);
        if next_ip == g_finish { return 0; }
        let host = resolve_block(next_ip, 0);
        if host != 0 { return host; }
        // Next guest IP is unmapped/non-exec or pending unsupported code -> re-enter loop as fault/prepare!
        reason = knix_x64_sfi::EXIT_FALLBACK;
        guest_ip = next_ip;
        target = 0;
        patch = 0;
    }
    return 0;
}
