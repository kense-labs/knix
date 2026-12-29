import application.darwin_x64_mail;
import application.darwin_x64_signals;
import shim.linux_clock;
import domain.resources.device_nodes;
import application.darwin_x64_threads;
import application.darwin_x64_sockets;
import application.darwin_x64_shm;
import std;
import os;
import application.program_image;
import application.resource_limit_calls;
import domain.execution.resource_limits;
import application.darwin_x64_files;
import application.darwin_x64_events;
import application.darwin_fs;
import application.darwin_x64_mounts;
import application.darwin_x64_process;
import application.identity_calls;
import domain.resources.event_polls;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.signal_mask;
import domain.policy.identity;
import domain.resources.virtual_files;
import domain.resources.descriptor_table;
import platform.darwin_file;
import platform.darwin_runtime;
import platform.darwin_x64;
import shim.elf64;
import shim.initial_stack;
import shim.linux_stat;
import shim.x86_64.code_map;
import shim.x86_64.user_mode;
import shim.x86_64.sfi_emit;

namespace knix_darwin_x64_run;
namespace mail = knix_darwin_x64_mail;
namespace rt = knix_darwin_rt;
namespace sfi = knix_x64_sfi;
namespace space = knix_execution;
namespace io = knix_darwin_x64_files;
namespace events = knix_darwin_x64_events;
namespace host = knix_darwin_fs;
namespace sockets = knix_darwin_x64_sockets;
namespace sig = knix_darwin_x64_signals;
namespace threads = knix_darwin_x64_threads;
namespace proc = knix_darwin_x64_process;
namespace mounts = knix_darwin_x64_mounts;

let MAP_FLAGS: i32 = rt::MAP_PRIVATE | rt::MAP_ANON;
let RW: i32 = rt::PROT_READ | rt::PROT_WRITE;
let FRAME_WORDS: i64 = 96;
let MAX_CODE: u64 = 96 * 1024 * 1024;
let DIR_SLOTS: i64 = 131072;
let DIR_MASK: u64 = (DIR_SLOTS - 1) as u64;


fn reserve(base: u64, size: u64, permissions: i32) -> bool {
    // Never replace a host mapping. Darwin mmap treats the address as a hint.
    let address = rt::sys_mmap(base, size, permissions, MAP_FLAGS, -1, 0);
    if address == rt::MAP_FAILED { return false; }
    if address == base { return true; }
    let _ = rt::sys_munmap(address, size);
    return false;
}

fn map_image(segments: const space::LoadSegment[:], image: const u8[:], frame: u64[:], loader: bool) -> bool {
    if segments.len == 0 { return true; }
    var low = space::USER_END;
    var high: u64 = 0;
    for segment in segments {
        let pages = space::page_range(segment.address, segment.memory_size);
        low = min(low, pages.start);
        high = max(high, pages.limit);
    }
    // Reserve the entire checked window, including PROT_NONE holes.
    if high <= low || high - low > space::MAX_MAPPED_BYTES ||
       (low < io::LOW_END && (loader || high > io::LOW_END)) ||
       !reserve(io::backing(low), high - low, rt::PROT_NONE) { return false; }
    for segment in segments {
        let pages = space::page_range(segment.address, segment.memory_size);
        let size = pages.limit - pages.start;
        if rt::sys_mprotect(io::backing(pages.start), size, RW) != 0 { return false; }
        if segment.file_size != 0 {
            let _ = rt::knix_darwin_write_mem(io::backing(segment.address.value), image[segment.file_offset as i64], segment.file_size);
        }
        // Only the checked translation cache can be executable.
        let prot = if (segment.permissions & space::CAN_WRITE) != 0 { RW } else { rt::PROT_READ };
        if rt::sys_mprotect(io::backing(pages.start), size, prot) != 0 { return false; }
    }
    if loader {
        frame[sfi::OFF_IMG1_START / 8] = low;
        frame[sfi::OFF_IMG1_LEN / 8] = high - low;
    } else {
        if low < io::LOW_END { frame[sfi::OFF_IMG0_BIAS / 8] = io::LOW_BIAS; }
        frame[sfi::OFF_IMG0_START / 8] = low;
        frame[sfi::OFF_IMG0_LEN / 8] = high - low;
    }
    return true;
}

fn send(memory: const space::GuestMemory&, fd: u64, pointer: u64, count: u64, quota: u64) -> i64 {
    if fd != 1 && fd != 2 { return -9; }
    if count == 0 { return 0; }
    let available = space::accessible(memory, space::GuestAddress { pointer }, space::CAN_READ);
    if available == 0 { return -14; }

    var bytes: u8[4096] = [0; 4096];
    let want = min(available,min(count,4096));
    let balance = knix_darwin_x64::adjust_quota(quota,-(want as i64));
    let n = if balance <= 0 {0 as u64} else {min(balance as u64,want)};
    if n < want { let _ = knix_darwin_x64::adjust_quota(quota,(want-n) as i64); }
    if n == 0 { return -27; }
    let _ = rt::knix_darwin_read_mem(bytes[0], io::backing(pointer), n);
    let result = rt::sys_write(fd as i32, bytes[0], n);
    if result < (n as i64) {
        let _ = knix_darwin_x64::adjust_quota(quota,(n as i64)-max(0,result));
    }
    if result < 0 { return -5; }
    return result;
}

fn read_operand(memory: const space::GuestMemory&, operand: knix_x64_user::Operand,
                frame: const u64[:], next: u64) -> u64, bool {
    if operand.width == 0 || operand.width > 8 { return 0, false; }
    if operand.location == .Immediate { return operand.value, true; }
    if operand.location == .Register { return frame[15 + operand.reg] & knix_x64_user::mask(operand.width), true; }
    if operand.location == .HighByte { return (frame[15 + operand.reg] >> 8) & 255, true; }
    if operand.location != .Memory { return 0, false; }
    let address = knix_x64_user::effective_address(operand, frame[15..31], next, frame[1]);
    if space::accessible(memory, space::GuestAddress { address }, space::CAN_READ) < operand.width { return 0, false; }
    var bytes: u8[8] = [0; 8];
    let _ = rt::knix_darwin_read_mem(bytes[0], io::backing(address), operand.width);
    return knix_x64_user::unsigned_imm(bytes[..], operand.width), true;
}

fn write_operand(memory: const space::GuestMemory&, operand: knix_x64_user::Operand,
                 frame: u64[:], next: u64, value: u64) -> bool {
    if operand.width == 0 || operand.width > 8 { return false; }
    if operand.location == .Register {
        let mask = knix_x64_user::mask(operand.width);
        let high = if operand.width == 4 { 0 as u64 } else { frame[15 + operand.reg] & ~mask };
        frame[15 + operand.reg] = high | (value & mask);
        if operand.reg == knix_x64_user::RSP { frame[0] = frame[19]; }
        return true;
    }
    if operand.location == .HighByte {
        let index = 15 + operand.reg;
        frame[index] = (frame[index] & ~0xff00) | ((value & 255) << 8);
        return true;
    }
    if operand.location != .Memory { return false; }
    let address = knix_x64_user::effective_address(operand, frame[15..31], next, frame[1]);
    if space::accessible(memory, space::GuestAddress { address }, space::CAN_WRITE) < operand.width { return false; }
    var bytes: u8[8] = [0; 8];
    knix_stat::put_field(bytes[..], 0, value, operand.width as i64);
    let _ = rt::knix_darwin_write_mem(io::backing(address), bytes[0], operand.width);
    return true;
}

fn string_op(memory: const space::GuestMemory&, insn: knix_x64_user::Instruction,
             frame: u64[:], backward: bool) -> bool {
    let width = insn.dst.width;
    let step = if backward { 0 - width } else { width };
    let store = insn.op == .StoreString;
    let load = insn.op == .LoadString;
    var bytes: u8[8] = [0; 8];
    if store {
        for i in width as i64 { bytes[i] = (frame[15] >> (8 * i)) as! u8; }
    }
    var count = if insn.repeated { frame[16] } else { 1 as u64 };
    while count != 0 {
        if !store {
            let from = frame[21] + (if insn.src.fs_relative { frame[1] } else { 0 as u64 });
            if space::accessible(memory, space::GuestAddress { from }, space::CAN_READ) < width { return false; }
            let _ = rt::knix_darwin_read_mem(bytes[0], io::backing(from), width);
        }
        if load {
            let high = if width == 4 { 0 as u64 } else { frame[15] & ~knix_x64_user::mask(width) };
            frame[15] = high | knix_x64_user::unsigned_imm(bytes[..], width);
        } else {
            if space::accessible(memory, space::GuestAddress { frame[22] }, space::CAN_WRITE) < width { return false; }
            let _ = rt::knix_darwin_write_mem(io::backing(frame[22]), bytes[0], width);
            frame[22] += step;
        }
        if !store { frame[21] += step; }
        count -= 1;
        if insn.repeated { frame[16] = count; }
    }
    return true;
}

// FXSAVE/FXRSTOR on the virtual CPU only transfer guest state. Keep the
// host x87 context and the software-reserved tail of the save area private.
fn floating_state(memory: const space::GuestMemory&, insn: knix_x64_user::Instruction,
                  frame: u64[:], next: u64, legacy: u8[:]) -> bool {
    let address = knix_x64_user::effective_address(insn.dst, frame[15..31], next, frame[1]);
    let access = if insn.store { space::CAN_WRITE } else { space::CAN_READ };
    if (address & 15) != 0 || space::accessible(memory, space::GuestAddress { address }, access) < 512 { return false; }
    var bytes: u8[464] = [0; 464];
    if insn.store {
        for i in legacy.len { bytes[i] = legacy[i]; }
        knix_stat::put_field(bytes[..], 24, frame[6] >> 32, 4);
        knix_stat::put_field(bytes[..], 28, 0xffbf, 4);
        for i in 32 { knix_stat::put_field(bytes[..], 160 + i * 8, frame[52 + i], 8); }
        let _ = rt::knix_darwin_write_mem(io::backing(address), bytes[0], 464);
    } else {
        let _ = rt::knix_darwin_read_mem(bytes[0], io::backing(address), 416);
        let control = knix_elf::le32(bytes[..], 24) as u64;
        if (control & ~0xffbf) != 0 { return false; }
        for i in legacy.len { legacy[i] = bytes[i]; }
        frame[6] = control << 32;
        for i in 32 { frame[52 + i] = knix_elf::le64(bytes[..], 160 + i * 8); }
    }
    return true;
}

// The direct-mapped table used by translated indirect branches is only
// a fast lookup. Collisions must not translate the same basic block again.
fn directory_slot(directory: const u64[:], ip: u64) -> i64 {
    var slot = ((ip ^ (ip >> 16) ^ (ip >> 32)) & DIR_MASK) as i64;
    for _ in DIR_SLOTS {
        let key = directory[2 * slot];
        if key == 0 || key == ip { return 2 * slot; }
        slot = (slot + 1) & (DIR_SLOTS - 1);
    }
    return -1;
}

// The first half of the reservation holds immutable ELF translations.
// The second holds replaceable private anonymous code. Only the latter
// may have direct branches into the second half. Rebuild the open-addressed
// directory to preserve probe chains when removing generated entries.
fn discard_generated(directory: u64[:], entries: u64[:], boundary: u64) -> bool {
    for i in entries.len { entries[i] = 0; }
    for i in DIR_SLOTS {
        let ip = directory[2*i];
        let host = directory[2*i+1];
        if ip == 0 || host >= boundary { continue; }
        let index = directory_slot(entries,ip);
        if index < 0 { return false; }
        entries[index] = ip;
        entries[index+1] = host;
    }
    for i in directory.len {
        directory[i] = entries[i];
        entries[i] = 0;
    }
    return true;
}

fn clock_call(memory: const space::GuestMemory&, number: u64, first: u64, second: u64) -> i64 {
    var ts = rt::DarwinTimespec {};
    if number >= 228 && first != 0 && first != 1 && first != 7 { return -22; }
    let source = if number >= 228 && first != 0 { rt::D_CLOCK_MONOTONIC } else { rt::D_CLOCK_REALTIME };
    if number == 229 {
        if knix_darwin_x64::clock_resolution(source,ts) != 0 { return rt::last_linux_errno(); }
        if second == 0 { return 0; }
    } else if rt::sys_clock_gettime(source, ts) != 0 { return -5; }
    var data: u8[16] = [0; 16];
    knix_stat::put_field(data[..], 0, ts.sec as u64, 8);
    if number == 201 {
        if first != 0 && !io::copy_out(memory, first, data[..8]) { return -14; }
        return ts.sec;
    }
    let units = if number == 96 { ts.nsec / 1000 } else { ts.nsec };
    knix_stat::put_field(data[..], 8, units as u64, 8);
    if number == 96 {
        if first != 0 && !io::copy_out(memory, first, data[..]) { return -14; }
        let utc: u8[8] = [0; 8];
        return if second == 0 || io::copy_out(memory, second, utc[..]) { 0 } else { -14 };
    }
    return if io::copy_out(memory, second, data[..]) { 0 } else { -14 };
}

fn execute(program: const knix_program::ProgramImage&, image: const u8[:], argv: u8[:][:], env: const u8[:][:], files: const knix_resources::VirtualFiles&,
           tree: host::DarwinFs&, grant: knix_limit_calls::SchedulingGrant, user: knix_policy::Identity,
           handles: knix_resources::DescriptorTable&, family: proc::Family&, next: proc::Replacement&,
           polls: knix_event_polls::EventPolls&, limits: knix_limits::Limits&) -> i64 {
    var frame: u64[FRAME_WORDS] = [0; FRAME_WORDS];
    var code = knix_x64_code::CodeMap { time_slicing: true };
    var entropy: u8[16] = [0; 16];
    if rt::sys_getentropy(entropy[0], 16) != 0 { return 125; }

    let split = program.main_segment_count;
    if !map_image(program.plan.segments[..split], image, frame[..], false) ||
       !map_image(program.plan.segments[split..], image, frame[..], true) ||
       !reserve(space::STACK_BASE, space::STACK_SIZE, RW) {
        write_stderr("knix: cannot reserve the requested Linux address range\n");
        return 126;
    }
    defer {
        let _ = rt::sys_munmap(space::STACK_BASE,space::STACK_SIZE);
        let _ = rt::sys_munmap(io::backing(frame[sfi::OFF_IMG0_START/8]),frame[sfi::OFF_IMG0_LEN/8]);
        if frame[sfi::OFF_IMG1_LEN/8] != 0 {
            let _ = rt::sys_munmap(frame[sfi::OFF_IMG1_START/8],frame[sfi::OFF_IMG1_LEN/8]);
        }
    }
    for segment in program.plan.segments {
        if (segment.permissions & space::CAN_EXEC) == 0 { continue; }
        let begin = segment.file_offset as i64;
        let end = begin + (segment.file_size as i64);
        if !knix_x64_code::index(code, segment.address.value, image[begin..end]) { return 126; }
    }
    if !knix_x64_code::seal(code, false) { return 126; }
    var stack: u8[>..] = [];
    stack.resize(knix_stack::stack_size(argv, env), 0);
    let sp = knix_stack::build_into(argv, program.plan, entropy[..], space::STACK_TOP, stack[..], env);
    if sp == 0 { return 126; }
    let _ = rt::knix_darwin_write_mem(sp, stack[0], stack.len as u64);
    frame[sfi::OFF_GUEST_RSP / 8] = sp;
    frame[sfi::OFF_STACK_BASE / 8] = space::STACK_BASE;
    frame[sfi::OFF_STACK_LEN / 8] = space::STACK_SIZE;
    frame[6] = (0x1f80 as u64) << 32; // MXCSR at byte 52.
    frame[8] = (0x202 as u64) << 32; // RFLAGS at byte 68.
    var table: u64[8192] = [0; 8192];
    var translated = sfi::BlockResult {};
    var directory: u64[>..] = [];
    directory.resize(2 * DIR_SLOTS, 0);
    // The emitter already records valid instruction entry points for
    // local branches. Reuse those suffixes on a later external branch.
    // Keep this cache separate so collisions cannot fill the directory.
    var entries: u64[>..] = [];
    entries.resize(2 * DIR_SLOTS,0);
    var stable_end: u64 = 0;
    var generated_end = MAX_CODE;
    let arena = knix_limit_calls::arena_bytes(grant);
    if !reserve(space::ARENA_START, arena, rt::PROT_NONE) { return 125; }
    defer rt::sys_munmap(space::ARENA_START,arena);
    frame[sfi::OFF_ARENA_START / 8] = space::ARENA_START;
    frame[sfi::OFF_ARENA_LEN / 8] = arena;
    var actions = space::SignalActions {};
    var signals = space::SignalState {};
    var pool = threads::Threads {};
    threads::initialize(pool,family.pid);
    defer threads::release(pool,family);
    var segments = knix_darwin_x64_shm::Segments {};
    defer { for item in segments.items { if item.id != 0 { let _ = rt::sys_munmap(item.host,item.size); } } }
    var memory = space::GuestMemory { image: program.plan, arena_limit: arena, va_limit: arena };
    // Reserve two disjoint offset ranges, keeping one shared byte budget.
    let cache = rt::sys_mmap(0, 2*MAX_CODE, rt::PROT_NONE, MAP_FLAGS, -1, 0);
    if cache == rt::MAP_FAILED { return 125; }
    defer rt::sys_munmap(cache,2*MAX_CODE);
    var legacy: u8[160] = [0; 160];
    legacy[0] = 0x7f;
    legacy[1] = 3;
    var backward = false;
    var ip = program.transfer.value;
    var pending_site: u64 = 0;
    while true {
        if pending_site == 0 {
            mail::drain(family.inbox,signals,actions);
            sig::expire(family.alarm,signals,actions);
            if signals.pending.len != 0 {
                let status = sig::deliver(memory,code,signals,actions,frame[..],legacy[..],backward,ip);
                if status != 0 { return status; }
            }
        }
        if ip == 0 || !knix_x64_code::permits_entry(code, ip) { return 132; }
        let slot = ((((ip >> 4) ^ ip) & sfi::CODE_TABLE_MASK) * 2) as i64;
        if table[slot] != ip {
            let index = directory_slot(directory[..], ip);
            if index < 0 { write_stderr("knix: block directory is full\n"); return 125; }
            if directory[index] == 0 {
                let at = (((ip ^ (ip >> 17)) & DIR_MASK)*2) as i64;
                if entries[at] == ip {
                    directory[index] = ip;
                    directory[index+1] = entries[at+1];
                }
            }
            if directory[index] == 0 {
                if knix_x64_code::pending_at(code, ip) && knix_x64_code::prepare_block(code, ip) == 0 { return 132; }
                let generated = ip >= space::ARENA_START &&
                                space::private_anonymous(memory.arena,space::PageRange {ip,ip+1});
                let used = if generated {generated_end} else {stable_end};
                sfi::translate_block(code, ip, true, translated, used, frame[sfi::OFF_IMG0_BIAS / 8] != 0);
                if !translated.ok || translated.code.len == 0 { return 132; }
                let bytes = translated.code.len as u64;
                if bytes > (2*MAX_CODE - generated_end) - stable_end { write_stderr("knix: translation cache is full\n"); return 125; }
                // Link branches only to the start of an already admitted
                // translation. Leave unresolved targets on their miss stubs.
                for target, j in translated.patch_targets {
                    let slot_at = directory_slot(directory[..], target);
                    if slot_at < 0 || target == 0 || directory[slot_at] != target { continue; }
                    let destination = directory[slot_at + 1] - cache;
                    if !generated && destination >= MAX_CODE { continue; }
                    sfi::patch_rel(translated.code, translated.patch_offsets[j],
                                   (destination as i64) - (used as i64));
                }
                // This worker has a single execution thread. Convert only
                // the pages being filled from non-executable to read/execute.
                let page = used & ~4095;
                let size = ((used + bytes + 4095) & ~4095) - page;
                if rt::sys_mprotect(cache + page, size, RW) != 0 { return 125; }
                let _ = rt::knix_darwin_write_mem(cache + used, translated.code[0], bytes);
                // If the incoming branch lives on this page, link it
                // before sealing the page. Avoid a second RW -> RX round trip.
                if pending_site > page && pending_site + 3 <= used {
                    let delta = (used - pending_site - 3) as! u32;
                    var displacement: u8[4] = [0;4];
                    knix_stat::put_field(displacement[..],0,delta,4);
                    let _ = rt::knix_darwin_write_mem(cache+pending_site-1,displacement[0],4);
                    pending_site = 0;
                }
                if rt::sys_mprotect(cache + page, size, rt::PROT_READ | rt::PROT_EXEC) != 0 { return 125; }
                directory[index] = ip;
                directory[index + 1] = cache + used;
                for start,i in translated.entries_guest {
                    if i == 0 || translated.entries_host[i] >= bytes { continue; }
                    let at = (((start ^ (start >> 17)) & DIR_MASK)*2) as i64;
                    entries[at] = start;
                    entries[at+1] = cache + used + translated.entries_host[i];
                }
                let end = (used + bytes + 15) & ~15;
                if generated { generated_end = end; } else { stable_end = end; }
            }
            table[slot] = ip;
            table[slot + 1] = directory[index + 1];
        }
        if pending_site != 0 && pending_site <= MAX_CODE && table[slot+1] >= cache + MAX_CODE {
            // A stable caller must keep using the lookup path for this target.
            pending_site = 0;
        }
        if pending_site != 0 {
            // Only the translator writes OFF_EXIT_PATCH. It encodes the
            // displacement offset plus one so that zero means no patch.
            let site = pending_site - 1;
            let target = table[slot + 1] - cache;
            let source_end = if site < MAX_CODE {stable_end} else {generated_end};
            let target_end = if target < MAX_CODE {stable_end} else {generated_end};
            if site+4 > source_end || target >= target_end { return 125; }
            let delta = ((target as i64) - (site as i64) - 4) as! u32;
            var enc: u8[4] = [0; 4];
            knix_stat::put_field(enc[..], 0, delta, 4);
            let page = site & ~4095;
            let bytes = ((site + 4 + 4095) & ~4095) - page;
            if rt::sys_mprotect(cache + page, bytes, RW) != 0 { return 125; }
            let _ = rt::knix_darwin_write_mem(cache + site, enc[0], 4);
            if rt::sys_mprotect(cache + page, bytes, rt::PROT_READ | rt::PROT_EXEC) != 0 { return 125; }
            pending_site = 0;
        }
        frame[sfi::OFF_SLICE_BUDGET / 8] = 4096;
        knix_darwin_x64::run_block(frame, table[slot + 1], table);
        let reason = frame[sfi::OFF_EXIT_REASON / 8];
        let point = frame[sfi::OFF_EXIT_GUEST_IP / 8];
        if family.parent_signal != 0 && family.carrier_parent != 0 &&
           (reason == sfi::EXIT_SYSCALL || reason == sfi::EXIT_YIELD) &&
           rt::sys_getppid() != family.carrier_parent {
            let _ = space::enqueue_signal(signals,actions,space::PendingSignal {
                number: family.parent_signal, sender: family.parent, process_directed: true
            });
            family.carrier_parent = 0;
            family.parent = 1;
        }
        if reason == sfi::EXIT_SYSCALL {
            mail::check_child(family.inbox,signals,actions);
            let number = frame[15];
            let fd = frame[22];
            if number == 15 {
                if !sig::restore(memory,code,signals,frame[..],legacy[..],backward,ip) { return 139; }
                continue;
            }
            if number == 231 || (number == 60 && pool.group.active == 1) { return (fd & 255) as i64; }
            if number == 60 {
                threads::finish(pool,family,memory,(fd & 255) as i64);
                if !threads::schedule(pool,frame,legacy,backward,ip,signals) { return 125; }
                continue;
            }
            let b = frame[21];
            let c = frame[17];
            let d = frame[25];
            // A blocking read must not prevent a sibling from writing.
            // Retry the guest instruction with the original argument registers.
            if pool.group.active > 1 && (number == 0 || number == 1 || number == 20) && c != 0 {
                let file, valid = knix_resources::describe(handles,knix_resources::GuestFd {(fd & 0xffffffff) as i64});
                if valid && (file.status_flags & 0x800) == 0 &&
                   (knix_resources::is_pipe(file.kind) || sockets::is_socket(file.kind)) {
                    var check = rt::DarwinPollFd {fd: file.resource as i32, events: if number == 0 {1} else {4}};
                    if rt::sys_poll(check,1,0) == 0 {
                        ip = point;
                        pool.retry_at[pool.slot] = rt::monotonic_ms()+1;
                        if !threads::schedule(pool,frame,legacy,backward,ip,signals) { return 125; }
                        continue;
                    }
                }
            }
            var result: i64 = -38;
            let value, handled = mounts::call(tree,handles,memory,user,number,fd,b,c,d,frame[23]);
            let net, network = sockets::call(memory,handles,tree.net.mode == .Loopback,family.pid,number,fd,b,c,d,frame[23],frame[24]);
            if handled { result = value; }
            else if network { result = net; }
            else if number == 35 || number == 230 {
                result = sig::sleep(memory,signals,actions,family.inbox,family.alarm,
                                    if number == 35 {1} else {fd},if number == 35 {0} else {b},
                                    if number == 35 {fd} else {c},if number == 35 {b} else {d},
                                    pool.sleep_until[pool.slot],pool.group.active > 1);
                if result == 1 {
                    pool.retry_at[pool.slot] = min(rt::monotonic_ms()+10,
                        knix_linux_clock::ceil_milliseconds(pool.sleep_until[pool.slot]));
                    ip = point;
                    if !threads::schedule(pool,frame,legacy,backward,ip,signals) { return 125; }
                    continue;
                }
            }
            else if number == 36 || number == 38 { result = sig::interval(memory,family.alarm,number,fd,b,c); }
            else if number == 282 || number == 289 {
                result = events::signal_fd(memory,handles,fd,b,c,if number == 289 {d} else {0});
            }
            else if number == 62 && (fd & 0xffffffff) == (family.pid as u64) {
                // Linux signal numbers and PIDs are never passed to Darwin.
                if b == 0 { result = 0; }
                else if b > 64 { result = -22; }
                else {
                    let item = space::PendingSignal {number: b as i32, sender: family.pid, uid: user.uid};
                    result = if space::enqueue_signal(signals,actions,item) {0} else {-11};
                }
            }
            else if number == 62 { result = mail::send(family.inbox,fd as! i32,b); }
            else if number == 130 {
                if b != 8 { result = -22; }
                else if space::accessible(memory,space::GuestAddress {fd},space::CAN_READ) < 8 { result = -14; }
                else {
                    var bytes: u8[8] = [0;8];
                    let _ = rt::knix_darwin_read_mem(bytes[0],io::backing(fd),8);
                    let temporary = space::signal_mask_after(0,knix_elf::le64(bytes[..],0),space::SET_MASK);
                    if (space::pending_mask(signals) & ~temporary) == 0 {
                        if pool.group.active == 1 {
                            let pause = rt::DarwinTimespec {nsec: 5000000};
                            let _ = rt::sys_nanosleep(pause,0);
                        } else {
                            pool.retry_at[pool.slot] = rt::monotonic_ms()+1;
                        }
                        ip = point;
                        if pool.group.active > 1 && !threads::schedule(pool,frame,legacy,backward,ip,signals) { return 125; }
                        continue;
                    }
                    signals.saved_mask = signals.blocked;
                    signals.restore_saved_mask = true;
                    signals.blocked = temporary;
                    result = -4;
                }
            }
            else if number == 127 {
                sockets::notify(handles,signals,actions,family.pid);
                var bits: u8[8] = [0;8];
                knix_stat::put_field(bits[..],0,space::pending_mask(signals) & signals.blocked,8);
                result = if b != 8 {-22} else if io::copy_out(memory,fd,bits[..]) {0} else {-14};
            }
            else if number == 157 {
                // These flags belong to the guest, not the carrier process.
                if fd == 1 {
                    if b > 64 { result = -22; }
                    else { family.parent_signal = b as i32; result = 0; }
                } else if fd == 2 {
                    var value: u8[4] = [0;4];
                    knix_stat::put_field(value[..],0,family.parent_signal as u64,4);
                    result = if io::copy_out(memory,b,value[..]) {0} else {-14};
                } else if fd == 3 { result = family.dumpable as i64; }
                else if fd == 4 {
                    if b > 1 { result = -22; }
                    else { family.dumpable = b; result = 0; }
                }
            }
            else if number == 23 || (number == 270 && frame[24] == 0) {
                let cap: i64 = if pool.group.active > 1 {1} else {10};
                result = events::select_sets(memory,handles,fd,b,c,d,frame[23],space::pending_mask(signals),cap,number == 270);
                if result == -115 {
                    mail::check_child(family.inbox,signals,actions);
                    mail::drain(family.inbox,signals,actions);
                    sig::expire(family.alarm,signals,actions);
                    if (space::pending_mask(signals) & ~signals.blocked) == 0 {
                        ip = point;
                        if pool.group.active > 1 && !threads::schedule(pool,frame,legacy,backward,ip,signals) { return 125; }
                        continue;
                    }
                    result = -4;
                }
            }
            else if number == 7 || number == 232 || (number == 281 && frame[23] == 0) {
                let ms = (if number == 7 {c} else {d}) as! i32;
                let sliced = family.inbox.shared || pool.group.active > 1;
                if sliced && ms > 0 && pool.deadlines[pool.slot] == 0 {
                    pool.deadlines[pool.slot] = rt::monotonic_ms() + ms;
                }
                let deadline = pool.deadlines[pool.slot];
                let remaining = if deadline == 0 {ms as i64} else {max(0,deadline-rt::monotonic_ms())};
                // Probe without sleeping on the carrier. The scheduler
                // waits until the next probe only when all siblings block.
                var slice = if pool.group.active > 1 {0 as u64} else {remaining as! u64};
                if family.inbox.shared && (slice as! i32) < 0 { slice = 10; }
                if family.inbox.shared && slice > 10 { slice = 10; }
                sockets::notify(handles,signals,actions,family.pid);
                if family.alarm.deadline >= 0 {
                    let left = knix_linux_clock::ceil_milliseconds(max(0,family.alarm.deadline-sig::now())) as u64;
                    if (slice as! i32) < 0 || left < slice { slice = left; }
                }
                let pending = space::pending_mask(signals);
                result = if number == 7 { events::poll_list(memory,handles,fd,b,slice,pending) }
                         else { events::wait(memory,handles,polls,fd,b,c & 0xffffffff,slice,pending) };
                if result == 0 && family.alarm.deadline >= 0 && sig::now() >= family.alarm.deadline {
                    sig::expire(family.alarm,signals,actions);
                    if (space::pending_mask(signals) & ~signals.blocked) != 0 { result = -4; }
                }
                if result == 0 && sliced && (ms < 0 || rt::monotonic_ms() < deadline) {
                    mail::drain(family.inbox,signals,actions);
                    if (space::pending_mask(signals) & ~signals.blocked) != 0 { result = -4; }
                }
                if result == 0 && sliced && (ms < 0 || rt::monotonic_ms() < deadline) {
                    if pool.group.active > 1 { pool.retry_at[pool.slot] = rt::monotonic_ms()+1; }
                    ip = point;
                    if pool.group.active > 1 && !threads::schedule(pool,frame,legacy,backward,ip,signals) { return 125; }
                    continue;
                }
                pool.deadlines[pool.slot] = 0;
            }
            else if number == 213 || number == 291 || number == 284 || number == 290 {
                result = events::create(handles, number, fd, b);
            } else if number == 233 {
                result = events::control(memory, handles, polls, fd, b, c, d);
            } else if number == 22 || number == 293 {
                result = io::make_pipe(memory, handles, fd, if number == 22 { 0 } else { b });
            } else if number == 0 || number == 1 || number == 20 {
                let output, found = knix_resources::describe(handles, knix_resources::GuestFd { (fd & 0xffffffff) as i64 });
                if !found { result = -9; }
                else if number == 0 && output.kind == .SignalFd {
                    sockets::notify(handles,signals,actions,family.pid);
                    result = events::read_signals(memory,signals,actions,output,b,c);
                }
                else if number == 0 && output.kind != .EventCounter && !knix_resources::is_pipe(output.kind) {
                    result = io::file_call(memory, files, handles, number, fd, b, c, d);
                } else if number == 20 && c > 1024 { result = -22; }
                else {
                    result = 0;
                    let vectors = if number == 20 { c as i64 } else { 1 };
                    for i in vectors {
                        var address = b;
                        var length = c;
                        if number == 20 {
                            let at = b + (i as u64) * 16;
                            if at < b || space::accessible(memory, space::GuestAddress { at }, space::CAN_READ) < 16 {
                                if result == 0 { result = -14; }
                                break;
                            }
                            var pair: u8[16] = [0; 16];
                            let _ = rt::knix_darwin_read_mem(pair[0], io::backing(at), 16);
                            address = knix_x64_user::unsigned_imm(pair[..8], 8);
                            length = knix_x64_user::unsigned_imm(pair[8..], 8);
                        }
                        let n = if output.kind == .EventCounter {
                            events::transfer(memory, handles, fd, number == 0, address, length)
                        } else if knix_resources::is_pipe(output.kind) {
                            io::pipe_io(memory, output, number == 0, address, length)
                        } else if sockets::is_socket(output.kind) {
                            sockets::exchange(memory,output.resource as i32,false,address,length,0,0,0)
                        } else if mounts::mounted(output.kind) {
                            mounts::transfer(memory,tree,handles,knix_resources::GuestFd { (fd & 0xffffffff) as i64 },output,1,address,length,0)
                        } else if output.kind == .Character && (output.status_flags & 3) != 0 {
                            if output.resource == knix_devices::FULL && length != 0 {-28} else {min(length, 0x7ffff000) as i64}
                        } else if output.kind == .Stream { send(memory, output.resource as u64, address, length, family.quota) }
                        else { -9 };
                        if n < 0 {
                            if result == 0 { result = n; }
                            break;
                        }
                        result += n;
                        if (n as u64) != length { break; }
                    }
                }
            } else if number == 2 || number == 3 || number == 5 || number == 17 ||
                    number == 8 || number == 21 || number == 32 || number == 33 || number == 72 ||
                    number == 217 || number == 257 || number == 262 || number == 292 {
                result = io::file_call(memory, files, handles, number, fd, b, c, d);
            } else if number == 63 { result = io::uname(memory, fd); }
            else if knix_limit_calls::accepts(number) {
                let call = knix_limit_calls::request(number, fd, b, c, d);
                let exists = number != 302 || (fd & 0xffffffff) <= 1;
                let read = fn(address: u64, data: u8[:]) -> i64 {
                    let _ = rt::knix_darwin_read_mem(data[0], io::backing(address), data.len as u64);
                    return data.len;
                };
                let write = fn(address: u64, data: const u8[:]) -> i64 {
                    let _ = rt::knix_darwin_write_mem(io::backing(address), data[0], data.len as u64);
                    return data.len;
                };
                if call.writing && call.id != 7 { result = -38; }
                else {
                    result = knix_limit_calls::dispatch(memory, limits, exists, call, false, read, write);
                    handles.allocation_limit = limits.open_files.soft as i64;
                }
            } else if number == 13 || number == 14 {
                result = io::signal_state(memory, actions, signals, number, fd & 0xffffffff, b, c, d);
            } else if number == 16 {
                let _, valid = knix_resources::describe(handles, knix_resources::GuestFd { (fd & 0xffffffff) as i64 });
                result = if valid { -25 } else { -9 };
            } else if number == 202 { result = io::futex(pool.group,pool.slot,family.inbox,signals,actions,memory,fd,b,c,d,frame[24]); }
            else if number == 96 || number == 201 || number == 228 || number == 229 { result = clock_call(memory, number, fd, b); }
            else if number == 102 || number == 107 { result = user.uid; }
            else if number == 104 || number == 108 { result = user.gid; }
            else if number == 9 {
                result = io::map_pages(memory, code, files, handles, tree, fd, b, c, d, frame[23], frame[24]);
            } else if number == 10 || number == 11 {
                var invalidate = false;
                result = io::change_pages(memory,code,fd,b,if number == 10 {c} else {0 as u64},number == 11,invalidate);
                if invalidate && generated_end > MAX_CODE {
                    // Threads save guest IPs only. Revoke all generated code
                    // and remove its lookup entries before re-entering.
                    let size = (generated_end - MAX_CODE + 4095) & ~4095;
                    if rt::sys_mprotect(cache+MAX_CODE,size,rt::PROT_NONE) != 0 { return 125; }
                    for i in table.len { table[i] = 0; }
                    if !discard_generated(directory[..],entries[..],cache+MAX_CODE) { return 125; }
                    generated_end = MAX_CODE;
                    pending_site = 0;
                }
            } else if number == 12 { result = space::arena_end(memory) as i64; }
            else if number == 29 || number == 30 || number == 31 || number == 67 {
                result = knix_darwin_x64_shm::request(memory,segments,user,family.pid,number,fd,b,c);
            }
            else if number == 39 { result = family.pid; }
            else if number == 186 || number == 218 {
                if number == 218 { pool.group.entries[pool.slot].clear_tid = fd; }
                result = pool.group.entries[pool.slot].id;
            }
            else if number == 24 { result = 0; }
            else if number == 56 && (fd & 0x10000) != 0 {
                result = threads::spawn(pool,family,memory,frame,legacy,backward,signals.blocked,point+2);
            }
            else if number == 110 { result = family.parent; }
            else if number == 111 { result = family.group; }
            else if number == 112 {
                if family.group == family.pid { result = -1; }
                else {
                    family.group = family.pid;
                    family.session = family.pid;
                    result = family.pid;
                }
            }
            else if number == 121 || number == 124 {
                result = if fd != 0 && fd != (family.pid as u64) {-3}
                         else if number == 121 {family.group} else {family.session};
            }
            else if number == 56 || number == 57 || number == 58 {
                result = proc::spawn(memory,family,if number == 56 {fd} else {17},
                                     if number == 56 {b} else {0},d,frame[..]);
                if result == 0 {
                    threads::initialize(pool,family.pid,if number == 56 && (fd & 0x200000) != 0 {d} else {0});
                    signals.pending.clear();
                }
            } else if number == 61 {
                result = proc::wait(memory,family,fd,b,c,d);
            } else if number == 59 {
                result = proc::stage(next,memory,files,tree,handles,fd,b,c);
                if result == 0 { return proc::REPLACED; }
            }
            else if number == 158 && fd == 0x1002 && b < space::USER_END {
                frame[1] = b;
                result = 0;
            } else if number == 318 && c <= 3 {
                var bytes: u8[256] = [0; 256];
                let n = min(b, 256);
                result = if rt::sys_getentropy(bytes[0], n) != 0 { -5 }
                         else if !io::copy_out(memory, fd, bytes[..n as i64]) { -14 }
                         else { n as i64 };
            }
            ip = point + 2;
            frame[15] = result as! u64;
            frame[16] = ip;
            frame[26] = frame[8] >> 32;
            if pool.group.active > 1 && !threads::schedule(pool,frame,legacy,backward,ip,signals) { return 125; }
        } else if reason == sfi::EXIT_BLOCK_MISS || reason == sfi::EXIT_INDIRECT {
            if reason == sfi::EXIT_BLOCK_MISS { pending_site = frame[sfi::OFF_EXIT_PATCH / 8]; }
            ip = frame[sfi::OFF_EXIT_TARGET / 8];
        } else if reason == sfi::EXIT_FALLBACK {
            let insn = knix_x64_code::instruction_at(code, point);
            if insn.flow == .IndirectCall || insn.flow == .IndirectJump {
                let next = point + (insn.length as u64);
                frame[19] = frame[0];
                let target, ok = read_operand(memory, insn.src, frame[..], next);
                if !ok { return 139; }
                if !knix_x64_code::permits_entry(code, target) { return 132; }
                if insn.flow == .IndirectCall {
                    let address = frame[0] - 8;
                    if space::accessible(memory, space::GuestAddress { address }, space::CAN_WRITE) < 8 { return 139; }
                    var bytes: u8[8] = [0; 8];
                    knix_stat::put_field(bytes[..], 0, next, 8);
                    let _ = rt::knix_darwin_write_mem(io::backing(address), bytes[0], 8);
                    frame[0] = address;
                }
                ip = target;
                continue;
            }
            frame[19] = frame[0];
            let after = point + (insn.length as u64);
            if insn.op == .BitTest || insn.op == .BitSet || insn.op == .BitReset || insn.op == .BitComplement {
                let target, ok = read_operand(memory,insn.dst,frame[..],after);
                if !ok { return 139; }
                let bit = (1 as u64) << (insn.src.value % (insn.dst.width * 8));
                let updated = if insn.op == .BitSet {target | bit} else if insn.op == .BitReset {target & ~bit} else {target ^ bit};
                if insn.op != .BitTest && !write_operand(memory,insn.dst,frame[..],after,updated) { return 139; }
                let carry: u64 = if (target & bit) == 0 {0} else {1};
                frame[8] = (frame[8] & ~0x100000000) | (carry << 32);
            } else if insn.op == .Divide || insn.op == .SignedDivide {
                let value, ok = read_operand(memory, insn.src, frame[..], after);
                if !ok { return 139; }
                let width = insn.src.width;
                let high = if width == 1 { frame[15] >> 8 } else { frame[17] };
                let q, r, valid = knix_x64_user::divide(width, high, frame[15], value, insn.op == .SignedDivide);
                if !valid { return 136; }
                if width == 1 {
                    frame[15] = (frame[15] & ~0xffff) | q | (r << 8);
                } else {
                    let keep: u64 = if width == 4 { 0 } else { ~knix_x64_user::mask(width) };
                    frame[15] = (frame[15] & keep) | q;
                    frame[17] = (frame[17] & keep) | r;
                }
            } else if insn.op == .BitScan || insn.op == .CountZeros || insn.op == .PopCount {
                let value, ok = read_operand(memory, insn.src, frame[..], after);
                if !ok { return 139; }
                var flags = frame[8] >> 32;
                let answer, store = knix_x64_user::scan_bits(insn, value, flags);
                if store && !write_operand(memory, insn.dst, frame[..], after, answer) { return 139; }
                frame[8] = flags << 32;
            } else if insn.op == .FpuControl {
                if insn.store {
                    let word = knix_x64_user::unsigned_imm(legacy[..], 2);
                    if !write_operand(memory, insn.dst, frame[..], after, word) { return 139; }
                } else {
                    let word, ok = read_operand(memory, insn.src, frame[..], after);
                    if !ok { return 139; }
                    legacy[0] = ((word & 0x3f) | 0x40) as u8;
                    legacy[1] = ((word >> 8) & 0x1f) as u8;
                }
            } else if insn.op == .FxState {
                if !floating_state(memory, insn, frame[..], after, legacy[..]) { return 139; }
            } else if insn.op == .Pop {
                let src = knix_x64_user::Operand { location: .Memory, width: 8, reg: 4 };
                let value, ok = read_operand(memory, src, frame[..], after);
                if !ok { return 139; }
                frame[0] += 8;
                frame[19] = frame[0];
                if !write_operand(memory, insn.dst, frame[..], after, value) { return 139; }
            } else if insn.op == .Push {
                let value, ok = read_operand(memory, insn.src, frame[..], after);
                if !ok { return 139; }
                let dst = knix_x64_user::Operand { location: .Memory, width: 8, reg: 4, displacement: -8 };
                if !write_operand(memory, dst, frame[..], after, value) { return 139; }
                frame[0] -= 8;
            } else if insn.op == .Shift || insn.op == .Not || insn.op == .Negate ||
                      insn.op == .Increment || insn.op == .Decrement {
                let value, ok = read_operand(memory,insn.dst,frame[..],after);
                if !ok { return 139; }
                var flags = frame[8] >> 32;
                var result = ~value;
                if insn.op == .Shift {
                    let amount = if insn.src.location == .Immediate {insn.src.value} else {frame[16]};
                    result = knix_x64_user::shift(insn.condition,insn.dst.width,value,amount,flags);
                } else if insn.op == .Negate {
                    result = knix_x64_user::evaluate(.Subtract,insn.dst.width,0,value,flags);
                } else if insn.op != .Not {
                    let carry = flags & 1;
                    let op = if insn.op == .Increment {knix_x64_user::Op.Add} else {knix_x64_user::Op.Subtract};
                    result = knix_x64_user::evaluate(op,insn.dst.width,value,1,flags);
                    flags = (flags & ~1) | carry;
                }
                if !write_operand(memory,insn.dst,frame[..],after,result) { return 139; }
                frame[8] = flags << 32;
            } else if insn.op == .WideMultiply || insn.op == .SignedWideMultiply {
                let factor, ok = read_operand(memory, insn.src, frame[..], after);
                if !ok { return 139; }
                let width = insn.src.width;
                let lo, hi, overflow = knix_x64_user::wide_multiply(width, frame[15], factor, insn.op == .SignedWideMultiply);
                if width == 1 {
                    frame[15] = (frame[15] & ~0xffff) | lo | (hi << 8);
                } else {
                    let keep: u64 = if width == 4 { 0 } else { ~knix_x64_user::mask(width) };
                    frame[15] = (frame[15] & keep) | lo;
                    frame[17] = (frame[17] & keep) | hi;
                }
                frame[8] &= ~0x80100000000;
                if overflow { frame[8] |= 0x80100000000; }
            } else if insn.op == .MultiplyImmediate || insn.op == .Multiply {
                let value, ok = read_operand(memory, insn.src, frame[..], after);
                if !ok { return 139; }
                var flags = frame[8] >> 32;
                let left = if insn.op == .MultiplyImmediate { insn.immediate } else { frame[15 + insn.dst.reg] };
                let answer = knix_x64_user::evaluate(.Multiply, insn.dst.width, left, value, flags);
                if !write_operand(memory, insn.dst, frame[..], after, answer) { return 139; }
                frame[8] = flags << 32;
            } else if insn.op == .Add || insn.op == .AddCarry || insn.op == .Subtract || insn.op == .SubtractBorrow ||
                      insn.op == .Or || insn.op == .And || insn.op == .Xor || insn.op == .Compare || insn.op == .Test {
                let source, source_ok = read_operand(memory, insn.src, frame[..], after);
                let target, target_ok = read_operand(memory, insn.dst, frame[..], after);
                if !target_ok || !source_ok { return 139; }
                var flags = frame[8] >> 32;
                let answer = knix_x64_user::evaluate(insn.op, insn.dst.width, target, source, flags);
                if insn.op != .Compare && insn.op != .Test &&
                   !write_operand(memory, insn.dst, frame[..], after, answer) { return 139; }
                frame[8] = flags << 32;
            } else if insn.op == .Address {
                let address = knix_x64_user::effective_address(insn.src, frame[15..31], after, 0);
                if !write_operand(memory, insn.dst, frame[..], after, address) { return 139; }
            } else if insn.op == .SetCondition {
                let answer: u64 = if knix_x64_user::condition(insn.condition, frame[8] >> 32) { 1 } else { 0 };
                if !write_operand(memory, insn.dst, frame[..], after, answer) { return 139; }
            } else if insn.op == .ConditionalMove {
                let value, ok = read_operand(memory, insn.src, frame[..], after);
                if !ok { return 139; }
                let take = knix_x64_user::condition(insn.condition, frame[8] >> 32);
                if (take || insn.dst.width == 4) &&
                   !write_operand(memory, insn.dst, frame[..], after, if take { value } else { frame[15 + insn.dst.reg] }) {
                    return 139;
                }
            } else if insn.op == .Move || insn.op == .Extend {
                let value, ok = read_operand(memory, insn.src, frame[..], after);
                if !ok { return 139; }
                let extended = if insn.op == .Extend { knix_x64_user::sign_extend(value, insn.src.width) } else { value };
                if !write_operand(memory, insn.dst, frame[..], after, extended) { return 139; }
            } else if insn.op == .ReadClock {
                let ticks = (max(rt::monotonic_ms(), 0) as u64) * 1000000;
                frame[15] = ticks & 0xffffffff;
                frame[17] = ticks >> 32;
            } else if insn.op == .CpuId {
                let leaf = frame[15] & 0xffffffff;
                frame[15] = 0;
                frame[16] = 0;
                frame[17] = 0;
                frame[18] = 0;
                if leaf == 0 {
                    frame[15] = 1;
                    frame[18] = 0x756e6547;
                    frame[17] = 0x49656e69;
                    frame[16] = 0x6c65746e;
                } else if leaf == 1 {
                    frame[15] = 0x600;
                    frame[17] = 0x07808111;
                } else if leaf == 0x80000000 { frame[15] = 0x80000001; }
                else if leaf == 0x80000001 { frame[17] = 0x20000800; }
            } else if insn.op == .ReadShadowStack || insn.op == .Prefetch {
                // Guest shadow stacks are disabled and prefetch is a hint.
            } else if insn.op == .StringDirection {
                backward = insn.store;
            } else if insn.op == .LoadString || insn.op == .StoreString || insn.op == .MoveString {
                if !string_op(memory, insn, frame[..], backward) { return 139; }
            } else {
                write_stderr(str("knix: unsupported instruction at guest address ", point, "\n"));
                return 132;
            }
            ip = point + (insn.length as u64);
        } else if reason == sfi::EXIT_YIELD {
            ip = point;
            if pool.group.active > 1 && !threads::schedule(pool,frame,legacy,backward,ip,signals) { return 125; }
        } else {
            write_stderr(str("knix: unsupported instruction at guest address ", point, "\n"));
            return 132;
        }
    }
    return 125;
}

fn launch(program: knix_program::ProgramImage&, image: u8[>..]&, argv: u8[:][:], env: const u8[:][:],
          files: const knix_resources::VirtualFiles&, tree: host::DarwinFs&,
          grant: knix_limit_calls::SchedulingGrant, user: knix_policy::Identity, family: proc::Family&) -> i64 {
    var polls = knix_event_polls::EventPolls {};
    var handles = knix_resources::DescriptorTable {};
    let fds = knix_limit_calls::fd_limit(grant);
    let procs = knix_limit_calls::process_limit(grant);
    handles.allocation_limit = fds;
    var limits = knix_limits::Limits {
        processes: knix_limits::Limit { procs as u64, procs as u64 },
        open_files: knix_limits::Limit { fds as u64, fds as u64 }
    };
    for i in 3 {
        let flags: u64 = if i == 0 { 0 } else { 1 };
        if !knix_resources::install_at(handles, knix_resources::GuestFd { i }, if i == 0 && tree.has_stdin { knix_resources::ResourceKind.Input } else { knix_resources::ResourceKind.Stream }, i, false, flags) { return 125; }
    }
    var next = proc::Replacement {};
    var rc = execute(program,image[..],argv,env,files,tree,grant,user,handles,family,next,polls,limits);
    while rc == proc::REPLACED {
        program = next.program;
        image.clear();
        image.append(next.image[..]);
        var strings: u8[>..] = [];
        strings.append(next.text[..]);
        var args: u8[:][>..] = [];
        var environment: u8[:][>..] = [];
        var start: i64 = 0;
        for byte, i in strings {
            if byte == 0 {
                if args.len < next.argc { args.push(strings[start..i]); }
                else { environment.push(strings[start..i]); }
                start = i+1;
            }
        }
        knix_event_polls::purge(polls,handles);
        rc = execute(program,image[..],args[..],environment[..],files,tree,grant,user,handles,family,next,polls,limits);
    }
    return rc;
}

fn run(argv: u8[:][:], grants: u8[:][:], env: const u8[:][:], dirs: u8[:][:],
       cwd: const u8[:], input: const u8[:], grant: knix_limit_calls::SchedulingGrant, user: knix_policy::Identity, loopback: bool) -> i64 {
    let timeout_ms = if grant.unbounded_timeout {0 as u32} else {grant.timeout_ms};
    var tree = host::DarwinFs {};
    if loopback { tree.net.mode = .Loopback; }
    defer host::close_all_mounts(tree);
    var ro: u8[:][>..] = [];
    var rw: u8[:][>..] = [];
    for i in dirs.len / 3 {
        let base = 3*i;
        let read_only = dirs[base] == "--ro-dir";
        let guest = dirs[base+1];
        let path = dirs[base+2];
        var norm: u8[>..] = [];
        if guest.len == 0 || guest[0] != 47 || guest == "/" ||
           !host::normalize_guest_path("/",guest,norm) || norm[..] != guest ||
           guest == "/proc" || knix_resources::descendant(guest,"/proc") ||
           guest == "/dev" || (knix_resources::descendant(guest,"/dev") && guest != "/dev/shm") ||
           !host::add_mount(tree,guest,path,read_only) {
            write_stderr("knix: invalid directory grant\n"); return 126;
        }
        if read_only {ro.push(path);} else {rw.push(path);}
    }
    if mounts::set_cwd(tree,cwd) != 0 {write_stderr("knix: invalid working directory\n"); return 126;}
    host::set_executable(tree,argv[0],true);
    if input.len > 0 {
        if !knix_darwin_file::read_image(input, knix_resources::MAX_FILE_BYTES,tree.stdin_bytes) {return 126;}
        tree.has_stdin = true;
    }
    var image: u8[>..] = [];
    if !knix_darwin_file::read_image(argv[0], space::MAX_IMAGE_BYTES, image) {
        write_stderr("knix: cannot read ELF image\n");
        return 126;
    }
    // A complete read-only dynamic link set (e.g. libnode and ICU)
    // may exceed the default snapshot budget. Keep a bounded total.
    var files = knix_resources::VirtualFiles { grant_limit: 128 * 1024 * 1024 };
    for i in grants.len / 3 {
        var contents: u8[>..] = [];
        if !knix_darwin_file::read_image(grants[3*i+2], knix_resources::remaining_bytes(files), contents) ||
           !knix_resources::add_file(files, grants[3*i+1], contents[..]) {
            write_stderr("knix: invalid read-only file grant\n");
            return 126;
        }
    }
    var program = knix_program::ProgramImage {};
    // Keep the interpreter clear of the Darwin nano allocator region.
    let read_interp = fn[fs: const host::DarwinFs& = tree](key: const u8[:], bytes: u8[>..]&) -> bool {
        if key.len == 0 { return true; }
        var rel: u8[>..] = [];
        let i = host::follow_mount(fs,key,rel);
        return i >= 0 && fs.mounts[i].read_only && host::read_mount_whole_file(fs,key,space::MAX_IMAGE_BYTES,bytes);
    };
    let problem = knix_program::plan_program_with(image, files, knix_elf::X86_64, program, read_interp,
                                                 space::MAX_IMAGE_BYTES, 0x480000000000);
    if problem != 0 { write_stderr(str("knix: ", knix_program::reason(problem), "\n")); return 126; }
    var executable: u8[>..] = [];
    executable.append(host::fstr_view(tree.exe_path));
    var guest_argv: u8[:][>..] = [];
    guest_argv.push(if executable.len > 0 { executable[..] } else { argv[0] });
    for arg in argv[1..] { guest_argv.push(arg); }
    if knix_stack::stack_size(guest_argv[..], env) == 0 { return 126; }
    let pid = rt::sys_fork();
    if pid < 0 { return 125; }
    if pid == 0 {
        var family = proc::Family {};
        if rt::sys_setpgid(0,0) != 0 || !proc::initialize(family,knix_limit_calls::process_limit(grant),
             timeout_ms,knix_limit_calls::output_bytes(grant)) { rt::sys_fast_exit(125); }
        let timer = knix_darwin_x64::RealTimer {
            sec: timeout_ms / 1000, usec: ((timeout_ms % 1000) * 1000) as i32
        };
        if knix_darwin_x64::set_timer(0, timer, 0) != 0 { rt::sys_fast_exit(125); }
        if !rt::apply_seatbelt(ro[..], rw[..], if loopback {1} else {0}, "", "") {
            write_stderr("knix: Seatbelt initialization failed\n"); rt::sys_fast_exit(125);
            return 125;
        }
        let exit_code = launch(program,image,guest_argv[..],env,files,tree,grant,user,family);
        rt::sys_fast_exit(exit_code as i32);
        return 125;
    }
    var status: i32 = 0;
    while rt::sys_waitpid(pid, status, 0) < 0 {
        if knix_darwin_file::knix_darwin_errno() != 4 { return 125; }
    }
    // The worker has its own host process group. Standalone execution
    // cannot leave helpers alive after exit or a wall-clock timeout.
    let _ = rt::sys_kill(-pid,9);
    let signal = status & 127;
    if signal == 14 { return 124; }
    return if signal == 0 { (status >> 8) & 255 } else { 128 + signal };
}
