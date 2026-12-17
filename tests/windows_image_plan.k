// Exercise the Windows worker's real ELF, interpreter, code-map and initial
// stack preparation on any build host. No guest instruction is executed.
import knix_core from "../src";
import knix_core.application.windows_exec;
import knix_core.domain.resources.descriptor_table;
import knix_core.shim.linux_x86_64.syscall;
import knix_core.application.windows_space;
import knix_core.application.windows_address_spaces;
import knix_core.application.windows_pages;
import knix_core.application.page_requests;
import knix_core.shim.elf64;
import knix_core.domain.execution.address_space;
import knix_core.domain.execution.page_arena;
import knix_core.domain.resources.virtual_files;
import knix_core.shim.x86_64.code_map;
import os;
import std;

fn check_exec_aliases() {
    let brave = "/opt/brave.com/brave/brave";
    var path: u8[>..] = [];
    path.append("/proc/self/exe");
    if knix_windows_exec::resolve_exec_alias(path, 123, brave, true) != knix_abi::ERR_LOOP ||
       knix_windows_exec::resolve_exec_alias(path, 123, "", false) != knix_abi::ERR_NOENT ||
       knix_windows_exec::resolve_exec_alias(path, 123, brave, false) != 0 || path[..] != brave { exit(1); }
    path.clear();
    path.append("/proc/123/exe");
    if knix_windows_exec::resolve_exec_alias(path, 124, brave, false) != 0 || path[..] != "/proc/123/exe" ||
       knix_windows_exec::resolve_exec_alias(path, 123, brave, false) != 0 || path[..] != brave { exit(1); }
    path.clear();
    path.append("/proc/self/exe/");
    if knix_windows_exec::resolve_exec_alias(path, 123, brave, false) != knix_abi::ERR_NOTDIR { exit(1); }
    print("PASS Windows self-exec lookup, PID scope and nofollow");
}

fn main() {
    check_exec_aliases();
    let argv = args();
    if argv.len < 3 {
        write_stderr("usage: windows-image-plan PROGRAM LD_LINUX [SHARED_OBJECT ...]\n");
        exit(2);
    }
    let ordinary = knix_execution::MAX_IMAGE_BYTES;
    let largest = knix_windows_exec::MAX_PROGRAM_BYTES;
    if knix_windows_exec::program_budget(ordinary) != ordinary ||
       knix_windows_exec::program_budget(largest + 1) != largest { exit(1); }
    var executable = knix_windows_exec::Executable {};
    var files = knix_resources::VirtualFiles {};
    var code = knix_x64_code::CodeMap {};
    if !read_file(argv[1], executable.image) { exit(2); }
    let budget = knix_windows_exec::program_budget(executable.image.len);
    let loader = fn[file: const u8[:] = argv[2]](path: const u8[:], out: u8[>..]&) -> bool {
        return path == "/lib64/ld-linux-x86-64.so.2" && read_file(file, out) &&
               out.len <= knix_execution::MAX_IMAGE_BYTES;
    };
    var packed: u8[>..] = [];
    packed.append("/program\0");
    let result = knix_windows_exec::prepare_with(executable, code, files, packed[..], [], loader);
    if result != 0 {
        write_stderr(str("Windows image preparation failed with code ", result, "\n"));
        exit(1);
    }
    let program = executable.program;
    if executable.image.len > budget ||
       program.plan.mapped_bytes > max(knix_execution::MAX_MAPPED_BYTES, budget as u64) ||
       program.plan.interpreter_base == 0 || program.main_segment_count >= program.plan.segments.len ||
       executable.stack_pointer == 0 || code.decoded_slot.len > knix_x64_code::CACHE_SLOTS ||
       code.decoded.len > knix_x64_code::CACHE_SLOTS ||
       !knix_x64_code::permits_entry(code, program.transfer.value) ||
       !knix_x64_code::permits_entry(code, program.plan.entry.value) { exit(1); }
    var memory = knix_execution::GuestMemory { arena_limit: knix_execution::MAX_ARENA_BYTES };
    var table = knix_resources::DescriptorTable {};
    if knix_resources::open_resource(table, .WorkspaceFile, 42) != 0 { exit(1); }
    var previous: u64 = 0;
    var transferred: u64 = 0;
    for path in argv[3..] {
        var file: u8[>..] = [];
        if !read_file(path, file) || !map_library(file[..], code, memory, table, previous, transferred) {
            write_stderr(str("Shared object preparation failed at region ", code.regions.len, " for ", path, "\n"));
            exit(1);
        }
    }
    let arena = memory.arena;
    if arena.regions.len > 0 { check_access(memory); }
    var committed = arena;
    for hole in memory.file_holes.regions {
        var next = knix_execution::PageArena {};
        if !knix_execution::with_page_change(committed, hole.pages, 0, true, next) { exit(1); }
        committed = next;
    }
    if argv.len > 3 { print(str("Executable mapping reads, before=", previous, " after=", transferred)); }
    if code.prepared.len != 0 || (code.original.len + 3) / 4 != code.marks.len { exit(1); }
    if argv.len > 3 && (arena.regions.len == 0 || code.regions.len <= 2) { exit(1); }
    if program.plan.mapped_bytes > knix_execution::MAX_MAPPED_BYTES {
        check_fork_plan(program.plan, committed, executable.image[..], code);
    }
    print(str("PASS Windows x64 image preparation, mapped=", program.plan.mapped_bytes,
              " text=", code.original.len, " mark_bytes=", code.marks.len, " cache_slots=", code.decoded_slot.len,
              " code_regions=", code.regions.len, " arena_regions=", arena.regions.len));
    if program.plan.mapped_bytes > knix_execution::MAX_MAPPED_BYTES {
        // The worker installs guest pages before handing off the code map.
        // Verify the handoff, then refill the same scratch storage as a
        // second exec would and discard it without replacing the live code.
        var live = knix_x64_code::CodeMap {};
        let staged = executable.image.len + code.original.len + code.marks.len;
        knix_windows_exec::discard_image(executable);
        knix_x64_code::replace(live, knix_execution::PageRange {0,knix_execution::USER_END}, code);
        if live.original[..] != code.original[..] || live.marks[..] != code.marks[..] { exit(1); }
        knix_windows_exec::discard_staging(executable, code);
        if executable.image.len != 0 || executable.stack.len != 0 || code.original.len != 0 ||
           code.marks.len != 0 || code.regions.len != 0 || code.decoded_slot.len != 0 ||
           code.decoded.len != 0 || executable.program.transfer.value != program.transfer.value { exit(1); }
        if !read_file(argv[1], executable.image) ||
           knix_windows_exec::prepare_with(executable, code, files, packed[..], [], loader) != 0 ||
           code.original.len > live.original.len || live.original[..code.original.len] != code.original[..] { exit(1); }
        knix_windows_exec::discard_staging(executable, code);
        if !knix_x64_code::permits_entry(live, program.transfer.value) ||
           !knix_x64_code::permits_entry(live, program.plan.entry.value) { exit(1); }
        print(str("PASS Windows exec staging release and reuse, buffer_bytes=", staged));
    }
}

// Model three copies of one process at fork, before any child has written
// private memory. Equal addresses refer to the same unchanged source in this
// model. The real worker always compares the entire span before sharing.
fn check_fork_plan(plan: const knix_execution::LoadPlan&, arena: const knix_execution::PageArena&,
                   image: const u8[:], code: const knix_x64_code::CodeMap&) {
    var template = knix_windows_space::Snapshot {};
    for segment in plan.segments {
        let pages = knix_execution::page_range(segment.address, segment.memory_size);
        let permissions = segment.permissions & ~knix_execution::CAN_EXEC;
        template.spans.push(knix_windows_space::CommittedSpan { pages.start, pages.limit - pages.start, permissions, 0 });
    }
    let rw = knix_execution::CAN_READ | knix_execution::CAN_WRITE;
    template.spans.push(knix_windows_space::CommittedSpan { knix_execution::STACK_BASE, knix_execution::STACK_SIZE, rw, 0 });
    for region in arena.regions {
        template.spans.push(knix_windows_space::CommittedSpan {
            region.pages.start, region.pages.limit - region.pages.start, region.permissions & ~knix_execution::CAN_EXEC, 0
        });
    }
    let copy = fn(source: u64, _size: u64) -> u64 { return source; };
    let equal = fn(saved: u64, source: u64, _size: u64) -> bool { return saved == source; };
    var images = knix_windows_space::ImagePool {};
    let reserve = plan.mapped_bytes + knix_execution::MAX_ARENA_BYTES + knix_execution::STACK_SIZE;
    var remaining = knix_windows_address_spaces::MAX_PARKED_BYTES;
    var unique: u64 = 0;
    for i in 3 {
        var parked = template;
        if !knix_windows_space::plan_snapshot(parked, images, remaining, reserve, equal, copy) {
            write_stderr(str("Failed to park copy ", i + 1, " of the browser image\n"));
            exit(1);
        }
        if i == 0 { unique = images.bytes; }
        if unique == 0 || images.bytes != unique || unique + parked.size !=
           plan.mapped_bytes + knix_execution::STACK_SIZE + knix_execution::arena_mapped_bytes(arena) { exit(1); }
        if i == 0 {
            var space = knix_windows_address_spaces::AddressSpace {};
            space.pages = parked;
            space.regions = code.regions;
            let matches = fn[data: const u8[:] = image, layout: const knix_execution::LoadPlan& = plan](
                    source: u64, bytes: const u8[:]) -> bool {
                for segment in layout.segments {
                    if segment.address.value == source && segment.file_size == (bytes.len as u64) {
                        let start = segment.file_offset as i64;
                        return data[start..start + bytes.len] == bytes;
                    }
                }
                return false;
            };
            if knix_windows_address_spaces::snapshot_prefix(space, code.original[..], matches) == 0 { exit(1); }
            print(str("PASS immutable text matches ELF, reused=", code.regions[0].size,
                      " private_code_bytes=", code.original.len - code.regions[0].size + code.marks.len));
        }
        remaining -= parked.size;
    }
    print(str("PASS fork plan, three snapshots, shared=", unique,
              " private=", knix_windows_address_spaces::MAX_PARKED_BYTES - remaining));
}

// Run the same Linux mapping planner used by the Windows worker. The file
// token models a read-only workspace mount, with no native allocations.
fn change_pages(memory: knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
                op: u64, address: u64, length: u64, access: u32, flags: u64 = 0, offset: u64 = 0) -> knix_pages::PageChange {
    let prot = (((access & 1) << 2) | (access & 2) | ((access & 4) >> 2)) as u64;
    let frame: u64[7] = [op, address, length, prot, flags, 0, offset];
    var proposed = knix_execution::GuestMemory {};
    let change, status = knix_pages::plan_change(memory, table, frame[..], proposed, true, true, true);
    if status < 0 || change.range.limit == 0 {
        write_stderr(str("Mapping operation ", op, " failed at ", address, " length ", length, " status ", status, "\n"));
        exit(1);
    }
    if change.action == knix_pages::UNMAP || (change.action == knix_pages::MAP && change.workspace == 0) {
        let backed = if change.action == knix_pages::UNMAP { 0 } else { change.range.limit - change.range.start };
        if !knix_windows_pages::with_holes(memory.file_holes, change, backed, proposed.file_holes) { exit(1); }
    }
    memory = proposed;
    return change;
}

fn map_library(file: const u8[:], code: knix_x64_code::CodeMap&, memory: knix_execution::GuestMemory&,
               table: const knix_resources::DescriptorTable&, previous: u64&, transferred: u64&) -> bool {
    var plan = knix_execution::LoadPlan {};
    var link = knix_elf::LinkInfo {};
    if knix_elf::plan_elf(file, plan, link, knix_elf::INTERPRETER_BIAS, true) != 0 { return false; }
    let first = plan.segments[0];
    let last = plan.segments[plan.segments.len - 1];
    let start = knix_execution::page_range(first.address, first.file_size).start;
    let end = knix_execution::page_range(last.address, last.memory_size).limit;
    let length = end - start;
    var alignment = knix_execution::PAGE_SIZE;
    var relro: u64 = 0;
    var seal_size: u64 = 0;
    for i in plan.header_count as i64 {
        let pos = (knix_elf::le64(file, 32) as i64) + i * 56;
        let kind = knix_elf::le32(file, pos);
        if kind == 1 { alignment = max(alignment, knix_elf::le64(file, pos + 48)); }
        if kind == 0x6474e552 {
            relro = knix_elf::le64(file, pos + 16);
            seal_size = knix_elf::le64(file, pos + 40);
        }
    }
    var hint: u64 = 0;
    var flags: u64 = 0x802;
    var reserved = knix_execution::PageRange {};
    if alignment > knix_execution::PAGE_SIZE {
        let size = max(length, alignment) + alignment;
        reserved = change_pages(memory, table, knix_abi::SYS_MMAP, 0, size, 0, 0x22).range;
        hint = (reserved.start + alignment - 1) & ~(alignment - 1);
        flags |= 0x10;
    }
    var base: u64 = 0;
    for segment, index in plan.segments {
        let pages = knix_execution::page_range(segment.address, segment.file_size);
        let offset = segment.file_offset - (segment.address.value - pages.start);
        let change = if index == 0 {
            change_pages(memory, table, knix_abi::SYS_MMAP, hint, length, segment.permissions, flags, offset)
        } else {
            change_pages(memory, table, knix_abi::SYS_MMAP, base + pages.start - link.load_bias,
                         pages.limit - pages.start, segment.permissions, 0x812, offset)
        };
        let range = change.range;
        if change.workspace != 42 || change.offset != offset || offset > (file.len as u64) { return false; }
        let size = min((file.len as u64) - offset, range.limit - range.start);
        let backed = knix_execution::page_range(knix_execution::GuestAddress {}, size).limit;
        var holes = knix_execution::PageArena {};
        if !knix_windows_pages::with_holes(memory.file_holes, change, backed, holes) { return false; }
        memory.file_holes = holes;
        if index == 0 { base = range.start - (start - link.load_bias); }
        if (segment.permissions & knix_execution::CAN_EXEC) != 0 {
            var addition = knix_x64_code::CodeMap {};
            var loaded: u8[>..] = [];
            let read = fn[file: const u8[:], transferred: u64&](position: u64, bytes: u8[:]) -> bool {
                let at = position as i64;
                if at < 0 || at > file.len || bytes.len > file.len - at { return false; }
                bytes.move_from(file[at..at + bytes.len]);
                transferred += bytes.len as u64;
                return true;
            };
            previous += (file.len as u64) + size;
            if !knix_windows_pages::prepare_workspace(file.len as u64, read, change, loaded, addition) ||
               loaded[..] != file[(offset as i64)..(offset as i64) + loaded.len] ||
               addition.original[..] != file[(segment.file_offset as i64)..(segment.file_offset + segment.file_size) as i64] ||
               code.regions.len + addition.regions.len > knix_x64_code::MAX_CODE_REGIONS { return false; }
            if !knix_windows_pages::restrict_text(memory.arena, change, addition) { return false; }
            let executable = knix_execution::arena_access(memory.arena, range.start, knix_execution::CAN_EXEC);
            if executable != pages.limit - pages.start { return false; }
            if range.limit - range.start > executable {
                print(str("PASS aligned object reservation=", range.limit - range.start, " executable=", executable));
            }
            knix_x64_code::replace(code, range, addition);
        }
        if index == 0 {
            if reserved.start != 0 && reserved.start < range.start {
                change_pages(memory, table, knix_abi::SYS_MUNMAP, reserved.start, range.start - reserved.start, 0);
            }
            if range.limit < reserved.limit {
                change_pages(memory, table, knix_abi::SYS_MUNMAP, range.limit, reserved.limit - range.limit, 0);
            }
            if plan.segments.len > 1 && pages.limit < knix_execution::page_range(plan.segments[1].address, 1).start {
                let stop = knix_execution::page_range(last.address, 1).start;
                change_pages(memory, table, knix_abi::SYS_MPROTECT, base + pages.limit - link.load_bias,
                             stop - pages.limit, 0);
            }
        }
        let alloc_end = knix_execution::page_range(segment.address, segment.memory_size).limit;
        if alloc_end > pages.limit {
            change_pages(memory, table, knix_abi::SYS_MMAP, base + pages.limit - link.load_bias,
                         alloc_end - pages.limit, segment.permissions, 0x32);
        }
    }
    let seal_start = relro & ~4095;
    let seal_end = (relro + seal_size) & ~4095;
    if seal_end > seal_start {
        change_pages(memory, table, knix_abi::SYS_MPROTECT, base + seal_start, seal_end - seal_start, knix_execution::CAN_READ);
    }
    return true;
}

// Replay the actual loader layout on the build host, including gaps,
// adjacent segments of different protection and inaccessible file tails.
fn check_access(memory: const knix_execution::GuestMemory&) {
    let arena = memory.arena;
    for entry in arena.regions {
        for addr in [entry.pages.start, entry.pages.limit-1, entry.pages.limit] {
            if addr >= knix_execution::arena_end(memory) { continue; }
            var flags: u32 = 0;
            for region in arena.regions {
                if addr >= region.pages.start && addr < region.pages.limit { flags = region.permissions; }
            }
            assert(knix_execution::page_permissions(arena, addr) == flags);
            for mask in 8 {
                let need = mask as u32;
                var end = addr;
                for region in arena.regions {
                    if region.pages.start <= end && end < region.pages.limit && (region.permissions & need) == need {
                        end = region.pages.limit;
                    }
                }
                assert(knix_execution::arena_access(arena, addr, need) == end-addr);
                for hole in memory.file_holes.regions {
                    if hole.pages.limit > addr { end = min(end, max(addr, hole.pages.start)); }
                }
                assert(knix_execution::accessible(memory, knix_execution::GuestAddress {addr}, need) == end-addr);
            }
        }
    }
    let started = clock_ns();
    var bytes: u64 = 0;
    for pass in 256 {
        for entry in arena.regions {
            let addr = entry.pages.start + (pass as u64);
            bytes += knix_execution::accessible(memory, knix_execution::GuestAddress {addr}, knix_execution::CAN_READ);
        }
    }
    let elapsed = clock_ns()-started;
    print(str("PERF mapped read checks=", 256*arena.regions.len, " elapsed_ns=", elapsed, " bytes=", bytes));
}
