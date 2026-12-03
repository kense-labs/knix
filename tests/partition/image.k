import std;
import os;
import knix_core from "../../src";
import knix_core.application.program_image;
import knix_core.domain.execution.address_space;
import knix_core.domain.execution.page_arena;
import knix_core.domain.resources.virtual_files;
import knix_core.platform.native;
import knix_core.shim.elf64;
import knix_core.shim.initial_stack;
import knix_core.shim.x86_64.partition;

fn local_physical(ram: u8[:]) {
    return fn[ram: u8[:]](offset: i64, out: u8[:], input: const u8[:], write: bool) -> bool {
        if write {
            for i in input.len { ram[offset + i] = input[i]; }
        } else {
            for i in out.len { out[i] = ram[offset + i]; }
        }
        return true;
    };
}

fn check_guest_memory(ram: u8[:], plan: const knix_execution::LoadPlan&, elf: const u8[:]) {
    var out: u8[4] = [0; 4];
    var empty: u8[0] = [];
    let input: u8[4] = [12, 34, 56, 78];
    let boundary = knix_execution::STACK_BASE + knix_execution::PAGE_SIZE - 2;
    let entry = plan.entry.value;
    let transfer = local_physical(ram);
    assert(knix_partition::copy_guest(ram.len, transfer, boundary, empty[..], input[..], true) == 4);
    assert(knix_partition::copy_guest(ram.len, transfer, boundary, out[..], empty[..], false) == 4);
    for i in input.len { assert(out[i] == input[i]); }
    assert(knix_partition::copy_guest(ram.len, transfer, knix_execution::STACK_TOP - 2, out[..], empty[..], false) == 2);
    assert(knix_partition::copy_guest(ram.len, transfer, entry, out[..], empty[..], false) == 4);
    assert(knix_partition::copy_guest(ram.len, transfer, entry, empty[..], input[..], true) == -14);
    assert(knix_partition::copy_guest(ram.len, transfer, knix_partition::SYSCALL_ENTRY, out[..], empty[..], false) == -14);
    assert(knix_partition::copy_guest(ram.len, transfer, knix_execution::STACK_BASE - 1, out[..], empty[..], false) == -14);

    for segment in plan.segments {
        let prefix = segment.address.value & knix_partition::PAGE_MASK;
        if prefix < out.len as u64 { continue; }
        let start = segment.address.value - prefix;
        assert(knix_partition::copy_guest(ram.len, transfer, start, out[..], empty[..], false) == out.len);
        if segment.file_size == 0 {
            for byte in out { assert(byte == 0); }
        } else {
            let file = (segment.file_offset - prefix) as i64;
            assert(out[..] == elf[file..file + out.len]);
        }
    }
}

fn check_runtime_pages(ram: u8[:]) {
    let transfer = local_physical(ram);
    let page = knix_partition::PAGE;
    let start = knix_execution::ARENA_START + knix_partition::LEAF_COVERAGE - (page as u64);
    let next = start + page as u64;
    let rw = knix_execution::CAN_READ | knix_execution::CAN_WRITE;
    let file: u8[2] = [12, 34];
    var out: u8[4] = [0; 4];
    var empty: u8[0] = [];
    assert(knix_partition::change_pages(ram.len, transfer, knix_execution::MAP_PAGES, start, 2 * page, rw, true, file[..]));
    assert(knix_partition::copy_guest(ram.len, transfer, start, out[..], empty[..], false) == out.len);
    assert(out[0] == 12 && out[1] == 34 && out[2] == 0 && out[3] == 0);
    assert(knix_partition::file_hole(ram.len, transfer, next, false, false));
    assert(knix_partition::file_hole(ram.len, transfer, next, true, false));
    assert(!knix_partition::file_hole(ram.len, transfer, next, false, true));
    assert(knix_partition::copy_guest(ram.len, transfer, next, out[..], empty[..], false) == -14);
    assert(knix_partition::change_pages(ram.len, transfer, knix_execution::PROTECT_PAGES, start, 2 * page, 0, false, empty[..]));
    assert(knix_partition::copy_guest(ram.len, transfer, start, out[..], empty[..], false) == -14);
    assert(!knix_partition::file_hole(ram.len, transfer, next, false, false));
    assert(knix_partition::change_pages(ram.len, transfer, knix_execution::PROTECT_PAGES, start, 2 * page,
                                       knix_execution::CAN_READ, false, empty[..]));
    assert(knix_partition::file_hole(ram.len, transfer, next, false, false));
    assert(!knix_partition::file_hole(ram.len, transfer, next, true, false));
    assert(knix_partition::copy_guest(ram.len, transfer, start, out[..], empty[..], false) == out.len);
    assert(out[0] == 12 && out[1] == 34);
    assert(knix_partition::change_pages(ram.len, transfer, knix_execution::UNMAP_PAGES, start, 2 * page, 0, false, empty[..]));
    assert(!knix_partition::file_hole(ram.len, transfer, next, false, false));
    assert(knix_partition::copy_guest(ram.len, transfer, start, out[..], empty[..], false) == -14);
    assert(knix_partition::change_pages(ram.len, transfer, knix_execution::MAP_PAGES, start, 2 * page, rw, false, empty[..]));
    for address in [start, next] {
        assert(knix_partition::copy_guest(ram.len, transfer, address, out[..], empty[..], false) == out.len);
        for byte in out { assert(byte == 0); }
    }
}

fn prepare_flush_test(image: knix_partition::PartitionImage&, boot: u8[:], revoke: bool) {
    let address = knix_execution::ARENA_START;
    let page = knix_partition::PAGE;
    let slot = knix_partition::leaf_slot(image.ram.len, local_physical(image.ram),
                                         address, knix_partition::USER | knix_partition::PRESENT);
    assert(slot >= 0);
    let pte_page = knix_partition::PHYSICAL_BASE + ((slot / page * page) as u64);
    assert(knix_partition::map_page(image, 0x201000, pte_page, knix_partition::WRITE | knix_partition::NX));
    image.ram.resize(image.ram.len + knix_partition::ARENA_BYTES, 0);
    if revoke { check_runtime_pages(image.ram); }

    var empty: u8[0] = [];
    let transfer = local_physical(image.ram);
    let read = knix_execution::CAN_READ;
    let rw = read | knix_execution::CAN_WRITE;
    assert(knix_partition::change_pages(image.ram.len, transfer, knix_execution::MAP_PAGES, address, page, rw, false, empty[..]));
    let original = knix_elf::le64(image.ram, slot);
    let permissions = if revoke { read } else { read | knix_execution::CAN_EXEC };
    assert(knix_partition::change_pages(image.ram.len, transfer, knix_execution::PROTECT_PAGES,
                                       address, page, permissions, false, empty[..]));
    let updated = knix_elf::le64(image.ram, slot);
    knix_partition::store_word(image.ram, slot, original);
    knix_partition::store_word(image.ram, image.reply_offset as i64, 1234);
    knix_partition::store_word(boot, 16, 0x201000 + ((slot % page) as u64));
    knix_partition::store_word(boot, 24, updated);
}

fn main() {
    let arguments = args();
    assert(arguments.len == 4 || arguments.len == 5);
    var elf: u8[>..] = [];
    assert(knix_platform::read_image(arguments[1], knix_execution::MAX_IMAGE_BYTES, elf));
    var files = knix_resources::VirtualFiles {};
    var program = knix_program::ProgramImage {};
    let revoke = arguments.len == 5 && arguments[4] == "revoke";
    let flush_test = revoke || (arguments.len == 5 && arguments[4] == "reply");
    if arguments.len == 5 && !flush_test {
        assert(knix_program::prepare_program(elf, files, knix_elf::X86_64, program) ==
               "guest interpreter requires a read-only file grant");
        var interpreter: u8[>..] = [];
        assert(knix_platform::read_image(arguments[4], knix_resources::MAX_FILE_BYTES, interpreter));
        assert(knix_resources::add_file(files, "/knix-test-interpreter.so", interpreter));
    }
    assert(knix_program::prepare_program(elf, files, knix_elf::X86_64, program).len == 0);
    let plan = program.plan;

    var command: u8[..9] = [];
    command.append("partition");
    var argument: u8[..1] = [];
    argument.push(120);
    let guest_argv = [command[..], argument[..]];
    let entropy: u8[16] = [42; 16];
    var stack: u8[>..] = [];
    let stack_pointer = knix_stack::build_stack(guest_argv[..], plan, entropy[..], stack);
    assert(stack_pointer != 0);
    var image = knix_partition::PartitionImage {};
    assert(knix_partition::build(image, plan, elf, stack));
    check_guest_memory(image.ram, plan, elf);

    // Supervisor-only identity mappings for the Multiboot test driver and its inputs.
    assert(knix_partition::map_page(image, 0x100000, 0x100000, 0));
    assert(knix_partition::map_page(image, 0x101000, 0x101000, knix_partition::WRITE | knix_partition::NX));
    assert(knix_partition::map_page(image, 0x200000, 0x200000, knix_partition::NX | knix_partition::WRITE));
    var boot: u8[32] = [0; 32];
    knix_partition::store_word(boot[..], 0, program.transfer.value);
    knix_partition::store_word(boot[..], 8, stack_pointer);
    if flush_test { prepare_flush_test(image, boot[..], revoke); }
    assert(write_file(arguments[2], image.ram));
    assert(write_file(arguments[3], boot[..]));
}
