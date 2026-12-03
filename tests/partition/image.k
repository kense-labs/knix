import std;
import os;
import knix_core from "../../src";
import knix_core.domain.execution.address_space;
import knix_core.platform.native;
import knix_core.shim.elf64;
import knix_core.shim.initial_stack;
import knix_core.shim.x86_64.partition;

fn check_guest_memory(ram: u8[:], entry: u64) {
    var out: u8[4] = [0; 4];
    var empty: u8[0] = [];
    let input: u8[4] = [12, 34, 56, 78];
    let boundary = knix_execution::STACK_BASE + knix_execution::PAGE_SIZE - 2;
    assert(knix_partition::copy_guest(ram, boundary, empty[..], input[..], true) == 4);
    assert(knix_partition::copy_guest(ram, boundary, out[..], empty[..], false) == 4);
    for i in input.len { assert(out[i] == input[i]); }
    assert(knix_partition::copy_guest(ram, knix_execution::STACK_TOP - 2, out[..], empty[..], false) == 2);
    assert(knix_partition::copy_guest(ram, entry, out[..], empty[..], false) == 4);
    assert(knix_partition::copy_guest(ram, entry, empty[..], input[..], true) == -14);
    assert(knix_partition::copy_guest(ram, knix_partition::SYSCALL_ENTRY, out[..], empty[..], false) == -14);
    assert(knix_partition::copy_guest(ram, knix_execution::STACK_BASE - 1, out[..], empty[..], false) == -14);
}

fn main() {
    let arguments = args();
    assert(arguments.len == 4);
    var elf: u8[>..] = [];
    assert(knix_platform::read_image(arguments[1], knix_execution::MAX_IMAGE_BYTES, elf));
    var plan = knix_execution::LoadPlan {};
    assert(knix_elf::plan_load(elf, plan) == 0);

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
    check_guest_memory(image.ram, plan.entry.value);

    // Supervisor-only identity mappings for the Multiboot test driver and its inputs.
    assert(knix_partition::map_page(image, 0x100000, 0x100000, 0));
    assert(knix_partition::map_page(image, 0x101000, 0x101000, knix_partition::WRITE | knix_partition::NX));
    assert(knix_partition::map_page(image, 0x200000, 0x200000, knix_partition::NX));
    var boot: u8[16] = [0; 16];
    knix_partition::store_word(boot[..], 0, plan.entry.value);
    knix_partition::store_word(boot[..], 8, stack_pointer);
    assert(write_file(arguments[2], image.ram));
    assert(write_file(arguments[3], boot[..]));
}
