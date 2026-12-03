import domain.execution.address_space;

namespace knix_stack;

let MAX_ARG_COUNT: i64 = 256;
let MAX_ARG_BYTES: i64 = 32 * 1024;

fn put_word(bytes: u8[:], offset: i64&, word: u64) {
    for i in 8 { bytes[offset + i] = ((word >> (i * 8)) & 255) as u8; }
    offset += 8;
}

fn aux(bytes: u8[:], offset: i64&, kind: u64, value: u64) {
    put_word(bytes, offset, kind);
    put_word(bytes, offset, value);
}

fn stack_size(argv: u8[:][:]) -> i64 {
    if argv.len == 0 || argv.len > MAX_ARG_COUNT { return 0; }
    var text_size = 0;
    for arg in argv {
        if arg.len >= MAX_ARG_BYTES - text_size { return 0; }
        text_size += arg.len + 1;
    }
    let size = (argv.len + 31) * 8 + text_size + 16;
    return (size + 15) / 16 * 16;
}

fn build_into(argv: u8[:][:], plan: const knix_execution::LoadPlan&,
              entropy: const u8[:], stack_top: u64, bytes: u8[:]) -> u64 {
    let size = stack_size(argv);
    if size == 0 || entropy.len != 16 || bytes.len < size ||
       stack_top % 16 != 0 || stack_top < (size as u64) { return 0; }
    // argc, argv[], two terminators, and 14 auxiliary-vector entries.
    let words_size = (argv.len + 31) * 8;
    let stack_pointer = stack_top - (size as u64);
    var offset = 0;
    put_word(bytes, offset, argv.len as u64);
    let argument_start = stack_pointer + (words_size as u64);
    var text_offset = words_size;
    for arg in argv {
        put_word(bytes, offset, stack_pointer + (text_offset as u64));
        for byte in arg {
            bytes[text_offset] = byte;
            text_offset += 1;
        }
        bytes[text_offset] = 0;
        text_offset += 1;
    }
    put_word(bytes, offset, 0);
    put_word(bytes, offset, 0);
    aux(bytes, offset, 3, plan.program_headers.value);
    aux(bytes, offset, 4, 56);
    aux(bytes, offset, 5, plan.header_count);
    aux(bytes, offset, 6, knix_execution::PAGE_SIZE);
    aux(bytes, offset, 9, plan.entry.value);
    aux(bytes, offset, 11, 1000);
    aux(bytes, offset, 12, 1000);
    aux(bytes, offset, 13, 1000);
    aux(bytes, offset, 14, 1000);
    aux(bytes, offset, 23, 0);
    aux(bytes, offset, 25, stack_pointer + (text_offset as u64));
    aux(bytes, offset, 31, argument_start);
    aux(bytes, offset, 7, plan.interpreter_base);
    aux(bytes, offset, 0, 0);
    for byte in entropy {
        bytes[text_offset] = byte;
        text_offset += 1;
    }
    for i in size - text_offset { bytes[text_offset + i] = 0; }
    return stack_pointer;
}

fn build_stack(argv: u8[:][:], plan: const knix_execution::LoadPlan&,
               entropy: const u8[:], bytes: u8[>..]&) -> u64 {
    bytes.clear();
    if entropy.len != 16 { return 0; }
    let size = stack_size(argv);
    bytes.resize(size, 0);
    return build_into(argv, plan, entropy, knix_execution::STACK_TOP, bytes[..]);
}
