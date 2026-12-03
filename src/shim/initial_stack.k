import domain.execution.address_space;

namespace knix_stack;

let MAX_ARG_COUNT: i64 = 256;
let MAX_ARG_BYTES: i64 = 32 * 1024;

fn put_word(bytes: u8[>..]&, word: u64) {
    for i in 8 { bytes.push((((word >> (i * 8)) & 255) as u8)); }
}

fn aux(bytes: u8[>..]&, kind: u64, value: u64) {
    put_word(bytes, kind);
    put_word(bytes, value);
}

fn build_stack(argv: u8[:][:], plan: const knix_execution::LoadPlan&,
               entropy: const u8[:], bytes: u8[>..]&) -> u64 {
    bytes.clear();
    if argv.len == 0 || argv.len > MAX_ARG_COUNT || entropy.len != 16 { return 0; }

    var text_size = 0;
    for arg in argv {
        if arg.len >= MAX_ARG_BYTES - text_size { return 0; }
        text_size += arg.len + 1;
    }

    // argc, argv[], two terminators, and 14 auxiliary-vector entries.
    let words_size = (argv.len + 31) * 8;
    let entropy_offset = words_size + text_size;
    text_size += entropy.len;
    let padding = (16 - (words_size + text_size) % 16) % 16;
    let stack_pointer = knix_execution::STACK_TOP - ((words_size + text_size + padding) as u64);
    put_word(bytes, (argv.len as u64));
    let argument_start = stack_pointer + (words_size as u64);
    var text_pointer = argument_start;
    for arg in argv {
        put_word(bytes, text_pointer);
        text_pointer += ((arg.len + 1) as u64);
    }
    put_word(bytes, 0);
    put_word(bytes, 0);
    aux(bytes, 3, plan.program_headers.value);
    aux(bytes, 4, 56);
    aux(bytes, 5, plan.header_count);
    aux(bytes, 6, knix_execution::PAGE_SIZE);
    aux(bytes, 9, plan.entry.value);
    aux(bytes, 11, 1000);
    aux(bytes, 12, 1000);
    aux(bytes, 13, 1000);
    aux(bytes, 14, 1000);
    aux(bytes, 23, 0);
    aux(bytes, 25, stack_pointer + (entropy_offset as u64));
    aux(bytes, 31, argument_start);
    aux(bytes, 7, plan.interpreter_base);
    aux(bytes, 0, 0);
    for arg in argv {
        bytes.append(arg);
        bytes.push(0);
    }
    bytes.append(entropy);
    for i in padding { bytes.push(0); }
    return stack_pointer;
}
