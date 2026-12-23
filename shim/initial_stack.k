import domain.execution.address_space;
import domain.policy.identity;
import domain.policy.credentials;
import shim.linux_cpu_time;

namespace knix_stack;

let MAX_ARG_COUNT: i64 = 256;
let MAX_ARG_BYTES: i64 = 32 * 1024;
// argc, two terminators, and fifteen auxiliary-vector entries.
let STACK_WORDS: i64 = 33;

fn put_word(bytes: u8[:], offset: i64&, word: u64) {
    for i in 8 { bytes[offset + i] = ((word >> (i * 8)) & 255) as u8; }
    offset += 8;
}

fn aux(bytes: u8[:], offset: i64&, kind: u64, value: u64) {
    put_word(bytes, offset, kind);
    put_word(bytes, offset, value);
}

fn stack_size<Args>(argv: Args, env: const u8[:][:] = [], executable: const u8[:] = "", vdso: bool = false) -> i64 {
    if argv.len == 0 || argv.len > MAX_ARG_COUNT || env.len > MAX_ARG_COUNT { return 0; }
    var text_size = 0;
    for arg in argv {
        if arg.len >= MAX_ARG_BYTES - text_size { return 0; }
        text_size += arg.len + 1;
    }
    for entry in env {
        if entry.len >= MAX_ARG_BYTES - text_size { return 0; }
        text_size += entry.len + 1;
    }
    if executable.len != 0 {
        if executable.len >= MAX_ARG_BYTES - text_size { return 0; }
        text_size += executable.len + 1;
    }
    let size = (argv.len + env.len + STACK_WORDS) * 8 + text_size + 16 + (if vdso { 16 } else { 0 });
    return (size + 15) / 16 * 16;
}

fn put_string(bytes: u8[:], offset: i64&, value: const u8[:]) {
    for byte in value {
        bytes[offset] = byte;
        offset += 1;
    }
    bytes[offset] = 0;
    offset += 1;
}

fn build_into<Args>(argv: Args, plan: const knix_execution::LoadPlan&,
              entropy: const u8[:], stack_top: u64, bytes: u8[:],
              env: const u8[:][:] = [], executable: const u8[:] = "",
              credentials: knix_policy::Credentials = knix_policy::Credentials {}) -> u64 {
    let size = stack_size(argv, env, executable, plan.vdso_base != 0);
    if size == 0 || entropy.len != 16 || bytes.len < size ||
       stack_top % 16 != 0 || stack_top < (size as u64) { return 0; }
    let words_size = (argv.len + env.len + STACK_WORDS) * 8 + (if plan.vdso_base != 0 { 16 } else { 0 });
    let stack_pointer = stack_top - (size as u64);
    var offset = 0;
    put_word(bytes, offset, argv.len as u64);
    var execfn = stack_pointer + (words_size as u64);
    var text_offset = words_size;
    for arg in argv {
        put_word(bytes, offset, stack_pointer + (text_offset as u64));
        put_string(bytes, text_offset, arg);
    }
    put_word(bytes, offset, 0);
    for entry in env {
        put_word(bytes, offset, stack_pointer + (text_offset as u64));
        put_string(bytes, text_offset, entry);
    }
    put_word(bytes, offset, 0);
    if executable.len != 0 {
        execfn = stack_pointer + (text_offset as u64);
        put_string(bytes, text_offset, executable);
    }
    aux(bytes, offset, 3, plan.program_headers.value);
    aux(bytes, offset, 4, 56);
    aux(bytes, offset, 5, plan.header_count);
    aux(bytes, offset, 6, knix_execution::PAGE_SIZE);
    aux(bytes, offset, 9, plan.entry.value);
    aux(bytes, offset, 11, credentials.user.real);
    aux(bytes, offset, 12, credentials.user.effective);
    aux(bytes, offset, 13, credentials.group.real);
    aux(bytes, offset, 14, credentials.group.effective);
    aux(bytes, offset, 23, if credentials.user.real != credentials.user.effective ||
                            credentials.group.real != credentials.group.effective { 1 } else { 0 });
    aux(bytes, offset, 25, stack_pointer + (text_offset as u64));
    aux(bytes, offset, 31, execfn);
    aux(bytes, offset, 7, plan.interpreter_base);
    aux(bytes, offset, 17, knix_cpu_abi::CLOCK_TICKS);
    if plan.vdso_base != 0 { aux(bytes, offset, 33, plan.vdso_base); }
    aux(bytes, offset, 0, 0);
    for byte in entropy {
        bytes[text_offset] = byte;
        text_offset += 1;
    }
    for i in size - text_offset { bytes[text_offset + i] = 0; }
    return stack_pointer;
}

fn build_stack(argv: u8[:][:], plan: const knix_execution::LoadPlan&,
               entropy: const u8[:], bytes: u8[>..]&, credentials: knix_policy::Credentials = knix_policy::Credentials {}) -> u64 {
    bytes.clear();
    if entropy.len != 16 { return 0; }
    let size = stack_size(argv, [], "", plan.vdso_base != 0);
    bytes.resize(size, 0);
    return build_into(argv, plan, entropy, knix_execution::STACK_TOP, bytes[..], credentials: credentials);
}

fn build_stack_env(argv: const u8[:][:], env: const u8[:][:], executable: const u8[:],
                   plan: const knix_execution::LoadPlan&, entropy: const u8[:], bytes: u8[>..]&,
                   credentials: knix_policy::Credentials = knix_policy::Credentials {}) -> u64 {
    bytes.clear();
    if entropy.len != 16 { return 0; }
    let size = stack_size(argv, env, executable, plan.vdso_base != 0);
    if size == 0 { return 0; }
    bytes.resize(size, 0);
    return build_into(argv, plan, entropy, knix_execution::STACK_TOP, bytes[..], env, executable, credentials);
}
