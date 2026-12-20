import domain.execution.address_space;

namespace knix_program_budget;

// Host policy only. This never changes the budget for stdin, guest mounts,
// interpreters or the dynamic page arena.
let MIB: i64 = 1024 * 1024;
let MIN_PROGRAM_MIB: i64 = 64;
let MAX_PROGRAM_MIB: i64 = 512;

fn parse(raw: const u8[:]) -> i64 {
    if raw.len == 0 || raw.len > 3 { return 0; }
    var n: i64 = 0;
    for c in raw {
        if c < '0' || c > '9' { return 0; }
        n = 10*n + (c - '0');
    }
    if n < MIN_PROGRAM_MIB || n > MAX_PROGRAM_MIB { return 0; }
    return n * MIB;
}
