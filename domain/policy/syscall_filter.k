namespace knix_filter;

// Immutable, forward-only classic BPF programs over Linux arm64 seccomp_data.
// Index zero denotes the empty chain. Each task holds its own chain head.
let ALLOW: u32 = 0x7fff0000;
let ERRNO: u32 = 0x00050000;
let TRAP: u32 = 0x00030000;
let KILL: u32 = 0x80000000;
let LIMIT: i64 = 4096;
struct Program {
    parent: i64 = 0,
    begin: i64 = 0,
    end: i64 = 0,
}
struct Store {
    programs: Program[33] = [Program {};33],
    code: u64[16384] = [0;16384],
    used: i64 = 0,
    count: i64 = 0,
}

fn valid(code: const u64[:]) -> bool {
    if code.len == 0 || code.len > LIMIT || (code[code.len-1]&65535) != 6 { return false; }
    for w,i in code {
        let op = w&65535;
        let k = w>>32;
        let remaining = (code.len-i-1) as u64;
        if op == 0x20 {
            // Fast traps may resume via LR, so do not accept predicates on
            // the instruction pointer until every trap records its source.
            if k >= 64 || (k&3) != 0 || k == 8 || k == 12 { return false; }
        } else if op == 0x05 {
            if k >= remaining { return false; }
        } else if op == 0x15 || op == 0x25 || op == 0x35 || op == 0x45 {
            if ((w>>16)&255) >= remaining || ((w>>24)&255) >= remaining { return false; }
        } else if op == 0x06 {
            let act = k&0xffff0000;
            if act != ALLOW && act != ERRNO && act != 0 && act != KILL && act != 0x30000 { return false; }
        } else if op != 0x54 && op != 0x44 && op != 0xa4 && op != 0x00 { return false; }
    }
    return true;
}

fn ancestor(store: const Store&, id: i64, head: i64) -> bool {
    var current = head;
    while current != 0 {
        if id == current { return true; }
        current = store.programs[current].parent;
    }
    return id == 0;
}

fn append_filter(store: Store&, head: i64, code: const u64[:]) -> i64 {
    if !valid(code) { return -22; }
    if store.count+1 >= store.programs.len || store.used+code.len > store.code.len { return -12; }
    let begin = store.used;
    for w in code { store.code[store.used] = w; store.used += 1; }
    store.count += 1;
    store.programs[store.count] = Program {head,begin,store.used};
    return store.count;
}

fn evaluate(store: const Store&, program: Program, nr: u32, args: const u64[:]) -> u32 {
    var pos = program.begin;
    var a: u32 = 0;
    while pos < program.end {
        let w = store.code[pos];
        pos += 1;
        let op = w&65535;
        let k = (w>>32) as u32;
        if op == 0x06 { return k; }
        if op == 0x20 {
            if k == 0 { a = nr; }
            else if k == 4 { a = 0xc00000b7; }
            else {
                let arg = args[((k-16)/8) as i64];
                a = (arg >> ((k&4)*8)) as! u32;
            }
        } else if op == 0x00 { a = k; }
        else if op == 0x54 { a &= k; }
        else if op == 0x44 { a |= k; }
        else if op == 0xa4 { a ^= k; }
        else if op == 0x05 { pos += k; }
        else {
            let take = (op == 0x15 && a == k) || (op == 0x25 && a > k) ||
                       (op == 0x35 && a >= k) || (op == 0x45 && (a&k) != 0);
            pos += (if take { (w>>16)&255 } else { (w>>24)&255 }) as i64;
        }
    }
    return KILL;
}

fn decide(store: const Store&, head: i64, nr: u32, args: const u64[:]) -> u32 {
    var id = head;
    var result = ALLOW;
    while id != 0 {
        let prog = store.programs[id];
        let action = evaluate(store,prog,nr,args);
        // Retain the most restrictive action. Newer errno values win ties.
        let kind = action&0xffff0000;
        if kind == TRAP {
            if (result&0xffff0000) != TRAP { result = action; }
        } else if kind == ERRNO {
            if result == ALLOW { result = action; }
        } else if kind != ALLOW { return KILL; }
        id = prog.parent;
    }
    return result;
}
