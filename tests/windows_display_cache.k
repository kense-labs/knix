// Exercise the Windows broker's page index without calling Win32.
import knix_core from "../src";
import knix_core.platform.windows_workspace_cache;
import knix_core.platform.windows_workspace_transport;
import os;
import std;

namespace cache = knix_workspace_cache;
namespace wire = knix_workspace_transport;

fn exercise(count: i64) {
    var c = cache::Cache {};
    for i in count {
        let slot, fresh = cache::pin(c, 0, (i as u64)*cache::PAGE);
        assert(fresh && slot == i);
    }
    var run: i64 = 0;
    var longest: i64 = 0;
    for i in 2*cache::INDEX_SIZE {
        run = if c.index[i % cache::INDEX_SIZE] == 0 { 0 } else { run + 1 };
        if run > longest { longest = run; }
    }
    assert(longest < 32);
    let start = clock_ns();
    for i in count { cache::unpin(c, 0, (i as u64)*cache::PAGE); }
    let elapsed = clock_ns() - start;
    for entry in c.index { assert(entry == 0); }
    print(str("Windows shared pages=",count," longest_run=",longest," unpin_ns=",elapsed));
}

fn check_reuse() {
    var c = cache::Cache {};
    // Hold two 4K buffers, with a second view of alternating pages in
    // the first. Drop one view, then reuse its slots in another file.
    let count: i64 = 8100;
    for i in count {
        let offset = (i as u64)*cache::PAGE;
        let a, fresh = cache::pin(c, 0, offset);
        let b, next = cache::pin(c, 1, offset);
        assert(fresh && next && a != b);
        if i % 2 == 0 {
            let alias, added = cache::pin(c, 0, offset);
            assert(alias == a && !added);
        }
    }
    for i in count { cache::unpin(c, 0, (i as u64)*cache::PAGE); }
    for i in count {
        let offset = (i as u64)*cache::PAGE;
        assert(cache::find_page(c, 1, offset) == 2*i+1);
        if i % 2 == 0 {
            assert(cache::find_page(c, 0, offset) == 2*i);
        } else {
            assert(cache::find_page(c, 0, offset) < 0);
            let slot, added = cache::pin(c, 2, offset);
            assert(added && slot >= 0 && slot < 2*count);
        }
    }
    for i in count {
        let offset = (i as u64)*cache::PAGE;
        cache::unpin(c, 1, offset);
        cache::unpin(c, if i % 2 == 0 { 0 } else { 2 }, offset);
    }
    for entry in c.index { assert(entry == 0); }
}

fn main() {
    check_reuse();
    assert(wire::mapping_bytes(0) == 0);
    assert(wire::mapping_bytes(8100) == 32400);
    assert(wire::mapping_bytes(cache::PAGE_LIMIT as u64) == wire::IO_LIMIT);
    assert(wire::mapping_bytes((cache::PAGE_LIMIT as u64)+1) == 0);
    exercise(600); // 960 x 640 BGRA
    exercise(8100); // 3840 x 2160 BGRA
    exercise(cache::PAGE_LIMIT);
}
