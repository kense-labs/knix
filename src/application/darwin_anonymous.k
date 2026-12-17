import platform.darwin_runtime;

namespace knix_anon;
namespace rt = knix_darwin_rt;

// Only private anonymous guest allocations participate in zero-on-discard.
// File images, shared views and executor allocations never enter this list.
struct Span { first: u64, limit: u64, prot: i32 }
struct Regions { spans: Span[>..] = [] }

fn append(regions: Regions&, first: u64, limit: u64, prot: i32) {
    if first >= limit || (prot & rt::PROT_EXEC) != 0 { return; }
    regions.spans.push(Span {first,limit,prot});
}

// Split existing allocations on protection changes. Removing an interval
// also handles MAP_FIXED replacing part of an anonymous reservation.
fn change(regions: Regions&, start: u64, end: u64, prot: i32 = -1) {
    var i: i64 = 0;
    while i < regions.spans.len {
        let s = regions.spans[i];
        if end <= s.first || start >= s.limit || s.prot == prot { i += 1; continue; }
        let last = regions.spans.len-1;
        regions.spans[i] = regions.spans[last];
        regions.spans.resize(last,Span {0,0,0});
        append(regions,s.first,start,s.prot);
        if prot >= 0 { append(regions,max(start,s.first),min(end,s.limit),prot); }
        append(regions,end,s.limit,s.prot);
    }
}

fn discard(regions: const Regions&, first: u64, len: u64) -> i64 {
    let mask = rt::PAGE_SIZE-1;
    if (first & mask) != 0 || len > 0xffffffffffffffff-mask-first { return -22; }
    let limit = (first+len+mask) & ~mask;
    for s in regions.spans {
        let start = max(first,s.first);
        let end = min(limit,s.limit);
        if start >= end { continue; }
        // A fresh zero-fill mapping preserves both the address and access
        // mode, including read-only and temporarily inaccessible pages.
        let base = rt::sys_mmap(start,end-start,s.prot,rt::MAP_PRIVATE|rt::MAP_ANON|rt::MAP_FIXED,-1,0);
        if base != start { return rt::last_linux_errno(); }
    }
    return 0;
}
