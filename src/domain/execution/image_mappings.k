import domain.execution.address_space;

namespace knix_execution;

// Disjoint ranges owned by the current process image. Permissions and
// backing can change independently. A hole can be reused by the host, so
// only the intervals still owned by the guest may be released on exec.
struct ImageMappings {
    ranges: PageRange[>..] = [],
}

fn first_mapping(m: const ImageMappings&, start: u64) -> i64 {
    var lo: i64 = 0;
    var hi = m.ranges.len;
    while lo < hi {
        let mid = lo+(hi-lo)/2;
        if m.ranges[mid].limit < start { lo = mid+1; }
        else { hi = mid; }
    }
    return lo;
}

fn owns_span(m: const ImageMappings&, start: u64, size: u64) -> bool {
    if size == 0 { return true; }
    let i = first_mapping(m,start);
    return i < m.ranges.len && m.ranges[i].start <= start && size <= m.ranges[i].limit-start;
}

fn insert_mapping(m: ImageMappings&, at: i64, range: PageRange) {
    var i = m.ranges.len;
    m.ranges.push(range);
    while i > at {
        m.ranges[i] = m.ranges[i-1];
        i -= 1;
    }
    m.ranges[at] = range;
}

fn erase_mappings(m: ImageMappings&, first: i64, end: i64) {
    if first == end { return; }
    for i in m.ranges.len-end { m.ranges[first+i] = m.ranges[end+i]; }
    m.ranges.resize(m.ranges.len-(end-first),PageRange {});
}

fn own_mapping(m: ImageMappings&, start: u64, limit: u64) {
    if start >= limit { return; }
    let i = first_mapping(m,start);
    if i == m.ranges.len || m.ranges[i].start > limit {
        insert_mapping(m,i,PageRange {start,limit});
        return;
    }
    if start < m.ranges[i].start { m.ranges[i].start = start; }
    if limit <= m.ranges[i].limit { return; }
    var end = i+1;
    while end < m.ranges.len && m.ranges[end].start <= limit { end += 1; }
    let last = m.ranges[end-1].limit;
    m.ranges[i].limit = if limit > last { limit } else { last };
    erase_mappings(m,i+1,end);
}

fn forget_mapping(m: ImageMappings&, start: u64, limit: u64) {
    if start >= limit { return; }
    var i = first_mapping(m,start);
    if i == m.ranges.len { return; }
    if m.ranges[i].start < start {
        let last = m.ranges[i].limit;
        m.ranges[i].limit = start;
        i += 1;
        if last > limit {
            insert_mapping(m,i,PageRange {limit,last});
            return;
        }
    }
    var end = i;
    while end < m.ranges.len && m.ranges[end].limit <= limit { end += 1; }
    if end < m.ranges.len && m.ranges[end].start < limit { m.ranges[end].start = limit; }
    erase_mappings(m,i,end);
}
