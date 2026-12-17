import domain.execution.address_space;

namespace knix_execution;

// Shared backing may change through a different view or process. It must
// never be promoted to validated executable text, even after a partial unmap.
struct SharedView {
    start: u64 = 0,
    end: u64 = 0,
    writable: bool = false,
    video_slot: u64 = 0,
    requested_end: u64 = 0,
}
struct SharedViews {
    entries: SharedView[>..] = [],
}

fn allows_shared_protection(views: const SharedViews&, start: u64, end: u64, write: bool, execute: bool) -> bool {
    for i in views.entries.len {
        let view = views.entries[i];
        if start < view.end && end > view.start && (execute || (write && !view.writable)) { return false; }
    }
    return true;
}

// Only round up a final host page if the unmap covers every requested
// byte of that page. Otherwise a live 4 KiB sibling may still occupy it.
fn shared_unmap_end(views: const SharedViews&, start: u64, end: u64, floor: u64) -> u64 {
    if end == floor || start > floor { return floor; }
    for i in views.entries.len {
        let v = views.entries[i];
        if v.start <= floor && v.end > end && v.requested_end <= end { return v.end; }
    }
    return floor;
}

fn remove_shared(views: SharedViews&, start: u64, end: u64) {
    var i: i64 = 0;
    while i < views.entries.len {
        let v = views.entries[i];
        if start < v.end && end > v.start {
            if start <= v.start && end >= v.end {
                views.entries[i] = views.entries[views.entries.len-1];
                views.entries.pop();
                continue;
            }
            if start > v.start {
                views.entries[i].video_slot = 0;
                views.entries[i].end = start;
                views.entries[i].requested_end = start;
                if end < v.end {
                    views.entries.push(SharedView { end,v.end,v.writable,0,v.requested_end });
                }
            } else { views.entries[i].video_slot = 0; views.entries[i].start = end; }
        }
        i += 1;
    }
}
