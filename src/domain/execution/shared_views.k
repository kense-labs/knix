import domain.execution.address_space;

namespace knix_execution;

// Shared backing may change through a different view or process. It must
// never be promoted to validated executable text, even after a partial unmap.
struct SharedView {
    start: u64 = 0,
    end: u64 = 0,
    writable: bool = false,
    video_slot: u64 = 0,
}
struct SharedViews {
    entries: SharedView[512] = [SharedView {};512],
    used: i64 = 0,
}

fn allows_shared_protection(views: const SharedViews&, start: u64, end: u64, write: bool, execute: bool) -> bool {
    for i in views.used {
        let view = views.entries[i];
        if start < view.end && end > view.start && (execute || (write && !view.writable)) { return false; }
    }
    return true;
}

fn can_remove_shared(views: const SharedViews&, start: u64, end: u64) -> bool {
    if views.used < views.entries.len { return true; }
    for i in views.used {
        let v = views.entries[i];
        if v.start < start && end < v.end { return false; }
    }
    return true;
}

fn remove_shared(views: SharedViews&, start: u64, end: u64) {
    var i: i64 = 0;
    while i < views.used {
        let v = views.entries[i];
        if start < v.end && end > v.start {
            if start <= v.start && end >= v.end {
                views.used -= 1;
                views.entries[i] = views.entries[views.used];
                continue;
            }
            if start > v.start {
                views.entries[i].video_slot = 0;
                views.entries[i].end = start;
                if end < v.end {
                    views.entries[views.used] = SharedView { end,v.end,v.writable,0 };
                    views.used += 1;
                }
            } else { views.entries[i].video_slot = 0; views.entries[i].start = end; }
        }
        i += 1;
    }
}
