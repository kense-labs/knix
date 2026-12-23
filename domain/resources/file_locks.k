import domain.resources.descriptor_table;

namespace knix_file_locks;

let FLOCK_LIMIT: i64 = 64;
let RECORD_LIMIT: i64 = 128;

let F_RDLCK: i16 = 0;
let F_WRLCK: i16 = 1;
let F_UNLCK: i16 = 2;

let F_GETLK: u64 = 5;
let F_SETLK: u64 = 6;
let F_SETLKW: u64 = 7;
let F_OFD_GETLK: u64 = 36;
let F_OFD_SETLK: u64 = 37;
let F_OFD_SETLKW: u64 = 38;

let LOCK_SH: u64 = 1;
let LOCK_EX: u64 = 2;
let LOCK_NB: u64 = 4;
let LOCK_UN: u64 = 8;

let SEEK_SET: i16 = 0;
let SEEK_CUR: i16 = 1;
let SEEK_END: i16 = 2;

let I64_MAX: i64 = 0x7fffffffffffffff;
let WAIT: i64 = -4096;

let ERR_BADF: i64 = -9;
let ERR_AGAIN: i64 = -11;
let ERR_INVAL: i64 = -22;
let ERR_DEADLK: i64 = -35;
let ERR_NOLCK: i64 = -37;
let ERR_OVERFLOW: i64 = -75;

struct LockFileKey {
    kind: knix_resources::ResourceKind = knix_resources::ResourceKind.File,
    id: u64 = 0,
}

struct FlockEntry {
    active: bool = false,
    key: LockFileKey = LockFileKey {},
    desc_id: u64 = 0,
    exclusive: bool = false,
}

struct RecordLock {
    active: bool = false,
    key: LockFileKey = LockFileKey {},
    ofd: bool = false,
    owner_pid: i32 = 0,
    desc_id: u64 = 0,
    exclusive: bool = false,
    start: i64 = 0,
    end: i64 = 0,
}

struct LockSpec {
    lock_type: i16 = 0,
    whence: i16 = 0,
    start: i64 = 0,
    length: i64 = 0,
    pid: i32 = 0,
}

struct LockWait {
    active: bool = false,
    is_flock: bool = false,
    ofd: bool = false,
    exclusive: bool = false,
    key: LockFileKey = LockFileKey {},
    owner_pid: i32 = 0,
    desc_id: u64 = 0,
    start: i64 = 0,
    end: i64 = 0,
    syscall_op: u64 = 0,
}

struct FileLockTable {
    flocks: FlockEntry[FLOCK_LIMIT] = [FlockEntry {}; FLOCK_LIMIT],
    records: RecordLock[RECORD_LIMIT] = [RecordLock {}; RECORD_LIMIT],
}

fn same_file(a: LockFileKey, b: LockFileKey) -> bool {
    return a.kind == b.kind && a.id == b.id;
}

fn is_record_cmd(cmd: u64) -> bool {
    return cmd == F_GETLK || cmd == F_SETLK || cmd == F_SETLKW ||
           cmd == F_OFD_GETLK || cmd == F_OFD_SETLK || cmd == F_OFD_SETLKW;
}

fn is_ofd_cmd(cmd: u64) -> bool {
    return cmd == F_OFD_GETLK || cmd == F_OFD_SETLK || cmd == F_OFD_SETLKW;
}

fn is_get_cmd(cmd: u64) -> bool {
    return cmd == F_GETLK || cmd == F_OFD_GETLK;
}

fn is_blocking_cmd(cmd: u64) -> bool {
    return cmd == F_SETLKW || cmd == F_OFD_SETLKW;
}

fn same_record_owner(entry: const RecordLock&, ofd: bool, owner_pid: i32, desc_id: u64) -> bool {
    if entry.ofd != ofd { return false; }
    return if ofd { entry.desc_id == desc_id } else { entry.owner_pid == owner_pid };
}

fn le16(raw: const u8[:], off: i64) -> u64 {
    return raw[off] | ((raw[off + 1] as u64) << 8);
}

fn le32(raw: const u8[:], off: i64) -> u64 {
    return le16(raw, off) | (le16(raw, off + 2) << 16);
}

fn le64(raw: const u8[:], off: i64) -> u64 {
    return le32(raw, off) | (le32(raw, off + 4) << 32);
}

fn put_le(out: u8[:], off: i64, value: u64, width: i64) {
    for i in width { out[off + i] = ((value >> (i * 8)) & 0xff) as u8; }
}

// 64-bit Linux struct flock (32 bytes on both x86-64 and AArch64):
//   0: i16 l_type, 2: i16 l_whence, 8: i64 l_start, 16: i64 l_len, 24: i32 l_pid
fn decode_flock(raw: const u8[:]) -> LockSpec {
    return LockSpec {
        lock_type: (le16(raw, 0) & 0xffff) as! i16,
        whence: (le16(raw, 2) & 0xffff) as! i16,
        start: le64(raw, 8) as! i64,
        length: le64(raw, 16) as! i64,
        pid: (le32(raw, 24) & 0xffffffff) as! i32,
    };
}

fn encode_flock(spec: LockSpec, out: u8[:]) {
    for i in 32 { out[i] = 0; }
    put_le(out, 0, (spec.lock_type as! u64) & 0xffff, 2);
    put_le(out, 2, (spec.whence as! u64) & 0xffff, 2);
    put_le(out, 8, spec.start as! u64, 8);
    put_le(out, 16, spec.length as! u64, 8);
    put_le(out, 24, (spec.pid as! u64) & 0xffffffff, 4);
}

fn resolve_range(whence: i16, l_start: i64, l_len: i64, cur_offset: i64, file_size: i64) -> i64, i64, i64 {
    var base: i64 = 0;
    if whence == SEEK_SET { base = 0; }
    else if whence == SEEK_CUR { base = cur_offset; }
    else if whence == SEEK_END { base = file_size; }
    else { return 0, 0, ERR_INVAL; }
    if base < 0 { return 0, 0, ERR_INVAL; }
    if l_start > 0 && base > I64_MAX - l_start { return 0, 0, ERR_OVERFLOW; }
    let pos = base + l_start;
    if l_len == 0 {
        if pos < 0 { return 0, 0, ERR_INVAL; }
        return pos, I64_MAX, 0;
    }
    if l_len > 0 {
        if pos < 0 { return 0, 0, ERR_INVAL; }
        let span = l_len - 1;
        let end = if pos > I64_MAX - span { I64_MAX } else { pos + span };
        return pos, end, 0;
    }
    if pos <= 0 || l_len < -pos { return 0, 0, ERR_INVAL; }
    return pos + l_len, pos - 1, 0;
}

fn find_record_conflict(table: const FileLockTable&, key: LockFileKey, ofd: bool, owner_pid: i32,
                        desc_id: u64, exclusive: bool, start: i64, end: i64) -> i64 {
    for e, i in table.records {
        if !e.active || !same_file(e.key, key) { continue; }
        if same_record_owner(e, ofd, owner_pid, desc_id) { continue; }
        if e.start <= end && start <= e.end && (exclusive || e.exclusive) {
            return i;
        }
    }
    return -1;
}

fn validate_spec(cmd: u64, spec: LockSpec, status_flags: u64) -> i64 {
    if spec.lock_type != F_RDLCK && spec.lock_type != F_WRLCK && spec.lock_type != F_UNLCK {
        return ERR_INVAL;
    }
    if is_ofd_cmd(cmd) && spec.pid != 0 { return ERR_INVAL; }
    if !is_get_cmd(cmd) {
        let acc = status_flags & 3;
        if spec.lock_type == F_RDLCK && acc == 1 { return ERR_BADF; }
        if spec.lock_type == F_WRLCK && acc == 0 { return ERR_BADF; }
    }
    return 0;
}

fn get_record_lock(table: const FileLockTable&, key: LockFileKey, ofd: bool, owner_pid: i32,
                   desc_id: u64, spec: LockSpec, cur_offset: i64, file_size: i64) -> LockSpec, i64 {
    if spec.lock_type != F_RDLCK && spec.lock_type != F_WRLCK {
        return spec, ERR_INVAL;
    }
    let start, end, err = resolve_range(spec.whence, spec.start, spec.length, cur_offset, file_size);
    if err < 0 { return spec, err; }
    let idx = find_record_conflict(table, key, ofd, owner_pid, desc_id, spec.lock_type == F_WRLCK, start, end);
    var out = spec;
    if idx < 0 {
        out.lock_type = F_UNLCK;
        return out, 0;
    }
    let hit = table.records[idx];
    out.lock_type = if hit.exclusive { F_WRLCK } else { F_RDLCK };
    out.whence = SEEK_SET;
    out.start = hit.start;
    out.length = if hit.end == I64_MAX { 0 } else { hit.end - hit.start + 1 };
    out.pid = if hit.ofd { -1 } else { hit.owner_pid };
    return out, 0;
}

fn free_record_count(table: const FileLockTable&) -> i64 {
    var n: i64 = 0;
    for e in table.records { if !e.active { n += 1; } }
    return n;
}

fn alloc_record_slot(table: const FileLockTable&) -> i64 {
    for e, i in table.records { if !e.active { return i; } }
    return -1;
}

fn coalesce_records(table: FileLockTable&, key: LockFileKey, ofd: bool, owner_pid: i32, desc_id: u64) {
    var merged = true;
    while merged {
        merged = false;
        for i in RECORD_LIMIT {
            let a = table.records[i];
            if !a.active || !same_file(a.key, key) || !same_record_owner(a, ofd, owner_pid, desc_id) { continue; }
            for j in (i + 1)..RECORD_LIMIT {
                let b = table.records[j];
                if !b.active || !same_file(b.key, key) || !same_record_owner(b, ofd, owner_pid, desc_id) { continue; }
                if a.exclusive != b.exclusive { continue; }
                let touches = (a.end == I64_MAX || a.end + 1 >= b.start) &&
                              (b.end == I64_MAX || b.end + 1 >= a.start);
                if touches {
                    table.records[i].start = if a.start < b.start { a.start } else { b.start };
                    table.records[i].end = if a.end > b.end { a.end } else { b.end };
                    table.records[j] = RecordLock {};
                    merged = true;
                    break;
                }
            }
            if merged { break; }
        }
    }
}

fn set_record_lock(table: FileLockTable&, key: LockFileKey, ofd: bool, owner_pid: i32, desc_id: u64,
                   exclusive: bool, unlock: bool, blocking: bool, start: i64, end: i64) -> i64 {
    if !unlock {
        let hit = find_record_conflict(table, key, ofd, owner_pid, desc_id, exclusive, start, end);
        if hit >= 0 { return if blocking { WAIT } else { ERR_AGAIN }; }
    }
    // Check capacity before mutating so ENOLCK never leaves split/partial state.
    var needed: i64 = if unlock { 0 } else { 1 };
    var freed: i64 = 0;
    for e in table.records {
        if !e.active || !same_file(e.key, key) || !same_record_owner(e, ofd, owner_pid, desc_id) { continue; }
        if e.start > end || start > e.end { continue; }
        if e.start >= start && e.end <= end { freed += 1; }
        else if e.start < start && e.end > end { needed += 1; }
    }
    if free_record_count(table) + freed < needed { return ERR_NOLCK; }

    var pending_right: RecordLock[..2] = [];
    for i in RECORD_LIMIT {
        let e = table.records[i];
        if !e.active || !same_file(e.key, key) || !same_record_owner(e, ofd, owner_pid, desc_id) { continue; }
        if e.start > end || start > e.end { continue; }
        if e.start >= start && e.end <= end {
            table.records[i] = RecordLock {};
        } else if e.start < start && e.end > end {
            table.records[i].end = start - 1;
            var right = e;
            right.start = end + 1;
            pending_right.push(right);
        } else if e.start < start {
            table.records[i].end = start - 1;
        } else {
            table.records[i].start = end + 1;
        }
    }
    for r in pending_right {
        let s = alloc_record_slot(table);
        if s >= 0 { table.records[s] = r; }
    }
    if !unlock {
        let s = alloc_record_slot(table);
        if s < 0 { return ERR_NOLCK; }
        table.records[s] = RecordLock {
            active: true,
            key: key,
            ofd: ofd,
            owner_pid: owner_pid,
            desc_id: desc_id,
            exclusive: exclusive,
            start: start,
            end: end,
        };
        coalesce_records(table, key, ofd, owner_pid, desc_id);
    }
    return 0;
}

fn flock_release(table: FileLockTable&, desc_id: u64) {
    for i in FLOCK_LIMIT {
        if table.flocks[i].active && table.flocks[i].desc_id == desc_id {
            table.flocks[i] = FlockEntry {};
        }
    }
}

fn flock_has_conflict(table: const FileLockTable&, key: LockFileKey, desc_id: u64, exclusive: bool) -> bool {
    for e in table.flocks {
        if !e.active || e.desc_id == desc_id { continue; }
        if same_file(e.key, key) && (exclusive || e.exclusive) { return true; }
    }
    return false;
}

fn flock_apply(table: FileLockTable&, key: LockFileKey, desc_id: u64, op_raw: u64) -> i64 {
    let op = op_raw & 0xffffffff;
    let base = op & ~LOCK_NB;
    if (op & ~(LOCK_SH | LOCK_EX | LOCK_NB | LOCK_UN)) != 0 ||
       (base != LOCK_SH && base != LOCK_EX && base != LOCK_UN) {
        return ERR_INVAL;
    }
    if base == LOCK_UN {
        flock_release(table, desc_id);
        return 0;
    }
    let want_excl = base == LOCK_EX;
    if flock_has_conflict(table, key, desc_id, want_excl) {
        if (op & LOCK_NB) != 0 { return ERR_AGAIN; }
        // Linux flock(2) releases a held lock before sleeping on an upgrade to prevent mutual upgrade deadlock.
        flock_release(table, desc_id);
        return WAIT;
    }
    var slot: i64 = -1;
    for i in FLOCK_LIMIT {
        if table.flocks[i].active && table.flocks[i].desc_id == desc_id { slot = i; break; }
        if !table.flocks[i].active && slot < 0 { slot = i; }
    }
    if slot < 0 { return ERR_NOLCK; }
    table.flocks[slot] = FlockEntry {
        active: true,
        key: key,
        desc_id: desc_id,
        exclusive: want_excl,
    };
    return 0;
}

fn can_acquire_wait(table: const FileLockTable&, wait: const LockWait&) -> bool {
    if !wait.active { return true; }
    if wait.is_flock { return !flock_has_conflict(table, wait.key, wait.desc_id, wait.exclusive); }
    return find_record_conflict(table, wait.key, wait.ofd, wait.owner_pid, wait.desc_id, wait.exclusive, wait.start, wait.end) < 0;
}

fn try_acquire_wait(table: FileLockTable&, wait: const LockWait&) -> i64 {
    if !wait.active { return 0; }
    if wait.is_flock {
        let rc = flock_apply(table, wait.key, wait.desc_id, (if wait.exclusive { LOCK_EX } else { LOCK_SH }) | LOCK_NB);
        return if rc == ERR_AGAIN { WAIT } else { rc };
    }
    return set_record_lock(table, wait.key, wait.ofd, wait.owner_pid, wait.desc_id,
                           wait.exclusive, false, true, wait.start, wait.end);
}

// Cycle detection for blocking POSIX (non-OFD) F_SETLKW waits: returns true if waiting would deadlock.
fn detect_deadlock(table: const FileLockTable&, active_waits: const LockWait[:], pending: const LockWait&) -> bool {
    if pending.is_flock || pending.ofd || pending.owner_pid <= 0 { return false; }
    let start_pid = pending.owner_pid;
    var frontier: i32[..32] = [];
    for e in table.records {
        if !e.active || e.ofd || !same_file(e.key, pending.key) { continue; }
        if e.owner_pid == start_pid || e.owner_pid <= 0 { continue; }
        if e.start <= pending.end && pending.start <= e.end && (pending.exclusive || e.exclusive) {
            if frontier.len < 32 { frontier.push(e.owner_pid); }
        }
    }
    var visited: i32[..32] = [];
    var idx: i64 = 0;
    while idx < frontier.len {
        let blocker = frontier[idx];
        idx += 1;
        var seen = false;
        for v in visited { if v == blocker { seen = true; break; } }
        if seen { continue; }
        if visited.len < 32 { visited.push(blocker); }
        for w in active_waits {
            if !w.active || w.is_flock || w.ofd || w.owner_pid != blocker { continue; }
            for e in table.records {
                if !e.active || e.ofd || !same_file(e.key, w.key) { continue; }
                if e.owner_pid == blocker || e.owner_pid <= 0 { continue; }
                if e.start <= w.end && w.start <= e.end && (w.exclusive || e.exclusive) {
                    if e.owner_pid == start_pid { return true; }
                    if frontier.len < 32 { frontier.push(e.owner_pid); }
                }
            }
        }
    }
    return false;
}

fn release_description(table: FileLockTable&, desc_id: u64) {
    flock_release(table, desc_id);
    for i in RECORD_LIMIT {
        if table.records[i].active && table.records[i].ofd && table.records[i].desc_id == desc_id {
            table.records[i] = RecordLock {};
        }
    }
}

// POSIX rule: closing ANY file descriptor referring to an inode by owner_pid releases ALL POSIX locks of owner_pid on that inode.
fn release_posix_file(table: FileLockTable&, key: LockFileKey, owner_pid: i32) {
    if owner_pid <= 0 { return; }
    for i in RECORD_LIMIT {
        let e = table.records[i];
        if e.active && !e.ofd && e.owner_pid == owner_pid && same_file(e.key, key) {
            table.records[i] = RecordLock {};
        }
    }
}

fn release_posix_process(table: FileLockTable&, owner_pid: i32) {
    if owner_pid <= 0 { return; }
    for i in RECORD_LIMIT {
        if table.records[i].active && !table.records[i].ofd && table.records[i].owner_pid == owner_pid {
            table.records[i] = RecordLock {};
        }
    }
}

fn reap_descriptions(table: FileLockTable&, descriptions: const knix_resources::OpenFileDescription[:]) {
    for i in FLOCK_LIMIT {
        if !table.flocks[i].active { continue; }
        let id = table.flocks[i].desc_id;
        var live = false;
        for d in descriptions {
            if d.references > 0 && d.identity == id { live = true; break; }
        }
        if !live { table.flocks[i] = FlockEntry {}; }
    }
    for i in RECORD_LIMIT {
        if !table.records[i].active || !table.records[i].ofd { continue; }
        let id = table.records[i].desc_id;
        var live = false;
        for d in descriptions {
            if d.references > 0 && d.identity == id { live = true; break; }
        }
        if !live { table.records[i] = RecordLock {}; }
    }
}
