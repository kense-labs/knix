import domain.resources.descriptor_table;

namespace knix_unix_sockets;

let SOCKET_LIMIT: i64 = 256;
let BUFFER_CAPACITY: i64 = 65536;
let MAX_ADDR_LEN: i64 = 108;
let BACKLOG_LIMIT: i64 = 64;
let MSG_QUEUE_LIMIT: i64 = 32;
let MAX_RIGHTS: i64 = 16;

let AF_UNSPEC: u16 = 0;
let AF_UNIX: u16 = 1;
let SOCK_STREAM: u64 = 1;
let SOCK_DGRAM: u64 = 2;
let SOCK_SEQPACKET: u64 = 5;
let SOCK_NONBLOCK: u64 = 0x800;
let SOCK_CLOEXEC: u64 = 0x80000;

let SHUT_RD: u64 = 0;
let SHUT_WR: u64 = 1;
let SHUT_RDWR: u64 = 2;

enum SocketType { Stream, Datagram, SeqPacket }
enum SocketState { Free, Unbound, Bound, Listening, Connected }
enum AddressKind { None, Abstract, Pathname, Netlink }

struct UnixAddress {
    kind: AddressKind = .None,
    len: i64 = 0,
    bytes: u8[MAX_ADDR_LEN] = [0; MAX_ADDR_LEN],
}

struct QueuedMessage {
    stream_start: u64 = 0,
    payload_len: i64 = 0,
    sender: UnixAddress = UnixAddress {},
    rights_count: i64 = 0,
    rights: i64[MAX_RIGHTS] = [-1; MAX_RIGHTS],
    sender_pid: i32 = 1,
    sender_uid: u32 = 0,
    sender_gid: u32 = 0,
}

struct SocketReadiness {
    readable: bool = false,
    writable: bool = false,
    rdhup: bool = false,
    hup: bool = false,
    err: bool = false,
}

struct UnixSocket {
    // Guest Netlink datagrams share the local message queue and poll lifetime.
    nl_protocol: i32 = -1,
    nl_type: u64 = 0,
    state: SocketState = .Free,
    kind: SocketType = .Stream,
    peer: i64 = -1,
    peer_closed: bool = false,
    shut_rd: bool = false,
    shut_wr: bool = false,
    addr: UnixAddress = UnixAddress {},
    bound_active: bool = false,
    backlog_limit: i64 = 0,
    accept_head: i64 = 0,
    accept_count: i64 = 0,
    accept_arrivals: u64 = 0,
    rx_head: i64 = 0,
    rx_size: i64 = 0,
    rx_total_written: u64 = 0,
    rx_total_read: u64 = 0,
    rx_writes: u64 = 0,
    rx_space_reopened: u64 = 0,
    msg_head: i64 = 0,
    msg_count: i64 = 0,
    passcred: bool = false,
    pending_accept: bool = false,
    reuseaddr: bool = false,
    keepalive: bool = false,
    sndbuf: u32 = 65536,
    rcvbuf: u32 = 65536,
    rcvtimeo_us: i64 = 0,
    sndtimeo_us: i64 = 0,
    so_error: i32 = 0,
    owner_pid: i32 = 1,
    owner_uid: u32 = 0,
    owner_gid: u32 = 0,
    peer_pid: i32 = 1,
    peer_uid: u32 = 0,
    peer_gid: u32 = 0,
}

struct BoundPath {
    active: bool = false,
    socket_id: i64 = -1,
    addr: UnixAddress = UnixAddress {},
}

root struct UnixSockets {
    entries: UnixSocket[>..] = [],
    storage: u8[>..] = [],
    accepts: i64[>..] = [],
    messages: QueuedMessage[>..] = [],
    bound_paths: BoundPath[>..] = [],
    bound_pathname_count: i64 = 0,
    next_autobind: u32 = 1,
}

fn valid_id(sockets: const UnixSockets&, id: i64) -> bool {
    return id >= 0 && id < sockets.entries.len && sockets.entries[id].state != .Free;
}

fn addr_equal(a: const UnixAddress&, b: const UnixAddress&) -> bool {
    if a.kind != b.kind || a.len != b.len { return false; }
    for i in a.len {
        if a.bytes[i] != b.bytes[i] { return false; }
    }
    return true;
}

fn make_pathname(path: const u8[:]) -> UnixAddress {
    var out = UnixAddress { kind: .Pathname };
    let n = if path.len < MAX_ADDR_LEN { path.len } else { MAX_ADDR_LEN };
    out.len = n;
    for i in n { out.bytes[i] = path[i]; }
    return out;
}

fn alloc_socket(sockets: UnixSockets&, kind: SocketType, pid: i32, uid: u32, gid: u32) -> i64 {
    for i in sockets.entries.len {
        if sockets.entries[i].state == .Free {
            sockets.entries[i] = UnixSocket {
                state: .Unbound,
                kind: kind,
                owner_pid: pid,
                owner_uid: uid,
                owner_gid: gid,
                peer_pid: pid,
                peer_uid: uid,
                peer_gid: gid,
            };
            return i;
        }
    }
    if sockets.entries.len >= SOCKET_LIMIT { return -1; }
    let id = sockets.entries.len;
    sockets.entries.push(UnixSocket {
        state: .Unbound,
        kind: kind,
        owner_pid: pid,
        owner_uid: uid,
        owner_gid: gid,
        peer_pid: pid,
        peer_uid: uid,
        peer_gid: gid,
    });
    return id;
}

fn find_bound_path_slot(sockets: const UnixSockets&, addr: const UnixAddress&) -> i64 {
    if addr.kind != .Pathname || sockets.bound_pathname_count == 0 { return -1; }
    for i in sockets.bound_paths.len {
        if sockets.bound_paths[i].active && addr_equal(sockets.bound_paths[i].addr, addr) { return i; }
    }
    return -1;
}

// Returns socket id >= 0 if live, -2 if stale pathname socket (closed but not unlinked), -1 if absent.
fn find_bound(sockets: const UnixSockets&, addr: const UnixAddress&) -> i64 {
    if addr.kind == .None { return -1; }
    if addr.kind == .Pathname {
        let slot = find_bound_path_slot(sockets, addr);
        if slot < 0 { return -1; }
        let sid = sockets.bound_paths[slot].socket_id;
        return if sid >= 0 && valid_id(sockets, sid) { sid } else { -2 };
    }
    for i in sockets.entries.len {
        let s: const UnixSocket& = sockets.entries[i];
        if s.state != .Free && s.bound_active && addr_equal(s.addr, addr) { return i; }
    }
    return -1;
}

// Returns >= 0 if a pathname socket (live or stale) exists at path, else -1.
fn find_bound_pathname(sockets: const UnixSockets&, path: const u8[:]) -> i64 {
    if sockets.bound_pathname_count == 0 || path.len == 0 || path.len >= MAX_ADDR_LEN { return -1; }
    let addr = make_pathname(path);
    let slot = find_bound_path_slot(sockets, addr);
    if slot < 0 { return -1; }
    let sid = sockets.bound_paths[slot].socket_id;
    return if sid >= 0 { sid } else { SOCKET_LIMIT + slot };
}

fn unlink_pathname(sockets: UnixSockets&, path: const u8[:]) -> bool {
    if sockets.bound_pathname_count == 0 || path.len == 0 || path.len >= MAX_ADDR_LEN { return false; }
    let addr = make_pathname(path);
    let slot = find_bound_path_slot(sockets, addr);
    if slot < 0 { return false; }
    let sid = sockets.bound_paths[slot].socket_id;
    if sid >= 0 && valid_id(sockets, sid) { sockets.entries[sid].bound_active = false; }
    sockets.bound_paths[slot] = BoundPath {};
    sockets.bound_pathname_count -= 1;
    return true;
}

fn hex_digit(n: u32) -> u8 {
    let v = n & 15;
    return if v < 10 { (48 + v) as u8 } else { (87 + v) as u8 };
}

fn autobind(sockets: UnixSockets&, id: i64) -> bool {
    if !valid_id(sockets, id) || sockets.entries[id].state != .Unbound { return false; }
    for _ in 65536 {
        let num = sockets.next_autobind;
        sockets.next_autobind += 1;
        var addr = UnixAddress { kind: .Abstract, len: 5 };
        addr.bytes[0] = hex_digit((num >> 16) & 15);
        addr.bytes[1] = hex_digit((num >> 12) & 15);
        addr.bytes[2] = hex_digit((num >> 8) & 15);
        addr.bytes[3] = hex_digit((num >> 4) & 15);
        addr.bytes[4] = hex_digit(num & 15);
        if find_bound(sockets, addr) < 0 {
            sockets.entries[id].addr = addr;
            sockets.entries[id].state = .Bound;
            sockets.entries[id].bound_active = true;
            return true;
        }
    }
    return false;
}

// Returns 0 on success, -22 (EINVAL) if already bound, -98 (EADDRINUSE) if name taken.
fn bind_socket(sockets: UnixSockets&, id: i64, addr: UnixAddress) -> i64 {
    if !valid_id(sockets, id) || sockets.entries[id].state != .Unbound { return -22; }
    if addr.kind == .None { return if autobind(sockets, id) { 0 } else { -98 }; }
    if addr.kind == .Pathname {
        if find_bound_path_slot(sockets, addr) >= 0 { return -98; }
        var slot: i64 = -1;
        for i in sockets.bound_paths.len {
            if !sockets.bound_paths[i].active { slot = i; break; }
        }
        if slot >= 0 {
            sockets.bound_paths[slot] = BoundPath { active: true, socket_id: id, addr: addr };
        } else {
            if sockets.bound_paths.len >= SOCKET_LIMIT { return -28; }
            sockets.bound_paths.push(BoundPath { active: true, socket_id: id, addr: addr });
        }
        sockets.bound_pathname_count += 1;
    } else if find_bound(sockets, addr) >= 0 {
        return -98;
    }
    sockets.entries[id].addr = addr;
    sockets.entries[id].state = .Bound;
    sockets.entries[id].bound_active = true;
    return 0;
}

fn listen_socket(sockets: UnixSockets&, id: i64, backlog: i32, pid: i32, uid: u32, gid: u32) -> i64 {
    if !valid_id(sockets, id) { return -22; }
    let s: UnixSocket& = sockets.entries[id];
    if s.kind == .Datagram { return -95; }
    if s.state != .Bound && s.state != .Listening { return -22; }
    var lim = if backlog < 0 { 1 } else { (backlog as i64) + 1 };
    if lim > BACKLOG_LIMIT { lim = BACKLOG_LIMIT; }
    // The listener may have been inherited before listen().
    s.owner_pid = pid;
    s.owner_uid = uid;
    s.owner_gid = gid;
    s.state = .Listening;
    s.backlog_limit = lim;
    return 0;
}

fn connect_pair(sockets: UnixSockets&, s0: i64, s1: i64) {
    sockets.entries[s0].state = .Connected;
    sockets.entries[s0].peer = s1;
    sockets.entries[s0].peer_closed = false;
    sockets.entries[s0].peer_pid = sockets.entries[s1].owner_pid;
    sockets.entries[s0].peer_uid = sockets.entries[s1].owner_uid;
    sockets.entries[s0].peer_gid = sockets.entries[s1].owner_gid;

    sockets.entries[s1].state = .Connected;
    sockets.entries[s1].peer = s0;
    sockets.entries[s1].peer_closed = false;
    sockets.entries[s1].peer_pid = sockets.entries[s0].owner_pid;
    sockets.entries[s1].peer_uid = sockets.entries[s0].owner_uid;
    sockets.entries[s1].peer_gid = sockets.entries[s0].owner_gid;
}

fn can_accept_connect(sockets: const UnixSockets&, listener_id: i64) -> bool {
    if !valid_id(sockets, listener_id) { return false; }
    let l: const UnixSocket& = sockets.entries[listener_id];
    return l.state == .Listening && l.accept_count < l.backlog_limit;
}

fn enqueue_accept(sockets: UnixSockets&, listener_id: i64, client_id: i64, server_id: i64,
                  c_pid: i32, c_uid: u32, c_gid: u32) {
    let base = listener_id * BACKLOG_LIMIT;
    if sockets.accepts.len < base + BACKLOG_LIMIT {
        sockets.accepts.resize(base + BACKLOG_LIMIT, -1);
    }
    let l_addr = sockets.entries[listener_id].addr;
    let l_pid = sockets.entries[listener_id].owner_pid;
    let l_uid = sockets.entries[listener_id].owner_uid;
    let l_gid = sockets.entries[listener_id].owner_gid;
    let passcred = sockets.entries[listener_id].passcred;
    sockets.entries[server_id].passcred = passcred;
    sockets.entries[server_id].pending_accept = true;
    sockets.entries[server_id].state = .Connected;
    sockets.entries[server_id].peer = client_id;
    sockets.entries[server_id].peer_closed = false;
    sockets.entries[server_id].addr = l_addr;
    sockets.entries[server_id].bound_active = false;
    sockets.entries[server_id].owner_pid = l_pid;
    sockets.entries[server_id].owner_uid = l_uid;
    sockets.entries[server_id].owner_gid = l_gid;
    sockets.entries[server_id].peer_pid = c_pid;
    sockets.entries[server_id].peer_uid = c_uid;
    sockets.entries[server_id].peer_gid = c_gid;

    sockets.entries[client_id].state = .Connected;
    sockets.entries[client_id].peer = server_id;
    sockets.entries[client_id].peer_closed = false;
    sockets.entries[client_id].peer_pid = l_pid;
    sockets.entries[client_id].peer_uid = l_uid;
    sockets.entries[client_id].peer_gid = l_gid;

    let l: UnixSocket& = sockets.entries[listener_id];
    let pos = (l.accept_head + l.accept_count) % BACKLOG_LIMIT;
    sockets.accepts[base + pos] = server_id;
    l.accept_count += 1;
    l.accept_arrivals += 1;
}

fn peek_accept(sockets: const UnixSockets&, listener_id: i64) -> i64 {
    if !valid_id(sockets, listener_id) { return -1; }
    let l: const UnixSocket& = sockets.entries[listener_id];
    if l.accept_count == 0 { return -1; }
    return sockets.accepts[listener_id * BACKLOG_LIMIT + l.accept_head];
}

fn pop_accept(sockets: UnixSockets&, listener_id: i64) -> i64 {
    let server_id = peek_accept(sockets, listener_id);
    if server_id < 0 { return -1; }
    let l: UnixSocket& = sockets.entries[listener_id];
    sockets.accepts[listener_id * BACKLOG_LIMIT + l.accept_head] = -1;
    l.accept_head = (l.accept_head + 1) % BACKLOG_LIMIT;
    l.accept_count -= 1;
    sockets.entries[server_id].pending_accept = false;
    return server_id;
}

// A receiver can enable SO_PASSCRED after accept() and read queued credentials.
fn capture_credentials(sockets: const UnixSockets&, sender: i64, receiver: i64) -> bool {
    return sockets.entries[receiver].pending_accept || sockets.entries[receiver].passcred ||
           sockets.entries[sender].passcred;
}

fn rx_available(sockets: const UnixSockets&, id: i64) -> i64 {
    if !valid_id(sockets, id) { return 0; }
    return sockets.entries[id].rx_size;
}

fn rx_room(sockets: const UnixSockets&, id: i64) -> i64 {
    if !valid_id(sockets, id) { return 0; }
    return BUFFER_CAPACITY - sockets.entries[id].rx_size;
}

fn rx_append(sockets: UnixSockets&, id: i64, bytes: const u8[:]) -> bool {
    if !valid_id(sockets, id) || bytes.len > rx_room(sockets, id) { return false; }
    if bytes.len == 0 { return true; }
    let base = id * BUFFER_CAPACITY;
    if sockets.storage.len < base + BUFFER_CAPACITY {
        sockets.storage.resize(base + BUFFER_CAPACITY, 0);
    }
    let s: UnixSocket& = sockets.entries[id];
    let tail = s.rx_head + s.rx_size;
    for byte, index in bytes {
        sockets.storage[base + ((tail + index) % BUFFER_CAPACITY)] = byte;
    }
    s.rx_size += bytes.len;
    s.rx_total_written += bytes.len as u64;
    s.rx_writes += 1;
    return true;
}

fn rx_peek(sockets: const UnixSockets&, id: i64, out: u8[:]) -> i64 {
    if !valid_id(sockets, id) { return 0; }
    let s: const UnixSocket& = sockets.entries[id];
    let count = if out.len < s.rx_size { out.len } else { s.rx_size };
    if count == 0 { return 0; }
    let base = id * BUFFER_CAPACITY;
    let head = s.rx_head;
    for i in count {
        out[i] = sockets.storage[base + ((head + i) % BUFFER_CAPACITY)];
    }
    return count;
}

fn rx_consume(sockets: UnixSockets&, id: i64, count: i64) {
    if !valid_id(sockets, id) || count <= 0 { return; }
    let s: UnixSocket& = sockets.entries[id];
    let take = if count < s.rx_size { count } else { s.rx_size };
    let was_full = s.rx_size == BUFFER_CAPACITY;
    s.rx_head = (s.rx_head + take) % BUFFER_CAPACITY;
    s.rx_size -= take;
    s.rx_total_read += take as u64;
    if was_full || take > 0 { s.rx_space_reopened += 1; }
}

fn msg_can_push(sockets: const UnixSockets&, id: i64) -> bool {
    return valid_id(sockets, id) && sockets.entries[id].msg_count < MSG_QUEUE_LIMIT;
}

fn msg_push(sockets: UnixSockets&, id: i64, msg: QueuedMessage) -> bool {
    if !msg_can_push(sockets, id) { return false; }
    let base = id * MSG_QUEUE_LIMIT;
    if sockets.messages.len < base + MSG_QUEUE_LIMIT {
        sockets.messages.resize(base + MSG_QUEUE_LIMIT, QueuedMessage {});
    }
    let s: UnixSocket& = sockets.entries[id];
    let pos = (s.msg_head + s.msg_count) % MSG_QUEUE_LIMIT;
    sockets.messages[base + pos] = msg;
    s.msg_count += 1;
    s.rx_writes += 1;
    return true;
}

fn msg_peek(sockets: const UnixSockets&, id: i64) -> QueuedMessage, bool {
    if !valid_id(sockets, id) || sockets.entries[id].msg_count == 0 { return QueuedMessage {}, false; }
    let base = id * MSG_QUEUE_LIMIT;
    return sockets.messages[base + sockets.entries[id].msg_head], true;
}

fn msg_pop(sockets: UnixSockets&, id: i64) -> QueuedMessage, bool {
    let msg, found = msg_peek(sockets, id);
    if !found { return QueuedMessage {}, false; }
    let s: UnixSocket& = sockets.entries[id];
    let was_full = s.msg_count == MSG_QUEUE_LIMIT;
    let base = id * MSG_QUEUE_LIMIT;
    sockets.messages[base + s.msg_head] = QueuedMessage {};
    s.msg_head = (s.msg_head + 1) % MSG_QUEUE_LIMIT;
    s.msg_count -= 1;
    if was_full { s.rx_space_reopened += 1; }
    return msg, true;
}

fn drain_rights(sockets: UnixSockets&, id: i64, out_descs: i64[>..]&) {
    while sockets.entries[id].msg_count > 0 {
        let msg, ok = msg_pop(sockets, id);
        if !ok { break; }
        for i in msg.rights_count {
            if msg.rights[i] >= 0 { out_descs.push(msg.rights[i]); }
        }
    }
}

fn shutdown_socket(sockets: UnixSockets&, id: i64, how: u64) -> i64 {
    if !valid_id(sockets, id) { return -22; }
    if how > SHUT_RDWR { return -22; }
    let s: UnixSocket& = sockets.entries[id];
    if s.kind != .Datagram && s.state != .Connected && s.state != .Listening { return -107; }
    if how == SHUT_RD || how == SHUT_RDWR { s.shut_rd = true; }
    if how == SHUT_WR || how == SHUT_RDWR { s.shut_wr = true; }
    s.rx_writes += 1;
    s.rx_space_reopened += 1;
    let peer = s.peer;
    if valid_id(sockets, peer) {
        sockets.entries[peer].rx_writes += 1;
        sockets.entries[peer].rx_space_reopened += 1;
    }
    return 0;
}

fn close_socket(sockets: UnixSockets&, id: i64, released_descs: i64[>..]&) {
    if !valid_id(sockets, id) { return; }
    let was_listening = sockets.entries[id].state == .Listening;
    let was_dgram = sockets.entries[id].kind == .Datagram;
    let peer = sockets.entries[id].peer;
    // Closing a pathname socket leaves its inode present (stale) until unlink(), matching Linux.
    if sockets.entries[id].bound_active && sockets.entries[id].addr.kind == .Pathname {
        for i in sockets.bound_paths.len {
            if sockets.bound_paths[i].active && sockets.bound_paths[i].socket_id == id {
                sockets.bound_paths[i].socket_id = -1;
            }
        }
    }
    sockets.entries[id].bound_active = false;
    drain_rights(sockets, id, released_descs);

    if was_listening {
        while sockets.entries[id].accept_count > 0 {
            let srv = pop_accept(sockets, id);
            if valid_id(sockets, srv) {
                let cli = sockets.entries[srv].peer;
                drain_rights(sockets, srv, released_descs);
                if valid_id(sockets, cli) {
                    sockets.entries[cli].peer = -1;
                    sockets.entries[cli].peer_closed = true;
                    sockets.entries[cli].so_error = 104;
                    sockets.entries[cli].rx_writes += 1;
                    sockets.entries[cli].rx_space_reopened += 1;
                }
                sockets.entries[srv] = UnixSocket {};
            }
        }
    } else if !was_dgram && valid_id(sockets, peer) {
        sockets.entries[peer].peer = -1;
        sockets.entries[peer].peer_closed = true;
        sockets.entries[peer].rx_writes += 1;
        sockets.entries[peer].rx_space_reopened += 1;
    }

    if was_dgram {
        for i in sockets.entries.len {
            if i != id && sockets.entries[i].state != .Free &&
               sockets.entries[i].kind == .Datagram && sockets.entries[i].peer == id {
                sockets.entries[i].peer = -1;
                sockets.entries[i].peer_closed = true;
            }
        }
    }

    sockets.entries[id] = UnixSocket {};
}

fn socket_readiness(sockets: const UnixSockets&, id: i64) -> SocketReadiness {
    if !valid_id(sockets, id) { return SocketReadiness { err: true, hup: true }; }
    let s: const UnixSocket& = sockets.entries[id];
    var out = SocketReadiness {};
    if s.state == .Listening {
        out.readable = s.accept_count > 0;
        return out;
    }
    if s.kind == .Datagram {
        out.readable = s.msg_count > 0 || s.shut_rd;
        if s.shut_rd && s.shut_wr { out.hup = true; }
        if !s.shut_wr {
            if s.peer >= 0 && valid_id(sockets, s.peer) {
                let p: const UnixSocket& = sockets.entries[s.peer];
                out.writable = p.rx_size < BUFFER_CAPACITY && p.msg_count < MSG_QUEUE_LIMIT;
            } else {
                out.writable = true;
            }
        }
        return out;
    }
    // SOCK_STREAM / SOCK_SEQPACKET
    if s.state != .Connected && !s.peer_closed {
        out.hup = true;
        out.writable = true;
        return out;
    }
    let peer_alive = s.peer >= 0 && valid_id(sockets, s.peer);
    let peer_shut_wr = if peer_alive { sockets.entries[s.peer].shut_wr } else { true };
    let peer_shut_rd = if peer_alive { sockets.entries[s.peer].shut_rd } else { true };
    let has_data = if s.kind == .SeqPacket { s.msg_count > 0 } else { s.rx_size > 0 || s.msg_count > 0 };
    if has_data || s.shut_rd || s.peer_closed || peer_shut_wr { out.readable = true; }
    if s.peer_closed || peer_shut_wr { out.rdhup = true; }
    if s.peer_closed || (s.shut_rd && s.shut_wr) { out.hup = true; }
    if !s.shut_wr {
        if s.peer_closed || peer_shut_rd {
            out.writable = true;
        } else if peer_alive {
            let p: const UnixSocket& = sockets.entries[s.peer];
            let space = p.rx_size < BUFFER_CAPACITY && (s.kind != .SeqPacket || p.msg_count < MSG_QUEUE_LIMIT);
            if space { out.writable = true; }
        }
    }
    if s.so_error != 0 { out.err = true; }
    return out;
}

fn socket_generations(sockets: const UnixSockets&, id: i64) -> u64, u64 {
    if !valid_id(sockets, id) { return 0, 0; }
    let s: const UnixSocket& = sockets.entries[id];
    if s.state == .Listening { return s.accept_arrivals, 0; }
    let w_gen = if s.peer >= 0 && valid_id(sockets, s.peer) { sockets.entries[s.peer].rx_space_reopened } else { 0 };
    return s.rx_writes, w_gen;
}
