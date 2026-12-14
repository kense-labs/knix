namespace knix_worker_proto;

// Shared binary framing codec for `knix worker` (macOS ARM64 & Linux ARM64/x86_64).
// Handshake on stdout: "KNIXW1\n" (7 bytes).
// Frame: [u32 BE len][payload].

let MAX_FRAME_BYTES: i64 = 8 * 1024 * 1024;
let FLAG_BLOCK_PRIVATE: u32 = 1;
let FLAG_EXCLUSIVE: u32 = 2;
let FLAG_HAS_STDIN: u32 = 4;
let FLAG_SSH_ENABLED: u32 = 8;
let FLAG_SEAL_WORKER: u32 = 16;
let EXIT_RESPAWN_NEEDED: i32 = -2;

struct Span {
    off: i64 = 0,
    len: i64 = 0,
}

root struct WorkerRequest {
    flags: u32 = 0,
    uid: u32 = 0,
    gid: u32 = 0,
    timeout_ms: u32 = 0,
    mem_limit_mb: u32 = 0,
    max_procs: u32 = 0,
    output_limit_mb: u32 = 0,
    net_mode: u8 = 0, // 0=offline, 1=loopback, 2=online
    elf_path: Span = Span {},
    cwd: Span = Span {},
    hostname: Span = Span {},
    ssh_endpoint: Span = Span {},
    allow_csv: Span = Span {},
    deny_csv: Span = Span {},
    stdin_bytes: Span = Span {},
    argv: Span[>..] = [],
    env: Span[>..] = [],
    ro_dirs: Span[>..] = [],
    rw_dirs: Span[>..] = [],
}

fn read_be32(buf: const u8[:], pos: i64&) -> u32, bool {
    if pos < 0 || pos + 4 > buf.len { return 0, false; }
    let v = ((buf[pos] as u32) << 24) | ((buf[pos + 1] as u32) << 16) |
            ((buf[pos + 2] as u32) << 8) | buf[pos + 3];
    pos += 4;
    return v, true;
}

fn write_be32(out: u8[>..]&, v: u32) {
    out.push(((v >> 24) & 255) as u8);
    out.push(((v >> 16) & 255) as u8);
    out.push(((v >> 8) & 255) as u8);
    out.push((v & 255) as u8);
}

fn read_span(buf: const u8[:], pos: i64&, out: Span&) -> bool {
    let n, ok = read_be32(buf, pos);
    let nl: i64 = n;
    if !ok || pos + nl > buf.len { return false; }
    out = Span { off: pos, len: nl };
    pos += nl;
    return true;
}

fn read_span_list(buf: const u8[:], pos: i64&, max_items: i64, out: Span[>..]&) -> bool {
    out.clear();
    let cnt, ok = read_be32(buf, pos);
    let cl: i64 = cnt;
    if !ok || cl > max_items { return false; }
    for _ in cl {
        var sp = Span {};
        if !read_span(buf, pos, sp) { return false; }
        out.push(sp);
    }
    return true;
}

fn view(buf: const u8[:], sp: Span) -> const u8[:] {
    return buf[sp.off..(sp.off + sp.len)];
}

fn decode_request(payload: const u8[:], req: WorkerRequest&) -> bool {
    req.argv.clear();
    req.env.clear();
    req.ro_dirs.clear();
    req.rw_dirs.clear();
    if payload.len < 32 { return false; }
    var pos: i64 = 0;
    var ok = false;
    req.flags, ok = read_be32(payload, pos); if !ok { return false; }
    req.uid, ok = read_be32(payload, pos); if !ok { return false; }
    req.gid, ok = read_be32(payload, pos); if !ok { return false; }
    req.timeout_ms, ok = read_be32(payload, pos); if !ok { return false; }
    req.mem_limit_mb, ok = read_be32(payload, pos); if !ok { return false; }
    req.max_procs, ok = read_be32(payload, pos); if !ok { return false; }
    req.output_limit_mb, ok = read_be32(payload, pos); if !ok { return false; }
    let mode_word, mok = read_be32(payload, pos);
    if !mok { return false; }
    req.net_mode = ((mode_word >> 24) & 255) as u8;
    if req.net_mode > 2 { return false; }
    if !read_span(payload, pos, req.elf_path) { return false; }
    if !read_span(payload, pos, req.cwd) { return false; }
    if !read_span(payload, pos, req.hostname) { return false; }
    if !read_span(payload, pos, req.ssh_endpoint) { return false; }
    if !read_span(payload, pos, req.allow_csv) { return false; }
    if !read_span(payload, pos, req.deny_csv) { return false; }
    if !read_span(payload, pos, req.stdin_bytes) { return false; }
    if !read_span_list(payload, pos, 512, req.argv) { return false; }
    if !read_span_list(payload, pos, 512, req.env) { return false; }
    if !read_span_list(payload, pos, 128, req.ro_dirs) { return false; }
    if !read_span_list(payload, pos, 128, req.rw_dirs) { return false; }
    if (req.ro_dirs.len & 1) != 0 || (req.rw_dirs.len & 1) != 0 { return false; }
    return pos == payload.len && req.argv.len > 0;
}

fn encode_response(exit_code: i32, stdout_data: const u8[:], stderr_data: const u8[:], out: u8[>..]&) {
    out.clear();
    let max_io = MAX_FRAME_BYTES - 12;
    let slen = if stdout_data.len > max_io { max_io } else { stdout_data.len };
    let rem = max_io - slen;
    let elen = if stderr_data.len > rem { rem } else { stderr_data.len };
    let body_len = (12 + slen + elen) as u32;
    write_be32(out, body_len);
    write_be32(out, exit_code as! u32);
    write_be32(out, slen as u32);
    out.append(stdout_data[..slen]);
    write_be32(out, elen as u32);
    out.append(stderr_data[..elen]);
}
