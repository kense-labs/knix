import std;
import application.guest_io;
import application.guest_memory;
import application.linux_calls;
import application.linux_net;
import application.linux_processes;
import application.ro_mount_io;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.policy.credentials;
import domain.resources.descriptor_table;
import domain.resources.ro_mounts;
import domain.snapshot.image;
import platform.linux_kernel;
import platform.linux_ptrace;
import platform.linux_ro_mounts;
import platform.linux_startup;
import shim.elf64;

namespace knix_snapshot;

// Pure-K Linux Checkpoint / Restore Engine for Knix (KNIXSNAP v1).
// All format, arch, CPU FeatureSet, page-bounds, mount-path, FD-kind, and policy-order
// invariants are enforced fail-closed by domain.snapshot.image.

fn host_feature_hash(machine: u16) -> u64 {
    // Deterministic CPU/ABI feature fingerprint binding arch, 4 KiB page size, and ABI v1.
    if machine == knix_elf::AARCH64 { return 0x4b4e585f41363401; } // "KNX_A64\x01"
    if machine == knix_elf::X86_64  { return 0x4b4e585f58363401; } // "KNX_X64\x01"
    return 0;
}

fn put_u16_le(out: u8[>..]&, v: u16) {
    out.push((v & 0xff) as u8);
    out.push(((v >> 8) & 0xff) as u8);
}

fn put_u32_le(out: u8[>..]&, v: u32) {
    out.push((v & 0xff) as u8);
    out.push(((v >> 8) & 0xff) as u8);
    out.push(((v >> 16) & 0xff) as u8);
    out.push(((v >> 24) & 0xff) as u8);
}

fn put_u64_le(out: u8[>..]&, v: u64) {
    for i in 8 { out.push(((v >> ((i as u64) * 8)) & 0xff) as u8); }
}

fn get_u16_le(b: const u8[:], off: i64) -> u16 {
    return b[off] | ((b[off + 1] as u16) << 8);
}

fn get_u32_le(b: const u8[:], off: i64) -> u32 {
    return b[off] | ((b[off + 1] as u32) << 8) |
           ((b[off + 2] as u32) << 16) | ((b[off + 3] as u32) << 24);
}

fn get_u64_le(b: const u8[:], off: i64) -> u64 {
    var v: u64 = 0;
    for i in 8 { v |= (b[off + i] as u64) << ((i as u64) * 8); }
    return v;
}

fn rotr32(x: u32, n: u32) -> u32 { return (x >> n) | (x << (32 - n)); }

fn sha256_payload(data: const u8[:], digest_out: u8[32]&) {
    let k_tbl: u32[64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    var h: u32[8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    var w: u32[64] = [0; 64];
    let total_len = data.len;
    let full_blocks = total_len / 64;
    let total_blocks = (total_len + 9 + 63) / 64;
    let bit_len = (total_len as u64) * 8;
    var blk: u8[64] = [0; 64];
    var start_bi: i64 = 0;
    if full_blocks > 0 && knix_linux_kernel::has_sha2() != 0 {
        knix_linux_kernel::sha256_blocks(
            knix_linux_kernel::buffer_address(bytes_of(h)),
            knix_linux_kernel::buffer_address(data),
            full_blocks as u64,
        );
        start_bi = full_blocks;
    }
    for bi in start_bi..total_blocks {
        let base = bi * 64;
        if bi < full_blocks {
            // Fast path: direct big-endian load without per-byte copy or bounds branches.
            for i in 16 {
                let o = base + i * 4;
                w[i] = ((data[o] as u32) << 24) | ((data[o + 1] as u32) << 16) |
                       ((data[o + 2] as u32) << 8) | data[o + 3];
            }
        } else {
            for j in 64 {
                let idx = base + j;
                if idx < total_len { blk[j] = data[idx]; }
                else if idx == total_len { blk[j] = 0x80; }
                else { blk[j] = 0; }
            }
            if bi == total_blocks - 1 {
                for s in 8 { blk[56 + s] = ((bit_len >> (((7 - s) as u64) * 8)) & 0xff) as u8; }
            }
            for i in 16 {
                let o = i * 4;
                w[i] = ((blk[o] as u32) << 24) | ((blk[o + 1] as u32) << 16) |
                       ((blk[o + 2] as u32) << 8) | blk[o + 3];
            }
        }
        for i in 16..64 {
            let w15 = w[i - 15];
            let w2 = w[i - 2];
            let s0 = rotr32(w15, 7) ^ rotr32(w15, 18) ^ (w15 >> 3);
            let s1 = rotr32(w2, 17) ^ rotr32(w2, 19) ^ (w2 >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3];
        var e = h[4]; var f = h[5]; var g = h[6]; var hh = h[7];
        for i in 64 {
            let S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            let ch = (e & f) ^ ((~e) & g);
            let temp1 = hh + S1 + ch + k_tbl[i] + w[i];
            let S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = S0 + maj;
            hh = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    for i in 8 {
        digest_out[i * 4]     = ((h[i] >> 24) & 0xff) as u8;
        digest_out[i * 4 + 1] = ((h[i] >> 16) & 0xff) as u8;
        digest_out[i * 4 + 2] = ((h[i] >> 8) & 0xff) as u8;
        digest_out[i * 4 + 3] = (h[i] & 0xff) as u8;
    }
}

// Zero-copy SHA-256 directly over a mapped memory range (hardware ARMv8 SHA2 when available).
fn sha256_addr(addr: u64, total_len: i64, digest_out: u8[32]&) {
    let k_tbl: u32[64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    var h: u32[8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    var w: u32[64] = [0; 64];
    let full_blocks = total_len / 64;
    let total_blocks = (total_len + 9 + 63) / 64;
    let bit_len = (total_len as u64) * 8;
    var blk: u8[64] = [0; 64];
    var start_bi: i64 = 0;
    if full_blocks > 0 && knix_linux_kernel::has_sha2() != 0 {
        knix_linux_kernel::sha256_blocks(
            knix_linux_kernel::buffer_address(bytes_of(h)),
            addr,
            full_blocks as u64,
        );
        start_bi = full_blocks;
    }
    let blk_addr = knix_linux_kernel::buffer_address(blk[..]);
    for bi in start_bi..total_blocks {
        let base = bi * 64;
        if bi < full_blocks {
            knix_linux_kernel::copy_bytes(blk_addr, addr + (base as u64), 64);
        } else {
            let rem = if base < total_len { total_len - base } else { 0 };
            if rem > 0 {
                knix_linux_kernel::copy_bytes(blk_addr, addr + (base as u64), rem as u64);
            }
            for j in rem..64 { blk[j] = 0; }
            if base <= total_len && total_len < base + 64 { blk[total_len - base] = 0x80; }
            if bi == total_blocks - 1 {
                for s in 8 { blk[56 + s] = ((bit_len >> (((7 - s) as u64) * 8)) & 0xff) as u8; }
            }
        }
        for i in 16 {
            let o = i * 4;
            w[i] = ((blk[o] as u32) << 24) | ((blk[o + 1] as u32) << 16) |
                   ((blk[o + 2] as u32) << 8) | blk[o + 3];
        }
        for i in 16..64 {
            let w15 = w[i - 15];
            let w2 = w[i - 2];
            let s0 = rotr32(w15, 7) ^ rotr32(w15, 18) ^ (w15 >> 3);
            let s1 = rotr32(w2, 17) ^ rotr32(w2, 19) ^ (w2 >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3];
        var e = h[4]; var f = h[5]; var g = h[6]; var hh = h[7];
        for i in 64 {
            let S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            let ch = (e & f) ^ ((~e) & g);
            let temp1 = hh + S1 + ch + k_tbl[i] + w[i];
            let S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = S0 + maj;
            hh = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    for i in 8 {
        digest_out[i * 4]     = ((h[i] >> 24) & 0xff) as u8;
        digest_out[i * 4 + 1] = ((h[i] >> 16) & 0xff) as u8;
        digest_out[i * 4 + 2] = ((h[i] >> 8) & 0xff) as u8;
        digest_out[i * 4 + 3] = (h[i] & 0xff) as u8;
    }
}

fn file_exists_linux(path: const u8[:]) -> bool {
    if path.len == 0 || path.len > 4000 { return false; }
    var cpath: u8[>..] = [];
    cpath.append(path); cpath.push(0);
    let AT_FDCWD: u64 = (-100) as! u64;
    return knix_linux_kernel::invoke(knix_linux_kernel::number(269, 48), AT_FDCWD,
        knix_linux_kernel::buffer_address(cpath[..]), 0, 0) == 0;
}

fn unlink_linux(path: const u8[:]) {
    if path.len == 0 || path.len > 4000 { return; }
    var cpath: u8[>..] = [];
    cpath.append(path); cpath.push(0);
    let AT_FDCWD: u64 = (-100) as! u64;
    let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(263, 35), AT_FDCWD,
        knix_linux_kernel::buffer_address(cpath[..]), 0);
}

fn encode_header(hdr: const knix_snapshot_domain::SnapshotHeader&, out: u8[>..]&) {
    out.clear();
    put_u64_le(out, hdr.magic);            // 0..8
    put_u32_le(out, hdr.version);          // 8..12
    put_u16_le(out, hdr.arch);             // 12..14
    put_u16_le(out, hdr.flags);            // 14..16
    put_u32_le(out, hdr.page_size);        // 16..20
    put_u32_le(out, 0);                    // 20..24 reserved
    put_u64_le(out, hdr.cpu_features_hash);// 24..32
    put_u32_le(out, hdr.num_procs);        // 32..36
    put_u32_le(out, hdr.num_regions);      // 36..40
    put_u32_le(out, hdr.num_pages);        // 40..44
    put_u32_le(out, hdr.num_fds);          // 44..48
    put_u32_le(out, hdr.num_mounts);       // 48..52
    put_u32_le(out, 0);                    // 52..56 reserved
    put_u64_le(out, hdr.payload_len);      // 56..64
    for i in 32 { out.push(hdr.sha256[i]); } // 64..96
}

fn decode_header(raw: const u8[:], hdr: knix_snapshot_domain::SnapshotHeader&) -> bool {
    if raw.len < (knix_snapshot_domain::SNAPSHOT_HEADER_BYTES as i64) { return false; }
    hdr.magic = get_u64_le(raw, 0);
    hdr.version = get_u32_le(raw, 8);
    hdr.arch = get_u16_le(raw, 12);
    hdr.flags = get_u16_le(raw, 14);
    hdr.page_size = get_u32_le(raw, 16);
    hdr.cpu_features_hash = get_u64_le(raw, 24);
    hdr.num_procs = get_u32_le(raw, 32);
    hdr.num_regions = get_u32_le(raw, 36);
    hdr.num_pages = get_u32_le(raw, 40);
    hdr.num_fds = get_u32_le(raw, 44);
    hdr.num_mounts = get_u32_le(raw, 48);
    hdr.payload_len = get_u64_le(raw, 56);
    for i in 32 { hdr.sha256[i] = raw[64 + i]; }
    return true;
}

fn page_is_zero(buf: const u8[:]) -> bool {
    for b in buf { if b != 0 { return false; } }
    return true;
}

fn write_file_atomic_linux(path: const u8[:], data: const u8[:]) -> bool {
    if path.len == 0 || path.len > 4000 { return false; }
    var tmp: u8[>..] = [];
    tmp.append(path);
    tmp.append(".tmp");
    tmp.push(0);
    var dst: u8[>..] = [];
    dst.append(path);
    dst.push(0);
    let AT_FDCWD: u64 = (-100) as! u64;
    // O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC = 0x80241
    let fd = knix_linux_kernel::invoke(knix_linux_kernel::number(257, 56), AT_FDCWD,
        knix_linux_kernel::buffer_address(tmp[..]), 0x80241, 0x180) as i32;
    if fd < 0 { return false; }
    var off: i64 = 0;
    while off < data.len {
        let n = knix_linux_kernel::invoke(knix_linux_kernel::number(1, 64), fd as! u64,
            knix_linux_kernel::buffer_address(data[off..]), (data.len - off) as u64);
        if n == -4 { continue; }
        if n <= 0 {
            let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(3, 57), fd as! u64);
            return false;
        }
        off += n;
    }
    let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(3, 57), fd as! u64);
    let rc = knix_linux_kernel::invoke(knix_linux_kernel::number(264, 38), AT_FDCWD,
        knix_linux_kernel::buffer_address(tmp[..]), AT_FDCWD,
        knix_linux_kernel::buffer_address(dst[..]));
    return rc == 0;
}

fn read_file_linux(path: const u8[:], max_bytes: i64, out: u8[>..]&) -> bool {
    out.clear();
    if path.len == 0 || path.len > 4000 { return false; }
    var cpath: u8[>..] = [];
    cpath.append(path);
    cpath.push(0);
    let AT_FDCWD: u64 = (-100) as! u64;
    // O_RDONLY|O_CLOEXEC = 0x80000
    let fd = knix_linux_kernel::invoke(knix_linux_kernel::number(257, 56), AT_FDCWD,
        knix_linux_kernel::buffer_address(cpath[..]), 0x80000, 0) as i32;
    if fd < 0 { return false; }
    // Pre-size buffer once via fstat so large snapshots avoid repeated vector reallocs and copies.
    var hst = knix_linux_ro_mounts::HostStat {};
    if knix_linux_ro_mounts::fstat_fd(fd, hst) == 0 && hst.size > 0 && hst.size <= max_bytes {
        let want = hst.size;
        out.resize(want, 0);
        var off: i64 = 0;
        while off < want {
            let n = knix_linux_kernel::invoke(knix_linux_kernel::number(0, 63), fd as! u64,
                knix_linux_kernel::buffer_address(out[off..]), (want - off) as u64);
            if n == -4 { continue; }
            if n <= 0 { break; }
            off += n;
        }
        let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(3, 57), fd as! u64);
        if off == want { return true; }
        out.resize(off, 0);
        return off > 0;
    }
    var chunk: u8[65536] = [0; 65536];
    loop {
        let n = knix_linux_kernel::invoke(knix_linux_kernel::number(0, 63), fd as! u64,
            knix_linux_kernel::buffer_address(chunk[..]), chunk.len);
        if n == -4 { continue; }
        if n < 0 {
            let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(3, 57), fd as! u64);
            return false;
        }
        if n == 0 { break; }
        if out.len + n > max_bytes {
            let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(3, 57), fd as! u64);
            return false;
        }
        out.append(chunk[..n]);
    }
    let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(3, 57), fd as! u64);
    return true;
}

// Fail-closed scan: reject checkpoint if ANY active external TCP/UDP socket is open.
fn has_active_external_socket(net_rt: const knix_linux_net::NetRuntime&) -> bool {
    for i in knix_linux_net::MAX_NET_SOCKETS {
        let s = net_rt.slots[i];
        if s.active && s.host_fd >= 0 && !s.dns_peer && !s.ssh_proxy {
            return true;
        }
    }
    return false;
}

struct RestoredFd {
    gfd: i32 = 0,
    kind: u8 = 0,
    flags: u64 = 0,
    offset: u64 = 0,
    path_off: i64 = 0,
    path_len: i64 = 0,
}

root struct RestoredState {
    arch: u16 = 0,
    regs: u64[knix_ptrace::REGISTER_WORDS] = [0; knix_ptrace::REGISTER_WORDS],
    tls: u64[2] = [0; 2],
    sigmask: u64 = 0,
    memory: knix_execution::GuestMemory = knix_execution::GuestMemory {},
    uid: u32 = 0,
    gid: u32 = 0,
    umask: u32 = 0x12,
    cwd: u8[>..] = [],
    exe: u8[>..] = [],
    comm: u8[16] = [0; 16],
    page_addrs: u64[>..] = [],
    page_perms: u32[>..] = [],
    page_offs: i64[>..] = [],
    fds: RestoredFd[>..] = [],
    fd_paths: u8[>..] = [],
    raw_file: u8[>..] = [],
    mapped_addr: u64 = 0,
    mapped_len: i64 = 0,
}

fn unmap_state(st: RestoredState&) {
    if st.mapped_addr != 0 && st.mapped_len > 0 {
        let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(11, 215), st.mapped_addr, st.mapped_len as u64);
        st.mapped_addr = 0;
        st.mapped_len = 0;
    }
}

fn map_file_ro_linux(path: const u8[:], max_bytes: i64, addr_out: u64&, len_out: i64&) -> bool {
    addr_out = 0;
    len_out = 0;
    if path.len == 0 || path.len > 4000 { return false; }
    var cpath: u8[>..] = [];
    cpath.append(path);
    cpath.push(0);
    let AT_FDCWD: u64 = (-100) as! u64;
    let fd = knix_linux_kernel::invoke(knix_linux_kernel::number(257, 56), AT_FDCWD,
        knix_linux_kernel::buffer_address(cpath[..]), 0x80000, 0) as i32;
    if fd < 0 { return false; }
    var hst = knix_linux_ro_mounts::HostStat {};
    let rc = knix_linux_ro_mounts::fstat_fd(fd, hst);
    if rc != 0 || hst.size <= 0 || hst.size > max_bytes {
        let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(3, 57), fd as! u64);
        return false;
    }
    // mmap(NULL, size, PROT_READ=1, MAP_PRIVATE|MAP_POPULATE=0x8002, fd, 0) prefaults PTEs in one batch.
    let m = knix_linux_kernel::invoke(knix_linux_kernel::number(9, 222), 0, hst.size as u64, 1, 0x8002, fd as! u64, 0);
    let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(3, 57), fd as! u64);
    if m < 0 && m >= -4095 { return false; }
    addr_out = m as! u64;
    len_out = hst.size;
    return true;
}

fn dump_range_pages(pid: i32, start: u64, limit: u64, perms: u32,
                    page_addrs: u64[>..]&, page_perms: u32[>..]&, page_data: u8[>..]&) -> bool {
    var addr = start & ~(knix_execution::PAGE_SIZE - 1);
    let end = (limit + knix_execution::PAGE_SIZE - 1) & ~(knix_execution::PAGE_SIZE - 1);
    var pbuf: u8[4096] = [0; 4096];
    while addr < end {
        if (page_addrs.len as u32) >= knix_snapshot_domain::SNAPSHOT_MAX_PAGES { return false; }
        let got = knix_memory::read(pid, addr, pbuf[..]);
        if got == 4096 && !page_is_zero(pbuf[..]) {
            page_addrs.push(addr);
            page_perms.push(perms);
            page_data.append(pbuf[..]);
        }
        addr += knix_execution::PAGE_SIZE;
    }
    return true;
}

// Capture a stopped guest process into a self-describing, SHA-256-verified KNIXSNAP v1 file.
fn capture_checkpoint(pid: i32, machine: u16, proc: const knix_linux_procs::LinuxProcess&,
                      fs: const knix_io::ProcessFs&, table: const knix_resources::DescriptorTable&,
                      ro_mounts: const knix_ro_mount_io::HostMounts&,
                      net_rt: const knix_linux_net::NetRuntime&,
                      out_path: const u8[:],
                      rewind_blocked_syscall: bool = false) -> knix_snapshot_domain::SnapshotError {
    if has_active_external_socket(net_rt) {
        return .ActiveExternalSocket;
    }
    let arm64 = machine == knix_elf::AARCH64;
    var regs: u64[knix_ptrace::REGISTER_WORDS] = [0; knix_ptrace::REGISTER_WORDS];
    if knix_ptrace::read_registers(pid, arm64, regs) != 0 { return .BoundsExceeded; }
    if rewind_blocked_syscall {
        if arm64 {
            if regs[32] >= 4 { regs[32] -= 4; }
        } else {
            if regs[16] >= 2 { regs[16] -= 2; regs[10] = regs[15]; }
        }
    }
    var tls: u64[2] = [0; 2];
    if arm64 {
        let _ = knix_ptrace::regset(knix_ptrace::GETREGSET, pid, knix_ptrace::NT_ARM_TLS, bytes_of(tls));
    }
    var sigmask: u64 = 0;
    let _ = knix_ptrace::get_mask(pid, sigmask);

    // Collect non-zero 4 KiB pages across image segments, stack, and page_arena regions.
    var page_addrs: u64[>..] = [];
    var page_perms: u32[>..] = [];
    var page_data: u8[>..] = [];

    for i in proc.memory.image.segments.len {
        let seg = proc.memory.image.segments[i];
        let pr = knix_execution::page_range(seg.address, seg.memory_size);
        if !dump_range_pages(pid, pr.start, pr.limit, seg.permissions, page_addrs, page_perms, page_data) {
            return .BoundsExceeded;
        }
    }
    if !dump_range_pages(pid, proc.memory.stack_base, knix_execution::STACK_TOP,
                         knix_execution::CAN_READ | knix_execution::CAN_WRITE,
                         page_addrs, page_perms, page_data) {
        return .BoundsExceeded;
    }
    for i in proc.memory.arena.regions.len {
        let reg = proc.memory.arena.regions[i];
        if !dump_range_pages(pid, reg.pages.start, reg.pages.limit, reg.permissions,
                             page_addrs, page_perms, page_data) {
            return .BoundsExceeded;
        }
    }

    // Collect non-external FDs (fail-closed if any external socket FD is found).
    var fd_buf: u8[>..] = [];
    var num_fds: u32 = 0;
    for gfd in knix_resources::FD_LIMIT {
        let desc, exists = knix_resources::describe(table, knix_resources::GuestFd { gfd });
        if !exists { continue; }
        if desc.kind == .NetSocket {
            let err = knix_snapshot_domain::validate_fd_kind(knix_snapshot_domain::SNAPSHOT_FD_EXTERNAL_SOCKET, true);
            if err != .Ok { return err; }
        }
        var fkind: u8 = knix_snapshot_domain::SNAPSHOT_FD_STDIO;
        var fpath: u8[>..] = [];
        if gfd <= 2 {
            fkind = knix_snapshot_domain::SNAPSHOT_FD_STDIO;
        } else if desc.kind == .HostRoFile {
            fkind = knix_snapshot_domain::SNAPSHOT_FD_REGFILE;
            fpath.append(knix_ro_mount_io::slot_dir_path(ro_mounts, desc.resource));
        } else {
            fkind = knix_snapshot_domain::SNAPSHOT_FD_VIRTUAL;
        }
        let fcheck = knix_snapshot_domain::validate_fd_kind(fkind, false);
        if fcheck != .Ok { return fcheck; }
        put_u32_le(fd_buf, gfd as u32);
        fd_buf.push(fkind);
        put_u64_le(fd_buf, desc.status_flags);
        put_u64_le(fd_buf, desc.offset);
        put_u32_le(fd_buf, fpath.len as u32);
        fd_buf.append(fpath[..]);
        num_fds += 1;
    }

    // Collect validated mount metadata.
    var mnt_buf: u8[>..] = [];
    var num_mounts: u32 = 0;
    for i in ro_mounts.mounts.records.len {
        let mp = knix_ro_mounts::mount_path(ro_mounts.mounts, i);
        let merr = knix_snapshot_domain::validate_mount_path(mp);
        if merr != .Ok { return merr; }
        mnt_buf.push(if ro_mounts.mounts.records[i].read_only { 1 } else { 0 });
        put_u32_le(mnt_buf, mp.len as u32);
        mnt_buf.append(mp);
        num_mounts += 1;
    }

    // Build canonical payload.
    var payload: u8[>..] = [];
    // 1. Registers (34 x u64), TLS (2 x u64), sigmask, memory metadata, identity, cwd/exe/comm.
    for i in knix_ptrace::REGISTER_WORDS { put_u64_le(payload, regs[i]); }
    put_u64_le(payload, tls[0]);
    put_u64_le(payload, tls[1]);
    put_u64_le(payload, sigmask);
    put_u64_le(payload, proc.memory.stack_base);
    put_u64_le(payload, proc.memory.arena_limit);
    put_u64_le(payload, proc.memory.brk_base);
    put_u64_le(payload, proc.memory.brk_current);
    put_u64_le(payload, proc.memory.brk_mapped_end);
    put_u64_le(payload, proc.memory.image.entry.value);
    put_u32_le(payload, proc.identities[0].user.effective);
    put_u32_le(payload, proc.identities[0].group.effective);
    put_u32_le(payload, fs.umask);
    put_u32_le(payload, fs.cwd.len as u32);
    payload.append(fs.cwd[..]);
    put_u32_le(payload, fs.exe_path.len as u32);
    payload.append(fs.exe_path[..]);
    for i in 16 { payload.push(fs.comm[i]); }

    // 2. LoadPlan segments + PageArena regions.
    let n_segs = proc.memory.image.segments.len as u32;
    let n_regs = proc.memory.arena.regions.len as u32;
    put_u32_le(payload, n_segs);
    for i in proc.memory.image.segments.len {
        let s = proc.memory.image.segments[i];
        put_u64_le(payload, s.address.value);
        put_u64_le(payload, s.memory_size);
        put_u32_le(payload, s.permissions);
    }
    put_u32_le(payload, n_regs);
    for i in proc.memory.arena.regions.len {
        let r = proc.memory.arena.regions[i];
        put_u64_le(payload, r.pages.start);
        put_u64_le(payload, r.pages.limit);
        put_u32_le(payload, r.permissions);
    }

    // 3. FDs and mounts.
    payload.append(fd_buf[..]);
    payload.append(mnt_buf[..]);

    // 4. Sparse 4 KiB page directory + page bytes.
    let n_pages = page_addrs.len as u32;
    let dir_bytes = (n_pages as u64) * 16;
    let data_base = (payload.len as u64) + dir_bytes;
    for i in page_addrs.len {
        put_u64_le(payload, page_addrs[i]);
        put_u32_le(payload, page_perms[i]);
        put_u32_le(payload, 0);
    }
    let _ = data_base;
    payload.append(page_data[..]);

    var hdr = knix_snapshot_domain::SnapshotHeader {
        magic: knix_snapshot_domain::SNAPSHOT_MAGIC,
        version: knix_snapshot_domain::SNAPSHOT_VERSION,
        arch: machine,
        flags: 0,
        page_size: knix_snapshot_domain::SNAPSHOT_PAGE_SIZE,
        cpu_features_hash: host_feature_hash(machine),
        num_procs: 1,
        num_regions: n_segs + n_regs,
        num_pages: n_pages,
        num_fds: num_fds,
        num_mounts: num_mounts,
        payload_len: payload.len as u64,
    };
    sha256_payload(payload[..], hdr.sha256);

    var final_bytes: u8[>..] = [];
    encode_header(hdr, final_bytes);
    final_bytes.append(payload[..]);

    let chk = knix_snapshot_domain::validate_header(hdr, machine, 4096, host_feature_hash(machine), final_bytes.len as u64);
    if chk != .Ok { return chk; }
    if !write_file_atomic_linux(out_path, final_bytes[..]) { return .BoundsExceeded; }
    let _ = write_file_atomic_linux(str(out_path, ".ok"), "1\n");
    return .Ok;
}

// Load, cryptographically verify, and fail-closed validate a KNIXSNAP v1 snapshot file via zero-copy mmap.
fn load_and_verify(path: const u8[:], machine: u16, out: RestoredState&) -> knix_snapshot_domain::SnapshotError {
    unmap_state(out);
    out.raw_file.clear();
    out.page_addrs.clear();
    out.page_perms.clear();
    out.page_offs.clear();
    out.fds.clear();
    out.fd_paths.clear();
    out.cwd.clear();
    out.exe.clear();
    let max_file = (knix_snapshot_domain::SNAPSHOT_HEADER_BYTES + knix_snapshot_domain::SNAPSHOT_MAX_PAYLOAD_BYTES) as i64;
    var maddr: u64 = 0;
    var mlen: i64 = 0;
    if !map_file_ro_linux(path, max_file, maddr, mlen) { return .BoundsExceeded; }
    out.mapped_addr = maddr;
    out.mapped_len = mlen;

    let hlen = knix_snapshot_domain::SNAPSHOT_HEADER_BYTES as i64;
    if mlen < hlen { unmap_state(out); return .BadMagic; }
    var hbuf: u8[96] = [0; 96];
    knix_linux_kernel::copy_bytes(knix_linux_kernel::buffer_address(hbuf[..]), maddr, hlen as u64);
    var hdr = knix_snapshot_domain::SnapshotHeader {};
    if !decode_header(hbuf[..], hdr) { unmap_state(out); return .BadMagic; }
    let h_err = knix_snapshot_domain::validate_header(hdr, machine, 4096, host_feature_hash(machine), mlen as u64);
    if h_err != .Ok { unmap_state(out); return h_err; }

    let full_payload_len = mlen - hlen;
    var actual_dig: u8[32] = [0; 32];
    sha256_addr(maddr + (hlen as u64), full_payload_len, actual_dig);
    if !knix_snapshot_domain::const_time_digest_eq(hdr.sha256, actual_dig) {
        unmap_state(out);
        return .DigestMismatch;
    }

    // Copy ONLY the compact metadata prefix (excluding raw 4 KiB page blobs) into out.raw_file for parsing.
    let pages_bytes = (hdr.num_pages as i64) * 4096;
    if pages_bytes > full_payload_len { unmap_state(out); return .BoundsExceeded; }
    let meta_payload_len = full_payload_len - pages_bytes;
    out.raw_file.resize(hlen + meta_payload_len, 0);
    knix_linux_kernel::copy_bytes(knix_linux_kernel::buffer_address(out.raw_file[..]), maddr, (hlen + meta_payload_len) as u64);
    let payload = out.raw_file[hlen..];

    var pos: i64 = 0;
    let regs_bytes = knix_ptrace::REGISTER_WORDS * 8;
    if pos + regs_bytes + 8 * 8 + 12 + 8 > payload.len { return .BoundsExceeded; }
    for i in knix_ptrace::REGISTER_WORDS { out.regs[i] = get_u64_le(payload, pos); pos += 8; }
    out.tls[0] = get_u64_le(payload, pos); pos += 8;
    out.tls[1] = get_u64_le(payload, pos); pos += 8;
    out.sigmask = get_u64_le(payload, pos); pos += 8;
    out.memory = knix_execution::GuestMemory {};
    out.memory.stack_base = get_u64_le(payload, pos); pos += 8;
    out.memory.arena_limit = get_u64_le(payload, pos); pos += 8;
    out.memory.brk_base = get_u64_le(payload, pos); pos += 8;
    out.memory.brk_current = get_u64_le(payload, pos); pos += 8;
    out.memory.brk_mapped_end = get_u64_le(payload, pos); pos += 8;
    out.memory.image.entry = knix_execution::GuestAddress { get_u64_le(payload, pos) }; pos += 8;
    out.uid = get_u32_le(payload, pos); pos += 4;
    out.gid = get_u32_le(payload, pos); pos += 4;
    out.umask = get_u32_le(payload, pos); pos += 4;

    if pos + 4 > payload.len { return .BoundsExceeded; }
    let cwd_len = get_u32_le(payload, pos) as i64; pos += 4;
    if cwd_len < 0 || cwd_len > 4095 || pos + cwd_len > payload.len { return .BoundsExceeded; }
    out.cwd.append(payload[pos..(pos + cwd_len)]); pos += cwd_len;

    if pos + 4 > payload.len { return .BoundsExceeded; }
    let exe_len = get_u32_le(payload, pos) as i64; pos += 4;
    if exe_len < 0 || exe_len > 4095 || pos + exe_len > payload.len { return .BoundsExceeded; }
    out.exe.append(payload[pos..(pos + exe_len)]); pos += exe_len;

    if pos + 16 > payload.len { return .BoundsExceeded; }
    for i in 16 { out.comm[i] = payload[pos + i]; } pos += 16;

    if pos + 4 > payload.len { return .BoundsExceeded; }
    let n_segs = get_u32_le(payload, pos); pos += 4;
    if n_segs == 0 || n_segs > 64 { return .BoundsExceeded; }
    for _ in 0..n_segs {
        if pos + 20 > payload.len { return .BoundsExceeded; }
        let addr = get_u64_le(payload, pos); pos += 8;
        let msz = get_u64_le(payload, pos); pos += 8;
        let perms = get_u32_le(payload, pos); pos += 4;
        if !knix_execution::add_segment(out.memory.image, knix_execution::LoadSegment {
            address: knix_execution::GuestAddress { addr },
            memory_size: msz,
            file_offset: 0, file_size: 0,
            permissions: perms,
        }) { return .BoundsExceeded; }
    }

    if pos + 4 > payload.len { return .BoundsExceeded; }
    let n_regs = get_u32_le(payload, pos); pos += 4;
    if n_regs > 512 { return .BoundsExceeded; }
    for _ in 0..n_regs {
        if pos + 20 > payload.len { return .BoundsExceeded; }
        let s = get_u64_le(payload, pos); pos += 8;
        let l = get_u64_le(payload, pos); pos += 8;
        let perms = get_u32_le(payload, pos); pos += 4;
        if !knix_execution::append_region(out.memory.arena, knix_execution::PageRange { s, l }, perms) {
            return .BoundsExceeded;
        }
    }

    // Parse & validate FDs.
    for _ in 0..hdr.num_fds {
        if pos + 25 > payload.len { return .BoundsExceeded; }
        let gfd = get_u32_le(payload, pos) as i32; pos += 4;
        let fkind = payload[pos]; pos += 1;
        let fflags = get_u64_le(payload, pos); pos += 8;
        let foff = get_u64_le(payload, pos); pos += 8;
        let plen = get_u32_le(payload, pos) as i64; pos += 4;
        let ferr = knix_snapshot_domain::validate_fd_kind(fkind, false);
        if ferr != .Ok { return ferr; }
        if plen < 0 || plen > 4095 || pos + plen > payload.len { return .BoundsExceeded; }
        let po = out.fd_paths.len;
        out.fd_paths.append(payload[pos..(pos + plen)]);
        pos += plen;
        out.fds.push(RestoredFd { gfd: gfd, kind: fkind, flags: fflags, offset: foff, path_off: po, path_len: plen });
    }

    // Parse & validate mounts.
    for _ in 0..hdr.num_mounts {
        if pos + 5 > payload.len { return .BoundsExceeded; }
        pos += 1; // read_only flag
        let mlen = get_u32_le(payload, pos) as i64; pos += 4;
        if mlen <= 0 || mlen > 4095 || pos + mlen > payload.len { return .BoundsExceeded; }
        let merr = knix_snapshot_domain::validate_mount_path(payload[pos..(pos + mlen)]);
        if merr != .Ok { return merr; }
        pos += mlen;
    }

    // Parse & validate sparse 4 KiB pages.
    let dir_size = (hdr.num_pages as i64) * 16;
    if pos + dir_size > payload.len { return .BoundsExceeded; }
    let data_start = pos + dir_size;
    for i in 0..(hdr.num_pages as i64) {
        let vaddr = get_u64_le(payload, pos);
        let perms = get_u32_le(payload, pos + 8);
        pos += 16;
        let p_off = data_start + i * 4096;
        let perr = knix_snapshot_domain::validate_page_entry(vaddr, perms, p_off as u64, full_payload_len as u64);
        if perr != .Ok { return perr; }
        out.page_addrs.push(vaddr);
        out.page_perms.push(perms);
        out.page_offs.push(hlen + p_off);
    }
    out.arch = hdr.arch;
    return .Ok;
}

// Build a page-aligned boot LoadPlan + flat backing image containing all saved LoadPlan segment bytes
// with their final W^X permissions so knix-bootstrap maps them cleanly before locking seccomp.
fn build_boot_image(st: const RestoredState&, boot_plan: knix_execution::LoadPlan&, boot_image: u8[>..]&) -> bool {
    boot_plan.entry = st.memory.image.entry;
    boot_image.clear();
    var seg_starts: u64[64] = [0; 64];
    var seg_limits: u64[64] = [0; 64];
    var seg_foffs: i64[64] = [0; 64];
    let n_segs = st.memory.image.segments.len;
    if n_segs == 0 || n_segs > 64 { return false; }
    for i in n_segs {
        let s = st.memory.image.segments[i];
        let pr = knix_execution::page_range(s.address, s.memory_size);
        let seg_len = pr.limit - pr.start;
        let foff = boot_image.len as u64;
        if seg_len == 0 || foff + seg_len > (knix_linux_startup::MAX_IMAGE as u64) { return false; }
        seg_starts[i] = pr.start;
        seg_limits[i] = pr.limit;
        seg_foffs[i] = boot_image.len;
        boot_image.resize(boot_image.len + (seg_len as i64), 0);
        if !knix_execution::add_segment(boot_plan, knix_execution::LoadSegment {
            address: knix_execution::GuestAddress { pr.start },
            memory_size: seg_len,
            file_offset: foff,
            file_size: seg_len,
            permissions: s.permissions,
        }) { return false; }
    }
    let dst_base = knix_linux_kernel::buffer_address(boot_image[..]);
    let src_base = if st.mapped_addr != 0 { st.mapped_addr } else { knix_linux_kernel::buffer_address(st.raw_file[..]) };
    for p in st.page_addrs.len {
        let va = st.page_addrs[p];
        if (va >= knix_execution::ARENA_START && va < knix_execution::ARENA_END) || va >= st.memory.stack_base { continue; }
        for i in n_segs {
            if va >= seg_starts[i] && va + 4096 <= seg_limits[i] {
                let dst = seg_foffs[i] + ((va - seg_starts[i]) as i64);
                let src = st.page_offs[p];
                knix_linux_kernel::copy_bytes(dst_base + (dst as u64), src_base + (src as u64), 4096);
                break;
            }
        }
    }
    return boot_image.len > 0;
}

// Locate a mapped RX syscall instruction inside LoadPlan segments so knix_linux_calls::pages
// can inject mmap/mprotect for PageArena regions even when saved PC lies inside a shared library in the arena.
fn find_loadplan_syscall_gadget(st: const RestoredState&, arm64: bool) -> u64 {
    for p in st.page_addrs.len {
        let va = st.page_addrs[p];
        var in_rx_seg = false;
        for si in st.memory.image.segments.len {
            let s = st.memory.image.segments[si];
            if (s.permissions & knix_execution::CAN_EXEC) == 0 { continue; }
            let pr = knix_execution::page_range(s.address, s.memory_size);
            if va >= pr.start && va + 4096 <= pr.limit { in_rx_seg = true; break; }
        }
        if !in_rx_seg { continue; }
        let off = st.page_offs[p];
        let src_base = if st.mapped_addr != 0 { st.mapped_addr } else { knix_linux_kernel::buffer_address(st.raw_file[..]) };
        if arm64 {
            let page_addr = src_base + (off as u64);
            var k: u64 = 0;
            while k + 8 <= 4096 {
                let word = knix_linux_kernel::load_u64(page_addr + k);
                if (word & 0xffffffff) == 0xd4000001 { return va + k + 4; }
                if (word >> 32) == 0xd4000001 { return va + k + 8; }
                k += 8;
            }
        } else {
            var pbuf: u8[4096] = [0; 4096];
            knix_linux_kernel::copy_bytes(knix_linux_kernel::buffer_address(pbuf[..]), src_base + (off as u64), 4096);
            var k: i64 = 0;
            while k + 2 <= 4096 {
                if pbuf[k] == 0x0f && pbuf[k + 1] == 0x05 {
                    return va + (k as u64) + 2;
                }
                k += 1;
            }
        }
    }
    return 0;
}

// Populate arena & stack memory, restore arena W^X protections, registers, TLS, and signal mask into a fresh traced worker.
fn hydrate_guest_worker(pid: i32, machine: u16, deadline: i64, st: const RestoredState&,
                        policy_applied: bool, sandbox_locked: bool) -> knix_snapshot_domain::SnapshotError {
    let ord = knix_snapshot_domain::validate_restore_order(policy_applied, sandbox_locked);
    if ord != .Ok { return ord; }

    let arm64 = machine == knix_elf::AARCH64;
    if st.memory.arena.regions.len > 0 {
        let gadget_pc = find_loadplan_syscall_gadget(st, arm64);
        if gadget_pc == 0 { return .BoundsExceeded; }
        var gregs: u64[knix_ptrace::REGISTER_WORDS] = [0; knix_ptrace::REGISTER_WORDS];
        if knix_ptrace::read_registers(pid, arm64, gregs) != 0 { return .BoundsExceeded; }
        let ip_idx: i64 = if arm64 { 32 } else { 16 };
        gregs[ip_idx] = gadget_pc;
        if knix_ptrace::write_registers(pid, arm64, gregs) != 0 { return .BoundsExceeded; }
    }

    // 1. Coalesce contiguous PageArena regions into minimal RW mmap ptrace injections.
    var m_start: u64 = 0;
    var m_limit: u64 = 0;
    for i in st.memory.arena.regions.len {
        let r = st.memory.arena.regions[i];
        if r.pages.limit <= r.pages.start { continue; }
        if m_limit > m_start && r.pages.start == m_limit {
            m_limit = r.pages.limit;
        } else {
            if m_limit > m_start {
                var res: i64 = 0;
                let rc = knix_linux_calls::pages(pid, machine, knix_execution::MAP_PAGES, m_start, m_limit - m_start, 3, -1, 0, 1, deadline, res, false);
                if rc < 0 || res < 0 { return .BoundsExceeded; }
            }
            m_start = r.pages.start;
            m_limit = r.pages.limit;
        }
    }
    if m_limit > m_start {
        var res: i64 = 0;
        let rc = knix_linux_calls::pages(pid, machine, knix_execution::MAP_PAGES, m_start, m_limit - m_start, 3, -1, 0, 1, deadline, res, false);
        if rc < 0 || res < 0 { return .BoundsExceeded; }
    }

    // 2. Coalesce contiguous 4 KiB pages into multi-page zero-copy writes directly from mapped snapshot.
    let src_base = if st.mapped_addr != 0 { st.mapped_addr } else { knix_linux_kernel::buffer_address(st.raw_file[..]) };
    var run_va: u64 = 0;
    var run_off: i64 = 0;
    var run_len: i64 = 0;
    for i in st.page_addrs.len {
        let va = st.page_addrs[i];
        let in_stack = va >= st.memory.stack_base && va + 4096 <= knix_execution::STACK_TOP;
        let in_arena = va >= knix_execution::ARENA_START && va + 4096 <= knix_execution::ARENA_END;
        if !in_stack && !in_arena { continue; }
        let off = st.page_offs[i];
        if run_len > 0 && va == run_va + (run_len as u64) && off == run_off + run_len && run_len < 4194304 {
            run_len += 4096;
        } else {
            if run_len > 0 {
                if knix_memory::write_addr(pid, run_va, src_base + (run_off as u64), run_len as u64) != run_len {
                    return .BoundsExceeded;
                }
            }
            run_va = va;
            run_off = off;
            run_len = 4096;
        }
    }
    if run_len > 0 {
        if knix_memory::write_addr(pid, run_va, src_base + (run_off as u64), run_len as u64) != run_len {
            return .BoundsExceeded;
        }
    }

    // 3. Enforce final W^X protections on PageArena regions BEFORE resuming!
    for i in st.memory.arena.regions.len {
        let r = st.memory.arena.regions[i];
        if r.pages.limit <= r.pages.start { continue; }
        let nprot = (((r.permissions & 1) << 2) | (r.permissions & 2) | ((r.permissions & 4) >> 2)) as u64;
        if nprot == 3 { continue; }
        var res: i64 = 0;
        let rc = knix_linux_calls::pages(pid, machine, knix_execution::PROTECT_PAGES, r.pages.start, r.pages.limit - r.pages.start, nprot, -1, 0, 0, deadline, res, false);
        if rc < 0 || res < 0 { return .BoundsExceeded; }
    }

    // 4. Restore CPU registers, TLS base, and signal mask.
    if arm64 {
        let _ = knix_ptrace::regset(knix_ptrace::SETREGSET, pid, knix_ptrace::NT_ARM_TLS, bytes_of(st.tls));
    }
    let _ = knix_ptrace::set_mask(pid, st.sigmask);
    if knix_ptrace::write_registers(pid, arm64, st.regs) != 0 { return .BoundsExceeded; }
    return .Ok;
}

// Reopen saved non-external regular file FDs under the freshly validated HostMounts policy.
fn restore_open_fds(st: const RestoredState&, table: knix_resources::DescriptorTable&,
                    ro_mounts: knix_ro_mount_io::HostMounts&) {
    for i in st.fds.len {
        let f = st.fds[i];
        if f.gfd <= 2 || f.kind != knix_snapshot_domain::SNAPSHOT_FD_REGFILE || f.path_len <= 0 { continue; }
        let gpath = st.fd_paths[f.path_off..(f.path_off + f.path_len)];
        var hfd: i32 = -1;
        var midx: i64 = -1;
        if knix_ro_mount_io::reopen_mount_path(ro_mounts, gpath, hfd, midx) == 0 && hfd >= 0 {
            var hst = knix_linux_ro_mounts::HostStat {};
            if knix_linux_ro_mounts::fstat_fd(hfd, hst) == 0 {
                let slot = knix_ro_mount_io::alloc_slot(ro_mounts, hfd, midx, hst, gpath);
                if slot >= 0 {
                    let g = knix_resources::GuestFd { f.gfd };
                    let _ = knix_resources::install_at(table, g, .HostRoFile, slot, false, f.flags);
                    knix_resources::seek(table, g, f.offset);
                } else {
                    knix_linux_ro_mounts::close_fd(hfd);
                }
            } else {
                knix_linux_ro_mounts::close_fd(hfd);
            }
        }
    }
}
