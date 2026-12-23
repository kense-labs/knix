import platform.host_file;
import os;
import platform.linux_fast;
import platform.linux_file;
import platform.linux_host_signal;
import platform.linux_kernel;
import platform.linux_memory;
import platform.linux_signal;
import platform.linux_syscall;
import platform.linux_trace;

namespace knix_linux_startup;

// The startup memfd contains this fixed header, followed by optional image, stack, and files.
let MAX_MAPPINGS: i64 = 32;
let MAX_BACKINGS: i64 = 256;
let INPUT_FD: i32 = 3;
let FAST_FD: i32 = 4;
let IMAGE_FD: i32 = 5;
let BACKING_FD: u64 = 4;
let MAX_IMAGE: i64 = 256 * 1024 * 1024;
let MAX_FILE_BYTES: i64 = 64 * 1024 * 1024;
let PATH_BYTES: i64 = 4096;
let ERR_NAME_TOO_LONG: i32 = -36;
let ERR_NOEXEC: i32 = -8;
let WORKER_ERROR: i32 = 125;
let SET_FD_FLAGS: u64 = 2;
let RLIMIT_CORE: u64 = 4;

struct Mapping {
    address: u64 = 0,
    memory_size: u64 = 0,
    file_offset: u64 = 0,
    file_size: u64 = 0,
    flags: u64 = 0,
}

struct Backing {
    offset: u64 = 0,
    length: u64 = 0,
}

struct Startup {
    parent: u64 = 0,
    stack_base: u64 = 0,
    stack_size: u64 = 0,
    stack_pointer: u64 = 0,
    stack_bytes: u64 = 0,
    image_bytes: u64 = 0,
    count: u64 = 0,
    file_bytes: u64 = 0,
    file_count: u64 = 0,
    arena_size: u64 = 0,
    fast_base: u64 = 0,
    cpu_seconds: u64 = 0,
    image_cached: u64 = 0,
    mappings: Mapping[MAX_MAPPINGS] = [Mapping {}; MAX_MAPPINGS],
    files: Backing[MAX_BACKINGS] = [Backing {}; MAX_BACKINGS],
}

extern fn exit_child(code: i32) = "_Exit";

// Warm-worker inherited read-only caches (populated in parent run_linux_worker before fork).
var g_cached_worker_path: u8[PATH_BYTES] = [0; PATH_BYTES];
var g_cached_worker_path_len: i32 = 0;
var g_prehash_valid: bool = false;
var g_prehash_len: i64 = 0;
var g_prehash_hex: u8[64] = [0; 64];
var g_cache_dir_fd: i32 = -1;
var g_cache_dir_euid: u32 = 0xffffffff;
var g_cache_dir_exec_probed: bool = false;

fn precompute_worker_path() {
    let len = worker_path(g_cached_worker_path[..]);
    g_cached_worker_path_len = if len > 0 { len } else { 0 };
}

fn set_prehashed_image(image: const u8[:]) {
    if image.len <= 0 {
        g_prehash_valid = false;
        g_prehash_len = 0;
        return;
    }
    var sha = ImgSha256 { hw: knix_linux_kernel::has_sha2() != 0 };
    sha_update(sha, image);
    sha_finish_hex(sha, g_prehash_hex);
    g_prehash_len = image.len;
    g_prehash_valid = true;
}

fn clear_prehashed_image() {
    g_prehash_valid = false;
    g_prehash_len = 0;
}

fn preopen_worker_cache_dir() {
    if g_cache_dir_fd >= 0 { return; }
    let euid = knix_linux_file::geteuid();
    if euid == 0xffffffff { return; }
    let prefixes = ["/dev/shm/.knix-img-", "/tmp/.knix-img-"];
    for prefix in prefixes {
        var dir: u8[128] = [0; 128];
        var dpos: i64 = 0;
        if !append_bytes(dir[..], dpos, prefix) || !append_dec(dir[..], dpos, euid) { continue; }
        dir[dpos] = 0;
        let _ = knix_linux_file::mkdir_at(dir[..dpos + 1], 0x1c0);
        let dfd = knix_linux_file::open(dir[..dpos + 1],
                                        knix_linux_kernel::CLOSE_ON_EXEC | knix_linux_file::o_directory() | knix_linux_file::o_nofollow());
        if dfd < 0 { continue; }
        var dmode: u32 = 0;
        var duid: u32 = 0;
        var dsize: i64 = 0;
        let dir_ok = knix_host_file::fstat_uid(dfd, dmode, duid, dsize) == 0 &&
                     knix_host_file::file_type(dmode) == knix_host_file::DIRECTORY &&
                     duid == euid && (dmode & 0x3f) == 0;
        if dir_ok {
            g_cache_dir_fd = dfd;
            g_cache_dir_euid = euid;
            g_cache_dir_exec_probed = false;
            return;
        }
        let _ = knix_host_file::close(dfd);
    }
}

fn worker_path(path: u8[:]) -> i32 {
    let executable = knix_linux_kernel::buffer_address("/proc/self/exe\x00");
    let output = knix_linux_kernel::buffer_address(path);
    let length = knix_linux_kernel::invoke(knix_linux_kernel::number(267, 78), knix_linux_file::AT_FDCWD as! u64,
                                          executable, output, (path.len - 1) as u64);
    if length < 0 { return length as i32; }
    if length >= path.len - 1 { return ERR_NAME_TOO_LONG; }
    var directory = length;
    while directory > 0 && path[directory - 1] != 47 { directory -= 1; }
    let name = "knix-bootstrap";
    let end = directory + name.len;
    if directory == 0 || end >= path.len { return ERR_NAME_TOO_LONG; }
    for i in name.len { path[directory + i] = name[i]; }
    path[end] = 0;
    return (end + 1) as i32;
}

fn setup_descriptors(input: i32, fast_fd: i32, image_fd: i32) -> bool {
    var fast = fast_fd;
    var img = image_fd;
    let safe_base = (IMAGE_FD + 1) as u64;
    if fast >= 0 && (fast == INPUT_FD || fast == IMAGE_FD) {
        let moved = knix_linux_kernel::invoke(knix_linux_kernel::number(72, 25), fast as u64, 0, safe_base) as i32;
        if moved < 0 { return false; }
        fast = moved;
    }
    if img >= 0 && (img == INPUT_FD || img == FAST_FD) {
        let moved = knix_linux_kernel::invoke(knix_linux_kernel::number(72, 25), img as u64, 0, safe_base) as i32;
        if moved < 0 { return false; }
        img = moved;
    }
    if input == INPUT_FD {
        if knix_linux_kernel::invoke(knix_linux_kernel::number(72, 25), input as u64, SET_FD_FLAGS) < 0 { return false; }
    } else if knix_linux_kernel::duplicate(input, INPUT_FD, 0) < 0 { return false; }
    if fast >= 0 {
        if fast == FAST_FD {
            if knix_linux_kernel::invoke(knix_linux_kernel::number(72, 25), fast as u64, SET_FD_FLAGS) < 0 { return false; }
        } else if knix_linux_kernel::duplicate(fast, FAST_FD, 0) < 0 { return false; }
    }
    if img >= 0 {
        if img == IMAGE_FD {
            if knix_linux_kernel::invoke(knix_linux_kernel::number(72, 25), img as u64, SET_FD_FLAGS) < 0 { return false; }
        } else if knix_linux_kernel::duplicate(img, IMAGE_FD, 0) < 0 { return false; }
    }
    let close_call = knix_linux_kernel::number(3, 57);
    for fd in INPUT_FD { knix_linux_kernel::invoke(close_call, fd as u64); }
    if fast < 0 && img >= 0 { knix_linux_kernel::invoke(close_call, FAST_FD as u64); }
    let first_close = if img >= 0 { (IMAGE_FD + 1) as u64 }
                      else if fast >= 0 { (FAST_FD + 1) as u64 }
                      else { (INPUT_FD + 1) as u64 };
    return knix_linux_kernel::invoke(knix_linux_kernel::number(436, 436), first_close, 0xffffffff) == 0;
}

// Between fork and exec the child uses fixed-size values and direct syscalls.
fn exec_child(path: const u8[:], input: i32, fast_fd: i32, image_fd: i32) {
    if knix_linux_kernel::invoke(knix_linux_kernel::number(109, 154), 0, 0) < 0 || !setup_descriptors(input, fast_fd, image_fd) ||
       knix_linux_host_signal::clear_mask() < 0 { return; }
    for number in 1..(knix_linux_signal::SIGNALS + 1) {
        if number == knix_linux_signal::KILL || number == knix_linux_signal::STOP { continue; }
        let reset = knix_linux_host_signal::reset(number);
        if reset < 0 && reset != knix_linux_trace::ERR_INVAL { return; }
    }
    if !knix_linux_kernel::set_limit(knix_linux_kernel::number(302, 261), RLIMIT_CORE, 0) ||
       !knix_linux_kernel::set_no_new_privileges(knix_linux_kernel::number(157, 167)) { return; }

    let executable = knix_linux_kernel::buffer_address(path);
    let arguments: u64[2] = [executable, 0];
    let environment: u64[1] = [0];
    let argv = knix_linux_kernel::buffer_address(bytes_of(arguments));
    let envp = knix_linux_kernel::buffer_address(bytes_of(environment));
    knix_linux_kernel::invoke(knix_linux_kernel::number(59, 221), executable, argv, envp);
}

fn unmap_fast(fast_map: u64) {
    if fast_map != 0 {
        knix_linux_kernel::invoke(knix_linux_kernel::number(11, 215), fast_map, knix_linux_fast::SHARED_BYTES);
    }
}

struct ImgSha256 {
    h: u32[8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
    buf: u8[64] = [0; 64],
    buf_len: i64 = 0,
    total_len: u64 = 0,
    hw: bool = false,
}

fn sha_rotr(x: u32, n: u32) -> u32 { return (x >> n) | (x << (32 - n)); }

let SHA256_K: u32[64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha_compress_sw(h: u32[8]&, blk: const u8[:]) {
    var w: u32[64] = [0; 64];
    for i in 16 {
        let o = i * 4;
        w[i] = ((blk[o] as u32) << 24) | ((blk[o + 1] as u32) << 16) | ((blk[o + 2] as u32) << 8) | blk[o + 3];
    }
    for i in 16..64 {
        let s0 = sha_rotr(w[i - 15], 7) ^ sha_rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        let s1 = sha_rotr(w[i - 2], 17) ^ sha_rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3];
    var e = h[4]; var f = h[5]; var g = h[6]; var hh = h[7];
    for i in 64 {
        let s1 = sha_rotr(e, 6) ^ sha_rotr(e, 11) ^ sha_rotr(e, 25);
        let ch = (e & f) ^ ((~e) & g);
        let t1 = hh + s1 + ch + SHA256_K[i] + w[i];
        let s0 = sha_rotr(a, 2) ^ sha_rotr(a, 13) ^ sha_rotr(a, 22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

fn sha_compress_blocks(st: ImgSha256&, data: const u8[:], blocks: i64) {
    if blocks <= 0 { return; }
    if st.hw {
        knix_linux_kernel::sha256_blocks(
            knix_linux_kernel::buffer_address(bytes_of(st.h)),
            knix_linux_kernel::buffer_address(data),
            blocks as u64,
        );
        return;
    }
    for i in blocks {
        let o = i * 64;
        sha_compress_sw(st.h, data[o..o + 64]);
    }
}

fn sha_update(st: ImgSha256&, data: const u8[:]) {
    var pos: i64 = 0;
    st.total_len += data.len as u64;
    if st.buf_len > 0 {
        let take = min(64 - st.buf_len, data.len);
        for i in take { st.buf[st.buf_len + i] = data[i]; }
        st.buf_len += take;
        pos += take;
        if st.buf_len == 64 {
            sha_compress_blocks(st, st.buf[..], 1);
            st.buf_len = 0;
        }
    }
    let rem = data.len - pos;
    let blocks = rem / 64;
    if blocks > 0 {
        sha_compress_blocks(st, data[pos..pos + blocks * 64], blocks);
        pos += blocks * 64;
    }
    while pos < data.len {
        st.buf[st.buf_len] = data[pos];
        st.buf_len += 1;
        pos += 1;
    }
}

fn sha_update_u64(st: ImgSha256&, v: u64) {
    let b: u64[1] = [v];
    sha_update(st, bytes_of(b));
}

fn sha_finish_hex(st: ImgSha256&, hex_out: u8[64]&) {
    let bits = st.total_len * 8;
    let one: u8[1] = [0x80];
    sha_update(st, one[..]);
    let pad_zeros = if st.buf_len <= 56 { 56 - st.buf_len } else { 120 - st.buf_len };
    var zeros: u8[64] = [0; 64];
    var left = pad_zeros;
    while left > 0 {
        let step = min(left, 64);
        sha_update(st, zeros[..step]);
        left -= step;
    }
    var len_be: u8[8] = [0; 8];
    for i in 8 { len_be[i] = ((bits >> ((7 - i) * 8)) & 255) as u8; }
    sha_update(st, len_be[..]);
    let digits = "0123456789abcdef";
    for i in 8 {
        let w = st.h[i];
        for n in 8 {
            hex_out[i * 8 + n] = digits[((w >> ((7 - n) * 4)) & 15) as i64];
        }
    }
}

fn append_dec(dst: u8[:], pos: i64&, value: u64) -> bool {
    var tmp: u8[24] = [0; 24];
    var n: i64 = 0;
    var v = value;
    if v == 0 {
        tmp[0] = 48;
        n = 1;
    } else {
        while v > 0 && n < 24 {
            tmp[n] = (48 + (v % 10)) as u8;
            v /= 10;
            n += 1;
        }
    }
    if pos + n >= dst.len { return false; }
    for i in n { dst[pos + i] = tmp[n - 1 - i]; }
    pos += n;
    return true;
}

fn append_bytes(dst: u8[:], pos: i64&, src: const u8[:]) -> bool {
    if pos + src.len >= dst.len { return false; }
    for i in src.len { dst[pos + i] = src[i]; }
    pos += src.len;
    return true;
}

fn verify_cached_fd(fd: i32, euid: u32, expected_size: i64, skip_exec_probe: bool = false) -> bool {
    var mode: u32 = 0;
    var uid: u32 = 0;
    var size: i64 = 0;
    if !(knix_host_file::fstat_uid(fd, mode, uid, size) == 0 &&
         knix_host_file::file_type(mode) == knix_host_file::REGULAR &&
         uid == euid && (mode & 0x92) == 0 && size == expected_size) { return false; }
    if skip_exec_probe { return true; }
    // Verify the backing filesystem allows PROT_EXEC (Docker mounts /dev/shm noexec).
    let probe = knix_linux_kernel::invoke(knix_linux_kernel::number(9, 222), 0, 4096, 5, 2, fd as u64, 0);
    if probe < 0 && probe >= -4095 { return false; }
    let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(11, 215), probe as! u64, 4096);
    return true;
}

fn mappings_cacheable(request: const Startup&, image_len: u64) -> bool {
    if request.count == 0 || request.count > MAX_MAPPINGS as u64 || image_len < 4096 { return false; }
    for i in request.count as i64 {
        let m = request.mappings[i];
        let prefix = m.address & 4095;
        let cp = if m.file_size != 0 { prefix } else { 0 };
        if m.file_offset < cp || m.file_offset > image_len || m.file_size > image_len - m.file_offset {
            return false;
        }
        if request.fast_base != 0 && (m.flags & 1) != 0 && m.file_size > 0 {
            let s0 = m.file_offset - cp;
            let e0 = s0 + cp + m.file_size;
            for j in request.count as i64 {
                if j == i { continue; }
                let o = request.mappings[j];
                if o.file_size == 0 { continue; }
                let op = o.address & 4095;
                let s1 = o.file_offset - op;
                let e1 = s1 + op + o.file_size;
                if s0 < e1 && s1 < e0 { return false; }
            }
        }
    }
    return true;
}

fn pre_patch_image(request: const Startup&, arm64: bool, buf: u8[:]) {
    if request.fast_base == 0 { return; }
    for i in request.count as i64 {
        let m = request.mappings[i];
        if (m.flags & 1) == 0 || m.file_size == 0 { continue; }
        let prefix = m.address & 4095;
        let aligned = m.address - prefix;
        let img_off = (m.file_offset - prefix) as i64;
        let bytes = (prefix + m.file_size) as i64;
        if bytes < 8 || img_off < 0 || img_off + bytes > buf.len { continue; }
        var pos: i64 = 0;
        while pos < bytes {
            let count = min(4096, bytes - pos);
            if count < 8 { break; }
            let slice = buf[img_off + pos..img_off + pos + count];
            let va = aligned + (pos as u64);
            let _ = if arm64 { knix_linux_fast::patch_arm64(slice, va, request.fast_base) }
                    else { knix_linux_fast::patch_x64(slice, va, request.fast_base) };
            if pos + count >= bytes { break; }
            pos += 4080;
        }
    }
}

// Content-addressed immutable shared image cache so concurrent sandboxes share clean code pages.
fn open_cached_image_in(prefix: const u8[:], request: const Startup&, arm64: bool, image: const u8[:],
                        euid: u32, hex: const u8[:]) -> i32 {
    var dir: u8[128] = [0; 128];
    var dpos: i64 = 0;
    if !append_bytes(dir[..], dpos, prefix) || !append_dec(dir[..], dpos, euid) { return -1; }
    dir[dpos] = 0;
    let _ = knix_linux_file::mkdir_at(dir[..dpos + 1], 0x1c0); // 0700
    let dfd = knix_linux_file::open(dir[..dpos + 1],
                                    knix_linux_kernel::CLOSE_ON_EXEC | knix_linux_file::o_directory() | knix_linux_file::o_nofollow());
    if dfd < 0 { return -1; }
    var dmode: u32 = 0;
    var duid: u32 = 0;
    var dsize: i64 = 0;
    let dir_ok = knix_host_file::fstat_uid(dfd, dmode, duid, dsize) == 0 &&
                 knix_host_file::file_type(dmode) == knix_host_file::DIRECTORY &&
                 duid == euid && (dmode & 0x3f) == 0;
    let _ = knix_host_file::close(dfd);
    if !dir_ok { return -1; }

    var final_path: u8[256] = [0; 256];
    var fpos: i64 = 0;
    if !append_bytes(final_path[..], fpos, dir[..dpos]) || !append_bytes(final_path[..], fpos, "/") ||
       !append_bytes(final_path[..], fpos, hex[..]) || !append_bytes(final_path[..], fpos, ".img") { return -1; }
    final_path[fpos] = 0;

    let ro_flags = knix_linux_kernel::CLOSE_ON_EXEC | knix_linux_file::o_nofollow();
    let hit = knix_linux_file::open(final_path[..fpos + 1], ro_flags);
    if hit >= 0 {
        if verify_cached_fd(hit, euid, image.len) { return hit; }
        let _ = knix_host_file::close(hit);
        return -1;
    }

    var tmp_path: u8[256] = [0; 256];
    var tpos: i64 = 0;
    if !append_bytes(tmp_path[..], tpos, dir[..dpos]) || !append_bytes(tmp_path[..], tpos, "/.tmp.") ||
       !append_dec(tmp_path[..], tpos, getpid() as u64) || !append_bytes(tmp_path[..], tpos, ".") ||
       !append_bytes(tmp_path[..], tpos, hex[..16]) { return -1; }
    tmp_path[tpos] = 0;

    let create_flags = knix_linux_file::O_RDWR | knix_linux_file::O_CREAT | knix_linux_file::O_EXCL | ro_flags;
    let tfd = knix_linux_file::open_mode(tmp_path[..tpos + 1], create_flags, 0x180); // 0600
    if tfd >= 0 {
        var wrote_ok = false;
        if request.fast_base != 0 {
            var patched: u8[>..] = [];
            patched.append(image);
            pre_patch_image(request, arm64, patched[..]);
            wrote_ok = knix_linux_file::write_all(tfd, patched[..]) == 0 && knix_linux_file::fchmod(tfd, 0x124) == 0; // 0444
            knix_linux_memory::release_pages(patched[..]);
        } else {
            wrote_ok = knix_linux_file::write_all(tfd, image) == 0 && knix_linux_file::fchmod(tfd, 0x124) == 0;
        }
        let _ = knix_host_file::close(tfd);
        if !wrote_ok || knix_linux_file::rename_at(tmp_path[..tpos + 1], final_path[..fpos + 1]) < 0 {
            let _ = knix_linux_file::unlink_at(tmp_path[..tpos + 1]);
        }
    }

    let opened = knix_linux_file::open(final_path[..fpos + 1], ro_flags);
    if opened >= 0 {
        if verify_cached_fd(opened, euid, image.len) { return opened; }
        let _ = knix_host_file::close(opened);
    }
    return -1;
}

fn open_cached_image(request: const Startup&, arm64: bool, image: const u8[:]) -> i32 {
    if !mappings_cacheable(request, image.len as u64) { return -1; }
    let euid = if g_cache_dir_fd >= 0 { g_cache_dir_euid } else { knix_linux_file::geteuid() };
    if euid == 0xffffffff { return -1; }

    var sha = ImgSha256 { hw: knix_linux_kernel::has_sha2() != 0 };
    sha_update(sha, if g_prehash_valid && g_prehash_len == image.len { "KNIXIMG2" } else { "KNIXIMG1" });
    sha_update_u64(sha, if arm64 { 1 } else { 0 });
    sha_update_u64(sha, request.fast_base);
    sha_update_u64(sha, request.count);
    for i in request.count as i64 {
        let m = request.mappings[i];
        sha_update_u64(sha, m.address);
        sha_update_u64(sha, m.memory_size);
        sha_update_u64(sha, m.file_offset);
        sha_update_u64(sha, m.file_size);
        sha_update_u64(sha, m.flags);
    }
    if g_prehash_valid && g_prehash_len == image.len {
        sha_update(sha, g_prehash_hex[..]);
    } else {
        sha_update(sha, image);
    }
    var hex: u8[64] = [0; 64];
    sha_finish_hex(sha, hex);

    if g_cache_dir_fd >= 0 {
        var rel: u8[80] = [0; 80];
        var rpos: i64 = 0;
        if append_bytes(rel[..], rpos, hex[..]) && append_bytes(rel[..], rpos, ".img") {
            rel[rpos] = 0;
            let ro_flags = knix_linux_kernel::CLOSE_ON_EXEC | knix_linux_file::o_nofollow();
            let hit = knix_linux_file::open_at(g_cache_dir_fd, rel[..rpos + 1], ro_flags);
            if hit >= 0 {
                if verify_cached_fd(hit, euid, image.len, g_cache_dir_exec_probed) {
                    return hit;
                }
                let _ = knix_host_file::close(hit);
            }
        }
    }

    let shm = open_cached_image_in("/dev/shm/.knix-img-", request, arm64, image, euid, hex[..]);
    if shm >= 0 { return shm; }
    return open_cached_image_in("/tmp/.knix-img-", request, arm64, image, euid, hex[..]);
}

fn spawn<Fork>(path: const u8[:], request: const Startup&, arm64: bool, image: const u8[:], stack: const u8[:],
                files: const u8[:], fast_map: u64&, fork: Fork) -> i32 {
    fast_map = 0;
    let input = knix_linux_file::memfd("knix-startup\x00");
    if input < 0 { return input; }
    defer knix_host_file::close(input);

    var fast_fd: i32 = -1;
    var mapped: u64 = 0;
    defer { if fast_fd >= 0 { knix_host_file::close(fast_fd); } }
    if request.fast_base != 0 {
        fast_fd = knix_linux_file::memfd("knix-fast\x00");
        if fast_fd < 0 { return fast_fd; }
        if knix_linux_kernel::invoke(knix_linux_kernel::number(77, 46), fast_fd as u64, knix_linux_fast::SHARED_BYTES) < 0 {
            return knix_linux_trace::ERR_IO;
        }
        let addr = knix_linux_kernel::invoke(knix_linux_kernel::number(9, 222), 0, knix_linux_fast::SHARED_BYTES,
                                             3, 1, fast_fd as u64, 0); // PROT_READ|PROT_WRITE, MAP_SHARED
        if addr < 0 && addr >= -4095 { return addr as i32; }
        mapped = addr as! u64;
    }

    let image_fd = open_cached_image(request, arm64, image);
    defer { if image_fd >= 0 { knix_host_file::close(image_fd); } }

    var req = request;
    req.image_cached = if image_fd >= 0 { 1 } else { 0 };
    let header: Startup[1] = [req];
    var written = knix_linux_file::write_all(input, bytes_of(header));
    if written == 0 && image_fd < 0 { written = knix_linux_file::write_all(input, image); }
    if written == 0 { written = knix_linux_file::write_all(input, stack); }
    if written == 0 { written = knix_linux_file::write_all(input, files); }
    if written < 0 {
        unmap_fast(mapped);
        return written;
    }
    let sealed = knix_linux_file::add_seals(input, knix_linux_file::SNAPSHOT_SEALS);
    if sealed < 0 {
        unmap_fast(mapped);
        return sealed;
    }
    let pid = fork();
    if pid == 0 {
        exec_child(path, input, fast_fd, image_fd);
        exit_child(WORKER_ERROR);
    }
    if pid < 0 {
        unmap_fast(mapped);
        return pid;
    }
    fast_map = mapped;
    return pid;
}

fn start<Fork>(request: Startup&, arm64: bool, entry: u64, image: const u8[:], stack: const u8[:],
                files: const u8[:], deadline: i64, fast_map: u64&, fork: Fork) -> i64 {
    fast_map = 0;
    if image.len == 0 || image.len > MAX_IMAGE || files.len > MAX_FILE_BYTES || stack.len == 0 {
        return knix_linux_trace::ERR_INVAL;
    }
    request.parent = getpid() as u64;
    request.image_bytes = image.len as u64;
    request.stack_bytes = stack.len as u64;
    request.file_bytes = files.len as u64;

    if g_cached_worker_path_len > 0 {
        let pid = spawn(g_cached_worker_path[..g_cached_worker_path_len], request, arm64, image, stack, files, fast_map, fork);
        if pid < 0 { return pid; }
        var status: i32 = 0;
        var result = knix_linux_trace::wait(pid, deadline, status);
        if result == 0 && knix_linux_trace::terminated(status) {
            unmap_fast(fast_map);
            fast_map = 0;
            return ERR_NOEXEC;
        }
        if result == 0 {
            if knix_linux_trace::stopped(status) && knix_linux_trace::trace_event(status) == 0 &&
               knix_linux_trace::stop_signal(status) == knix_linux_signal::TRAP &&
               knix_linux_signal::is_bootstrap_trap(pid, arm64) {
                result = knix_linux_syscall::start(pid, arm64, entry, request.stack_pointer);
            } else {
                result = ERR_NOEXEC;
            }
        }
        if result < 0 {
            knix_linux_trace::stop(pid);
            unmap_fast(fast_map);
            fast_map = 0;
            return result;
        }
        return pid;
    }

    var path: u8[PATH_BYTES] = [0; PATH_BYTES];
    let length = worker_path(path[..]);
    if length < 0 { return length; }
    let pid = spawn(path[..length], request, arm64, image, stack, files, fast_map, fork);
    if pid < 0 { return pid; }

    var status: i32 = 0;
    var result = knix_linux_trace::wait(pid, deadline, status);
    // wait has already reaped a worker that exited before reaching the trap.
    if result == 0 && knix_linux_trace::terminated(status) {
        unmap_fast(fast_map);
        fast_map = 0;
        return ERR_NOEXEC;
    }
    if result == 0 {
        if knix_linux_trace::stopped(status) && knix_linux_trace::trace_event(status) == 0 &&
           knix_linux_trace::stop_signal(status) == knix_linux_signal::TRAP &&
           knix_linux_signal::is_bootstrap_trap(pid, arm64) {
            result = knix_linux_syscall::start(pid, arm64, entry, request.stack_pointer);
        } else {
            result = ERR_NOEXEC;
        }
    }
    if result < 0 {
        knix_linux_trace::stop(pid);
        unmap_fast(fast_map);
        fast_map = 0;
        return result;
    }
    return pid;
}
