namespace knix_snapshot_domain;

// Pure DDD Domain bounded context for Knix Checkpoint / Restore & Golden Snapshots.
// Zero external imports (no std, no os, no cross-context imports) — 100% CBMC-verifiable.

let SNAPSHOT_MAGIC: u64 = 0x50414e5358494e4b; // "KNIXSNAP" little-endian
let SNAPSHOT_VERSION: u32 = 1;
let SNAPSHOT_HEADER_BYTES: u64 = 96;
let SNAPSHOT_PAGE_SIZE: u32 = 4096;
let SNAPSHOT_ARCH_X86_64: u16 = 62;
let SNAPSHOT_ARCH_AARCH64: u16 = 183;

let SNAPSHOT_MAX_PROCS: u32 = 64;
let SNAPSHOT_MAX_REGIONS: u32 = 1024;
let SNAPSHOT_MAX_PAGES: u32 = 65536;          // 256 MiB max guest RAM per snapshot
let SNAPSHOT_MAX_FDS: u32 = 256;
let SNAPSHOT_MAX_MOUNTS: u32 = 64;
let SNAPSHOT_MAX_PAYLOAD_BYTES: u64 = 301989888; // 288 MiB hard upper bound

let SNAPSHOT_USER_MIN_ADDR: u64 = 0x10000;
let SNAPSHOT_USER_MAX_ADDR: u64 = 0x7ffffffff000;

let SNAPSHOT_FD_STDIO: u8 = 0;
let SNAPSHOT_FD_REGFILE: u8 = 1;
let SNAPSHOT_FD_PIPE: u8 = 2;
let SNAPSHOT_FD_VIRTUAL: u8 = 3;
let SNAPSHOT_FD_EXTERNAL_SOCKET: u8 = 4;

enum SnapshotError {
    Ok,
    BadMagic,
    UnsupportedVersion,
    ArchMismatch,
    FeatureMismatch,
    BadPageSize,
    BoundsExceeded,
    DigestMismatch,
    UnalignedPage,
    UnsafeMountPath,
    ActiveExternalSocket,
    PolicyNotApplied,
}

struct SnapshotHeader {
    magic: u64 = 0,
    version: u32 = 0,
    arch: u16 = 0,
    flags: u16 = 0,
    page_size: u32 = 0,
    cpu_features_hash: u64 = 0,
    num_procs: u32 = 0,
    num_regions: u32 = 0,
    num_pages: u32 = 0,
    num_fds: u32 = 0,
    num_mounts: u32 = 0,
    payload_len: u64 = 0,
    sha256: u8[32] = [0; 32],
}

fn is_supported_arch(arch: u16) -> bool {
    return arch == SNAPSHOT_ARCH_X86_64 || arch == SNAPSHOT_ARCH_AARCH64;
}

// Fail-closed snapshot header & bounds validator.
fn validate_header(hdr: const SnapshotHeader&, host_arch: u16, host_page_size: u32,
                   host_features: u64, total_file_len: u64) -> SnapshotError {
    if hdr.magic != SNAPSHOT_MAGIC { return .BadMagic; }
    if hdr.version != SNAPSHOT_VERSION { return .UnsupportedVersion; }
    if !is_supported_arch(hdr.arch) || hdr.arch != host_arch { return .ArchMismatch; }
    if hdr.page_size != SNAPSHOT_PAGE_SIZE || host_page_size != SNAPSHOT_PAGE_SIZE { return .BadPageSize; }
    if hdr.cpu_features_hash == 0 || hdr.cpu_features_hash != host_features { return .FeatureMismatch; }
    if hdr.num_procs == 0 || hdr.num_procs > SNAPSHOT_MAX_PROCS { return .BoundsExceeded; }
    if hdr.num_regions > SNAPSHOT_MAX_REGIONS { return .BoundsExceeded; }
    if hdr.num_pages > SNAPSHOT_MAX_PAGES { return .BoundsExceeded; }
    if hdr.num_fds > SNAPSHOT_MAX_FDS { return .BoundsExceeded; }
    if hdr.num_mounts > SNAPSHOT_MAX_MOUNTS { return .BoundsExceeded; }
    if hdr.payload_len == 0 || hdr.payload_len > SNAPSHOT_MAX_PAYLOAD_BYTES { return .BoundsExceeded; }
    if total_file_len < SNAPSHOT_HEADER_BYTES { return .BoundsExceeded; }
    if total_file_len - SNAPSHOT_HEADER_BYTES != hdr.payload_len { return .BoundsExceeded; }
    return .Ok;
}

// Fail-closed 4 KiB page entry validator: page-aligned, inside user VA space, no offset overflow.
fn validate_page_entry(vaddr: u64, perms: u32, data_off: u64, payload_len: u64) -> SnapshotError {
    let ps: u64 = SNAPSHOT_PAGE_SIZE;
    if (vaddr & (ps - 1)) != 0 { return .UnalignedPage; }
    if vaddr < SNAPSHOT_USER_MIN_ADDR || vaddr > SNAPSHOT_USER_MAX_ADDR - ps { return .BoundsExceeded; }
    if perms > 7 { return .BoundsExceeded; }
    if payload_len > SNAPSHOT_MAX_PAYLOAD_BYTES { return .BoundsExceeded; }
    if data_off > payload_len || payload_len - data_off < ps { return .BoundsExceeded; }
    return .Ok;
}

// Fail-closed guest mount path validator: absolute, no NUL/backslash/"//"/".." traversal.
fn validate_mount_path(path: const u8[:]) -> SnapshotError {
    if path.len == 0 || path.len > 4095 || path[0] != 47 { return .UnsafeMountPath; }
    for i in path.len {
        let c = path[i];
        if c == 0 || c == 92 || c < 0x20 || c == 0x7f { return .UnsafeMountPath; }
        if c == 47 && i + 1 < path.len && path[i + 1] == 47 { return .UnsafeMountPath; }
        if c == 46 {
            let prev_slash = i > 0 && path[i - 1] == 47;
            if prev_slash && i + 1 < path.len && path[i + 1] == 46 {
                let next_end = i + 2 == path.len || path[i + 2] == 47;
                if next_end { return .UnsafeMountPath; }
            }
        }
    }
    return .Ok;
}

// Fail-closed FD snapshotability guard: active external TCP/UDP sockets MUST be rejected.
fn validate_fd_kind(kind_tag: u8, is_external_socket: bool) -> SnapshotError {
    if is_external_socket || kind_tag == SNAPSHOT_FD_EXTERNAL_SOCKET {
        return .ActiveExternalSocket;
    }
    if kind_tag > SNAPSHOT_FD_VIRTUAL { return .BoundsExceeded; }
    return .Ok;
}

// Enforce knix_sandbox_net.tla invariant: sandbox/seccomp/net policy MUST be applied BEFORE guest resume.
fn validate_restore_order(policy_applied: bool, sandbox_locked: bool) -> SnapshotError {
    if !policy_applied || !sandbox_locked { return .PolicyNotApplied; }
    return .Ok;
}

// Constant-time 32-byte SHA-256 digest comparison (prevents timing leaks & partial prefix matches).
fn const_time_digest_eq(a: const u8[32]&, b: const u8[32]&) -> bool {
    var diff: u8 = 0;
    for i in 32 {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}
