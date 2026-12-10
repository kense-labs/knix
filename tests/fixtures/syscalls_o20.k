import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.elf64;
import knix_core.shim.linux_x86_64.syscall;

let CWD: u64 = 0xffffff9c;
let O_RDONLY: u64 = 0;
let O_RDWR: u64 = 2;
let O_CREAT: u64 = 0x40;
let O_TRUNC: u64 = 0x200;
let O_DIRECTORY: u64 = 0x10000;

let PROT_RW: u64 = 3;
let MAP_PRIVATE_ANON: u64 = 0x22;

let MREMAP_MAYMOVE: u64 = 1;
let MREMAP_FIXED: u64 = 2;
let MREMAP_DONTUNMAP: u64 = 4;

let MADV_NORMAL: u64 = 0;
let MADV_WILLNEED: u64 = 3;
let MADV_DONTNEED: u64 = 4;
let MADV_FREE: u64 = 8;

let RWF_APPEND: u64 = 0x10;
let FALLOC_FL_KEEP_SIZE: u64 = 1;
let AT_EMPTY_PATH: u64 = 0x1000;

let RESOLVE_NO_MAGICLINKS: u64 = 0x02;
let RESOLVE_NO_SYMLINKS: u64 = 0x04;
let RESOLVE_BENEATH: u64 = 0x08;
let RESOLVE_IN_ROOT: u64 = 0x10;

let RLIMIT_CPU: u64 = 0;
let RLIMIT_DATA: u64 = 2;
let RLIMIT_NPROC: u64 = 6;
let RLIMIT_MEMLOCK: u64 = 8;
let RLIMIT_AS: u64 = 9;

extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);
extern fn knix_o20_sig_handler() -> u64;
extern fn knix_o20_sig_restorer() -> u64;
extern fn knix_o20_sig_count() -> u64;

fn address(data: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(data); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0, f: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, f);
}

fn check_brk() -> i32 {
    let b0 = call(knix_abi::SYS_BRK, 0);
    if b0 <= 0 { return 10; }
    let base = b0 as u64;
    if call(knix_abi::SYS_BRK, base + 8192) != ((base + 8192) as i64) { return 11; }
    knix_fixture_copy_memory(base, address("knix-brk"), 8);
    var rb: u8[8] = [0; 8];
    knix_fixture_copy_memory(address(rb[..]), base, 8);
    if rb[..] != "knix-brk" { return 12; }
    if call(knix_abi::SYS_BRK, base + 4096) != ((base + 4096) as i64) { return 13; }
    if call(knix_abi::SYS_BRK, base - 4096) != ((base + 4096) as i64) { return 14; }
    if call(knix_abi::SYS_BRK, base) != b0 { return 15; }

    let pid = call(knix_abi::SYS_FORK);
    if pid < 0 { return 16; }
    if pid == 0 {
        let lim: u64[2] = [4096, 4096];
        if call(knix_abi::SYS_SETRLIMIT, RLIMIT_DATA, address(bytes_of(lim))) != 0 { call(knix_abi::SYS_EXIT_GROUP, 17); }
        let cb0 = call(knix_abi::SYS_BRK, 0) as u64;
        if call(knix_abi::SYS_BRK, cb0 + 4096) != ((cb0 + 4096) as i64) { call(knix_abi::SYS_EXIT_GROUP, 18); }
        if call(knix_abi::SYS_BRK, cb0 + 8192) != ((cb0 + 4096) as i64) { call(knix_abi::SYS_EXIT_GROUP, 19); }
        call(knix_abi::SYS_EXIT_GROUP, 0);
    }
    var st: u32[1] = [0];
    if call(knix_abi::SYS_WAIT4, pid as u64, address(bytes_of(st))) != pid || st[0] != 0 { return 20; }
    return 0;
}

fn check_mremap_madvise() -> i32 {
    let p = call(knix_abi::SYS_MMAP, 0, 8192, PROT_RW, MAP_PRIVATE_ANON, 0xffffffffffffffff, 0);
    if p < 0 { return 21; }
    let pa = p as u64;
    knix_fixture_copy_memory(pa, address("MREMAP01"), 8);
    knix_fixture_copy_memory(pa + 4096, address("PAGE2END"), 8);
    // Shrink in-place 8192 -> 4096.
    if call(knix_abi::SYS_MREMAP, pa, 8192, 4096, 0, 0) != p { return 22; }
    // Grow in-place 4096 -> 8192.
    if call(knix_abi::SYS_MREMAP, pa, 4096, 8192, 0, 0) != p { return 23; }
    var rb: u8[8] = [0; 8];
    knix_fixture_copy_memory(address(rb[..]), pa, 8);
    if rb[..] != "MREMAP01" { return 24; }
    // Map blocker immediately after pa + 8192 so in-place grow cannot fit.
    let blk = call(knix_abi::SYS_MMAP, pa + 8192, 4096, PROT_RW, MAP_PRIVATE_ANON | 0x10, 0xffffffffffffffff, 0);
    if blk < 0 { return 25; }
    if call(knix_abi::SYS_MREMAP, pa, 8192, 12288, 0, 0) != knix_abi::ERR_NOMEM { return 26; }
    let p2 = call(knix_abi::SYS_MREMAP, pa, 8192, 12288, MREMAP_MAYMOVE, 0);
    if p2 < 0 || p2 == p { return 27; }
    knix_fixture_copy_memory(address(rb[..]), p2 as u64, 8);
    if rb[..] != "MREMAP01" { return 28; }
    // Fixed move to a known free arena slot.
    let probe = call(knix_abi::SYS_MMAP, 0, 4096, PROT_RW, MAP_PRIVATE_ANON, 0xffffffffffffffff, 0);
    if probe < 0 || call(knix_abi::SYS_MUNMAP, probe as u64, 4096) != 0 { return 29; }
    let p3 = call(knix_abi::SYS_MREMAP, p2 as u64, 12288, 4096, MREMAP_MAYMOVE | MREMAP_FIXED, probe as u64);
    if p3 != probe { return 30; }
    knix_fixture_copy_memory(address(rb[..]), p3 as u64, 8);
    if rb[..] != "MREMAP01" { return 31; }
    // MREMAP_DONTUNMAP: moves payload to p4 while keeping p3 mapped and zeroed.
    let p4 = call(knix_abi::SYS_MREMAP, p3 as u64, 4096, 4096, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, 0);
    if p4 < 0 || p4 == p3 { return 32; }
    knix_fixture_copy_memory(address(rb[..]), p4 as u64, 8);
    if rb[..] != "MREMAP01" { return 33; }
    var zb: u8[8] = [1; 8];
    knix_fixture_copy_memory(address(zb[..]), p3 as u64, 8);
    for b in zb { if b != 0 { return 34; } }

    // madvise on p4.
    if call(knix_abi::SYS_MADVISE, p4 as u64, 4096, MADV_NORMAL) != 0 ||
       call(knix_abi::SYS_MADVISE, p4 as u64, 4096, MADV_WILLNEED) != 0 ||
       call(knix_abi::SYS_MADVISE, p4 as u64, 4096, MADV_FREE) != 0 ||
       call(knix_abi::SYS_MADVISE, p4 as u64, 4096, 999) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_MADVISE, (p4 as u64) + 1, 4096, MADV_NORMAL) != knix_abi::ERR_INVAL { return 35; }
    if call(knix_abi::SYS_MADVISE, p4 as u64, 4096, MADV_DONTNEED) != 0 { return 36; }
    var mb: u8[8] = [1; 8];
    knix_fixture_copy_memory(address(mb[..]), p4 as u64, 8);
    for b in mb { if b != 0 { return 37; } }

    call(knix_abi::SYS_MUNMAP, blk as u64, 4096);
    call(knix_abi::SYS_MUNMAP, p3 as u64, 4096);
    call(knix_abi::SYS_MUNMAP, p4 as u64, 4096);
    return 0;
}

fn check_io_and_splice() -> i32 {
    let io_path = "/work/o20-io.bin\0";
    let cfd = call(knix_abi::SYS_CREAT, address(io_path), 0x1a4);
    if cfd < 0 { return 40; }
    var dummy: u8[4] = [0; 4];
    if call(knix_abi::SYS_READ, cfd as u64, address(dummy[..]), 4) != knix_abi::ERR_BADF {
        call(knix_abi::SYS_CLOSE, cfd as u64);
        return 41;
    }
    call(knix_abi::SYS_CLOSE, cfd as u64);

    let fd = call(knix_abi::SYS_OPENAT, CWD, address(io_path), O_RDWR, 0);
    if fd < 0 { return 42; }
    defer call(knix_abi::SYS_CLOSE, fd as u64);

    // pwritev + preadv at explicit offset 4 (must not change fd offset 0).
    let wiov: u64[4] = [address("hello-"), 6, address("world!"), 6];
    if call(knix_abi::SYS_PWRITEV, fd as u64, address(bytes_of(wiov)), 2, 4, 0) != 12 { return 43; }
    if call(knix_abi::SYS_LSEEK, fd as u64, 0, 1) != 0 { return 44; }
    var r1: u8[5] = [0; 5];
    var r2: u8[7] = [0; 7];
    let riov: u64[4] = [address(r1[..]), 5, address(r2[..]), 7];
    if call(knix_abi::SYS_PREADV, fd as u64, address(bytes_of(riov)), 2, 4, 0) != 12 ||
       r1[..] != "hello" || r2[..] != "-world!" ||
       call(knix_abi::SYS_LSEEK, fd as u64, 0, 1) != 0 { return 45; }

    // pwritev2(offset=-1, RWF_APPEND) appends at EOF (16 -> 19) and updates offset.
    let aiov: u64[2] = [address("END"), 3];
    if call(knix_abi::SYS_PWRITEV2, fd as u64, address(bytes_of(aiov)), 1, 0xffffffffffffffff, 0, RWF_APPEND) != 3 { return 46; }
    if call(knix_abi::SYS_LSEEK, fd as u64, 0, 1) != 19 { return 47; }
    // preadv2(offset=-1, flags=0) uses and advances current offset; invalid flag -> EOPNOTSUPP.
    if call(knix_abi::SYS_LSEEK, fd as u64, 4, 0) != 4 { return 48; }
    var r3: u8[6] = [0; 6];
    let r3iov: u64[2] = [address(r3[..]), 6];
    if call(knix_abi::SYS_PREADV2, fd as u64, address(bytes_of(r3iov)), 1, 0xffffffffffffffff, 0, 0) != 6 ||
       r3[..] != "hello-" || call(knix_abi::SYS_LSEEK, fd as u64, 0, 1) != 10 { return 49; }
    if call(knix_abi::SYS_PREADV2, fd as u64, address(bytes_of(r3iov)), 1, 0, 0, 0x8000) != knix_abi::ERR_OPNOTSUPP { return 50; }

    // fallocate + fadvise64 + sync + syncfs.
    if call(knix_abi::SYS_FALLOCATE, fd as u64, 0, 0, 64) != 0 ||
       call(knix_abi::SYS_LSEEK, fd as u64, 0, 2) != 64 { return 51; }
    if call(knix_abi::SYS_FALLOCATE, fd as u64, FALLOC_FL_KEEP_SIZE, 64, 64) != 0 ||
       call(knix_abi::SYS_LSEEK, fd as u64, 0, 2) != 64 { return 52; }
    if call(knix_abi::SYS_FALLOCATE, fd as u64, 2, 0, 8) != knix_abi::ERR_OPNOTSUPP { return 53; }
    if call(knix_abi::SYS_FADVISE64, fd as u64, 0, 64, 0) != 0 ||
       call(knix_abi::SYS_FADVISE64, fd as u64, 0, 64, 99) != knix_abi::ERR_INVAL { return 54; }
    if call(knix_abi::SYS_SYNC) != 0 || call(knix_abi::SYS_SYNCFS, fd as u64) != 0 ||
       call(knix_abi::SYS_SYNCFS, 999) != knix_abi::ERR_BADF { return 55; }

    // fallocate on memfd respects F_SEAL_GROW.
    let mfd = call(knix_abi::SYS_MEMFD_CREATE, address("o20-mfd\0"), 2);
    if mfd < 0 { return 56; }
    defer call(knix_abi::SYS_CLOSE, mfd as u64);
    if call(knix_abi::SYS_FALLOCATE, mfd as u64, 0, 0, 32) != 0 ||
       call(knix_abi::SYS_LSEEK, mfd as u64, 0, 2) != 32 { return 57; }
    if call(knix_abi::SYS_FCNTL, mfd as u64, 1033, 4) != 0 ||
       call(knix_abi::SYS_FALLOCATE, mfd as u64, 0, 0, 64) != knix_abi::ERR_PERM { return 58; }

    // splice: file -> pipe -> pipe -> file (with explicit out_off).
    var p: i32[2] = [-1, -1];
    var q: i32[2] = [-1, -1];
    if call(knix_abi::SYS_PIPE2, address(bytes_of(p)), 0) != 0 ||
       call(knix_abi::SYS_PIPE2, address(bytes_of(q)), 0) != 0 { return 59; }
    defer call(knix_abi::SYS_CLOSE, p[0] as u64);
    defer call(knix_abi::SYS_CLOSE, p[1] as u64);
    defer call(knix_abi::SYS_CLOSE, q[0] as u64);
    defer call(knix_abi::SYS_CLOSE, q[1] as u64);
    if call(knix_abi::SYS_FADVISE64, p[0] as u64, 0, 0, 0) != knix_abi::ERR_SPIPE { return 60; }

    let s_in = call(knix_abi::SYS_OPENAT, CWD, address("/work/o20-sp-in.bin\0"), O_RDWR | O_CREAT | O_TRUNC, 0x1a4);
    let s_out = call(knix_abi::SYS_OPENAT, CWD, address("/work/o20-sp-out.bin\0"), O_RDWR | O_CREAT | O_TRUNC, 0x1a4);
    if s_in < 0 || s_out < 0 { return 61; }
    defer call(knix_abi::SYS_CLOSE, s_in as u64);
    defer call(knix_abi::SYS_CLOSE, s_out as u64);
    if call(knix_abi::SYS_WRITE, s_in as u64, address("splice-payload!"), 15) != 15 ||
       call(knix_abi::SYS_LSEEK, s_in as u64, 0, 0) != 0 { return 62; }
    if call(knix_abi::SYS_SPLICE, s_in as u64, 0, p[1] as u64, 0, 15, 0) != 15 ||
       call(knix_abi::SYS_LSEEK, s_in as u64, 0, 1) != 15 { return 63; }
    if call(knix_abi::SYS_SPLICE, p[0] as u64, 0, q[1] as u64, 0, 15, 0) != 15 { return 64; }
    var out_off: u64[1] = [4];
    if call(knix_abi::SYS_SPLICE, q[0] as u64, 0, s_out as u64, address(bytes_of(out_off)), 15, 0) != 15 ||
       out_off[0] != 19 || call(knix_abi::SYS_LSEEK, s_out as u64, 0, 1) != 0 { return 65; }
    var sb: u8[15] = [0; 15];
    if call(knix_abi::SYS_PREAD64, s_out as u64, address(sb[..]), 15, 4) != 15 || sb[..] != "splice-payload!" { return 66; }
    if call(knix_abi::SYS_SPLICE, s_in as u64, 0, s_out as u64, 0, 1, 0) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_SPLICE, p[0] as u64, address(bytes_of(out_off)), s_out as u64, 0, 1, 0) != knix_abi::ERR_SPIPE {
        return 67;
    }
    return 0;
}

fn check_openat2() -> i32 {
    call(knix_abi::SYS_MKDIRAT, CWD, address("/work/o20-sub\0"), 0x1ed);
    let inner = call(knix_abi::SYS_OPENAT, CWD, address("/work/o20-sub/inner.txt\0"), O_RDWR | O_CREAT | O_TRUNC, 0x1a4);
    if inner < 0 { return 70; }
    call(knix_abi::SYS_WRITE, inner as u64, address("ok"), 2);
    call(knix_abi::SYS_CLOSE, inner as u64);
    call(knix_abi::SYS_UNLINKAT, CWD, address("/work/o20-link\0"), 0);
    if call(knix_abi::SYS_SYMLINKAT, address("/work/o20-sub/inner.txt\0"), CWD, address("/work/o20-link\0")) != 0 { return 71; }

    let dfd = call(knix_abi::SYS_OPENAT, CWD, address("/work/o20-sub\0"), O_RDONLY | O_DIRECTORY, 0);
    if dfd < 0 { return 72; }
    defer call(knix_abi::SYS_CLOSE, dfd as u64);

    let how_beneath: u64[3] = [O_RDONLY, 0, RESOLVE_BENEATH];
    let f1 = call(knix_abi::SYS_OPENAT2, dfd as u64, address("inner.txt\0"), address(bytes_of(how_beneath)), 24);
    if f1 < 0 { return 73; }
    call(knix_abi::SYS_CLOSE, f1 as u64);
    if call(knix_abi::SYS_OPENAT2, dfd as u64, address("../o20-io.bin\0"), address(bytes_of(how_beneath)), 24) != knix_abi::ERR_XDEV ||
       call(knix_abi::SYS_OPENAT2, dfd as u64, address("/work/o20-io.bin\0"), address(bytes_of(how_beneath)), 24) != knix_abi::ERR_XDEV {
        return 74;
    }

    let how_in_root: u64[3] = [O_RDONLY, 0, RESOLVE_IN_ROOT];
    let f2 = call(knix_abi::SYS_OPENAT2, dfd as u64, address("../../inner.txt\0"), address(bytes_of(how_in_root)), 24);
    if f2 < 0 { return 75; }
    call(knix_abi::SYS_CLOSE, f2 as u64);

    let how_nosym: u64[3] = [O_RDONLY, 0, RESOLVE_NO_SYMLINKS];
    if call(knix_abi::SYS_OPENAT2, CWD, address("/work/o20-link\0"), address(bytes_of(how_nosym)), 24) != knix_abi::ERR_LOOP { return 76; }
    let how_nomagic: u64[3] = [O_RDONLY, 0, RESOLVE_NO_MAGICLINKS];
    if call(knix_abi::SYS_OPENAT2, CWD, address("/proc/self/exe\0"), address(bytes_of(how_nomagic)), 24) != knix_abi::ERR_LOOP { return 77; }

    let how_bad_ext: u64[4] = [O_RDONLY, 0, 0, 1];
    if call(knix_abi::SYS_OPENAT2, dfd as u64, address("inner.txt\0"), address(bytes_of(how_bad_ext)), 32) != knix_abi::ERR_2BIG { return 78; }
    let how_zero_ext: u64[4] = [O_RDONLY, 0, 0, 0];
    let f3 = call(knix_abi::SYS_OPENAT2, dfd as u64, address("inner.txt\0"), address(bytes_of(how_zero_ext)), 32);
    if f3 < 0 { return 79; }
    call(knix_abi::SYS_CLOSE, f3 as u64);

    let how_conflict: u64[3] = [O_RDONLY, 0, RESOLVE_BENEATH | RESOLVE_IN_ROOT];
    if call(knix_abi::SYS_OPENAT2, dfd as u64, address("inner.txt\0"), address(bytes_of(how_conflict)), 24) != knix_abi::ERR_INVAL { return 80; }
    return 0;
}

fn check_pause_and_limits() -> i32 {
    // pause woken by ITIMER_REAL -> -EINTR.
    let act: u64[4] = [knix_o20_sig_handler(), 0x04000000, knix_o20_sig_restorer(), 0];
    if call(knix_abi::SYS_RT_SIGACTION, 14, address(bytes_of(act)), 0, 8) != 0 { return 81; }
    let itv: u64[4] = [0, 0, 0, 30000];
    if call(knix_abi::SYS_SETITIMER, 0, address(bytes_of(itv)), 0) != 0 { return 82; }
    if call(knix_abi::SYS_PAUSE) != knix_abi::ERR_INTR || knix_o20_sig_count() < 1 { return 83; }

    // Extended RLIMITs (CPU, MEMLOCK, NPROC, AS).
    let pid = call(knix_abi::SYS_FORK);
    if pid < 0 { return 84; }
    if pid == 0 {
        var r: u64[2] = [0, 0];
        if call(knix_abi::SYS_GETRLIMIT, RLIMIT_CPU, address(bytes_of(r))) != 0 ||
           call(knix_abi::SYS_GETRLIMIT, RLIMIT_MEMLOCK, address(bytes_of(r))) != 0 { call(knix_abi::SYS_EXIT_GROUP, 85); }
        let nproc_lim: u64[2] = [1, 1];
        if call(knix_abi::SYS_SETRLIMIT, RLIMIT_NPROC, address(bytes_of(nproc_lim))) != 0 { call(knix_abi::SYS_EXIT_GROUP, 86); }
        if call(knix_abi::SYS_FORK) != knix_abi::ERR_AGAIN { call(knix_abi::SYS_EXIT_GROUP, 87); }
        let as_lim: u64[2] = [4096, 4096];
        if call(knix_abi::SYS_SETRLIMIT, RLIMIT_AS, address(bytes_of(as_lim))) != 0 { call(knix_abi::SYS_EXIT_GROUP, 88); }
        if call(knix_abi::SYS_MMAP, 0, 8192, PROT_RW, MAP_PRIVATE_ANON, 0xffffffffffffffff, 0) != knix_abi::ERR_NOMEM {
            call(knix_abi::SYS_EXIT_GROUP, 89);
        }
        call(knix_abi::SYS_EXIT_GROUP, 0);
    }
    var st: u32[1] = [0];
    if call(knix_abi::SYS_WAIT4, pid as u64, address(bytes_of(st))) != pid || st[0] != 0 { return 90; }
    return 0;
}

fn check_execveat() -> i32 {
    let argv: u64[3] = [address("/tools/o20-self\0"), address("after-exec\0"), 0];
    // /work and memfd must remain noexec via execveat.
    if call(knix_abi::SYS_EXECVEAT, CWD, address("/work/o20-io.bin\0"), address(bytes_of(argv)), 0, 0) != knix_abi::ERR_ACCES {
        return 91;
    }
    let mfd = call(knix_abi::SYS_MEMFD_CREATE, address("o20-exec\0"), 0);
    if mfd < 0 { return 92; }
    defer call(knix_abi::SYS_CLOSE, mfd as u64);
    if call(knix_abi::SYS_EXECVEAT, mfd as u64, address("\0"), address(bytes_of(argv)), 0, AT_EMPTY_PATH) != knix_abi::ERR_ACCES {
        return 93;
    }

    // execveat with relative dirfd (/tools + "o20-self").
    let c1 = call(knix_abi::SYS_FORK);
    if c1 < 0 { return 94; }
    if c1 == 0 {
        let tfd = call(knix_abi::SYS_OPENAT, CWD, address("/tools\0"), O_RDONLY | O_DIRECTORY, 0);
        if tfd < 0 { call(knix_abi::SYS_EXIT_GROUP, 95); }
        call(knix_abi::SYS_EXECVEAT, tfd as u64, address("o20-self\0"), address(bytes_of(argv)), 0, 0);
        call(knix_abi::SYS_EXIT_GROUP, 96);
    }
    var st1: u32[1] = [0];
    if call(knix_abi::SYS_WAIT4, c1 as u64, address(bytes_of(st1))) != c1 || st1[0] != (77 << 8) { return 97; }

    // execveat with AT_EMPTY_PATH on open fd to /tools/o20-self.
    let c2 = call(knix_abi::SYS_FORK);
    if c2 < 0 { return 98; }
    if c2 == 0 {
        let efd = call(knix_abi::SYS_OPENAT, CWD, address("/tools/o20-self\0"), O_RDONLY, 0);
        if efd < 0 { call(knix_abi::SYS_EXIT_GROUP, 99); }
        call(knix_abi::SYS_EXECVEAT, efd as u64, address("\0"), address(bytes_of(argv)), 0, AT_EMPTY_PATH);
        call(knix_abi::SYS_EXIT_GROUP, 100);
    }
    var st2: u32[1] = [0];
    if call(knix_abi::SYS_WAIT4, c2 as u64, address(bytes_of(st2))) != c2 || st2[0] != (77 << 8) { return 101; }
    return 0;
}

fn cleanup_work() {
    call(knix_abi::SYS_UNLINKAT, CWD, address("/work/o20-link\0"), 0);
    call(knix_abi::SYS_UNLINKAT, CWD, address("/work/o20-sub/inner.txt\0"), 0);
    call(knix_abi::SYS_UNLINKAT, CWD, address("/work/o20-sub\0"), 0x200);
    call(knix_abi::SYS_UNLINKAT, CWD, address("/work/o20-sp-in.bin\0"), 0);
    call(knix_abi::SYS_UNLINKAT, CWD, address("/work/o20-sp-out.bin\0"), 0);
    call(knix_abi::SYS_UNLINKAT, CWD, address("/work/o20-io.bin\0"), 0);
}

export fn knix_fixture_main(argc: i32) -> i32 {
    if argc == 2 { return 77; }
    var rc = check_brk();
    if rc != 0 { return rc; }
    rc = check_mremap_madvise();
    if rc != 0 { return rc; }
    rc = check_io_and_splice();
    if rc != 0 { cleanup_work(); return rc; }
    rc = check_openat2();
    if rc != 0 { cleanup_work(); return rc; }
    rc = check_pause_and_limits();
    if rc != 0 { cleanup_work(); return rc; }
    rc = check_execveat();
    cleanup_work();
    return rc;
}
