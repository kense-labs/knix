import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.elf64;
import knix_core.shim.linux_x86_64.syscall;

let CWD: u64 = 0xffffff9c;
let PAGE: u64 = 4096;
let F_GETFD: u64 = 1;
let F_ADD_SEALS: u64 = 1033;
let F_GET_SEALS: u64 = 1034;
let F_SEAL_SEAL: u64 = 1;
let F_SEAL_SHRINK: u64 = 2;
let F_SEAL_GROW: u64 = 4;
let F_SEAL_WRITE: u64 = 8;

extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);
extern fn knix_fixture_getenv(name: u64) -> u64;

fn address(data: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(data); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0, f: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, f);
}

fn check_uname_and_sysinfo() -> i32 {
    if call(knix_abi::SYS_UNAME, 0) != knix_abi::ERR_FAULT { return 10; }
    var uts: u8[390] = [0; 390];
    if call(knix_abi::SYS_UNAME, address(uts[..])) != 0 { return 11; }
    if uts[..6] != "Linux\0" || uts[65..70] != "knix\0" || uts[130..136] != "6.6.0\0" || uts[260..267] != "x86_64\0" {
        return 12;
    }
    if call(knix_abi::SYS_SYSINFO, 0) != knix_abi::ERR_FAULT { return 13; }
    var info: u8[112] = [0; 112];
    if call(knix_abi::SYS_SYSINFO, address(info[..])) != 0 { return 14; }
    let totalram = knix_elf::le64(info[..], 32);
    let procs = knix_elf::le16(info[..], 80);
    let mem_unit = knix_elf::le32(info[..], 104);
    if totalram == 0 || procs < 1 || mem_unit != 1 { return 15; }
    return 0;
}

fn check_close_range() -> i32 {
    let f0 = call(knix_abi::SYS_OPENAT, CWD, address("/granted.txt\0"), 0, 0);
    if f0 < 0 { return 20; }
    let f1 = call(knix_abi::SYS_FCNTL, f0 as u64, 0, 10);
    let f2 = call(knix_abi::SYS_FCNTL, f0 as u64, 0, 11);
    let f3 = call(knix_abi::SYS_FCNTL, f0 as u64, 0, 12);
    call(knix_abi::SYS_CLOSE, f0 as u64);
    if f1 != 10 || f2 != 11 || f3 != 12 { return 20; }
    if call(knix_abi::SYS_CLOSE_RANGE, (f3 as u64), (f1 as u64), 0) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_CLOSE_RANGE, (f1 as u64), (f3 as u64), 8) != knix_abi::ERR_INVAL {
        return 21;
    }
    if call(knix_abi::SYS_CLOSE_RANGE, (f1 as u64), (f3 as u64), 4) != 0 { return 22; }
    if call(knix_abi::SYS_FCNTL, f1 as u64, F_GETFD) != 1 ||
       call(knix_abi::SYS_FCNTL, f2 as u64, F_GETFD) != 1 ||
       call(knix_abi::SYS_FCNTL, f3 as u64, F_GETFD) != 1 { return 23; }
    if call(knix_abi::SYS_CLOSE_RANGE, (f1 as u64), (f3 as u64), 0) != 0 { return 24; }
    if call(knix_abi::SYS_FCNTL, f1 as u64, F_GETFD) != knix_abi::ERR_BADF ||
       call(knix_abi::SYS_FCNTL, f2 as u64, F_GETFD) != knix_abi::ERR_BADF ||
       call(knix_abi::SYS_FCNTL, f3 as u64, F_GETFD) != knix_abi::ERR_BADF { return 25; }
    return 0;
}

fn check_flock() -> i32 {
    let f1 = call(knix_abi::SYS_OPENAT, CWD, address("/work/o16-flock.bin\0"), 0x242, 0x1a4);
    let f2 = call(knix_abi::SYS_OPENAT, CWD, address("/work/o16-flock.bin\0"), 2, 0);
    if f1 < 0 || f2 < 0 { return 30; }
    defer call(knix_abi::SYS_CLOSE, f2 as u64);
    if call(knix_abi::SYS_FLOCK, f1 as u64, 99) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_FLOCK, 200, 2) != knix_abi::ERR_BADF { call(knix_abi::SYS_CLOSE, f1 as u64); return 31; }
    if call(knix_abi::SYS_FLOCK, f1 as u64, 2 | 4) != 0 { call(knix_abi::SYS_CLOSE, f1 as u64); return 32; }
    if call(knix_abi::SYS_FLOCK, f2 as u64, 1 | 4) != knix_abi::ERR_AGAIN { call(knix_abi::SYS_CLOSE, f1 as u64); return 33; }
    if call(knix_abi::SYS_FLOCK, f1 as u64, 1 | 4) != 0 ||
       call(knix_abi::SYS_FLOCK, f2 as u64, 1 | 4) != 0 { call(knix_abi::SYS_CLOSE, f1 as u64); return 34; }
    if call(knix_abi::SYS_FLOCK, f1 as u64, 8) != 0 ||
       call(knix_abi::SYS_FLOCK, f2 as u64, 8) != 0 { call(knix_abi::SYS_CLOSE, f1 as u64); return 35; }
    // Verify closing the lock-holding description releases LOCK_EX for another description.
    if call(knix_abi::SYS_FLOCK, f1 as u64, 2 | 4) != 0 { call(knix_abi::SYS_CLOSE, f1 as u64); return 36; }
    call(knix_abi::SYS_CLOSE, f1 as u64);
    if call(knix_abi::SYS_FLOCK, f2 as u64, 2 | 4) != 0 ||
       call(knix_abi::SYS_FLOCK, f2 as u64, 8) != 0 { return 37; }
    return 0;
}

fn monotonic_ns() -> u64 {
    var ts: u64[2] = [0, 0];
    call(knix_abi::SYS_CLOCK_GETTIME, 1, address(bytes_of(ts)));
    return ts[0] * 1_000_000_000 + ts[1];
}

fn check_socket_timeouts() -> i32 {
    var sv: i32[2] = [-1, -1];
    if call(knix_abi::SYS_SOCKETPAIR, 1, 1, 0, address(bytes_of(sv))) != 0 { return 90; }
    defer call(knix_abi::SYS_CLOSE, sv[0] as u64);
    defer call(knix_abi::SYS_CLOSE, sv[1] as u64);

    let bad_tv: i64[2] = [0, 1_000_000];
    if call(knix_abi::SYS_SETSOCKOPT, sv[0] as u64, 1, 20, address(bytes_of(bad_tv)), 16) != -33 ||
       call(knix_abi::SYS_SETSOCKOPT, sv[0] as u64, 1, 20, address(bytes_of(bad_tv)), 8) != knix_abi::ERR_INVAL {
        return 91;
    }

    let rtv: i64[2] = [0, 50_000];
    let stv: i64[2] = [0, 50_000];
    if call(knix_abi::SYS_SETSOCKOPT, sv[0] as u64, 1, 20, address(bytes_of(rtv)), 16) != 0 ||
       call(knix_abi::SYS_SETSOCKOPT, sv[0] as u64, 1, 21, address(bytes_of(stv)), 16) != 0 {
        return 92;
    }
    var got_tv: i64[2] = [0, 0];
    var glen: u32[1] = [16];
    if call(knix_abi::SYS_GETSOCKOPT, sv[0] as u64, 1, 20, address(bytes_of(got_tv)), address(bytes_of(glen))) != 0 ||
       glen[0] != 16 || got_tv[0] != 0 || got_tv[1] != 50_000 { return 93; }
    glen[0] = 16;
    if call(knix_abi::SYS_GETSOCKOPT, sv[0] as u64, 1, 21, address(bytes_of(got_tv)), address(bytes_of(glen))) != 0 ||
       glen[0] != 16 || got_tv[0] != 0 || got_tv[1] != 50_000 { return 94; }

    var rbuf: u8[8] = [0; 8];
    let t0 = monotonic_ns();
    let rrc = call(knix_abi::SYS_RECVFROM, sv[0] as u64, address(rbuf[..]), 8, 0, 0, 0);
    let t0_end = monotonic_ns();
    if rrc != knix_abi::ERR_AGAIN || t0_end < t0 || t0_end - t0 < 30_000_000 { return 95; }

    // Fill the 64 KiB stream buffer, then verify blocking sendto enforces SO_SNDTIMEO.
    var chunk: u8[4096] = [42; 4096];
    for _ in 16 {
        if call(knix_abi::SYS_SENDTO, sv[0] as u64, address(chunk[..]), 4096, 0, 0, 0) != 4096 { return 96; }
    }
    let t1 = monotonic_ns();
    let src = call(knix_abi::SYS_SENDTO, sv[0] as u64, address(chunk[..]), 4096, 0, 0, 0);
    let t1_end = monotonic_ns();
    if src != knix_abi::ERR_AGAIN || t1_end < t1 || t1_end - t1 < 30_000_000 { return 97; }

    let zero_tv: i64[2] = [0, 0];
    if call(knix_abi::SYS_SETSOCKOPT, sv[0] as u64, 1, 20, address(bytes_of(zero_tv)), 16) != 0 { return 98; }
    glen[0] = 16;
    if call(knix_abi::SYS_GETSOCKOPT, sv[0] as u64, 1, 20, address(bytes_of(got_tv)), address(bytes_of(glen))) != 0 ||
       got_tv[0] != 0 || got_tv[1] != 0 { return 99; }
    return 0;
}

fn check_memfd() -> i32 {
    if call(knix_abi::SYS_MEMFD_CREATE, 0, 0) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_MEMFD_CREATE, address("bad\0"), 16) != knix_abi::ERR_PERM ||
       call(knix_abi::SYS_MEMFD_CREATE, address("bad\0"), 64) != knix_abi::ERR_INVAL {
        return 40;
    }
    let mfd = call(knix_abi::SYS_MEMFD_CREATE, address("o16-mfd\0"), 1 | 2);
    if mfd < 0 { return 41; }
    defer call(knix_abi::SYS_CLOSE, mfd as u64);
    if call(knix_abi::SYS_FCNTL, mfd as u64, F_GETFD) != 1 { return 42; }
    if call(knix_abi::SYS_WRITE, mfd as u64, address("hello-memfd"), 11) != 11 { return 43; }
    if call(knix_abi::SYS_LSEEK, mfd as u64, 0, 0) != 0 { return 44; }
    var buf: u8[32] = [0; 32];
    if call(knix_abi::SYS_READ, mfd as u64, address(buf[..]), 16) != 11 || buf[..11] != "hello-memfd" {
        return 45;
    }
    var st: u8[144] = [0; 144];
    if call(knix_abi::SYS_FSTAT, mfd as u64, address(st[..])) != 0 { return 46; }
    let mode = knix_elf::le32(st[..], 24);
    let size = knix_elf::le64(st[..], 48);
    if (mode & 0xf000) != 0x8000 || size != 11 { return 47; }
    var sfs: u8[120] = [0; 120];
    if call(knix_abi::SYS_FSTATFS, mfd as u64, address(sfs[..])) != 0 ||
       knix_elf::le64(sfs[..], 0) != 0x01021994 { return 48; }
    if call(knix_abi::SYS_MMAP, 0, PAGE, 5, 2, mfd as u64, 0) != knix_abi::ERR_ACCES ||
       call(knix_abi::SYS_FTRUNCATE, mfd as u64, 20 * 1024 * 1024) != knix_abi::ERR_FBIG {
        return 49;
    }
    let priv = call(knix_abi::SYS_MMAP, 0, PAGE, 3, 2, mfd as u64, 0);
    if priv < 0 { return 50; }
    var seen: u8[11] = [0; 11];
    knix_fixture_copy_memory(address(seen[..]), priv as u64, 11);
    if seen[..] != "hello-memfd" || call(knix_abi::SYS_MUNMAP, priv as u64, PAGE) != 0 { return 51; }

    if call(knix_abi::SYS_FTRUNCATE, mfd as u64, PAGE) != 0 { return 52; }
    let sh = call(knix_abi::SYS_MMAP, 0, PAGE, 3, 1, mfd as u64, 0);
    if sh < 0 { return 53; }
    let tag = "SHARED-MEMFD";
    knix_fixture_copy_memory(sh as u64, address(tag), 12);
    if call(knix_abi::SYS_FCNTL, mfd as u64, F_ADD_SEALS, F_SEAL_WRITE) != knix_abi::ERR_BUSY { return 54; }
    var pbuf: u8[12] = [0; 12];
    if call(knix_abi::SYS_PREAD64, mfd as u64, address(pbuf[..]), 12, 0) != 12 || pbuf[..] != "SHARED-MEMFD" {
        return 55;
    }
    if call(knix_abi::SYS_MUNMAP, sh as u64, PAGE) != 0 { return 56; }
    let all_seals = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL;
    if call(knix_abi::SYS_FCNTL, mfd as u64, F_ADD_SEALS, all_seals) != 0 ||
       (call(knix_abi::SYS_FCNTL, mfd as u64, F_GET_SEALS) & (all_seals as i64)) != (all_seals as i64) {
        return 57;
    }
    if call(knix_abi::SYS_WRITE, mfd as u64, address("x"), 1) != knix_abi::ERR_PERM ||
       call(knix_abi::SYS_FTRUNCATE, mfd as u64, 0) != knix_abi::ERR_PERM ||
       call(knix_abi::SYS_FCNTL, mfd as u64, F_ADD_SEALS, F_SEAL_SHRINK) != knix_abi::ERR_PERM ||
       call(knix_abi::SYS_MMAP, 0, PAGE, 3, 1, mfd as u64, 0) != knix_abi::ERR_PERM {
        return 58;
    }
    let ro = call(knix_abi::SYS_MMAP, 0, PAGE, 1, 1, mfd as u64, 0);
    if ro < 0 { return 59; }
    knix_fixture_copy_memory(address(pbuf[..]), ro as u64, 12);
    if pbuf[..] != "SHARED-MEMFD" ||
       call(knix_abi::SYS_MPROTECT, ro as u64, PAGE, 3) != knix_abi::ERR_ACCES ||
       call(knix_abi::SYS_MUNMAP, ro as u64, PAGE) != 0 { return 60; }

    // Pass a memfd across fork() via AF_UNIX SCM_RIGHTS.
    let mfd2 = call(knix_abi::SYS_MEMFD_CREATE, address("scm\0"), 1);
    if mfd2 < 0 || call(knix_abi::SYS_WRITE, mfd2 as u64, address("passed-o16"), 10) != 10 { return 61; }
    defer call(knix_abi::SYS_CLOSE, mfd2 as u64);
    var sv: i32[2] = [-1, -1];
    if call(knix_abi::SYS_SOCKETPAIR, 1, 1, 0, address(bytes_of(sv))) != 0 { return 62; }
    let child = call(knix_abi::SYS_FORK);
    if child < 0 { return 63; }
    if child == 0 {
        call(knix_abi::SYS_CLOSE, sv[0] as u64);
        call(knix_abi::SYS_CLOSE, mfd2 as u64);
        var ch: u8[1] = [0];
        var iov: u64[2] = [address(ch[..]), 1];
        var cbuf: u8[24] = [0; 24];
        var msg: u64[7] = [0, 0, address(bytes_of(iov)), 1, address(cbuf[..]), 24, 0];
        if call(knix_abi::SYS_RECVMSG, sv[1] as u64, address(bytes_of(msg)), 0) != 1 { call(knix_abi::SYS_EXIT_GROUP, 64); }
        let rfd = knix_elf::le32(cbuf[..], 16) as i64;
        var got: u8[10] = [0; 10];
        if call(knix_abi::SYS_PREAD64, rfd as u64, address(got[..]), 10, 0) != 10 || got[..] != "passed-o16" {
            call(knix_abi::SYS_EXIT_GROUP, 65);
        }
        call(knix_abi::SYS_EXIT_GROUP, 0);
    }
    call(knix_abi::SYS_CLOSE, sv[1] as u64);
    var byte: u8[1] = [65];
    var iov: u64[2] = [address(byte[..]), 1];
    var cbuf: u8[24] = [0; 24];
    let v_len: u64[1] = [20];
    let v_sol: u32[1] = [1];
    let v_scm: u32[1] = [1];
    let v_fd: u32[1] = [mfd2 as u32];
    knix_fixture_copy_memory(address(cbuf[..]), address(bytes_of(v_len)), 8);
    knix_fixture_copy_memory(address(cbuf[..]) + 8, address(bytes_of(v_sol)), 4);
    knix_fixture_copy_memory(address(cbuf[..]) + 12, address(bytes_of(v_scm)), 4);
    knix_fixture_copy_memory(address(cbuf[..]) + 16, address(bytes_of(v_fd)), 4);
    var msg: u64[7] = [0, 0, address(bytes_of(iov)), 1, address(cbuf[..]), 20, 0];
    if call(knix_abi::SYS_SENDMSG, sv[0] as u64, address(bytes_of(msg)), 0) != 1 { return 66; }
    call(knix_abi::SYS_CLOSE, sv[0] as u64);
    var wstatus: u32[1] = [0];
    if call(knix_abi::SYS_WAIT4, child as u64, address(bytes_of(wstatus))) != child || wstatus[0] != 0 { return 67; }
    return 0;
}

fn check_transfer(check_pipe: bool) -> i32 {
    let in_fd = call(knix_abi::SYS_OPENAT, CWD, address("/granted.txt\0"), 0, 0);
    let sf_fd = call(knix_abi::SYS_OPENAT, CWD, address("/work/o16-sf.out\0"), 0x242, 0x1a4);
    let cfr_fd = call(knix_abi::SYS_OPENAT, CWD, address("/work/o16-cfr.out\0"), 0x242, 0x1a4);
    if in_fd < 0 || sf_fd < 0 || cfr_fd < 0 { return 70; }
    defer call(knix_abi::SYS_CLOSE, in_fd as u64);
    defer call(knix_abi::SYS_CLOSE, sf_fd as u64);
    defer call(knix_abi::SYS_CLOSE, cfr_fd as u64);

    // "/granted.txt" contains "012345knix-range-tail"
    var off: u64[1] = [6];
    if call(knix_abi::SYS_SENDFILE, sf_fd as u64, in_fd as u64, address(bytes_of(off)), 10) != 10 || off[0] != 16 {
        return 71;
    }
    var buf: u8[32] = [0; 32];
    if call(knix_abi::SYS_PREAD64, sf_fd as u64, address(buf[..]), 10, 0) != 10 || buf[..10] != "knix-range" {
        return 72;
    }
    // sendfile -> memfd
    let dst_mfd = call(knix_abi::SYS_MEMFD_CREATE, address("sf-dst\0"), 1);
    if dst_mfd < 0 { return 73; }
    defer call(knix_abi::SYS_CLOSE, dst_mfd as u64);
    var moff: u64[1] = [0];
    if call(knix_abi::SYS_SENDFILE, dst_mfd as u64, sf_fd as u64, address(bytes_of(moff)), 10) != 10 || moff[0] != 10 {
        return 74;
    }
    var pbuf: u8[10] = [0; 10];
    if call(knix_abi::SYS_PREAD64, dst_mfd as u64, address(pbuf[..]), 10, 0) != 10 || pbuf[..] != "knix-range" {
        return 75;
    }
    // sendfile -> pipe (Windows parity check)
    if check_pipe {
        var pfd: i32[2] = [-1, -1];
        if call(knix_abi::SYS_PIPE2, address(bytes_of(pfd)), 0) != 0 { return 73; }
        defer call(knix_abi::SYS_CLOSE, pfd[0] as u64);
        defer call(knix_abi::SYS_CLOSE, pfd[1] as u64);
        var poff: u64[1] = [0];
        if call(knix_abi::SYS_SENDFILE, pfd[1] as u64, sf_fd as u64, address(bytes_of(poff)), 10) != 10 || poff[0] != 10 {
            return 74;
        }
        if call(knix_abi::SYS_READ, pfd[0] as u64, address(pbuf[..]), 10) != 10 || pbuf[..] != "knix-range" {
            return 75;
        }
    }

    // copy_file_range with explicit offsets + invalid flags check
    var in_off: u64[1] = [0];
    var out_off: u64[1] = [0];
    if call(knix_abi::SYS_COPY_FILE_RANGE, in_fd as u64, address(bytes_of(in_off)),
            cfr_fd as u64, address(bytes_of(out_off)), 16, 1) != knix_abi::ERR_INVAL {
        return 76;
    }
    if call(knix_abi::SYS_COPY_FILE_RANGE, in_fd as u64, address(bytes_of(in_off)),
            cfr_fd as u64, address(bytes_of(out_off)), 16, 0) != 16 ||
       in_off[0] != 16 || out_off[0] != 16 { return 77; }
    if call(knix_abi::SYS_PREAD64, cfr_fd as u64, address(buf[..]), 16, 0) != 16 ||
       buf[..16] != "012345knix-range" { return 78; }
    return 0;
}

fn check_shebang_exec() -> i32 {
    // 1. Writable /work script must fail noexec with EACCES.
    let wfd = call(knix_abi::SYS_OPENAT, CWD, address("/work/o16-noexec.sh\0"), 0x242, 0x1ed);
    if wfd < 0 { return 80; }
    call(knix_abi::SYS_WRITE, wfd as u64, address("#!/tools/parity-o16 ok\n"), 23);
    call(knix_abi::SYS_CLOSE, wfd as u64);
    let empty_env: u64[1] = [0];
    let w_argv: u64[2] = [address("/work/o16-noexec.sh\0"), 0];
    if call(knix_abi::SYS_EXECVE, address("/work/o16-noexec.sh\0"), address(bytes_of(w_argv)),
            address(bytes_of(empty_env))) != knix_abi::ERR_ACCES { return 81; }

    // 2. Self-looping shebang must fail with ELOOP.
    let l_argv: u64[2] = [address("/tools/loop-shebang\0"), 0];
    if call(knix_abi::SYS_EXECVE, address("/tools/loop-shebang\0"), address(bytes_of(l_argv)),
            address(bytes_of(empty_env))) != knix_abi::ERR_LOOP { return 82; }

    // 3. Valid #! script in --ro launches /tools/parity-o16 with shebang arg -> exits 42.
    let child = call(knix_abi::SYS_FORK);
    if child < 0 { return 83; }
    if child == 0 {
        let s_argv: u64[3] = [address("/tools/run-shebang\0"), address("tail\0"), 0];
        call(knix_abi::SYS_EXECVE, address("/tools/run-shebang\0"), address(bytes_of(s_argv)),
             address(bytes_of(empty_env)));
        call(knix_abi::SYS_EXIT_GROUP, 84);
    }
    var wstatus: u32[1] = [0];
    if call(knix_abi::SYS_WAIT4, child as u64, address(bytes_of(wstatus))) != child ||
       wstatus[0] != (42 << 8) { return 85; }
    return 0;
}

fn append_small_decimal(dst: u8[:], start: i64, val: i64) -> i64 {
    var pos = start;
    var rem = val;
    var tens: i64 = 0;
    while rem >= 10 { rem -= 10; tens += 1; }
    if tens > 0 { dst[pos] = (48 + tens) as u8; pos += 1; }
    dst[pos] = (48 + rem) as u8;
    return pos + 1;
}

fn check_wave_o18() -> i32 {
    // 1. Verify initial --cwd /work and --env KNIX_O18=verified.
    var cwd_buf: u8[32] = [0; 32];
    if call(knix_abi::SYS_GETCWD, address(cwd_buf[..]), 32) <= 0 || cwd_buf[..6] != "/work\0" { return 100; }
    let env_ptr = knix_fixture_getenv(address("KNIX_O18\0"));
    if env_ptr == 0 { return 101; }
    var env_val: u8[9] = [0; 9];
    knix_fixture_copy_memory(address(env_val[..]), env_ptr, 9);
    if env_val[..] != "verified\0" { return 102; }

    // 2. Verify SYS_UTIME explicit utimbuf and NULL current time on /work.
    let ufd = call(knix_abi::SYS_OPENAT, CWD, address("/work/o18-utime.bin\0"), 0x242, 0x1a4);
    if ufd < 0 { return 103; }
    call(knix_abi::SYS_CLOSE, ufd as u64);
    let ut: i64[2] = [1700000000, 1700000123];
    if call(knix_abi::SYS_UTIME, address("/work/o18-utime.bin\0"), address(bytes_of(ut))) != 0 { return 104; }
    var st: u8[144] = [0; 144];
    if call(knix_abi::SYS_STAT, address("/work/o18-utime.bin\0"), address(st[..])) != 0 ||
       knix_elf::le64(st[..], 88) != 1700000123 { return 105; }
    if call(knix_abi::SYS_UTIME, address("/work/o18-utime.bin\0"), 0) != 0 { return 106; }

    // 3. Verify prctl PR_SET/GET_NAME, PR_SET/GET_NO_NEW_PRIVS, PR_CAPBSET_READ, and PR_SET/GET_PDEATHSIG.
    if call(knix_abi::SYS_PRCTL, 39, 0, 0, 0) != 1 ||
       call(knix_abi::SYS_PRCTL, 38, 1, 0, 0) != 0 ||
       call(knix_abi::SYS_PRCTL, 38, 0, 0, 0) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_PRCTL, 23, 0, 0, 0) != 0 { return 107; }
    if call(knix_abi::SYS_PRCTL, 15, address("o18-task\0"), 0, 0) != 0 { return 108; }
    var comm: u8[16] = [0; 16];
    if call(knix_abi::SYS_PRCTL, 16, address(comm[..]), 0, 0) != 0 || comm[..9] != "o18-task\0" { return 109; }
    var pdsig: u32[1] = [99];
    if call(knix_abi::SYS_PRCTL, 1, 10, 0, 0) != 0 ||
       call(knix_abi::SYS_PRCTL, 2, address(bytes_of(pdsig)), 0, 0) != 0 || pdsig[0] != 10 ||
       call(knix_abi::SYS_PRCTL, 1, 0, 0, 0) != 0 { return 110; }

    // 4. Verify /proc/self/exe, /proc/self/fd/N, and /proc/<child_pid>/exe across fork.
    var link: u8[256] = [0; 256];
    let exe_len = call(knix_abi::SYS_READLINK, address("/proc/self/exe\0"), address(link[..]), 255);
    if exe_len <= 0 { return 111; }
    var pfd: i32[2] = [-1, -1];
    if call(knix_abi::SYS_PIPE2, address(bytes_of(pfd)), 0) != 0 { return 112; }
    defer call(knix_abi::SYS_CLOSE, pfd[0] as u64);
    defer call(knix_abi::SYS_CLOSE, pfd[1] as u64);
    var fd_path: u8[32] = [0; 32];
    let pfx = "/proc/self/fd/";
    for i in pfx.len { fd_path[i] = pfx[i]; }
    var fpos = append_small_decimal(fd_path[..], pfx.len, pfd[0]);
    fd_path[fpos] = 0;
    let fd_len = call(knix_abi::SYS_READLINK, address(fd_path[..]), address(link[..]), 255);
    if fd_len < 6 || link[..5] != "pipe:" { return 113; }

    // 5. Verify PR_SET_PDEATHSIG delivery when a forked parent exits + /proc/<pid>/exe in child.
    var done_pipe: i32[2] = [-1, -1];
    if call(knix_abi::SYS_PIPE2, address(bytes_of(done_pipe)), 0) != 0 { return 114; }
    defer call(knix_abi::SYS_CLOSE, done_pipe[0] as u64);
    let mid = call(knix_abi::SYS_FORK);
    if mid < 0 { call(knix_abi::SYS_CLOSE, done_pipe[1] as u64); return 115; }
    if mid == 0 {
        call(knix_abi::SYS_CLOSE, done_pipe[0] as u64);
        var sync_pipe: i32[2] = [-1, -1];
        if call(knix_abi::SYS_PIPE2, address(bytes_of(sync_pipe)), 0) != 0 { call(knix_abi::SYS_EXIT_GROUP, 1); }
        let mask: u64[1] = [(1 as u64) << 9]; // SIGUSR1 (10)
        if call(knix_abi::SYS_RT_SIGPROCMASK, 0, address(bytes_of(mask)), 0, 8) != 0 { call(knix_abi::SYS_EXIT_GROUP, 1); }
        let grand = call(knix_abi::SYS_FORK);
        if grand < 0 { call(knix_abi::SYS_EXIT_GROUP, 2); }
        if grand == 0 {
            call(knix_abi::SYS_CLOSE, sync_pipe[0] as u64);
            if call(knix_abi::SYS_PRCTL, 1, 10, 0, 0) != 0 { call(knix_abi::SYS_EXIT_GROUP, 3); }
            let sfd = call(knix_abi::SYS_SIGNALFD4, 0xffffffffffffffff, address(bytes_of(mask)), 8, 0);
            if sfd < 0 { call(knix_abi::SYS_EXIT_GROUP, 4); }
            // Check /proc/<self_pid>/exe works for non-PID-1 child.
            let cpid = call(knix_abi::SYS_GETPID);
            var cp: u8[32] = [0; 32];
            let cpfx = "/proc/";
            for i in cpfx.len { cp[i] = cpfx[i]; }
            let cpos = append_small_decimal(cp[..], cpfx.len, cpid);
            let csfx = "/exe\0";
            for i in csfx.len { cp[cpos + i] = csfx[i]; }
            var clink: u8[256] = [0; 256];
            if call(knix_abi::SYS_READLINK, address(cp[..]), address(clink[..]), 255) <= 0 { call(knix_abi::SYS_EXIT_GROUP, 5); }
            // Notify middle parent we armed pdeathsig, then wait for SIGUSR1 via signalfd.
            call(knix_abi::SYS_WRITE, sync_pipe[1] as u64, address("R"), 1);
            var srec: u32[32] = [0; 32];
            let got = call(knix_abi::SYS_READ, sfd as u64, address(bytes_of(srec)), 128);
            let ok_byte = if got == 128 && srec[0] == 10 { "P" } else { "F" };
            call(knix_abi::SYS_WRITE, done_pipe[1] as u64, address(ok_byte), 1);
            call(knix_abi::SYS_EXIT_GROUP, 0);
        }
        call(knix_abi::SYS_CLOSE, sync_pipe[1] as u64);
        call(knix_abi::SYS_CLOSE, done_pipe[1] as u64);
        var ready: u8[1] = [0];
        if call(knix_abi::SYS_READ, sync_pipe[0] as u64, address(ready[..]), 1) != 1 { call(knix_abi::SYS_EXIT_GROUP, 6); }
        call(knix_abi::SYS_EXIT_GROUP, 0);
    }
    call(knix_abi::SYS_CLOSE, done_pipe[1] as u64);
    var mstatus: u32[1] = [0];
    if call(knix_abi::SYS_WAIT4, mid as u64, address(bytes_of(mstatus))) != mid || mstatus[0] != 0 { return 116; }
    var res_byte: u8[1] = [0];
    if call(knix_abi::SYS_READ, done_pipe[0] as u64, address(res_byte[..]), 1) != 1 || res_byte[0] != 80 { return 117; }
    // Wait for reparented grandchild to finish and reap it so no zombie remains in the pool.
    call(knix_abi::SYS_READ, done_pipe[0] as u64, address(res_byte[..]), 1);
    call(knix_abi::SYS_WAIT4, 0xffffffffffffffff, address(bytes_of(mstatus)));
    return 0;
}

extern fn knix_fixture_compare(actual: u64, expected: const u8&) -> i32;

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    // Shebang invocation arrives as: [/tools/parity-o16, "shebang-ok", "/tools/run-shebang", "tail"] (argc == 4).
    if argc == 4 {
        let link = address("/proc/self/exe\0");
        let next: u64[6] = [link, argv[0], link, link, link, 0];
        if call(knix_abi::SYS_EXECVEAT, CWD, link, address(bytes_of(next)), 0, 0x100) != knix_abi::ERR_LOOP { return 119; }
        call(knix_abi::SYS_EXECVE, link, address(bytes_of(next)), 0);
        return 120;
    }
    if argc == 5 {
        var name: u8[4096] = [0; 4096];
        let n = call(knix_abi::SYS_READLINK, address("/proc/self/exe\0"), address(name[..]), name.len);
        if n <= 0 || n >= name.len || knix_fixture_compare(argv[1], name[0]) != 0 { return 121; }
        return 42;
    }
    let check_pipe = argc == 1;
    var rc = check_wave_o18();
    if rc != 0 { return rc; }
    rc = check_uname_and_sysinfo();
    if rc != 0 { return rc; }
    rc = check_close_range();
    if rc != 0 { return rc; }
    rc = check_flock();
    if rc != 0 { return rc; }
    rc = check_memfd();
    if rc != 0 { return rc; }
    rc = check_transfer(check_pipe);
    if rc != 0 { return rc; }
    rc = check_socket_timeouts();
    if rc != 0 { return rc; }
    return check_shebang_exec();
}
