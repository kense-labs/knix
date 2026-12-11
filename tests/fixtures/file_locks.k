import knix_core from "../../src";
import knix_core.shim.elf64;
import knix_core.shim.linux_x86_64.syscall;
import fixtures from ".";
import fixtures.linux_regression_abi;

namespace abi = knix_regression_abi;

let CWD: u64 = abi::CWD;
let O_RDONLY: u64 = 0;
let O_RDWR: u64 = 2;
let O_CREAT: u64 = 0x40;
let O_TRUNC: u64 = 0x200;

let F_RDLCK: u16 = 0;
let F_WRLCK: u16 = 1;
let F_UNLCK: u16 = 2;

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

let ERR_DEADLK: i64 = -35;

fn address(data: const u8[:]) -> u64 { return abi::address(data); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0, f: u64 = 0) -> i64 {
    return abi::call(number, a, b, c, d, e, f);
}

fn put_le(buf: u8[:], off: i64, val: u64, width: i64) {
    for i in width { buf[off + i] = ((val >> (i * 8)) & 0xff) as u8; }
}

fn pack_flock(buf: u8[:], l_type: u16, whence: u16, start: i64, length: i64, pid: i32 = 0) {
    for i in 32 { buf[i] = 0; }
    put_le(buf, 0, l_type, 2);
    put_le(buf, 2, whence, 2);
    put_le(buf, 8, start as! u64, 8);
    put_le(buf, 16, length as! u64, 8);
    put_le(buf, 24, (pid as! u64) & 0xffffffff, 4);
}

fn read_tag(fd: i32, tag: u8) -> bool {
    var ch: u8[1] = [0];
    return abi::poll_read(fd, 2000) == 1 &&
           call(knix_abi::SYS_READ, fd as u64, address(ch[..]), 1) == 1 && ch[0] == tag;
}

fn check_posix_records(path: u64, use_dup: bool) -> i32 {
    let f1 = call(knix_abi::SYS_OPENAT, CWD, path, O_RDWR | O_CREAT | O_TRUNC, 0x1a4);
    let f2 = if use_dup { call(knix_abi::SYS_DUP, f1 as u64) }
             else { call(knix_abi::SYS_OPENAT, CWD, path, O_RDWR, 0) };
    if f1 < 0 || f2 < 0 { return 10; }
    defer call(knix_abi::SYS_CLOSE, f1 as u64);
    var seed: u8[100] = [65; 100];
    if call(knix_abi::SYS_WRITE, f1 as u64, address(seed[..]), 100) != 100 { call(knix_abi::SYS_CLOSE, f2 as u64); return 11; }

    var fl: u8[32] = [0; 32];
    // Lock [0, 100) then split by unlocking [30, 60) -> [0, 30) and [60, 100).
    pack_flock(fl[..], F_WRLCK, 0, 0, 100);
    if call(knix_abi::SYS_FCNTL, f1 as u64, F_SETLK, address(fl[..])) != 0 { call(knix_abi::SYS_CLOSE, f2 as u64); return 12; }
    pack_flock(fl[..], F_UNLCK, 0, 30, 30);
    if call(knix_abi::SYS_FCNTL, f1 as u64, F_SETLK, address(fl[..])) != 0 { call(knix_abi::SYS_CLOSE, f2 as u64); return 13; }

    let ppid = call(knix_abi::SYS_GETPID) as i32;
    let c1 = abi::fork_process();
    if c1 < 0 { call(knix_abi::SYS_CLOSE, f2 as u64); return 14; }
    if c1 == 0 {
        var q: u8[32] = [0; 32];
        // Unlocked gap [35, 55) must report F_UNLCK.
        pack_flock(q[..], F_RDLCK, 0, 35, 20);
        if call(knix_abi::SYS_FCNTL, f1 as u64, F_GETLK, address(q[..])) != 0 ||
           knix_elf::le16(q[..], 0) != F_UNLCK { call(knix_abi::SYS_EXIT_GROUP, 15); }
        // Left segment [0, 30).
        pack_flock(q[..], F_WRLCK, 0, 10, 30);
        if call(knix_abi::SYS_FCNTL, f1 as u64, F_GETLK, address(q[..])) != 0 ||
           knix_elf::le16(q[..], 0) != F_WRLCK || knix_elf::le64(q[..], 8) != 0 ||
           knix_elf::le64(q[..], 16) != 30 || (knix_elf::le32(q[..], 24) as! i32) != ppid {
            call(knix_abi::SYS_EXIT_GROUP, 16);
        }
        // Right segment [60, 100).
        pack_flock(q[..], F_WRLCK, 0, 50, 20);
        if call(knix_abi::SYS_FCNTL, f1 as u64, F_GETLK, address(q[..])) != 0 ||
           knix_elf::le16(q[..], 0) != F_WRLCK || knix_elf::le64(q[..], 8) != 60 ||
           knix_elf::le64(q[..], 16) != 40 || (knix_elf::le32(q[..], 24) as! i32) != ppid {
            call(knix_abi::SYS_EXIT_GROUP, 17);
        }
        // Non-blocking conflict on [5, 10) -> EAGAIN.
        pack_flock(q[..], F_RDLCK, 0, 5, 5);
        if call(knix_abi::SYS_FCNTL, f1 as u64, F_SETLK, address(q[..])) != knix_abi::ERR_AGAIN {
            call(knix_abi::SYS_EXIT_GROUP, 18);
        }
        // Locking gap [35, 55) succeeds.
        pack_flock(q[..], F_WRLCK, 0, 35, 20);
        if call(knix_abi::SYS_FCNTL, f1 as u64, F_SETLK, address(q[..])) != 0 {
            call(knix_abi::SYS_EXIT_GROUP, 19);
        }
        call(knix_abi::SYS_EXIT_GROUP, 0);
    }
    var wst: u32[1] = [0];
    if call(knix_abi::SYS_WAIT4, c1 as u64, address(bytes_of(wst))) != c1 || wst[0] != 0 {
        call(knix_abi::SYS_CLOSE, f2 as u64);
        return 20;
    }

    // Coalesce [0, 30) + [20, 70) + [60, 100) into single [0, 100).
    pack_flock(fl[..], F_WRLCK, 0, 20, 50);
    if call(knix_abi::SYS_FCNTL, f1 as u64, F_SETLK, address(fl[..])) != 0 { call(knix_abi::SYS_CLOSE, f2 as u64); return 21; }

    // Test blocking F_SETLKW + POSIX close-any-fd release rule (closing f2 releases f1's lock!).
    var sync_p: i32[2] = [-1, -1];
    var done_p: i32[2] = [-1, -1];
    if call(knix_abi::SYS_PIPE2, address(bytes_of(sync_p)), 0) != 0 ||
       call(knix_abi::SYS_PIPE2, address(bytes_of(done_p)), 0) != 0 {
        call(knix_abi::SYS_CLOSE, f2 as u64);
        return 22;
    }
    defer call(knix_abi::SYS_CLOSE, sync_p[0] as u64);
    defer call(knix_abi::SYS_CLOSE, done_p[0] as u64);
    let c2 = abi::fork_process();
    if c2 < 0 {
        call(knix_abi::SYS_CLOSE, sync_p[1] as u64);
        call(knix_abi::SYS_CLOSE, done_p[1] as u64);
        call(knix_abi::SYS_CLOSE, f2 as u64);
        return 23;
    }
    if c2 == 0 {
        call(knix_abi::SYS_CLOSE, sync_p[0] as u64);
        call(knix_abi::SYS_CLOSE, done_p[0] as u64);
        // Closing a copy in the child must not release the parent's process-owned lock.
        if call(knix_abi::SYS_CLOSE, f2 as u64) != 0 { call(knix_abi::SYS_EXIT_GROUP, 24); }
        var q: u8[32] = [0; 32];
        pack_flock(q[..], F_WRLCK, 0, 0, 100);
        if call(knix_abi::SYS_FCNTL, f1 as u64, F_GETLK, address(q[..])) != 0 ||
           knix_elf::le16(q[..], 0) != F_WRLCK || knix_elf::le64(q[..], 8) != 0 ||
           knix_elf::le64(q[..], 16) != 100 { call(knix_abi::SYS_EXIT_GROUP, 24); }
        call(knix_abi::SYS_WRITE, sync_p[1] as u64, address("S"), 1);
        pack_flock(q[..], F_WRLCK, 0, 10, 10);
        if call(knix_abi::SYS_FCNTL, f1 as u64, F_SETLKW, address(q[..])) != 0 {
            call(knix_abi::SYS_EXIT_GROUP, 25);
        }
        call(knix_abi::SYS_WRITE, done_p[1] as u64, address("D"), 1);
        call(knix_abi::SYS_EXIT_GROUP, 0);
    }
    call(knix_abi::SYS_CLOSE, sync_p[1] as u64);
    call(knix_abi::SYS_CLOSE, done_p[1] as u64);
    if !read_tag(sync_p[0], 83) || abi::poll_read(done_p[0], 20) != 0 {
        call(knix_abi::SYS_CLOSE, f2 as u64);
        return 26;
    }
    // Closing f2 MUST release parent's POSIX lock held via f1 and unblock child c2!
    if call(knix_abi::SYS_CLOSE, f2 as u64) != 0 { return 27; }
    if !read_tag(done_p[0], 68) { return 28; }
    if call(knix_abi::SYS_WAIT4, c2 as u64, address(bytes_of(wst))) != c2 || wst[0] != 0 { return 29; }
    return 0;
}

fn check_deadlock(path: u64) -> i32 {
    let fd = call(knix_abi::SYS_OPENAT, CWD, path, O_RDWR | O_CREAT | O_TRUNC, 0x1a4);
    if fd < 0 { return 30; }
    defer call(knix_abi::SYS_CLOSE, fd as u64);
    var fl: u8[32] = [0; 32];
    pack_flock(fl[..], F_WRLCK, 0, 0, 1);
    if call(knix_abi::SYS_FCNTL, fd as u64, F_SETLK, address(fl[..])) != 0 { return 31; }

    var p1: i32[2] = [-1, -1];
    var p2: i32[2] = [-1, -1];
    var res_p: i32[2] = [-1, -1];
    if call(knix_abi::SYS_PIPE2, address(bytes_of(p1)), 0) != 0 ||
       call(knix_abi::SYS_PIPE2, address(bytes_of(p2)), 0) != 0 ||
       call(knix_abi::SYS_PIPE2, address(bytes_of(res_p)), 0) != 0 { return 32; }
    defer call(knix_abi::SYS_CLOSE, p1[0] as u64);
    defer call(knix_abi::SYS_CLOSE, p2[1] as u64);
    defer call(knix_abi::SYS_CLOSE, res_p[0] as u64);

    let child = abi::fork_process();
    if child < 0 { return 33; }
    if child == 0 {
        call(knix_abi::SYS_CLOSE, p1[0] as u64);
        call(knix_abi::SYS_CLOSE, p2[1] as u64);
        call(knix_abi::SYS_CLOSE, res_p[0] as u64);
        var cfl: u8[32] = [0; 32];
        pack_flock(cfl[..], F_WRLCK, 0, 1, 1);
        if call(knix_abi::SYS_FCNTL, fd as u64, F_SETLK, address(cfl[..])) != 0 { call(knix_abi::SYS_EXIT_GROUP, 34); }
        call(knix_abi::SYS_WRITE, p1[1] as u64, address("1"), 1);
        var go: u8[1] = [0];
        if call(knix_abi::SYS_READ, p2[0] as u64, address(go[..]), 1) != 1 { call(knix_abi::SYS_EXIT_GROUP, 35); }
        pack_flock(cfl[..], F_WRLCK, 0, 0, 1);
        let rc = call(knix_abi::SYS_FCNTL, fd as u64, F_SETLKW, address(cfl[..]));
        // Unlock byte 1 so parent is guaranteed to complete if parent was waiting.
        pack_flock(cfl[..], F_UNLCK, 0, 0, 2);
        call(knix_abi::SYS_FCNTL, fd as u64, F_SETLK, address(cfl[..]));
        let tag = if rc == 0 { "0" } else if rc == ERR_DEADLK { "D" } else { "X" };
        call(knix_abi::SYS_WRITE, res_p[1] as u64, address(tag), 1);
        call(knix_abi::SYS_EXIT_GROUP, 0);
    }
    call(knix_abi::SYS_CLOSE, p1[1] as u64);
    call(knix_abi::SYS_CLOSE, p2[0] as u64);
    call(knix_abi::SYS_CLOSE, res_p[1] as u64);
    var ready: u8[1] = [0];
    if call(knix_abi::SYS_READ, p1[0] as u64, address(ready[..]), 1) != 1 { return 36; }
    call(knix_abi::SYS_WRITE, p2[1] as u64, address("G"), 1);
    pack_flock(fl[..], F_WRLCK, 0, 1, 1);
    let prc = call(knix_abi::SYS_FCNTL, fd as u64, F_SETLKW, address(fl[..]));
    pack_flock(fl[..], F_UNLCK, 0, 0, 2);
    call(knix_abi::SYS_FCNTL, fd as u64, F_SETLK, address(fl[..]));
    var ctag: u8[1] = [0];
    var wst: u32[1] = [0];
    if call(knix_abi::SYS_READ, res_p[0] as u64, address(ctag[..]), 1) != 1 { return 37; }
    if call(knix_abi::SYS_WAIT4, child as u64, address(bytes_of(wst))) != child || wst[0] != 0 { return 38; }
    // Exactly one side must receive EDEADLK and the other must succeed with 0.
    let ok = (prc == 0 && ctag[0] == 68) || (prc == ERR_DEADLK && ctag[0] == 48);
    return if ok { 0 } else { 39 };
}

fn check_ofd_locks(path: u64) -> i32 {
    let d1 = call(knix_abi::SYS_OPENAT, CWD, path, O_RDWR | O_CREAT | O_TRUNC, 0x1a4);
    let d2 = call(knix_abi::SYS_OPENAT, CWD, path, O_RDWR, 0);
    let ro = call(knix_abi::SYS_OPENAT, CWD, path, O_RDONLY, 0);
    if d1 < 0 || d2 < 0 || ro < 0 { return 40; }
    defer call(knix_abi::SYS_CLOSE, d2 as u64);
    defer call(knix_abi::SYS_CLOSE, ro as u64);
    let d1_dup = call(knix_abi::SYS_DUP, d1 as u64);
    if d1_dup < 0 { call(knix_abi::SYS_CLOSE, d1 as u64); return 41; }

    var fl: u8[32] = [0; 32];
    // OFD requires l_pid == 0.
    pack_flock(fl[..], F_WRLCK, 0, 0, 50, 1);
    if call(knix_abi::SYS_FCNTL, d1 as u64, F_OFD_SETLK, address(fl[..])) != knix_abi::ERR_INVAL {
        call(knix_abi::SYS_CLOSE, d1 as u64);
        call(knix_abi::SYS_CLOSE, d1_dup as u64);
        return 42;
    }
    // O_RDONLY rejects F_WRLCK with EBADF.
    pack_flock(fl[..], F_WRLCK, 0, 0, 10, 0);
    if call(knix_abi::SYS_FCNTL, ro as u64, F_OFD_SETLK, address(fl[..])) != knix_abi::ERR_BADF ||
       call(knix_abi::SYS_FCNTL, ro as u64, F_SETLK, address(fl[..])) != knix_abi::ERR_BADF {
        call(knix_abi::SYS_CLOSE, d1 as u64);
        call(knix_abi::SYS_CLOSE, d1_dup as u64);
        return 43;
    }
    // Acquire OFD write lock on d1.
    pack_flock(fl[..], F_WRLCK, 0, 0, 50, 0);
    if call(knix_abi::SYS_FCNTL, d1 as u64, F_OFD_SETLK, address(fl[..])) != 0 {
        call(knix_abi::SYS_CLOSE, d1 as u64);
        call(knix_abi::SYS_CLOSE, d1_dup as u64);
        return 44;
    }
    // Independent description d2 in SAME process conflicts and F_OFD_GETLK reports l_pid == -1.
    pack_flock(fl[..], F_RDLCK, 0, 10, 20, 0);
    if call(knix_abi::SYS_FCNTL, d2 as u64, F_OFD_GETLK, address(fl[..])) != 0 ||
       knix_elf::le16(fl[..], 0) != F_WRLCK || knix_elf::le64(fl[..], 8) != 0 ||
       knix_elf::le64(fl[..], 16) != 50 || (knix_elf::le32(fl[..], 24) as! i32) != -1 {
        call(knix_abi::SYS_CLOSE, d1 as u64);
        call(knix_abi::SYS_CLOSE, d1_dup as u64);
        return 45;
    }
    pack_flock(fl[..], F_RDLCK, 0, 10, 20, 0);
    if call(knix_abi::SYS_FCNTL, d2 as u64, F_OFD_SETLK, address(fl[..])) != knix_abi::ERR_AGAIN {
        call(knix_abi::SYS_CLOSE, d1 as u64);
        call(knix_abi::SYS_CLOSE, d1_dup as u64);
        return 46;
    }
    // Dup'd fd shares description so does NOT conflict, and closing d1 leaves lock held on d1_dup.
    pack_flock(fl[..], F_WRLCK, 0, 0, 50, 0);
    if call(knix_abi::SYS_FCNTL, d1_dup as u64, F_OFD_SETLK, address(fl[..])) != 0 {
        call(knix_abi::SYS_CLOSE, d1 as u64);
        call(knix_abi::SYS_CLOSE, d1_dup as u64);
        return 47;
    }
    call(knix_abi::SYS_CLOSE, d1 as u64);
    pack_flock(fl[..], F_RDLCK, 0, 10, 20, 0);
    if call(knix_abi::SYS_FCNTL, d2 as u64, F_OFD_SETLK, address(fl[..])) != knix_abi::ERR_AGAIN {
        call(knix_abi::SYS_CLOSE, d1_dup as u64);
        return 48;
    }
    // POSIX F_SETLK also conflicts with OFD lock in the same process.
    pack_flock(fl[..], F_RDLCK, 0, 0, 10, 0);
    if call(knix_abi::SYS_FCNTL, d2 as u64, F_SETLK, address(fl[..])) != knix_abi::ERR_AGAIN {
        call(knix_abi::SYS_CLOSE, d1_dup as u64);
        return 49;
    }
    // Closing d1_dup releases the open file description -> d2 can now acquire.
    call(knix_abi::SYS_CLOSE, d1_dup as u64);
    pack_flock(fl[..], F_WRLCK, 0, 0, 50, 0);
    if call(knix_abi::SYS_FCNTL, d2 as u64, F_OFD_SETLK, address(fl[..])) != 0 { return 50; }
    return 0;
}

fn check_ofd_wait_after_fork(path: u64) -> i32 {
    let holder = call(knix_abi::SYS_OPENAT, CWD, path, O_RDWR | O_CREAT | O_TRUNC, 0x1a4);
    if holder < 0 { return 66; }
    var held = true;
    defer { if held { call(knix_abi::SYS_CLOSE, holder as u64); } }
    var fl: u8[32] = [0; 32];
    pack_flock(fl[..], F_WRLCK, 0, 0, 10);
    if call(knix_abi::SYS_FCNTL, holder as u64, F_OFD_SETLK, address(fl[..])) != 0 { return 67; }

    var ready: i32[2] = [-1, -1];
    var done: i32[2] = [-1, -1];
    if call(knix_abi::SYS_PIPE2, address(bytes_of(ready)), 0) != 0 ||
       call(knix_abi::SYS_PIPE2, address(bytes_of(done)), 0) != 0 { return 68; }
    defer call(knix_abi::SYS_CLOSE, ready[0] as u64);
    defer call(knix_abi::SYS_CLOSE, done[0] as u64);
    let child = abi::fork_process();
    if child < 0 { return 69; }
    if child == 0 {
        call(knix_abi::SYS_CLOSE, ready[0] as u64);
        call(knix_abi::SYS_CLOSE, done[0] as u64);
        // Setting the same lock through the inherited fd succeeds: it has the same owner.
        if call(knix_abi::SYS_FCNTL, holder as u64, F_OFD_SETLK, address(fl[..])) != 0 ||
           call(knix_abi::SYS_CLOSE, holder as u64) != 0 { call(knix_abi::SYS_EXIT_GROUP, 70); }
        let other = call(knix_abi::SYS_OPENAT, CWD, path, O_RDWR, 0);
        if other < 0 || call(knix_abi::SYS_FCNTL, other as u64, F_OFD_SETLK, address(fl[..])) != knix_abi::ERR_AGAIN ||
           call(knix_abi::SYS_WRITE, ready[1] as u64, address("W"), 1) != 1 { call(knix_abi::SYS_EXIT_GROUP, 71); }
        if call(knix_abi::SYS_FCNTL, other as u64, F_OFD_SETLKW, address(fl[..])) != 0 ||
           call(knix_abi::SYS_WRITE, done[1] as u64, address("D"), 1) != 1 { call(knix_abi::SYS_EXIT_GROUP, 72); }
        call(knix_abi::SYS_EXIT_GROUP, 0);
    }
    call(knix_abi::SYS_CLOSE, ready[1] as u64);
    call(knix_abi::SYS_CLOSE, done[1] as u64);
    if !read_tag(ready[0], 87) || abi::poll_read(done[0], 20) != 0 { return 73; }
    if call(knix_abi::SYS_CLOSE, holder as u64) != 0 { return 74; }
    held = false;
    if !read_tag(done[0], 68) { return 75; }
    var status: u32[1] = [0];
    if call(knix_abi::SYS_WAIT4, child as u64, address(bytes_of(status))) != child || status[0] != 0 { return 76; }

    // The child exited with its lock still held; an independent open can now lock.
    let probe = call(knix_abi::SYS_OPENAT, CWD, path, O_RDWR, 0);
    if probe < 0 { return 77; }
    defer call(knix_abi::SYS_CLOSE, probe as u64);
    return if call(knix_abi::SYS_FCNTL, probe as u64, F_OFD_SETLK, address(fl[..])) == 0 { 0 } else { 78 };
}

fn check_blocking_flock(path: u64, release_by_close: bool) -> i32 {
    let f1 = call(knix_abi::SYS_OPENAT, CWD, path, O_RDWR | O_CREAT | O_TRUNC, 0x1a4);
    if f1 < 0 { return 55; }
    var held = true;
    defer { if held { call(knix_abi::SYS_CLOSE, f1 as u64); } }
    if call(knix_abi::SYS_FLOCK, f1 as u64, LOCK_EX) != 0 { return 56; }

    var sync_p: i32[2] = [-1, -1];
    var done_p: i32[2] = [-1, -1];
    if call(knix_abi::SYS_PIPE2, address(bytes_of(sync_p)), 0) != 0 ||
       call(knix_abi::SYS_PIPE2, address(bytes_of(done_p)), 0) != 0 { return 57; }
    defer call(knix_abi::SYS_CLOSE, sync_p[0] as u64);
    defer call(knix_abi::SYS_CLOSE, done_p[0] as u64);

    let c1 = abi::fork_process();
    if c1 < 0 { return 58; }
    if c1 == 0 {
        call(knix_abi::SYS_CLOSE, f1 as u64);
        call(knix_abi::SYS_CLOSE, sync_p[0] as u64);
        call(knix_abi::SYS_CLOSE, done_p[0] as u64);
        let f2 = call(knix_abi::SYS_OPENAT, CWD, path, O_RDWR, 0);
        if f2 < 0 { call(knix_abi::SYS_EXIT_GROUP, 59); }
        if call(knix_abi::SYS_FLOCK, f2 as u64, LOCK_EX | LOCK_NB) != knix_abi::ERR_AGAIN {
            call(knix_abi::SYS_EXIT_GROUP, 60);
        }
        call(knix_abi::SYS_WRITE, sync_p[1] as u64, address("W"), 1);
        // Blocking flock without LOCK_NB must park until parent unlocks.
        if call(knix_abi::SYS_FLOCK, f2 as u64, LOCK_EX) != 0 {
            call(knix_abi::SYS_EXIT_GROUP, 61);
        }
        call(knix_abi::SYS_WRITE, done_p[1] as u64, address("K"), 1);
        call(knix_abi::SYS_FLOCK, f2 as u64, LOCK_UN);
        call(knix_abi::SYS_CLOSE, f2 as u64);
        call(knix_abi::SYS_EXIT_GROUP, 0);
    }
    call(knix_abi::SYS_CLOSE, sync_p[1] as u64);
    call(knix_abi::SYS_CLOSE, done_p[1] as u64);
    if !read_tag(sync_p[0], 87) || abi::poll_read(done_p[0], 20) != 0 { return 62; }
    let released = if release_by_close { call(knix_abi::SYS_CLOSE, f1 as u64) }
                   else { call(knix_abi::SYS_FLOCK, f1 as u64, LOCK_UN) };
    if released != 0 { return 63; }
    if release_by_close { held = false; }
    if !read_tag(done_p[0], 75) { return 64; }
    var wst: u32[1] = [0];
    if call(knix_abi::SYS_WAIT4, c1 as u64, address(bytes_of(wst))) != c1 || wst[0] != 0 { return 65; }
    return 0;
}

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    let path = if argc > 1 { argv[1] } else { address("/work/o19-locks.bin\0") };
    defer call(knix_abi::SYS_UNLINKAT, CWD, path, 0);
    var rc = check_posix_records(path, false);
    if rc != 0 { return rc; }
    rc = check_posix_records(path, true);
    if rc != 0 { return rc; }
    rc = check_deadlock(path);
    if rc != 0 { return rc; }
    rc = check_ofd_locks(path);
    if rc != 0 { return rc; }
    rc = check_ofd_wait_after_fork(path);
    if rc != 0 { return rc; }
    rc = check_blocking_flock(path, false);
    if rc != 0 { return rc; }
    return check_blocking_flock(path, true);
}
