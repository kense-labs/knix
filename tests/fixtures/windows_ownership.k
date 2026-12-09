import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;

let AT_FDCWD: u64 = 0xffffff9c;
let UNCHANGED: u64 = 0xffffffff;
let SHARED = "/work/owned\0";
let ORIGINAL = "/work/owned/initial\0";
let SAVED = "/work/owned/record\0";
let SUBDIR = "/work/owned/subdir\0";
let OTHER = "/work/owned/other\0";

extern fn getauxval(kind: u64) -> u64;

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, 0);
}

fn open(name: const u8[:], flags: u64, mode: u64 = 0) -> i64 {
    return call(knix_abi::SYS_OPENAT, AT_FDCWD, address(name), flags, mode);
}

fn matches(words: const u64[:], mode: u64, uid: u64, gid: u64) -> bool {
    return (words[3] & 0xffff) == mode && (words[3] >> 32) == uid && (words[4] & 0xffffffff) == gid;
}

fn stat_matches(path: const u8[:], mode: u64, uid: u64, gid: u64) -> bool {
    var words: u64[18] = [0; 18];
    return call(knix_abi::SYS_STAT, address(path), address(bytes_of(words))) == 0 && matches(words[..], mode, uid, gid);
}

fn seed() -> i32 {
    let path = address(SHARED);
    if call(knix_abi::SYS_MKDIR, path, 0x1ff) != 0 || !stat_matches(SHARED, 0x41ed, 0, 0) ||
       call(knix_abi::SYS_CHOWN, path, UNCHANGED, 700) != 0 || call(knix_abi::SYS_CHMOD, path, 0x7ff) != 0 {
        return 70;
    }
    let fd = open(ORIGINAL, 0xc2, 0x1b6);
    if fd < 0 || !stat_matches(ORIGINAL, 0x81a4, 0, 700) { return 71; }
    let file = fd as u64;
    if call(knix_abi::SYS_FCHMOD, file, 0xdf8) != 0 ||
       call(knix_abi::SYS_FCHOWN, file, 4242, UNCHANGED) != 0 ||
       !stat_matches(ORIGINAL, 0x81f8, 4242, 700) ||
       call(knix_abi::SYS_RENAME, address(ORIGINAL), address(SAVED)) != 0 ||
       call(knix_abi::SYS_LCHOWN, address(SAVED), UNCHANGED, 701) != 0 ||
       call(knix_abi::SYS_FCHOWNAT, file, address("\0"), UNCHANGED, 700, 0x1100) != 0 ||
       call(knix_abi::SYS_FCHMOD, file, 0x1a0) != 0 || !stat_matches(SAVED, 0x81a0, 4242, 700) ||
       call(knix_abi::SYS_FCHOWNAT, file, address("\0"), UNCHANGED, UNCHANGED, 0x8000) != knix_abi::ERR_INVAL {
        return 72;
    }
    if call(knix_abi::SYS_ACCESS, address(SAVED), 1) != knix_abi::ERR_ACCES ||
       call(knix_abi::SYS_ACCESS, address(SAVED), 6) != 0 ||
       call(knix_abi::SYS_FCHOWN, UNCHANGED, 1, 1) != knix_abi::ERR_BADF ||
       call(knix_abi::SYS_CHOWN, address("/dev/null\0"), 1, 1) != knix_abi::ERR_ROFS {
        return 73;
    }
    let ephemeral = address(OTHER);
    let retained = open(OTHER, 0xc2, 0x180);
    if retained < 0 || call(knix_abi::SYS_UNLINK, ephemeral) != 0 ||
       call(knix_abi::SYS_FCHOWN, retained as u64, 987, 654) != 0 { return 74; }
    var words: u64[18] = [0; 18];
    if call(knix_abi::SYS_FSTAT, retained as u64, address(bytes_of(words))) != 0 ||
       !matches(words[..], 0x8180, 987, 654) { return 75; }
    return 0;
}

fn owner_groups() -> i32 {
    if !stat_matches(SAVED, 0x81a0, 4242, 700) || open(SAVED, 2) < 0 ||
       call(knix_abi::SYS_CHOWN, address(SAVED), 4242, 703) != knix_abi::ERR_PERM ||
       call(knix_abi::SYS_CHMOD, address(SAVED), 0x5a0) != 0 ||
       !stat_matches(SAVED, 0x81a0, 4242, 700) { return 76; }
    if call(knix_abi::SYS_MKDIR, address(SUBDIR), 0x1ff) != 0 ||
       !stat_matches(SUBDIR, 0x45ed, 4242, 700) ||
       call(knix_abi::SYS_CHOWN, address(SUBDIR), UNCHANGED, 702) != 0 ||
       !stat_matches(SUBDIR, 0x45ed, 4242, 702) ||
       call(knix_abi::SYS_RMDIR, address(SUBDIR)) != 0 { return 77; }
    return 0;
}

fn nonowner(gid: u64) -> i32 {
    if !stat_matches(SAVED, 0x81a0, 4242, 700) ||
       call(knix_abi::SYS_ACCESS, address(SAVED), 4) != (if gid == 700 { 0 } else { knix_abi::ERR_ACCES }) ||
       open(SAVED, 2) != knix_abi::ERR_ACCES || call(knix_abi::SYS_CHOWN, address(SAVED), UNCHANGED, UNCHANGED) != knix_abi::ERR_PERM ||
       call(knix_abi::SYS_CHMOD, address(SAVED), 0x1ff) != knix_abi::ERR_PERM ||
       call(knix_abi::SYS_UTIMENSAT, AT_FDCWD, address(SAVED), 0, 0) != knix_abi::ERR_ACCES ||
       call(knix_abi::SYS_UNLINK, address(SAVED)) != knix_abi::ERR_PERM { return 78; }
    if open(OTHER, 0xc2, 0x180) < 0 || !stat_matches(OTHER, 0x8180, 4243, 700) ||
       call(knix_abi::SYS_RENAME, address(OTHER), address(SAVED)) != knix_abi::ERR_PERM ||
       call(knix_abi::SYS_UNLINK, address(OTHER)) != 0 { return 79; }
    return 0;
}

fn runtime_credentials() -> i32 {
    if call(knix_abi::SYS_SETRESGID, 702, 702, 0) != 0 || call(knix_abi::SYS_SETRESUID, 4243, 4243, 0) != 0 { return 82; }
    if call(knix_abi::SYS_ACCESS, address(SAVED), 4) != knix_abi::ERR_ACCES || open(SAVED, 0) != knix_abi::ERR_ACCES { return 83; }
    let groups: u32[2] = [700, 705];
    if call(knix_abi::SYS_SETRESUID, 0, 0, 0) != 0 || call(knix_abi::SYS_SETGROUPS, 2, address(bytes_of(groups))) != 0 ||
       call(knix_abi::SYS_SETRESUID, 4243, 4243, 0) != 0 { return 84; }
    let fd = open(SAVED, 0);
    if call(knix_abi::SYS_ACCESS, address(SAVED), 4) != 0 || fd < 0 || open(SAVED, 2) != knix_abi::ERR_ACCES { return 85; }
    call(knix_abi::SYS_CLOSE, fd as! u64);
    if call(knix_abi::SYS_SETRESUID, 0, 0, 0) != 0 || call(knix_abi::SYS_SETRESUID, 4242, 4242, 0) != 0 { return 86; }
    if call(knix_abi::SYS_MKDIR, address(SUBDIR), 0x1ff) != 0 ||
       call(knix_abi::SYS_CHOWN, address(SUBDIR), UNCHANGED, 705) != 0 ||
       call(knix_abi::SYS_CHOWN, address(SUBDIR), UNCHANGED, 703) != knix_abi::ERR_PERM ||
       call(knix_abi::SYS_RMDIR, address(SUBDIR)) != 0 { return 87; }
    if call(knix_abi::SYS_SETRESUID, 0, 0, 0) != 0 || call(knix_abi::SYS_SETGROUPS, 0, 0) != 0 { return 88; }
    if call(knix_abi::SYS_SETFSUID, 4243) != 0 || call(knix_abi::SYS_ACCESS, address(SAVED), 4) != knix_abi::ERR_ACCES ||
       call(knix_abi::SYS_SETFSUID, 0) != 4243 || call(knix_abi::SYS_ACCESS, address(SAVED), 4) != 0 { return 89; }
    return 0;
}

export fn knix_fixture_main(argc: i32) -> i32 {
    let uid = call(knix_abi::SYS_GETUID) as u64;
    let gid = call(knix_abi::SYS_GETGID) as u64;
    if getauxval(11) != uid || getauxval(12) != uid || getauxval(13) != gid || getauxval(14) != gid ||
       call(knix_abi::SYS_GETEUID) != (uid as i64) || call(knix_abi::SYS_GETEGID) != (gid as i64) { return 80; }
    if uid == 0 && gid == 0 { return if argc > 1 { runtime_credentials() } else { seed() }; }
    if uid == 4242 && gid == 702 { return owner_groups(); }
    if uid == 4243 && (gid == 700 || gid == 702) { return nonowner(gid); }
    return 81;
}
