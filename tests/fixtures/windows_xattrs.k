import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;

let CWD: u64 = 0xffffff9c;
let EMPTY_PATH: u64 = 0x1000;
let FILE = "/work/attrs.bin\0";
let ALIAS = "/work/attrs-alias.bin\0";
let SYMBOL = "/work/attrs-link\0";
let DIR = "/work/attrs-dir\0";
let FIRST = "user.Tag\0";
let SECOND = "user.tag\0";
let TRUSTED = "trusted.hidden\0";
let PAYLOAD: u8[4] = [0, 255, 128, 1];

fn address(data: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(data); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0, f: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, f);
}

fn open(path: const u8[:], flags: u64 = 0) -> i64 {
    return call(knix_abi::SYS_OPENAT, CWD, address(path), flags, 0x1a4);
}

fn set(path: const u8[:], name: const u8[:], value: const u8[:], flags: u64 = 0) -> i64 {
    return call(knix_abi::SYS_SETXATTR, address(path), address(name), address(value), value.len as u64, flags);
}

fn size(path: const u8[:], name: const u8[:]) -> i64 {
    return call(knix_abi::SYS_GETXATTR, address(path), address(name));
}

fn init() -> i32 {
    let fd = open(FILE, 0xc2);
    if fd < 0 { return 101; }
    defer call(knix_abi::SYS_CLOSE, fd as u64);
    let file = address(FILE);
    let key = address(FIRST);
    let value = address(PAYLOAD[..]);
    if size(FILE, FIRST) != knix_abi::ERR_NODATA ||
       call(knix_abi::SYS_FSETXATTR, fd as u64, key, value, 4, 1) != 0 ||
       set(FILE, FIRST, "x", 1) != knix_abi::ERR_EXIST || set(FILE, SECOND, "", 2) != knix_abi::ERR_NODATA ||
       set(FILE, SECOND, "", 1) != 0 || size(FILE, SECOND) != 0 || set(FILE, SECOND, "x", 7) != knix_abi::ERR_INVAL {
        return 102;
    }
    var output: u8[64] = [7; 64];
    let out = address(output[..]);
    if size(FILE, FIRST) != 4 ||
       call(knix_abi::SYS_GETXATTR, file, key, out, 3) != knix_abi::ERR_RANGE || output[0] != 7 ||
       call(knix_abi::SYS_GETXATTR, file, key, 0, 4) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_FGETXATTR, fd as u64, key, out, 64) != 4 || output[..4] != PAYLOAD[..] || output[4] != 7 ||
       call(knix_abi::SYS_LISTXATTR, file) != 18 ||
       call(knix_abi::SYS_FLISTXATTR, fd as u64, out, 17) != knix_abi::ERR_RANGE ||
       call(knix_abi::SYS_FLISTXATTR, fd as u64, out, 64) != 18 || output[..18] != "user.Tag\0user.tag\0" {
        return 103;
    }
    if call(knix_abi::SYS_LINK, file, address(ALIAS)) != 0 ||
       call(knix_abi::SYS_SYMLINK, address("attrs.bin\0"), address(SYMBOL)) != 0 ||
       call(knix_abi::SYS_MKDIR, address(DIR), 0x1ed) != 0 ||
       call(knix_abi::SYS_LSETXATTR, address(DIR), key, value, 4) != 0 ||
       call(knix_abi::SYS_LGETXATTR, address(DIR), key, out, 4) != 4 ||
       call(knix_abi::SYS_LREMOVEXATTR, address(DIR), key) != 0 || call(knix_abi::SYS_RMDIR, address(DIR)) != 0 ||
       size(SYMBOL, FIRST) != 4 || call(knix_abi::SYS_LLISTXATTR, address(SYMBOL), out, 64) != 0 ||
       call(knix_abi::SYS_LGETXATTR, address(SYMBOL), key) != knix_abi::ERR_NODATA ||
       call(knix_abi::SYS_LSETXATTR, address(SYMBOL), key, value, 4) != knix_abi::ERR_PERM ||
       call(knix_abi::SYS_LREMOVEXATTR, address(SYMBOL), key) != knix_abi::ERR_PERM {
        return 104;
    }
    if size(FILE, "security.selinux\0") != knix_abi::ERR_NODATA ||
       size(FILE, "system.posix_acl_access\0") != knix_abi::ERR_NODATA ||
       size(FILE, "KNIX.MODE\0") != knix_abi::ERR_OPNOTSUPP ||
       size(FILE, "user.\0") != knix_abi::ERR_INVAL || size(FILE, "\0") != knix_abi::ERR_RANGE ||
       size("/granted.txt\0", FIRST) != knix_abi::ERR_NODATA ||
       set("/granted.txt\0", FIRST, "snapshot") != knix_abi::ERR_ROFS ||
       set(FILE, "security.selinux\0", "label") != knix_abi::ERR_OPNOTSUPP ||
       call(knix_abi::SYS_SETXATTR, file, key, 0, 65537) != knix_abi::ERR_2BIG {
        return 105;
    }
    return 0;
}

fn at_calls() -> i32 {
    let opened = open(ALIAS);
    if opened < 0 { return 106; }
    let fd = opened as u64;
    defer call(knix_abi::SYS_CLOSE, fd);
    let dir = open("/work\0", 0x10000);
    if dir < 0 { return 107; }
    defer call(knix_abi::SYS_CLOSE, dir as u64);
    let file = address("attrs-alias.bin\0");
    let path = address("\0");
    let key = address(SECOND);
    let args: u64[3] = [address("at"), 2 | ((2 as u64) << 32), 0];
    let parameters = address(bytes_of(args));
    var output: u8[64] = [0; 64];
    let out = address(output[..]);
    let get: u64[3] = [out, 64, 1];
    let getter = address(bytes_of(get));
    if call(knix_abi::SYS_SETXATTRAT, dir as u64, file, 1, key, parameters, 16) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_SETXATTRAT, fd, path, EMPTY_PATH, key, parameters, 15) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_SETXATTRAT, fd, 0, EMPTY_PATH, key, parameters, 24) != 0 ||
       call(knix_abi::SYS_GETXATTRAT, fd, path, EMPTY_PATH, key, getter, 24) != knix_abi::ERR_2BIG ||
       call(knix_abi::SYS_GETXATTRAT, fd, 0, 0, key, getter, 16) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_GETXATTRAT, dir as u64, file, 0, key, getter, 16) != 2 || output[..2] != "at" ||
       call(knix_abi::SYS_LISTXATTRAT, fd, path, EMPTY_PATH, out, 64) != 18 ||
       call(knix_abi::SYS_REMOVEXATTRAT, dir as u64, file, 0, key) != 0 || size(FILE, SECOND) != knix_abi::ERR_NODATA {
        return 108;
    }
    let path_only = open(ALIAS, 0x200000);
    if path_only < 0 { return 109; }
    defer call(knix_abi::SYS_CLOSE, path_only as u64);
    if call(knix_abi::SYS_FGETXATTR, path_only as u64, address(FIRST)) != knix_abi::ERR_BADF ||
       call(knix_abi::SYS_GETXATTRAT, path_only as u64, path, EMPTY_PATH, address(FIRST), getter, 16) != knix_abi::ERR_BADF {
        return 110;
    }
    return 0;
}

fn root_attributes() -> i32 {
    var output: u8[64] = [0; 64];
    let out = address(output[..]);
    let file = address(ALIAS);
    if call(knix_abi::SYS_GETEUID) != 0 || set(ALIAS, TRUSTED, "root", 1) != 0 ||
       call(knix_abi::SYS_GETXATTR, file, address(TRUSTED), out, 64) != 4 || output[..4] != "root" ||
       call(knix_abi::SYS_LISTXATTR, file, out, 64) != 33 || output[..15] != "trusted.hidden\0" {
        return 111;
    }
    return 0;
}

fn outside() -> i32 {
    if size(ALIAS, TRUSTED) != knix_abi::ERR_NODATA || set(ALIAS, TRUSTED, "outsider") != knix_abi::ERR_PERM ||
       set(ALIAS, FIRST, "outsider") != knix_abi::ERR_ACCES || size(ALIAS, FIRST) != 4 ||
       call(knix_abi::SYS_LISTXATTR, address(ALIAS)) != 18 { return 112; }
    return 0;
}

fn large_value() -> bool {
    let mapped = call(knix_abi::SYS_MMAP, 0, 65536, 3, 0x22, 0xffffffffffffffff, 0);
    if mapped < 0 { return false; }
    let bytes = mapped as u64;
    defer call(knix_abi::SYS_MUNMAP, bytes, 65536);
    let file = address(ALIAS);
    let name = address("user.large\0");
    return call(knix_abi::SYS_SETXATTR, file, name, bytes, 61440, 1) == 0 &&
           call(knix_abi::SYS_SETXATTR, file, name, bytes, 65536, 2) == knix_abi::ERR_NOSPC &&
           call(knix_abi::SYS_GETXATTR, file, name, bytes, 65536) == 61440 &&
           call(knix_abi::SYS_REMOVEXATTR, file, name) == 0;
}

fn persist() -> i32 {
    if size(ALIAS, FIRST) != 4 || size(ALIAS, TRUSTED) != knix_abi::ERR_NODATA { return 113; }
    let status = at_calls();
    if status != 0 { return status; }
    if !large_value() { return 114; }
    let opened = open(ALIAS);
    if opened < 0 { return 115; }
    let fd = opened as u64;
    defer call(knix_abi::SYS_CLOSE, fd);
    if call(knix_abi::SYS_UNLINK, address(SYMBOL)) != 0 || call(knix_abi::SYS_UNLINK, address(FILE)) != 0 ||
       call(knix_abi::SYS_UNLINK, address(ALIAS)) != 0 ||
       call(knix_abi::SYS_FGETXATTR, fd, address(FIRST)) != 4 ||
       call(knix_abi::SYS_FREMOVEXATTR, fd, address(FIRST)) != 0 || call(knix_abi::SYS_FLISTXATTR, fd) != 0 {
        return 116;
    }
    return 0;
}

export fn knix_fixture_main(argc: i32) -> i32 {
    if argc == 1 { return init(); }
    if argc == 2 { return persist(); }
    if argc == 3 { return root_attributes(); }
    return outside();
}
