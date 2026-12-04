import knix_core from "../../src";
import knix_core.platform.host_file;
import knix_core.platform.linux_file;
import knix_core.platform.linux_kernel;

let PAGE_BYTES: u64 = 4096;
let AT_FDCWD: i64 = -100;

struct StatLinks {
    pad 16,
    low: u32 = 0,
    high: u32 = 0,
    pad 120,
}

extern fn knix_fixture_load_byte(address: u64) -> u8;
extern fn knix_fixture_store_byte(address: u64, value: u8);

export fn knix_fixture_main(argc: i32, argv: const u64[3]&) -> i32 {
    if argc != 2 && argc != 3 { return 91; }
    let path = argv[1];
    let openat = knix_linux_kernel::number(257, 56);
    let file = knix_linux_kernel::invoke(openat, AT_FDCWD as! u64, path, 0);
    if file < 0 { return 92; }
    let fd = file as i32;
    var mode: u32 = 0;
    var length: i64 = 0;
    if knix_host_file::fstat(fd, mode, length) < 0 || knix_host_file::file_type(mode) != knix_host_file::REGULAR ||
       length != 6 { return 93; }

    var stat: StatLinks[1] = [StatLinks {}];
    let stat_address = knix_linux_kernel::buffer_address(bytes_of(stat));
    let fstatat = knix_linux_kernel::number(262, 79);
    if knix_linux_kernel::invoke(fstatat, AT_FDCWD as! u64, path, stat_address, 0) < 0 { return 94; }
    let links = if knix_linux_kernel::machine() == knix_linux_kernel::AARCH64 {
        stat[0].high as u64
    } else {
        stat[0].low | ((stat[0].high as u64) << 32)
    };
    if links != 1 { return 94; }

    let mmap = knix_linux_kernel::number(9, 222);
    let mapped = knix_linux_kernel::invoke(mmap, 0, PAGE_BYTES, 3, 2, file as u64);
    if mapped < 0 { return 95; }
    let data = mapped as u64;
    if knix_fixture_load_byte(data) != 'a' || knix_fixture_load_byte(data + 5) != 'f' { return 95; }
    knix_fixture_store_byte(data, 'z');
    var first: u8[1] = [0];
    if knix_linux_file::read_at(fd, first[..], 0) != 1 || first[0] != 'a' || knix_host_file::close(fd) < 0 {
        return 96;
    }
    let mprotect = knix_linux_kernel::number(10, 226);
    if knix_linux_kernel::invoke(mprotect, data, PAGE_BYTES, 1) < 0 || knix_fixture_load_byte(data) != 'z' {
        return 97;
    }
    if argc == 3 { knix_fixture_store_byte(data, 'y'); }
    if knix_linux_kernel::invoke(knix_linux_kernel::number(11, 215), data, PAGE_BYTES) < 0 { return 98; }
    let message = "file stat and private pages passed\n";
    return if knix_linux_file::write(1, message) == message.len { 42 } else { 99 };
}
