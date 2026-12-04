import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;

fn read(fd: u64, address: u64, length: u64) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(0, fd, address, length, 0, 0, 0);
}

fn control(fd: u64, command: u64, argument: u64 = 0) -> i64 {
    return knix_linux_kernel::invoke(knix_abi::SYS_FCNTL as u32, fd, command, argument);
}

fn duplicate_to(src: u64, dst: u64) -> i64 {
    return knix_linux_kernel::invoke(knix_abi::SYS_DUP2 as u32, src, dst);
}

export fn knix_fixture_main(argc: i32) -> i32 {
    if argc == 1 { return if read(0, 0, 1) == knix_abi::ERR_BADF { 42 } else { 80 }; }
    if argc == 2 { return if read(0, 0, 1) == 0 && control(0, 1) == 0 { 42 } else { 81 }; }

    var bytes: u8[2] = [0; 2];
    let address = knix_linux_kernel::buffer_address(bytes[..]);
    if read(0, 0, 1) != knix_abi::ERR_FAULT || read(0, address, 2) != 2 || bytes[..] != "ab" { return 82; }
    if control(0, 3) != 0 || control(0, 2, 1) != 0 || duplicate_to(0, 0) != 0 || control(0, 1) != 1 { return 83; }
    let dup3 = knix_abi::SYS_DUP3 as u32;
    if knix_linux_kernel::invoke(dup3, 0, 0, 0) != knix_abi::ERR_INVAL ||
       knix_linux_kernel::invoke(dup3, 0, 8, 0x80000) != 8 || control(8, 1) != 1 ||
       control(8, 2, 0) != 0 || control(0, 1) != 1 { return 84; }
    if control(0, 0, 64) != knix_abi::ERR_INVAL || control(0, 0, 10) != 10 || control(10, 1) != 0 ||
       control(10, 1030, 10) != 11 || control(11, 1) != 1 { return 85; }
    if duplicate_to(63, 8) != knix_abi::ERR_BADF || read(8, address, 2) != 2 || bytes[..] != "cd" { return 86; }
    if knix_linux_kernel::invoke(knix_abi::SYS_CLOSE as u32, 0) != 0 || read(10, address, 2) != 1 ||
       bytes[0] != 'e' || read(11, 0, 1) != 0 { return 87; }
    if knix_linux_kernel::invoke(knix_abi::SYS_LSEEK as u32, 8, 0, 0) != knix_abi::ERR_SPIPE ||
       knix_linux_kernel::invoke(knix_abi::SYS_WRITE as u32, 8, address, 1) != knix_abi::ERR_BADF { return 88; }

    let file_path = knix_linux_kernel::buffer_address("/input\0");
    let file = knix_linux_kernel::invoke(knix_abi::SYS_OPEN as u32, file_path, 0x80000);
    if file != 0 || control(0, 1) != 1 || duplicate_to(0, 8) != 8 || control(8, 1) != 0 ||
       read(8, address, 2) != 2 || bytes[..] != "ab" || read(0, address, 2) != 2 || bytes[..] != "cd" ||
       read(10, address, 2) != 0 { return 89; }
    return 42;
}
