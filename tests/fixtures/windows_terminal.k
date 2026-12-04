import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.elf64;
import knix_core.shim.linux_x86_64.syscall;
import knix_core.shim.linux_x86_64.terminal;

let RDWR: u64 = 2;
let NONBLOCK: u64 = 0x800;
let CLOEXEC: u64 = 0x80000;
let SIGNAL_MASK: u64 = (1 << 1) | (1 << 27);

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, first: u64 = 0, second: u64 = 0, third: u64 = 0, fourth: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, first, second, third, fourth, 0, 0);
}

fn ioctl(fd: u64, request: u64, argument: u64 = 0) -> i64 { return call(knix_abi::SYS_IOCTL, fd, request, argument); }

fn ioctl_read(fd: u64, request: u64, expected: u32) -> bool {
    var word: u32[1] = [0xffffffff];
    return ioctl(fd, request, address(bytes_of(word))) == 0 && word[0] == expected;
}

fn ioctl_write(fd: u64, request: u64, value: u32) -> i64 {
    let word: u32[1] = [value];
    return ioctl(fd, request, address(bytes_of(word)));
}

fn close(fd: u64) -> bool { return call(knix_abi::SYS_CLOSE, fd) == 0; }

fn write(fd: u64, data: const u8[:]) -> bool {
    return call(knix_abi::SYS_WRITE, fd, address(data), data.len as u64) == data.len;
}

fn received(fd: u64, expected: const u8[:], capacity: i64 = 0) -> bool {
    var data: u8[128] = [0; 128];
    let length = if capacity == 0 { expected.len } else { capacity };
    return call(knix_abi::SYS_READ, fd, address(data[..]), length as u64) == expected.len && data[..expected.len] == expected;
}

fn wait_child(pid: u64, flags: u64, expected_status: u32) -> bool {
    var status: u32[1] = [0xffffffff];
    return call(knix_abi::SYS_WAIT4, pid, address(bytes_of(status)), flags) == (pid as i64) && status[0] == expected_status;
}

fn child_exit(status: i32) { call(knix_abi::SYS_EXIT_GROUP, status as u64); }

fn open_master() -> i64 { return call(knix_abi::SYS_OPEN, address("/dev/ptmx\0"), RDWR | knix_tty_abi::O_NOCTTY); }

fn check_termios() -> i32 {
    let master_fd = open_master();
    if master_fd < 0 { return 51; }
    let master = master_fd as u64;
    let path = address("/dev/pts/0\0");
    if !ioctl_read(master, knix_tty_abi::TIOCGPTN, 0) || !ioctl_read(master, knix_tty_abi::TIOCGPTLCK, 1) ||
       call(knix_abi::SYS_OPEN, path, RDWR) != knix_abi::ERR_IO ||
       ioctl(master, knix_tty_abi::TIOCSPTLCK, 1) != knix_abi::ERR_FAULT ||
       ioctl_write(master, knix_tty_abi::TIOCSPTLCK, 0) != 0 { return 52; }
    let reader = call(knix_abi::SYS_OPENAT, 0xffffff9c, path, RDWR | knix_tty_abi::O_NOCTTY | NONBLOCK);
    let peer = ioctl(master, knix_tty_abi::TIOCGPTPEER, RDWR | knix_tty_abi::O_NOCTTY | CLOEXEC);
    if reader < 0 || peer < 0 { return 53; }
    let slave = reader as u64;
    var stat: u8[144] = [0; 144];
    if call(knix_abi::SYS_FCNTL, peer as u64, 1) != 1 ||
       call(knix_abi::SYS_FCNTL, slave, 3) != ((RDWR | NONBLOCK) as i64) ||
       call(knix_abi::SYS_FSTAT, slave, address(stat[..])) != 0 ||
       (knix_elf::le32(stat[..], 24) & 0xf000) != 0x2000 || knix_elf::le32(stat[..], 32) != 1000 || knix_elf::le64(stat[..], 40) != 0x8800 ||
       call(knix_abi::SYS_LSEEK, slave, 0, 0) != knix_abi::ERR_SPIPE ||
       ioctl(1, knix_tty_abi::TCGETS, address(stat[..])) != knix_abi::ERR_NOTTY ||
       ioctl(128, knix_tty_abi::TCGETS, address(stat[..])) != knix_abi::ERR_BADF { return 54; }

    var raw: u8[44] = [0; 44];
    let termios = address(raw[..]);
    if ioctl(slave, knix_tty_abi::TCGETS2, termios) != 0 ||
       (raw[12] & 0x0b) != 0x0b || knix_elf::le32(raw[..], 40) != 38400 ||
       ioctl(master, knix_tty_abi::TCGETS2, 1) != knix_abi::ERR_FAULT { return 55; }

    var data: u8[8] = [0; 8];
    let buffer = address(data[..]);
    let edited: u8[4] = [97, 98, 127, 99];
    let echoed: u8[11] = [97, 98, 8, 32, 8, 99, 13, 10, 100, 13, 10];
    if !write(master, edited[..]) || !ioctl_read(slave, knix_tty_abi::FIONREAD, 0) ||
       call(knix_abi::SYS_READ, slave, buffer, 8) != knix_abi::ERR_AGAIN ||
       !write(master, "\rd\r") || !ioctl_read(slave, knix_tty_abi::FIONREAD, 5) ||
       !received(slave, "ac\n", 8) || !received(slave, "d\n", 8) ||
       !received(master, echoed[..]) || !write(master, "\x04") ||
       call(knix_abi::SYS_READ, slave, buffer, 8) != 0 { return 56; }
    if !write(slave, "output\n") || !received(master, "output\r\n") ||
       !write(master, "discard") || ioctl(slave, knix_tty_abi::TCFLSH, 2) != 0 { return 57; }

    for i in 16 { raw[i] = 0; }
    raw[17 + 6] = 0;
    raw[17 + 5] = 1;
    if ioctl(slave, knix_tty_abi::TCSETS2, termios) != 0 ||
       call(knix_abi::SYS_READ, peer as u64, buffer, 8) != 0 ||
       !write(master, "\x03\r\n") || !received(slave, "\x03\r\n") ||
       !write(slave, "\n") || !received(master, "\n") { return 58; }
    raw[17 + 6] = 2;
    if ioctl(slave, knix_tty_abi::TCSETS, termios) != 0 ||
       !write(master, "x") || !received(peer as u64, "x", 8) { return 58; }
    if !close(slave) || !close(peer as u64) ||
       call(knix_abi::SYS_READ, master, buffer, 8) != knix_abi::ERR_IO || !close(master) ||
       call(knix_abi::SYS_OPEN, path, RDWR) != knix_abi::ERR_NOENT { return 59; }
    return 0;
}

fn child_terminal(master: u64, slave: u64, ready: const u32[2]&, command: const u32[2]&) -> i32 {
    let pid = call(knix_abi::SYS_GETPID);
    let path = address("/dev/tty\0");
    if !close(master) || !close(ready[0]) || !close(command[1]) ||
       call(knix_abi::SYS_SETSID) != pid || call(knix_abi::SYS_OPEN, path, RDWR) != knix_abi::ERR_NXIO ||
       ioctl(slave, knix_tty_abi::TIOCSCTTY) != 0 ||
       !ioctl_read(slave, knix_tty_abi::TIOCGPGRP, pid as u32) ||
       !ioctl_read(slave, knix_tty_abi::TIOCGSID, pid as u32) { return 61; }
    let tty = call(knix_abi::SYS_OPEN, path, RDWR);
    if tty < 0 || !ioctl_read(tty as u64, knix_tty_abi::TIOCGSID, pid as u32) || !close(tty as u64) { return 62; }

    let detached = call(knix_abi::SYS_FORK);
    if detached == 0 {
        let inherited = call(knix_abi::SYS_OPEN, path, RDWR);
        let ok = inherited >= 0 && ioctl(inherited as u64, knix_tty_abi::TIOCNOTTY) == 0 &&
                 call(knix_abi::SYS_OPEN, path, RDWR) == knix_abi::ERR_NXIO;
        child_exit(if ok { 8 } else { 75 });
    }
    if detached < 0 || !wait_child(detached as u64, 0, 8 * 256) ||
       !ioctl_read(slave, knix_tty_abi::TIOCGSID, pid as u32) { return 75; }

    var parked: u32[2] = [0; 2];
    if call(knix_abi::SYS_PIPE, address(bytes_of(parked))) != 0 { return 63; }
    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        let ok = call(knix_abi::SYS_SETPGID) == 0 && received(slave, "initial\n") &&
                 write(parked[1], "w") && received(slave, "foreground\n");
        child_exit(if ok { 7 } else { 63 });
    }
    let mask: u64[1] = [SIGNAL_MASK | (1 << 21)];
    if child < 0 || !close(parked[1]) ||
       call(knix_abi::SYS_RT_SIGPROCMASK, 0, address(bytes_of(mask)), 0, 8) != 0 ||
       !wait_child(child as u64, 2, 0x157f) || ioctl_write(slave, knix_tty_abi::TIOCSPGRP, child as u32) != 0 ||
       call(knix_abi::SYS_KILL, child as u64, 18) != 0 || !write(ready[1], "f") ||
       !received(parked[0], "w") || !close(parked[0]) ||
       ioctl_write(slave, knix_tty_abi::TIOCSPGRP, pid as u32) != 0 ||
       !wait_child(child as u64, 2, 0x157f) || ioctl_write(slave, knix_tty_abi::TIOCSPGRP, child as u32) != 0 ||
       call(knix_abi::SYS_KILL, child as u64, 18) != 0 || !write(ready[1], "g") ||
       !wait_child(child as u64, 0, 7 * 256) { return 64; }

    var pending: u64[1] = [0];
    if ioctl_write(slave, knix_tty_abi::TIOCSPGRP, pid as u32) != 0 ||
       !write(ready[1], "s") || !received(command[0], "s") ||
       call(knix_abi::SYS_RT_SIGPENDING, address(bytes_of(pending)), 8) != 0 || pending[0] != SIGNAL_MASK {
        return 65;
    }
    var window: u16[4] = [0; 4];
    if ioctl(slave, knix_tty_abi::TIOCGWINSZ, address(bytes_of(window))) != 0 ||
       window[0] != 47 || window[1] != 133 || !write(ready[1], "h") { return 66; }
    var byte: u8[1] = [0];
    call(knix_abi::SYS_READ, slave, address(byte[..]), 1);
    return 67;
}

fn check_controlling() -> i32 {
    let master_fd = open_master();
    if master_fd < 0 { return 68; }
    let master = master_fd as u64;
    if ioctl_write(master, knix_tty_abi::TIOCSPTLCK, 0) != 0 { return 68; }
    let slave_fd = ioctl(master, knix_tty_abi::TIOCGPTPEER, RDWR | knix_tty_abi::O_NOCTTY);
    if slave_fd < 0 { return 68; }
    let slave = slave_fd as u64;
    var ready: u32[2] = [0; 2];
    var command: u32[2] = [0; 2];
    if call(knix_abi::SYS_PIPE, address(bytes_of(ready))) != 0 ||
       call(knix_abi::SYS_PIPE, address(bytes_of(command))) != 0 { return 69; }
    let child = call(knix_abi::SYS_FORK);
    if child == 0 { child_exit(child_terminal(master, slave, ready, command)); }
    if child < 0 || !close(slave) || !close(ready[1]) || !close(command[0]) ||
       !received(ready[0], "f") || !write(master, "initial\r") ||
       !received(ready[0], "g") || !write(master, "foreground\r") || !received(ready[0], "s") { return 70; }
    let window: u16[4] = [47, 133, 0, 0];
    if !write(master, "\x03") || ioctl(master, knix_tty_abi::TIOCSWINSZ, address(bytes_of(window))) != 0 ||
       !write(command[1], "s") || !received(ready[0], "h") { return 71; }
    let duplicate = call(knix_abi::SYS_DUP, master);
    if duplicate < 0 || !close(master) || !ioctl_read(duplicate as u64, knix_tty_abi::TIOCGSID, child as u32) ||
       !close(duplicate as u64) || !wait_child(child as u64, 0, 1) { return 72; }
    return if close(ready[0]) && close(command[1]) { 0 } else { 73 };
}

fn contains(bytes: const u8[:], needle: const u8[:]) -> bool {
    if bytes.len < needle.len { return false; }
    for index in bytes.len - needle.len + 1 {
        if bytes[index..index + needle.len] == needle { return true; }
    }
    return false;
}

fn bash_child(master: u64, slave: u64, editing: bool) -> i32 {
    if !close(master) || call(knix_abi::SYS_SETSID) < 0 || ioctl(slave, knix_tty_abi::TIOCSCTTY) != 0 { return 76; }
    for fd in 3 {
        if call(knix_abi::SYS_DUP2, slave, fd as u64) != fd { return 76; }
    }
    if slave > 2 && !close(slave) { return 76; }
    let path = address("/bash\0");
    if editing {
        let args: u64[5] = [path, address("--noprofile\0"), address("--norc\0"), address("-i\0"), 0];
        let env: u64[3] = [address("TERM=dumb\0"), address("PS1=KNIX_TTY_READY> \0"), 0];
        call(knix_abi::SYS_EXECVE, path, address(bytes_of(args)), address(bytes_of(env)));
        return 77;
    }
    let script = "case $- in *m*) ;; *) exit 91;; esac; [[ -t 0 && -t 1 && -t 2 ]] || exit 92; echo KNIX_TTY_READY; read -r typed; [[ $typed == interaction ]] || exit 93; (kill -STOP $BASHPID; exit 7) & p=$!; wait $p; [[ $? == 147 ]] || exit 94; fg; [[ $? == 7 ]] || exit 95; echo KNIX_TTY_JOB_PASSED; exit 42\0";
    let args: u64[8] = [path, address("--noprofile\0"), address("--norc\0"), address("--noediting\0"),
                        address("-i\0"), address("-c\0"), address(script), 0];
    let env: u64[2] = [address("TERM=dumb\0"), 0];
    call(knix_abi::SYS_EXECVE, path, address(bytes_of(args)), address(bytes_of(env)));
    return 77;
}

fn run_bash(editing: bool) -> i32 {
    let master_fd = open_master();
    if master_fd < 0 { return 78; }
    let master = master_fd as u64;
    if ioctl_write(master, knix_tty_abi::TIOCSPTLCK, 0) != 0 { return 78; }
    let slave_fd = ioctl(master, knix_tty_abi::TIOCGPTPEER, RDWR | knix_tty_abi::O_NOCTTY);
    if slave_fd < 0 { return 78; }
    let slave = slave_fd as u64;
    let child = call(knix_abi::SYS_FORK);
    if child == 0 { child_exit(bash_child(master, slave, editing)); }
    if child < 0 || !close(slave) { return 79; }
    var output: u8[512] = [0; 512];
    var used: i64 = 0;
    var sent = false;
    let prompt: const u8[:] = if editing { "KNIX_TTY_READY> " } else { "KNIX_TTY_READY\r\n" };
    let result: const u8[:] = if editing { "KNIX_READLINE_PASSED\r\n" } else { "KNIX_TTY_JOB_PASSED\r\n" };
    while used < output.len {
        let count = call(knix_abi::SYS_READ, master, address(output[used..]), (output.len - used) as u64);
        if count == knix_abi::ERR_IO { break; }
        if count <= 0 { return 80; }
        used += count;
        if !sent && contains(output[..used], prompt) {
            if editing {
                let erase: u8[1] = [127];
                if !write(master, "echo KNIX_READLINx") || !write(master, erase[..]) ||
                   !write(master, "E_PASSED; exit 42\r") { return 81; }
            } else if !write(master, "interaction\r") { return 81; }
            sent = true;
        }
    }
    write(1, output[..used]);
    return if close(master) && wait_child(child as u64, 0, 42 * 256) && sent &&
              contains(output[..used], result) { 42 } else { 82 };
}

export fn knix_fixture_main(argc: i32) -> i32 {
    if argc > 1 { return run_bash(argc > 2); }
    if call(knix_abi::SYS_OPEN, address("/dev/tty\0"), RDWR) != knix_abi::ERR_NXIO { return 50; }
    let simple = check_termios();
    if simple != 0 { return simple; }
    let control = check_controlling();
    if control != 0 { return control; }
    return if write(1, "guest pseudoterminal and job control passed\n") { 42 } else { 74 };
}
