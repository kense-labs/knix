import platform.linux_file;
import platform.linux_kernel;
import platform.linux_stream;

namespace knix_linux_tty;

let TCGETS: u64 = 0x5401;
let TCSETS: u64 = 0x5402;
let TIOCGWINSZ: u64 = 0x5413;
let POLLIN: u16 = 1;
let POLLERR: u16 = 8;
let POLLHUP: u16 = 16;
let POLLNVAL: u16 = 32;
let DEFAULT_WINSIZE: u64 = 24 | (80 << 16);

struct HostTty {
    active: bool = false,
    is_tty: bool = false,
    eof: bool = false,
    saved_termios: u8[36] = [0; 36],
    window: u64 = DEFAULT_WINSIZE,
}

fn read_le32(data: const u8[:], off: i64) -> u32 {
    return (data[off] as u32) | ((data[off + 1] as u32) << 8) |
           ((data[off + 2] as u32) << 16) | ((data[off + 3] as u32) << 24);
}

fn write_le32(data: u8[:], off: i64, val: u32) {
    data[off] = (val & 0xff) as u8;
    data[off + 1] = ((val >> 8) & 0xff) as u8;
    data[off + 2] = ((val >> 16) & 0xff) as u8;
    data[off + 3] = ((val >> 24) & 0xff) as u8;
}

fn read_le64(data: const u8[:]) -> u64 {
    var v: u64 = 0;
    for i in 8 { v |= (data[i] as u64) << ((i * 8) as u64); }
    return v;
}

fn query_winsize(fd: i32, out_ws: u64&) -> bool {
    var ws: u8[8] = [0; 8];
    if knix_linux_file::ioctl(fd, TIOCGWINSZ, ws[..]) != 0 { return false; }
    let packed = read_le64(ws[..]);
    if (packed & 0xffffffff) == 0 { return false; }
    out_ws = packed;
    return true;
}

fn open_host_tty(host: HostTty&) {
    host = HostTty { active: true, window: DEFAULT_WINSIZE };
    var ws: u64 = DEFAULT_WINSIZE;
    if query_winsize(0, ws) || query_winsize(1, ws) { host.window = ws; }
    if knix_linux_file::ioctl(0, TCGETS, host.saved_termios[..]) == 0 {
        host.is_tty = true;
        var raw = host.saved_termios;
        let iflag = read_le32(raw[..], 0) & ~0x05eb; // ~(IGNBRK|BRKINT|PARMRK|ISTRIP|INLCR|IGNCR|ICRNL|IXON)
        let oflag = read_le32(raw[..], 4) & ~1;      // ~OPOST
        let lflag = read_le32(raw[..], 12) & ~0x804b; // ~(ECHO|ECHONL|ICANON|ISIG|IEXTEN)
        write_le32(raw[..], 0, iflag);
        write_le32(raw[..], 4, oflag);
        write_le32(raw[..], 12, lflag);
        raw[17 + 5] = 0; // VTIME = 0
        raw[17 + 6] = 1; // VMIN = 1
        knix_linux_file::ioctl(0, TCSETS, raw[..]);
    }
}

fn close_host_tty(host: HostTty&) {
    if host.active && host.is_tty {
        knix_linux_file::ioctl(0, TCSETS, host.saved_termios[..]);
    }
    host.active = false;
    host.is_tty = false;
}

fn poll_winsize(host: HostTty&) -> u64, bool {
    if !host.active || !host.is_tty { return host.window, false; }
    var ws: u64 = host.window;
    if query_winsize(0, ws) && ws != host.window {
        host.window = ws;
        return ws, true;
    }
    return host.window, false;
}

fn poll_read_stdin(host: HostTty&, out: u8[:]) -> i64 {
    if !host.active || host.eof || out.len == 0 { return 0; }
    var descriptors: knix_linux_stream::PollFd[1] = [knix_linux_stream::PollFd { fd: 0, events: POLLIN, returned: 0 }];
    var timeout: i64[2] = [0, 0];
    let desc_addr = knix_linux_kernel::buffer_address(bytes_of(descriptors));
    let tmo_addr = knix_linux_kernel::buffer_address(bytes_of(timeout));
    let ready = knix_linux_kernel::invoke(knix_linux_kernel::number(271, 73), desc_addr, 1, tmo_addr);
    if ready <= 0 { return 0; }
    let rev = descriptors[0].returned;
    if (rev & POLLIN) != 0 {
        let addr = knix_linux_kernel::buffer_address(out);
        let got = knix_linux_kernel::invoke(knix_linux_kernel::number(0, 63), 0, addr, out.len as u64);
        if got == 0 {
            host.eof = true;
            return 0;
        }
        if got < 0 {
            if got == -4 || got == -11 { return 0; }
            host.eof = true;
            return 0;
        }
        return got;
    }
    if (rev & (POLLHUP | POLLERR | POLLNVAL)) != 0 {
        host.eof = true;
    }
    return 0;
}
