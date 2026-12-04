import std;
import platform.windows_api;

namespace knix_windows_console;

let INPUT_PROCESSED: u32 = 1;
let INPUT_LINE: u32 = 2;
let INPUT_ECHO: u32 = 4;
let INPUT_WINDOW: u32 = 8;
let INPUT_MOUSE: u32 = 0x10;
let INPUT_QUICK_EDIT: u32 = 0x40;
let INPUT_EXTENDED: u32 = 0x80;
let INPUT_VIRTUAL_TERMINAL: u32 = 0x200;
let OUTPUT_PROCESSED: u32 = 1;
let OUTPUT_VIRTUAL_TERMINAL: u32 = 4;
let OUTPUT_NO_AUTO_RETURN: u32 = 8;
let KEY_EVENT: u16 = 1;
let LEFT_ALT: u32 = 2;
let CONTROL: u32 = 12;
let SHIFT: u32 = 16;
let UTF8_PAGE: u32 = 65001;
let PIPE: u32 = 3;

struct HostTerminal {
    input: u64 = 0,
    output: u64 = 0,
    input_mode: u32 = 0,
    output_mode: u32 = 0,
    output_page: u32 = 0,
    console_input: bool = false,
    console_output: bool = false,
    input_changed: bool = false,
    output_changed: bool = false,
    page_changed: bool = false,
    eof: bool = false,
    pipe: bool = false,
    high_surrogate: u32 = 0,
    key: u8[12] = [0; 12],
    key_size: i64 = 0,
    key_offset: i64 = 0,
    repeats: u16 = 0,
}

fn configure(host: HostTerminal&) -> bool {
    host.input = knix_win::standard_handle(-10);
    host.output = knix_win::standard_handle(-11);
    host.console_input = knix_win::console_mode(host.input, host.input_mode) != 0;
    host.console_output = knix_win::console_mode(host.output, host.output_mode) != 0;
    host.eof = host.input == 0 || host.input == 0xffffffffffffffff;
    host.pipe = !host.eof && knix_win::file_type(host.input) == PIPE;
    if host.console_input {
        let raw = (host.input_mode | INPUT_WINDOW | INPUT_EXTENDED) &
                  ~(INPUT_PROCESSED | INPUT_LINE | INPUT_ECHO | INPUT_MOUSE | INPUT_QUICK_EDIT | INPUT_VIRTUAL_TERMINAL);
        if knix_win::set_console_mode(host.input, raw) == 0 { return false; }
        host.input_changed = true;
    }
    if host.console_output {
        let raw = host.output_mode | OUTPUT_PROCESSED | OUTPUT_VIRTUAL_TERMINAL | OUTPUT_NO_AUTO_RETURN;
        if knix_win::set_console_mode(host.output, raw) == 0 { return false; }
        host.output_changed = true;
        host.output_page = knix_win::console_output_page();
        if host.output_page == 0 || knix_win::set_console_output_page(UTF8_PAGE) == 0 { return false; }
        host.page_changed = true;
    }
    return true;
}

fn restore(host: const HostTerminal&) {
    if host.page_changed { knix_win::set_console_output_page(host.output_page); }
    if host.output_changed { knix_win::set_console_mode(host.output, host.output_mode); }
    if host.input_changed { knix_win::set_console_mode(host.input, host.input_mode); }
}

fn size(host: const HostTerminal&) -> u64, bool {
    if !host.console_output { return 0, true; }
    var screen = knix_win::ConsoleBuffer {};
    if knix_win::console_buffer(host.output, screen) == 0 || screen.right < screen.left || screen.bottom < screen.top {
        return 0, false;
    }
    let rows = ((screen.bottom as i64) - screen.top + 1) as u64;
    let columns = ((screen.right as i64) - screen.left + 1) as u64;
    return rows | (columns << 16), true;
}

fn key_sequence(key: u16, shifted: bool) -> const u8[:] {
    if key == 9 && shifted { return "\x1b[Z"; }
    if key == 0x21 { return "\x1b[5~"; }
    if key == 0x22 { return "\x1b[6~"; }
    if key == 0x23 { return "\x1b[F"; }
    if key == 0x24 { return "\x1b[H"; }
    if key == 0x25 { return "\x1b[D"; }
    if key == 0x26 { return "\x1b[A"; }
    if key == 0x27 { return "\x1b[C"; }
    if key == 0x28 { return "\x1b[B"; }
    if key == 0x2d { return "\x1b[2~"; }
    if key == 0x2e { return "\x1b[3~"; }
    if key == 0x70 { return "\x1bOP"; }
    if key == 0x71 { return "\x1bOQ"; }
    if key == 0x72 { return "\x1bOR"; }
    if key == 0x73 { return "\x1bOS"; }
    if key == 0x74 { return "\x1b[15~"; }
    if key == 0x75 { return "\x1b[17~"; }
    if key == 0x76 { return "\x1b[18~"; }
    if key == 0x77 { return "\x1b[19~"; }
    if key == 0x78 { return "\x1b[20~"; }
    if key == 0x79 { return "\x1b[21~"; }
    if key == 0x7a { return "\x1b[23~"; }
    if key == 0x7b { return "\x1b[24~"; }
    return "";
}

fn append_key(host: HostTerminal&, byte: u8) {
    host.key[host.key_size] = byte;
    host.key_size += 1;
}

fn append_utf8(host: HostTerminal&, character: u32) {
    if character < 0x80 { append_key(host, character as u8); return; }
    let lead_shift: u32 = if character < 0x800 { 6 } else if character < 0x10000 { 12 } else { 18 };
    let lead: u32 = if lead_shift == 6 { 0xc0 } else if lead_shift == 12 { 0xe0 } else { 0xf0 };
    append_key(host, (lead | (character >> lead_shift)) as u8);
    var shift = lead_shift;
    while shift != 0 {
        shift -= 6;
        append_key(host, (0x80 | ((character >> shift) & 63)) as u8);
    }
}

fn encode_key(host: HostTerminal&, record: const knix_win::ConsoleInput&) {
    if record.kind != KEY_EVENT || record.down == 0 { return; }
    let low = record.character >= 0xdc00 && record.character <= 0xdfff;
    let high = host.high_surrogate;
    host.high_surrogate = 0;
    if high != 0 && !low { append_utf8(host, 0xfffd); }
    if record.character >= 0xd800 && record.character <= 0xdbff {
        host.high_surrogate = record.character;
        host.repeats = if host.key_size != 0 { 1 } else { 0 };
        return;
    }
    let alt = (record.controls & LEFT_ALT) != 0;
    let sequence = key_sequence(record.virtual_key, (record.controls & SHIFT) != 0);
    if sequence.len != 0 {
        for byte in sequence { append_key(host, byte); }
    } else if record.character != 0 || (record.virtual_key == 32 && (record.controls & CONTROL) != 0) {
        if alt { append_key(host, 27); }
        var code: u32 = record.character;
        if low {
            code = if high != 0 { 0x10000 + ((high - 0xd800) << 10) + (code - 0xdc00) } else { 0xfffd };
        }
        if record.virtual_key == 8 && code == 8 { code = 127; }
        append_utf8(host, code);
    }
    if host.key_size != 0 { host.repeats = max(1, record.repeat); }
}

fn console_read(host: HostTerminal&, bytes: u8[:]) -> i64 {
    var pending: u32 = 0;
    if knix_win::console_input_count(host.input, pending) == 0 { return -1; }
    var length: i64 = 0;
    while length < bytes.len {
        if host.repeats != 0 {
            let span = min(bytes.len - length, host.key_size - host.key_offset);
            for i in span { bytes[length + i] = host.key[host.key_offset + i]; }
            length += span;
            host.key_offset += span;
            if host.key_offset == host.key_size {
                host.key_offset = 0;
                host.repeats -= 1;
            }
        } else {
            if pending == 0 { break; }
            var record = knix_win::ConsoleInput {};
            var read: u32 = 0;
            if knix_win::read_console_input(host.input, record, 1, read) == 0 || read != 1 { return -1; }
            pending -= 1;
            host.key_size = 0;
            encode_key(host, record);
        }
    }
    return length;
}

fn read(host: HostTerminal&, bytes: u8[:]) -> i64 {
    if bytes.len == 0 || host.eof { return 0; }
    if host.console_input { return console_read(host, bytes); }
    var length = bytes.len as u32;
    if host.pipe {
        var available: u32 = 0;
        if knix_win::peek_pipe(host.input, 0, 0, 0, available, 0) == 0 {
            let error = knix_win::last_error();
            if error != 109 && error != 232 && error != 233 { return -1; }
            host.eof = true;
            return 0;
        }
        length = min(length, available);
        if length == 0 { return 0; }
    }
    var copied: u32 = 0;
    if knix_win::read_bytes(host.input, bytes[0], length, copied, 0) == 0 {
        let error = knix_win::last_error();
        if error != 38 && error != 109 && error != 232 && error != 233 { return -1; }
    }
    if copied == 0 { host.eof = true; }
    return copied;
}
