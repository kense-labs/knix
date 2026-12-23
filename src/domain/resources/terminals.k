import domain.resources.descriptor_table;

namespace knix_terminals;

let CAPACITY: i64 = 65536;
let MAX_LINE: i64 = 4096;
let END_OF_LINE: u16 = 0x100;
let END_OF_FILE: u16 = 0x200;

let IGNCR: u32 = 0x80;
let ICRNL: u32 = 0x100;
let INLCR: u32 = 0x40;
let IXON: u32 = 0x400;
let OPOST: u32 = 1;
let ONLCR: u32 = 4;
let ISIG: u32 = 1;
let ICANON: u32 = 2;
let ECHO: u32 = 8;
let ECHOE: u32 = 0x10;
let ECHOK: u32 = 0x20;
let ECHONL: u32 = 0x40;
let NOFLSH: u32 = 0x80;
let TOSTOP: u32 = 0x100;
let ECHOCTL: u32 = 0x200;

let VINTR: i64 = 0;
let VQUIT: i64 = 1;
let VERASE: i64 = 2;
let VKILL: i64 = 3;
let VEOF: i64 = 4;
let VTIME: i64 = 5;
let VMIN: i64 = 6;
let VSTART: i64 = 8;
let VSTOP: i64 = 9;
let VSUSP: i64 = 10;
let VEOL: i64 = 11;
let VEOL2: i64 = 16;

enum LineEvent { None, Interrupt, Quit, Suspend }

struct Attributes {
    input: u32 = ICRNL | IXON,
    output: u32 = OPOST | ONLCR,
    control: u32 = 0xbf,
    local: u32 = ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | 0x8000 | 0x800,
    line: u8 = 0,
    characters: u8[19] = [3, 28, 127, 21, 4, 0, 1, 0, 17, 19, 26, 0, 18, 15, 23, 22, 0, 0, 0],
    input_speed: u32 = 38400,
    output_speed: u32 = 38400,
}

struct Queue {
    head: i64 = 0,
    size: i64 = 0,
    writes: u64 = 0,
    space_reopened: u64 = 0,
}

struct Terminal {
    allocated: bool = false,
    locked: bool = true,
    had_slave: bool = false,
    hung_up: bool = false,
    input_closed: bool = false,
    output_paused: bool = false,
    sid: i32 = 0,
    foreground: i32 = 0,
    input: Queue = Queue {},
    output: Queue = Queue {},
    committed: i64 = 0,
    input_ready: u64 = 0,
    attributes: Attributes = Attributes {},
    window: u64 = 0,
}

root struct Terminals {
    entries: Terminal[>..] = [],
    input: u16[>..] = [],
    output: u16[>..] = [],
}

fn free_slot(terminals: const Terminals&) -> i64 {
    for tty, index in terminals.entries { if !tty.allocated { return index; } }
    if terminals.entries.len < knix_resources::FD_LIMIT { return terminals.entries.len; }
    return -1;
}

fn allocate(terminals: Terminals&, index: i64) {
    while terminals.entries.len <= index { terminals.entries.push(Terminal {}); }
    let limit = (index + 1) * CAPACITY;
    if terminals.input.len < limit {
        terminals.input.resize(limit, 0);
        terminals.output.resize(limit, 0);
    }
    terminals.entries[index] = Terminal { allocated: true };
}

fn controlling(terminals: const Terminals&, sid: i32) -> i64 {
    if sid != 0 {
        for tty, index in terminals.entries { if tty.allocated && tty.sid == sid { return index; } }
    }
    return -1;
}

fn attach(tty: Terminal&, sid: i32, pgid: i32) {
    tty.sid = sid;
    tty.foreground = pgid;
}

fn detach(tty: Terminal&) {
    tty.sid = 0;
    tty.foreground = 0;
}

fn hang_up(tty: Terminal&) {
    tty.hung_up = true;
    drop(tty.input, tty.input.size);
    tty.committed = 0;
}

fn ends(table: const knix_resources::DescriptorTable&, index: i64) -> bool, bool {
    var master = false;
    var slave = false;
    for file in table.descriptions {
        if file.references == 0 || file.resource != index { continue; }
        master = master || file.kind == .TerminalMaster;
        slave = slave || file.kind == .TerminalSlave;
        if master && slave { break; }
    }
    return master, slave;
}

fn peek(queue: const Queue&, storage: const u16[:], offset: i64) -> u16 {
    return storage[(queue.head + offset) % CAPACITY];
}

fn push(queue: Queue&, storage: u16[:], value: u16) {
    storage[(queue.head + queue.size) % CAPACITY] = value;
    queue.size += 1;
    queue.writes += 1;
}

fn drop(queue: Queue&, count: i64) {
    queue.head = (queue.head + count) % CAPACITY;
    if queue.size == CAPACITY && count != 0 { queue.space_reopened += 1; }
    queue.size -= count;
}

fn canonical(tty: const Terminal&) -> bool { return (tty.attributes.local & ICANON) != 0; }

fn flush_input(tty: Terminal&) {
    drop(tty.input, tty.input.size);
    tty.committed = 0;
}

fn close_input(tty: Terminal&, storage: u16[:]) {
    if tty.input_closed { return; }
    tty.input_closed = true;
    if tty.input.size > tty.committed {
        let last = (tty.input.head + tty.input.size - 1) % CAPACITY;
        storage[last] |= END_OF_LINE;
        tty.committed = tty.input.size;
        tty.input_ready += 1;
    }
}

fn set_attributes(tty: Terminal&, attributes: Attributes, storage: u16[:], flush: bool) {
    if flush { flush_input(tty); }
    if canonical(tty) != ((attributes.local & ICANON) != 0) {
        // Existing input remains readable on a mode transition, with old EOF markers discarded.
        var kept: i64 = 0;
        for index in tty.input.size {
            let value = peek(tty.input, storage, index);
            if (value & END_OF_FILE) != 0 { continue; }
            storage[(tty.input.head + kept) % CAPACITY] = value & 255;
            kept += 1;
        }
        tty.input.size = kept;
        tty.committed = kept;
        if kept != 0 { tty.input_ready += 1; }
        if kept != 0 && (attributes.local & ICANON) != 0 {
            storage[(tty.input.head + kept - 1) % CAPACITY] |= END_OF_LINE;
        }
    }
    if (attributes.input & IXON) == 0 { tty.output_paused = false; }
    tty.attributes = attributes;
}

fn readable(tty: const Terminal&, input: const u16[:], master: bool) -> i64 {
    if master { return tty.output.size; }
    if !canonical(tty) { return tty.committed; }
    var count: i64 = 0;
    for index in tty.committed {
        if (peek(tty.input, input, index) & END_OF_FILE) == 0 { count += 1; }
    }
    return count;
}

fn next_read(tty: const Terminal&, master: bool) -> i64 {
    return if master { tty.output.size } else { tty.committed };
}

fn take(tty: Terminal&, storage: const u16[:], master: bool, out: u8[:]) -> i64 {
    if master {
        for index in out.len { out[index] = peek(tty.output, storage, index) as u8; }
        drop(tty.output, out.len);
        return out.len;
    }
    var count: i64 = 0;
    var consumed: i64 = 0;
    let limit = if tty.committed < out.len + 1 { tty.committed } else { out.len + 1 };
    for index in limit {
        let value = peek(tty.input, storage, index);
        if (value & END_OF_FILE) != 0 { consumed += 1; break; }
        if count == out.len { break; }
        out[count] = (value & 255) as u8;
        count += 1;
        consumed += 1;
        if (value & END_OF_LINE) != 0 { break; }
    }
    drop(tty.input, consumed);
    tty.committed -= consumed;
    return count;
}

fn eof_next(tty: const Terminal&, input: const u16[:]) -> bool {
    return tty.committed != 0 && (peek(tty.input, input, 0) & END_OF_FILE) != 0;
}

fn output_byte(tty: Terminal&, output: u16[:], byte: u8) -> bool {
    let crlf = byte == 10 && (tty.attributes.output & (OPOST | ONLCR)) == (OPOST | ONLCR);
    if tty.output.size > CAPACITY - (if crlf { 2 } else { 1 }) { return false; }
    if crlf { push(tty.output, output, 13); }
    push(tty.output, output, byte);
    return true;
}

fn control(tty: const Terminal&, byte: u8, index: i64) -> bool {
    return byte != 0 && byte == tty.attributes.characters[index];
}

fn echo(tty: Terminal&, output: u16[:], byte: u8) {
    if (tty.attributes.local & ECHO) == 0 {
        if byte == 10 && canonical(tty) && (tty.attributes.local & ECHONL) != 0 { output_byte(tty, output, 10); }
        return;
    }
    if (tty.attributes.local & ECHOCTL) != 0 && ((byte < 32 && byte != 9 && byte != 10) || byte == 127) {
        if tty.output.size <= CAPACITY - 2 {
            push(tty.output, output, 94);
            push(tty.output, output, if byte == 127 { 63 } else { byte + 64 });
        }
        return;
    }
    output_byte(tty, output, byte);
}

fn erase(tty: Terminal&, output: u16[:], value: u16) {
    if (tty.attributes.local & (ECHO | ECHOE)) != (ECHO | ECHOE) { return; }
    let width = if (tty.attributes.local & ECHOCTL) != 0 && ((value < 32 && value != 9) || value == 127) { 2 } else { 1 };
    if tty.output.size > CAPACITY - 3 * width { return; }
    for index in width {
        push(tty.output, output, 8);
        push(tty.output, output, 32);
        push(tty.output, output, 8);
    }
}

fn input_byte(tty: Terminal&, input: u16[:], output: u16[:], raw: u8) -> bool, LineEvent {
    var byte = raw;
    if raw == 13 {
        if (tty.attributes.input & IGNCR) != 0 { return true, .None; }
        if (tty.attributes.input & ICRNL) != 0 { byte = 10; }
    } else if raw == 10 && (tty.attributes.input & INLCR) != 0 { byte = 13; }

    if (tty.attributes.input & IXON) != 0 {
        if control(tty, byte, VSTOP) { tty.output_paused = true; return true, .None; }
        if control(tty, byte, VSTART) { tty.output_paused = false; return true, .None; }
    }
    if (tty.attributes.local & ISIG) != 0 {
        let event = if control(tty, byte, VINTR) { LineEvent.Interrupt } else if control(tty, byte, VQUIT) { LineEvent.Quit }
                    else if control(tty, byte, VSUSP) { LineEvent.Suspend } else { LineEvent.None };
        if event != .None {
            if (tty.attributes.local & NOFLSH) == 0 {
                flush_input(tty);
                drop(tty.output, tty.output.size);
            }
            tty.output_paused = false;
            echo(tty, output, byte);
            return true, event;
        }
    }

    if canonical(tty) {
        let uncommitted = tty.input.size - tty.committed;
        let erase_one = control(tty, byte, VERASE);
        let kill_line = control(tty, byte, VKILL);
        if erase_one || kill_line {
            let count = if erase_one && uncommitted != 0 { 1 } else { uncommitted };
            for index in count {
                let value = peek(tty.input, input, tty.input.size - 1);
                tty.input.size -= 1;
                if erase_one { erase(tty, output, value); }
            }
            if erase_one && (tty.attributes.local & ECHOE) == 0 { echo(tty, output, byte); }
            if kill_line && (tty.attributes.local & ECHO) != 0 {
                echo(tty, output, byte);
                if (tty.attributes.local & ECHOK) != 0 { output_byte(tty, output, 10); }
            }
            return true, .None;
        }
        let eof = control(tty, byte, VEOF);
        let end = byte == 10 || control(tty, byte, VEOL) || control(tty, byte, VEOL2);
        if !end && !eof && uncommitted == MAX_LINE - 1 { return true, .None; }
        if tty.input.size == CAPACITY { return false, .None; }
        push(tty.input, input, if eof { END_OF_FILE } else if end { byte | END_OF_LINE } else { byte });
        if end || eof {
            tty.committed = tty.input.size;
            tty.input_ready += 1;
        }
        if !eof { echo(tty, output, byte); }
        return true, .None;
    }
    if tty.input.size == CAPACITY { return false, .None; }
    push(tty.input, input, byte);
    tty.committed = tty.input.size;
    tty.input_ready += 1;
    echo(tty, output, byte);
    return true, .None;
}
