import domain.resources.terminals;
import shim.elf64;
import shim.linux_stat;

namespace knix_tty_abi;

let PTMX: i64 = -1;
let CTTY: i64 = -2;
let OTHER: i64 = -3;
let O_NOCTTY: u64 = 0x100;

let TCGETS: u64 = 0x5401;
let TCSETS: u64 = 0x5402;
let TCSETSW: u64 = 0x5403;
let TCSETSF: u64 = 0x5404;
let TCXONC: u64 = 0x540a;
let TCFLSH: u64 = 0x540b;
let TIOCSCTTY: u64 = 0x540e;
let TIOCGPGRP: u64 = 0x540f;
let TIOCSPGRP: u64 = 0x5410;
let TIOCOUTQ: u64 = 0x5411;
let TIOCGWINSZ: u64 = 0x5413;
let TIOCSWINSZ: u64 = 0x5414;
let FIONREAD: u64 = 0x541b;
let TIOCNOTTY: u64 = 0x5422;
let TIOCGSID: u64 = 0x5429;
let TCGETS2: u64 = 0x802c542a;
let TCSETS2: u64 = 0x402c542b;
let TCSETSW2: u64 = 0x402c542c;
let TCSETSF2: u64 = 0x402c542d;
let TIOCGPTN: u64 = 0x80045430;
let TIOCSPTLCK: u64 = 0x40045431;
let TIOCGPTLCK: u64 = 0x80045439;
let TIOCGPTPEER: u64 = 0x5441;

let TERMIOS_SIZE: i64 = 36;
let TERMIOS2_SIZE: i64 = 44;

fn encode(out: u8[:], attributes: knix_terminals::Attributes) {
    knix_stat::put_field(out, 0, attributes.input, 4);
    knix_stat::put_field(out, 4, attributes.output, 4);
    knix_stat::put_field(out, 8, attributes.control, 4);
    knix_stat::put_field(out, 12, attributes.local, 4);
    out[16] = attributes.line;
    for byte, index in attributes.characters { out[17 + index] = byte; }
    if out.len == TERMIOS2_SIZE {
        knix_stat::put_field(out, 36, attributes.input_speed, 4);
        knix_stat::put_field(out, 40, attributes.output_speed, 4);
    }
}

fn baud(rate: u32) -> u32 {
    let standard: u32[16] = [0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400];
    let extended: u32[16] = [0, 57600, 115200, 230400, 460800, 500000, 576000, 921600, 1000000,
                             1152000, 1500000, 2000000, 2500000, 3000000, 3500000, 4000000];
    let index = (rate & 15) as i64;
    return if (rate & 0x1000) == 0 { standard[index] } else { extended[index] };
}

fn decode(data: const u8[:]) -> knix_terminals::Attributes {
    var attributes = knix_terminals::Attributes {
        input: knix_elf::le32(data, 0),
        output: knix_elf::le32(data, 4),
        control: knix_elf::le32(data, 8),
        local: knix_elf::le32(data, 12),
        line: data[16],
    };
    for index in attributes.characters.len { attributes.characters[index] = data[17 + index]; }
    if data.len == TERMIOS2_SIZE {
        attributes.input_speed = knix_elf::le32(data, 36);
        attributes.output_speed = knix_elf::le32(data, 40);
    } else {
        let input_rate = (attributes.control >> 16) & 0x100f;
        attributes.output_speed = baud(attributes.control);
        attributes.input_speed = if input_rate == 0 { attributes.output_speed } else { baud(input_rate) };
    }
    return attributes;
}
