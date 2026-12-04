import application.file_calls;
import application.windows_code;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.process_group;
import domain.execution.signal_mask;
import domain.resources.descriptor_table;
import domain.resources.terminals;
import platform.windows_api;
import shim.elf64;
import shim.linux_stat;
import shim.linux_x86_64.syscall;
import shim.linux_x86_64.terminal;
import shim.x86_64.code_map;

namespace knix_windows_terminals;

struct Event {
    sid: i32 = 0,
    pgid: i32 = 0,
    signals: u64 = 0,
}

fn event(tty: const knix_terminals::Terminal&, signals: u64) -> Event {
    return Event { tty.sid, tty.foreground, signals };
}

fn line_signal(event: knix_terminals::LineEvent) -> u64 {
    if event == .Interrupt { return knix_execution::signal_bit(2); }
    if event == .Quit { return knix_execution::signal_bit(3); }
    if event == .Suspend { return knix_execution::signal_bit(knix_execution::SIG_TSTP as i32); }
    return 0;
}

fn device(path: const u8[:]) -> i64 {
    if path == "/dev/ptmx" || path == "/dev/pts/ptmx" { return knix_tty_abi::PTMX; }
    if path == "/dev/tty" { return knix_tty_abi::CTTY; }
    let prefix = "/dev/pts/";
    if path.len <= prefix.len || path[..prefix.len] != prefix { return knix_tty_abi::OTHER; }
    let suffix = path[prefix.len..];
    if suffix.len > 1 && suffix[0] == 48 { return knix_tty_abi::OTHER; }
    var index: i64 = 0;
    for byte in suffix {
        if byte < 48 || byte > 57 { return knix_tty_abi::OTHER; }
        index = index * 10 + (byte - 48);
        if index >= knix_resources::FD_LIMIT { return knix_tty_abi::OTHER; }
    }
    return index;
}

fn path_device(directory: u64, path: const u8[:]) -> i64 {
    if path.len == 0 { return knix_tty_abi::OTHER; }
    if path[0] != 47 && (directory & 0xffffffff) != knix_io::AT_FDCWD { return knix_tty_abi::OTHER; }
    var key: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let count = knix_resources::path_key_into(path, key[..]);
    return device(key[..count]);
}

fn put(memory: const knix_execution::GuestMemory&, address: u64, value: u64, width: u64) -> i64 {
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < width {
        return knix_abi::ERR_FAULT;
    }
    knix_win::copy_native_words(address, value, width);
    return 0;
}

fn get(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
       address: u64, width: i64) -> u64, bool {
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ) < (width as u64) {
        return 0, false;
    }
    var buffer: u8[8] = [0; 8];
    knix_windows_code::read(code, address, buffer[..width]);
    return knix_elf::le64(buffer[..], 0), true;
}

fn open_device(terminals: knix_terminals::Terminals&, table: knix_resources::DescriptorTable&,
               caller: knix_execution::ProcessEntry&, device: i64, flags: u64) -> i64 {
    if (flags & knix_io::directory_flag(knix_elf::X86_64)) != 0 { return knix_abi::ERR_NOTDIR; }
    let allowed = knix_io::O_NONBLOCK | knix_io::O_CLOEXEC | knix_tty_abi::O_NOCTTY | 0x8000 | 0x20000 | 0x200 | 3;
    if (flags & ~allowed) != 0 || (flags & 3) == 3 { return knix_abi::ERR_INVAL; }
    let close_on_exec = (flags & knix_io::O_CLOEXEC) != 0;
    let status = flags & (knix_io::O_NONBLOCK | 0x8000 | 3);
    if device == knix_tty_abi::PTMX {
        let index = knix_terminals::free_slot(terminals);
        if index < 0 { return knix_abi::ERR_MFILE; }
        let fd = knix_io::fd_result(knix_resources::open_resource(table, .TerminalMaster, index, close_on_exec, status));
        if fd >= 0 { knix_terminals::allocate(terminals, index); }
        return fd;
    }
    var index = device;
    if device == knix_tty_abi::CTTY {
        index = caller.controlling_terminal;
        if index < 0 { return knix_abi::ERR_NXIO; }
    }
    let tty: knix_terminals::Terminal& = terminals.entries[index];
    if !tty.allocated || tty.hung_up { return knix_abi::ERR_NOENT; }
    if tty.locked { return knix_abi::ERR_IO; }
    let fd = knix_io::fd_result(knix_resources::open_resource(table, .TerminalSlave, index, close_on_exec, status));
    if fd < 0 { return fd; }
    tty.had_slave = true;
    if device != knix_tty_abi::CTTY && (flags & knix_tty_abi::O_NOCTTY) == 0 && caller.sid == caller.pid &&
       tty.sid == 0 && caller.controlling_terminal < 0 {
        knix_terminals::attach(tty, caller.sid, caller.pgid);
        caller.controlling_terminal = index;
    }
    return fd;
}

fn stat_device(terminals: const knix_terminals::Terminals&, device: i64) -> knix_resources::OpenFileDescription, i64 {
    if device >= 0 && (!terminals.entries[device].allocated || terminals.entries[device].hung_up) {
        return knix_resources::OpenFileDescription {}, knix_abi::ERR_NOENT;
    }
    let kind = if device == knix_tty_abi::PTMX { knix_resources::ResourceKind.TerminalMaster }
               else { knix_resources::ResourceKind.TerminalSlave };
    return knix_resources::OpenFileDescription { kind: kind, resource: device }, 0;
}

fn get_attributes(memory: const knix_execution::GuestMemory&, address: u64,
                  attributes: knix_terminals::Attributes, extended: bool) -> i64 {
    let width = if extended { knix_tty_abi::TERMIOS2_SIZE } else { knix_tty_abi::TERMIOS_SIZE };
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < (width as u64) {
        return knix_abi::ERR_FAULT;
    }
    var buffer: u8[knix_tty_abi::TERMIOS2_SIZE] = [0; knix_tty_abi::TERMIOS2_SIZE];
    knix_tty_abi::encode(buffer[..width], attributes);
    knix_win::copy_native_bytes(address, buffer[0], width as u64);
    return 0;
}

fn set_attributes(terminals: knix_terminals::Terminals&, index: i64, memory: const knix_execution::GuestMemory&,
                  code: const knix_x64_code::CodeMap&, address: u64, request: u64) -> i64 {
    let extended = request == knix_tty_abi::TCSETS2 || request == knix_tty_abi::TCSETSW2 || request == knix_tty_abi::TCSETSF2;
    let width = if extended { knix_tty_abi::TERMIOS2_SIZE } else { knix_tty_abi::TERMIOS_SIZE };
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ) < (width as u64) {
        return knix_abi::ERR_FAULT;
    }
    var buffer: u8[knix_tty_abi::TERMIOS2_SIZE] = [0; knix_tty_abi::TERMIOS2_SIZE];
    knix_windows_code::read(code, address, buffer[..width]);
    let attributes = knix_tty_abi::decode(buffer[..width]);
    if attributes.line != 0 { return knix_abi::ERR_INVAL; }
    let base = index * knix_terminals::CAPACITY;
    let flush = request == knix_tty_abi::TCSETSF || request == knix_tty_abi::TCSETSF2;
    knix_terminals::set_attributes(terminals.entries[index], attributes, terminals.input[base..base + knix_terminals::CAPACITY], flush);
    return 0;
}

fn changes_control(request: u64) -> bool {
    return request == knix_tty_abi::TIOCSPGRP || request == knix_tty_abi::TCSETS ||
           request == knix_tty_abi::TCSETSW || request == knix_tty_abi::TCSETSF ||
           request == knix_tty_abi::TCSETS2 || request == knix_tty_abi::TCSETSW2 || request == knix_tty_abi::TCSETSF2 ||
           request == knix_tty_abi::TCFLSH || request == knix_tty_abi::TCXONC;
}

fn ioctl(terminals: knix_terminals::Terminals&, table: knix_resources::DescriptorTable&,
         processes: knix_execution::ProcessRegistry&, active: i64,
         memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
         fd: knix_resources::GuestFd, request: u64, argument: u64) -> i64, Event {
    let none = Event {};
    let file, found = knix_resources::describe(table, fd);
    if !found { return knix_abi::ERR_BADF, none; }
    if !knix_resources::is_terminal(file.kind) { return knix_abi::ERR_NOTTY, none; }
    let index = file.resource;
    let caller: knix_execution::ProcessEntry& = processes.entries[active];
    let tty: knix_terminals::Terminal& = terminals.entries[index];
    let master = file.kind == .TerminalMaster;
    if tty.hung_up { return knix_abi::ERR_IO, none; }

    if request == knix_tty_abi::TIOCGPTN && master { return put(memory, argument, index as u64, 4), none; }
    if request == knix_tty_abi::TIOCGPTLCK && master { return put(memory, argument, if tty.locked { 1 } else { 0 }, 4), none; }
    if request == knix_tty_abi::TIOCSPTLCK && master {
        let value, valid = get(memory, code, argument, 4);
        if !valid { return knix_abi::ERR_FAULT, none; }
        tty.locked = value != 0;
        return 0, none;
    }
    if request == knix_tty_abi::TIOCGPTPEER && master {
        return open_device(terminals, table, caller, index, argument & 0xffffffff), none;
    }

    if request == knix_tty_abi::TCGETS || request == knix_tty_abi::TCGETS2 {
        return get_attributes(memory, argument, tty.attributes, request == knix_tty_abi::TCGETS2), none;
    }
    if request == knix_tty_abi::TCSETS || request == knix_tty_abi::TCSETSW || request == knix_tty_abi::TCSETSF ||
       request == knix_tty_abi::TCSETS2 || request == knix_tty_abi::TCSETSW2 || request == knix_tty_abi::TCSETSF2 {
        return set_attributes(terminals, index, memory, code, argument, request), none;
    }
    if request == knix_tty_abi::FIONREAD {
        let base = index * knix_terminals::CAPACITY;
        let count = knix_terminals::readable(tty, terminals.input[base..base + knix_terminals::CAPACITY], master);
        return put(memory, argument, count as u64, 4), none;
    }
    if request == knix_tty_abi::TIOCOUTQ { return put(memory, argument, 0, 4), none; }
    if request == knix_tty_abi::TIOCGWINSZ { return put(memory, argument, tty.window, 8), none; }
    if request == knix_tty_abi::TIOCSWINSZ {
        let value, valid = get(memory, code, argument, 8);
        if !valid { return knix_abi::ERR_FAULT, none; }
        let changed = tty.window != value;
        tty.window = value;
        return 0, if changed { event(tty, 1 << 27) } else { none };
    }
    if request == knix_tty_abi::TCFLSH {
        let selector = argument & 0xffffffff;
        if selector > 2 { return knix_abi::ERR_INVAL, none; }
        if selector != 1 { knix_terminals::flush_input(tty); }
        if selector != 0 { knix_terminals::drop(tty.output, tty.output.size); }
        return 0, none;
    }
    if request == knix_tty_abi::TCXONC {
        let selector = argument & 0xffffffff;
        if selector == 0 || selector == 1 { tty.output_paused = selector == 0; return 0, none; }
        if selector != 2 && selector != 3 { return knix_abi::ERR_INVAL, none; }
        let channel = if selector == 2 { knix_terminals::VSTOP } else { knix_terminals::VSTART };
        let byte = tty.attributes.characters[channel];
        let base = index * knix_terminals::CAPACITY;
        if byte != 0 {
            if tty.output.size == knix_terminals::CAPACITY { return knix_abi::ERR_AGAIN, none; }
            knix_terminals::push(tty.output, terminals.output[base..base + knix_terminals::CAPACITY], byte);
        }
        return 0, none;
    }
    if request == knix_tty_abi::TIOCSCTTY && !master {
        if caller.controlling_terminal == index { return 0, none; }
        if caller.sid != caller.pid || tty.sid != 0 || caller.controlling_terminal >= 0 {
            return knix_abi::ERR_PERM, none;
        }
        knix_terminals::attach(tty, caller.sid, caller.pgid);
        caller.controlling_terminal = index;
        return 0, none;
    }
    if request == knix_tty_abi::TIOCNOTTY && !master {
        if caller.controlling_terminal != index { return knix_abi::ERR_NOTTY, none; }
        if caller.sid != caller.pid {
            caller.controlling_terminal = -1;
            return 0, none;
        }
        return 0, detach(processes, tty, index);
    }
    if request == knix_tty_abi::TIOCGPGRP || request == knix_tty_abi::TIOCGSID {
        if !master && caller.controlling_terminal != index { return knix_abi::ERR_NOTTY, none; }
        if request == knix_tty_abi::TIOCGSID && tty.sid == 0 { return knix_abi::ERR_NOTTY, none; }
        let value = if request == knix_tty_abi::TIOCGSID { tty.sid } else { tty.foreground };
        return put(memory, argument, value as u64, 4), none;
    }
    if request == knix_tty_abi::TIOCSPGRP {
        if tty.sid != caller.sid || (!master && caller.controlling_terminal != index) { return knix_abi::ERR_NOTTY, none; }
        let value, valid = get(memory, code, argument, 4);
        if !valid { return knix_abi::ERR_FAULT, none; }
        let pgid = value as! i32;
        if pgid < 0 { return knix_abi::ERR_INVAL, none; }
        for entry in processes.entries {
            if entry.pid != 0 && !entry.exited && entry.pgid == pgid {
                if entry.sid != tty.sid { return knix_abi::ERR_PERM, none; }
                tty.foreground = pgid;
                return 0, none;
            }
        }
        return knix_abi::ERR_SRCH, none;
    }
    return knix_abi::ERR_NOTTY, none;
}

fn job_signal(tty: const knix_terminals::Terminal&, caller: const knix_execution::ProcessEntry&,
              file: knix_resources::OpenFileDescription, operation: u64, request: u64) -> u64 {
    if file.kind != .TerminalSlave || caller.controlling_terminal != file.resource || tty.foreground == caller.pgid { return 0; }
    if operation == knix_abi::SYS_READ { return if (file.status_flags & 3) != 1 { 21 } else { 0 }; }
    if (operation == knix_abi::SYS_IOCTL && changes_control(request)) ||
       ((operation == knix_abi::SYS_WRITE || operation == knix_abi::SYS_WRITEV) &&
        (file.status_flags & 3) != 0 && (tty.attributes.local & knix_terminals::TOSTOP) != 0) { return 22; }
    return 0;
}


fn detach(processes: knix_execution::ProcessRegistry&, tty: knix_terminals::Terminal&, index: i64) -> Event {
    let notice = event(tty, 1 | (1 << 17));
    knix_terminals::detach(tty);
    for &entry in processes.entries {
        if entry.controlling_terminal == index { entry.controlling_terminal = -1; }
    }
    return notice;
}
