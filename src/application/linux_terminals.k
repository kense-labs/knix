import std;
import application.file_calls;
import application.guest_memory;
import application.linux_pipes;
import application.linux_processes;
import application.linux_timers;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.process_group;
import domain.execution.signal_mask;
import domain.resources.descriptor_table;
import domain.resources.terminals;
import platform.linux_ptrace;
import platform.linux_stream;
import platform.linux_tty;
import shim.elf64;
import shim.linux_stat;
import shim.linux_x86_64.syscall;
import shim.linux_x86_64.terminal;

namespace knix_linux_terminals;

let RESTART_DIRECT: i64 = -515;

struct TerminalEvent {
    sid: i32 = 0,
    pgid: i32 = 0,
    signals: u64 = 0,
}

fn event(tty: const knix_terminals::Terminal&, signals: u64) -> TerminalEvent {
    return TerminalEvent { tty.sid, tty.foreground, signals };
}

fn line_signal(ev: knix_terminals::LineEvent) -> u64 {
    if ev == .Interrupt { return knix_execution::signal_bit(2); }
    if ev == .Quit { return knix_execution::signal_bit(3); }
    if ev == .Suspend { return knix_execution::signal_bit(knix_execution::SIG_TSTP as i32); }
    return 0;
}

fn put_word(pid: i32, memory: const knix_execution::GuestMemory&, addr: u64, value: u64, width: i64) -> i64 {
    if addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_WRITE) < (width as u64) {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[8] = [0; 8];
    knix_stat::put_field(raw[..], 0, value, width);
    return if knix_memory::write(pid, addr, raw[..width]) == width { 0 } else { knix_abi::ERR_FAULT };
}

fn get_word(pid: i32, memory: const knix_execution::GuestMemory&, addr: u64, width: i64) -> u64, bool {
    if addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_READ) < (width as u64) {
        return 0, false;
    }
    var raw: u8[8] = [0; 8];
    if knix_memory::read(pid, addr, raw[..width]) != width { return 0, false; }
    return knix_elf::le64(raw[..], 0), true;
}

fn changes_control(request: u64) -> bool {
    return request == knix_tty_abi::TIOCSPGRP || request == knix_tty_abi::TCSETS ||
           request == knix_tty_abi::TCSETSW || request == knix_tty_abi::TCSETSF ||
           request == knix_tty_abi::TCSETS2 || request == knix_tty_abi::TCSETSW2 || request == knix_tty_abi::TCSETSF2 ||
           request == knix_tty_abi::TCFLSH || request == knix_tty_abi::TCXONC;
}

fn job_signal(tty: const knix_terminals::Terminal&, caller: const knix_execution::ProcessEntry&,
              file: knix_resources::OpenFileDescription, operation: u64, request: u64) -> u64 {
    if file.kind != .TerminalSlave || caller.controlling_terminal != file.resource || tty.foreground == caller.pgid { return 0; }
    if operation == knix_abi::SYS_READ || operation == knix_abi::SYS_READV {
        return if (file.status_flags & 3) != 1 { knix_execution::SIG_TTIN } else { 0 };
    }
    if (operation == knix_abi::SYS_IOCTL && changes_control(request)) ||
       ((operation == knix_abi::SYS_WRITE || operation == knix_abi::SYS_WRITEV) &&
        (file.status_flags & 3) != 0 && (tty.attributes.local & knix_terminals::TOSTOP) != 0) {
        return knix_execution::SIG_TTOU;
    }
    return 0;
}

fn detach(registry: knix_execution::ProcessRegistry&, tty: knix_terminals::Terminal&, index: i64) -> TerminalEvent {
    let notice = event(tty, 1 | (1 << 17));
    knix_terminals::detach(tty);
    for &entry in registry.entries {
        if entry.controlling_terminal == index { entry.controlling_terminal = -1; }
    }
    return notice;
}

fn deliver_event(registry: knix_execution::ProcessRegistry&, pool: const knix_linux_procs::ProcessPool&,
                 table: const knix_resources::DescriptorTable&, pipe_rt: knix_linux_pipes::PipeRuntime&,
                 timer_rt: knix_linux_timers::TimerSignalRuntime&,
                 active_idx: i64, ev: TerminalEvent) {
    if ev.sid == 0 || ev.pgid <= 0 || ev.signals == 0 { return; }
    for number in 1..knix_execution::SIGNAL_COUNT + 1 {
        if (ev.signals & knix_execution::signal_bit(number as i32)) == 0 { continue; }
        let item = knix_execution::PendingSignal { number: number as i32, code: 128, sender: 0, uid: 0, process_directed: true };
        for i in pool.entries.len {
            let entry = registry.entries[i];
            if entry.pid != 0 && !entry.exited && pool.entries[i].alive &&
               entry.sid == ev.sid && entry.pgid == ev.pgid {
                knix_linux_procs::deliver_signal_to_proc(registry, pool, table, pipe_rt, timer_rt, i, -1, active_idx, item);
            }
        }
    }
}

fn drain_pipe_notices(registry: knix_execution::ProcessRegistry&, pool: const knix_linux_procs::ProcessPool&,
                      table: const knix_resources::DescriptorTable&, pipe_rt: knix_linux_pipes::PipeRuntime&,
                      timer_rt: knix_linux_timers::TimerSignalRuntime&, active_idx: i64) {
    var i: i64 = 0;
    while i < pipe_rt.tty_notices.len {
        let n = pipe_rt.tty_notices[i];
        deliver_event(registry, pool, table, pipe_rt, timer_rt, active_idx, TerminalEvent { n.sid, n.pgid, n.signals });
        i += 1;
    }
    pipe_rt.tty_notices.clear();
}

// Check POSIX background-job SIGTTIN/SIGTTOU rules before terminal read/write/ioctl.
// Returns 0 to proceed, ERR_IO/ERR_INTR to fail immediately, or RESTART_SYSCALL when stopped for restart.
fn check_job_control(target_tid: i32, registry: knix_execution::ProcessRegistry&,
                     pool: const knix_linux_procs::ProcessPool&, table: const knix_resources::DescriptorTable&,
                     pipe_rt: knix_linux_pipes::PipeRuntime&, timer_rt: knix_linux_timers::TimerSignalRuntime&,
                     terminals: const knix_terminals::Terminals&,
                     proc_idx: i64, file: knix_resources::OpenFileDescription,
                     operation: u64, request: u64) -> i64 {
    if file.kind != .TerminalSlave || file.resource < 0 || file.resource >= knix_resources::FD_LIMIT { return 0; }
    let caller = registry.entries[proc_idx];
    let sig = job_signal(terminals.entries[file.resource], caller, file, operation, request);
    if sig == 0 { return 0; }
    let handler = pool.entries[proc_idx].actions.handlers[sig as i64];
    var blocked: u64 = 0;
    knix_ptrace::get_mask(target_tid, blocked);
    if handler == 1 || (blocked & knix_execution::signal_bit(sig as i32)) != 0 {
        return if sig == knix_execution::SIG_TTIN { knix_abi::ERR_IO } else { 0 };
    }
    if knix_execution::orphaned(registry, proc_idx) { return knix_abi::ERR_IO; }
    let item = knix_execution::PendingSignal { number: sig as i32, code: 128, sender: 0, uid: 0, process_directed: true };
    for i in pool.entries.len {
        let entry = registry.entries[i];
        if entry.pid != 0 && !entry.exited && pool.entries[i].alive &&
           entry.sid == caller.sid && entry.pgid == caller.pgid {
            knix_linux_procs::deliver_signal_to_proc(registry, pool, table, pipe_rt, timer_rt, i, -1, proc_idx, item);
        }
    }
    if handler == 0 { return RESTART_DIRECT; }
    if (pool.entries[proc_idx].actions.flags[sig as i64] & knix_execution::RESTART) != 0 {
        return knix_abi::RESTART_SYSCALL;
    }
    return knix_abi::ERR_INTR;
}

fn open_slave_peer(terminals: knix_terminals::Terminals&, table: knix_resources::DescriptorTable&,
                   caller: knix_execution::ProcessEntry&, index: i64, flags: u64, machine: u16) -> i64 {
    let dir_flag = knix_io::directory_flag(machine);
    let nofollow = knix_io::nofollow_flag(machine);
    let largefile: u64 = if machine == knix_elf::AARCH64 { 0x20000 } else { 0x8000 };
    if (flags & dir_flag) != 0 { return knix_abi::ERR_NOTDIR; }
    let allowed = knix_io::O_NONBLOCK | knix_io::O_CLOEXEC | knix_tty_abi::O_NOCTTY | largefile | nofollow | 0x200 | 3;
    if (flags & ~allowed) != 0 || (flags & 3) == 3 { return knix_abi::ERR_INVAL; }
    if index < 0 || index >= terminals.entries.len { return knix_abi::ERR_NOENT; }
    let tty: knix_terminals::Terminal& = terminals.entries[index];
    if !tty.allocated || tty.hung_up { return knix_abi::ERR_NOENT; }
    if tty.locked { return knix_abi::ERR_IO; }
    let cloexec = (flags & knix_io::O_CLOEXEC) != 0;
    let status = flags & (knix_io::O_NONBLOCK | largefile | 3);
    let fd = knix_io::fd_result(knix_resources::open_resource(table, .TerminalSlave, index, cloexec, status));
    if fd < 0 { return fd; }
    tty.had_slave = true;
    if (flags & knix_tty_abi::O_NOCTTY) == 0 && caller.sid == caller.pid &&
       tty.sid == 0 && caller.controlling_terminal < 0 {
        knix_terminals::attach(tty, caller.sid, caller.pgid);
        caller.controlling_terminal = index;
    }
    return fd;
}

fn ioctl(pid: i32, memory: const knix_execution::GuestMemory&, terminals: knix_terminals::Terminals&,
         table: knix_resources::DescriptorTable&, registry: knix_execution::ProcessRegistry&,
         proc_idx: i64, fd: knix_resources::GuestFd, request: u64, argument: u64, machine: u16) -> i64, TerminalEvent {
    let none = TerminalEvent {};
    let file, found = knix_resources::describe(table, fd);
    if !found { return knix_abi::ERR_BADF, none; }
    if !knix_resources::is_terminal(file.kind) { return knix_abi::ERR_NOTTY, none; }
    let index = file.resource;
    let caller: knix_execution::ProcessEntry& = registry.entries[proc_idx];
    let tty: knix_terminals::Terminal& = terminals.entries[index];
    let master = file.kind == .TerminalMaster;
    if tty.hung_up { return knix_abi::ERR_IO, none; }

    if request == knix_tty_abi::TIOCGPTN && master { return put_word(pid, memory, argument, index as u64, 4), none; }
    if request == knix_tty_abi::TIOCGPTLCK && master { return put_word(pid, memory, argument, if tty.locked { 1 } else { 0 }, 4), none; }
    if request == knix_tty_abi::TIOCSPTLCK && master {
        let value, valid = get_word(pid, memory, argument, 4);
        if !valid { return knix_abi::ERR_FAULT, none; }
        tty.locked = value != 0;
        return 0, none;
    }
    if request == knix_tty_abi::TIOCGPTPEER && master {
        return open_slave_peer(terminals, table, caller, index, argument & 0xffffffff, machine), none;
    }
    if request == knix_tty_abi::TCGETS || request == knix_tty_abi::TCGETS2 {
        let extended = request == knix_tty_abi::TCGETS2;
        let width = if extended { knix_tty_abi::TERMIOS2_SIZE } else { knix_tty_abi::TERMIOS_SIZE };
        if argument == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { argument }, knix_execution::CAN_WRITE) < (width as u64) {
            return knix_abi::ERR_FAULT, none;
        }
        var buf: u8[knix_tty_abi::TERMIOS2_SIZE] = [0; knix_tty_abi::TERMIOS2_SIZE];
        knix_tty_abi::encode(buf[..width], tty.attributes);
        return if knix_memory::write(pid, argument, buf[..width]) == width { 0 } else { knix_abi::ERR_FAULT }, none;
    }
    if request == knix_tty_abi::TCSETS || request == knix_tty_abi::TCSETSW || request == knix_tty_abi::TCSETSF ||
       request == knix_tty_abi::TCSETS2 || request == knix_tty_abi::TCSETSW2 || request == knix_tty_abi::TCSETSF2 {
        let extended = request == knix_tty_abi::TCSETS2 || request == knix_tty_abi::TCSETSW2 || request == knix_tty_abi::TCSETSF2;
        let width = if extended { knix_tty_abi::TERMIOS2_SIZE } else { knix_tty_abi::TERMIOS_SIZE };
        if argument == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { argument }, knix_execution::CAN_READ) < (width as u64) {
            return knix_abi::ERR_FAULT, none;
        }
        var buf: u8[knix_tty_abi::TERMIOS2_SIZE] = [0; knix_tty_abi::TERMIOS2_SIZE];
        if knix_memory::read(pid, argument, buf[..width]) != width { return knix_abi::ERR_FAULT, none; }
        let attributes = knix_tty_abi::decode(buf[..width]);
        if attributes.line != 0 { return knix_abi::ERR_INVAL, none; }
        let base = index * knix_terminals::CAPACITY;
        let flush = request == knix_tty_abi::TCSETSF || request == knix_tty_abi::TCSETSF2;
        knix_terminals::set_attributes(tty, attributes, terminals.input[base..base + knix_terminals::CAPACITY], flush);
        return 0, none;
    }
    if request == knix_tty_abi::FIONREAD {
        let base = index * knix_terminals::CAPACITY;
        let count = knix_terminals::readable(tty, terminals.input[base..base + knix_terminals::CAPACITY], master);
        return put_word(pid, memory, argument, count as u64, 4), none;
    }
    if request == knix_tty_abi::TIOCOUTQ { return put_word(pid, memory, argument, 0, 4), none; }
    if request == knix_tty_abi::TIOCGWINSZ { return put_word(pid, memory, argument, tty.window, 8), none; }
    if request == knix_tty_abi::TIOCSWINSZ {
        let value, valid = get_word(pid, memory, argument, 8);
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
        return 0, detach(registry, tty, index);
    }
    if request == knix_tty_abi::TIOCGPGRP || request == knix_tty_abi::TIOCGSID {
        if !master && caller.controlling_terminal != index { return knix_abi::ERR_NOTTY, none; }
        if request == knix_tty_abi::TIOCGSID && tty.sid == 0 { return knix_abi::ERR_NOTTY, none; }
        let value = if request == knix_tty_abi::TIOCGSID { tty.sid } else { tty.foreground };
        return put_word(pid, memory, argument, value as! u64, 4), none;
    }
    if request == knix_tty_abi::TIOCSPGRP {
        if tty.sid != caller.sid || (!master && caller.controlling_terminal != index) { return knix_abi::ERR_NOTTY, none; }
        let value, valid = get_word(pid, memory, argument, 4);
        if !valid { return knix_abi::ERR_FAULT, none; }
        let pgid = (value & 0xffffffff) as! i32;
        if pgid < 0 { return knix_abi::ERR_INVAL, none; }
        for entry in registry.entries {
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

fn reap_terminals(terminals: knix_terminals::Terminals&, table: const knix_resources::DescriptorTable&,
                  registry: knix_execution::ProcessRegistry&, pool: const knix_linux_procs::ProcessPool&,
                  pipe_rt: knix_linux_pipes::PipeRuntime&, timer_rt: knix_linux_timers::TimerSignalRuntime&,
                  active_idx: i64, host_tty_idx: i64) {
    for index in terminals.entries.len {
        if index == host_tty_idx { continue; }
        let tty: knix_terminals::Terminal& = terminals.entries[index];
        if !tty.allocated { continue; }
        let master, slave = knix_terminals::ends(table, index);
        if master { continue; }
        if !tty.hung_up {
            let notice = detach(registry, tty, index);
            knix_terminals::hang_up(tty);
            deliver_event(registry, pool, table, pipe_rt, timer_rt, active_idx, notice);
        }
        if !slave { terminals.entries[index] = knix_terminals::Terminal {}; }
    }
}

fn on_process_exit(terminals: knix_terminals::Terminals&, table: const knix_resources::DescriptorTable&,
                   registry: knix_execution::ProcessRegistry&, pool: const knix_linux_procs::ProcessPool&,
                   pipe_rt: knix_linux_pipes::PipeRuntime&, timer_rt: knix_linux_timers::TimerSignalRuntime&,
                   exiting_vpid: i32, exiting_sid: i32, active_idx: i64, host_tty_idx: i64) {
    if exiting_vpid == exiting_sid {
        let ctrl = knix_terminals::controlling(terminals, exiting_vpid);
        if ctrl >= 0 {
            let notice = detach(registry, terminals.entries[ctrl], ctrl);
            deliver_event(registry, pool, table, pipe_rt, timer_rt, active_idx, notice);
        }
    }
    reap_terminals(terminals, table, registry, pool, pipe_rt, timer_rt, active_idx, host_tty_idx);
}

fn attach_host_tty(host: knix_linux_tty::HostTty&, terminals: knix_terminals::Terminals&,
                   table: knix_resources::DescriptorTable&, init_proc: knix_execution::ProcessEntry&) -> i64 {
    knix_linux_tty::open_host_tty(host);
    knix_terminals::allocate(terminals, 0);
    let tty: knix_terminals::Terminal& = terminals.entries[0];
    tty.locked = false;
    tty.had_slave = true;
    tty.window = host.window;
    knix_terminals::attach(tty, init_proc.sid, init_proc.pgid);
    init_proc.controlling_terminal = 0;
    knix_resources::install_at(table, knix_resources::GuestFd { 0 }, .TerminalSlave, 0, false, 2);
    knix_resources::duplicate_to(table, knix_resources::GuestFd { 0 }, knix_resources::GuestFd { 1 }, false);
    knix_resources::duplicate_to(table, knix_resources::GuestFd { 0 }, knix_resources::GuestFd { 2 }, false);
    return 0;
}

fn flush_host_tty(host: const knix_linux_tty::HostTty&, terminals: knix_terminals::Terminals&,
                  output_left: u64&, deadline: i64) {
    if !host.active { return; }
    let tty: knix_terminals::Terminal& = terminals.entries[0];
    let storage = terminals.output[0..knix_terminals::CAPACITY];
    var buf: u8[4096] = [0; 4096];
    while tty.output.size > 0 && output_left > 0 {
        let want = min(min(tty.output.size as u64, buf.len), output_left) as i64;
        if want <= 0 { break; }
        let got = knix_terminals::take(tty, storage, true, buf[..want]);
        if got <= 0 { break; }
        let sent = knix_linux_stream::relay(1, buf[..got], deadline);
        if sent <= 0 { break; }
        output_left -= sent as u64;
    }
}

fn service_host_tty(host: knix_linux_tty::HostTty&, terminals: knix_terminals::Terminals&,
                    registry: knix_execution::ProcessRegistry&, pool: const knix_linux_procs::ProcessPool&,
                    table: const knix_resources::DescriptorTable&, pipe_rt: knix_linux_pipes::PipeRuntime&,
                    timer_rt: knix_linux_timers::TimerSignalRuntime&,
                    active_idx: i64, output_left: u64&, deadline: i64) {
    if !host.active { return; }
    flush_host_tty(host, terminals, output_left, deadline);
    let tty: knix_terminals::Terminal& = terminals.entries[0];
    let ws, resized = knix_linux_tty::poll_winsize(host);
    if resized {
        tty.window = ws;
        deliver_event(registry, pool, table, pipe_rt, timer_rt, active_idx, event(tty, 1 << 27));
    }
    let input = terminals.input[0..knix_terminals::CAPACITY];
    let output = terminals.output[0..knix_terminals::CAPACITY];
    if !host.eof && tty.input.size < knix_terminals::CAPACITY {
        let room = min(4096, knix_terminals::CAPACITY - tty.input.size);
        var buf: u8[4096] = [0; 4096];
        let got = knix_linux_tty::poll_read_stdin(host, buf[..room]);
        if got > 0 {
            var signals: u64 = 0;
            for b in buf[..got] {
                let accepted, ev = knix_terminals::input_byte(tty, input, output, b);
                if !accepted { break; }
                signals |= line_signal(ev);
            }
            if signals != 0 {
                deliver_event(registry, pool, table, pipe_rt, timer_rt, active_idx, event(tty, signals));
            }
            flush_host_tty(host, terminals, output_left, deadline);
        }
    }
    if host.eof && !tty.input_closed {
        knix_terminals::close_input(tty, input);
    }
}
