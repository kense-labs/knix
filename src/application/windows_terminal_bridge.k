import std;
import application.windows_terminals;
import domain.resources.descriptor_table;
import domain.resources.terminals;
import platform.windows_api;
import platform.windows_terminal_transport;

namespace knix_windows_terminal_bridge;

struct Terminal {
    link: knix_terminal_transport::Link = knix_terminal_transport::Link {},
    index: i64 = -1,
    master: i64 = -1,
    next_transfer: i64 = 0,
    host_window: u64 = 0,
}

fn create(terminal: Terminal&, link: knix_terminal_transport::Link, terminals: knix_terminals::Terminals&,
          table: knix_resources::DescriptorTable&) -> bool {
    var state = knix_terminal_transport::State {};
    if !knix_terminal_transport::lock(link, state) { return false; }
    knix_win::release_mutex(link.handles.mutex);
    let index = knix_terminals::free_slot(terminals);
    if index < 0 { return false; }
    let master = knix_resources::allocate_description(table, .TerminalMaster, index, 2);
    if master < 0 { return false; }
    let slave = knix_resources::GuestFd { 0 };
    if !knix_resources::install_at(table, slave, .TerminalSlave, index, false, 2) {
        knix_resources::release_description(table, master);
        return false;
    }
    for fd in 1..3 {
        if knix_resources::duplicate_to(table, slave, knix_resources::GuestFd { fd }, false) != fd {
            knix_resources::close_descriptors(table);
            knix_resources::release_description(table, master);
            return false;
        }
    }
    knix_terminals::allocate(terminals, index);
    let tty: knix_terminals::Terminal& = terminals.entries[index];
    tty.had_slave = true;
    tty.locked = false;
    tty.window = state.words[knix_terminal_transport::WINDOW];
    terminal = Terminal { link: link, index: index, master: master, host_window: tty.window };
    return true;
}

fn drain_output(link: knix_terminal_transport::Link, state: knix_terminal_transport::State&,
                tty: knix_terminals::Terminal&, output: const u16[:]) {
    var bytes: u8[knix_terminal_transport::CHUNK] = [0; knix_terminal_transport::CHUNK];
    while tty.output.size != 0 {
        let length = min(bytes.len, min(tty.output.size, knix_terminal_transport::room(state, false)));
        if length == 0 { break; }
        knix_terminals::take(tty, output, true, bytes[..length]);
        knix_terminal_transport::append(link, state, false, bytes[..length]);
    }
}

fn feed_input(link: knix_terminal_transport::Link, state: knix_terminal_transport::State&,
              tty: knix_terminals::Terminal&, input: u16[:], output: u16[:]) -> u64 {
    var signals: u64 = 0;
    var bytes: u8[knix_terminal_transport::CHUNK] = [0; knix_terminal_transport::CHUNK];
    while knix_terminal_transport::count(state, true) != 0 {
        let length = knix_terminal_transport::peek(link, state, true, bytes[..]);
        var accepted: i64 = 0;
        for byte in bytes[..length] {
            let consumed, event = knix_terminals::input_byte(tty, input, output, byte);
            if !consumed { break; }
            accepted += 1;
            signals |= knix_windows_terminals::line_signal(event);
        }
        knix_terminal_transport::consume(state, true, accepted);
        if accepted < length { break; }
    }
    if state.words[knix_terminal_transport::INPUT_EOF] != 0 && knix_terminal_transport::count(state, true) == 0 {
        knix_terminals::close_input(tty, input);
    }
    return signals;
}

fn transfer(terminal: Terminal&, terminals: knix_terminals::Terminals&) -> bool, bool, knix_windows_terminals::Event {
    let none = knix_windows_terminals::Event {};
    let link = terminal.link;
    var state = knix_terminal_transport::State {};
    if !knix_terminal_transport::lock(link, state) { return false, false, none; }
    defer knix_win::release_mutex(link.handles.mutex);
    if state.words[knix_terminal_transport::DISCONNECTED] != 0 { return true, true, none; }
    let tty: knix_terminals::Terminal& = terminals.entries[terminal.index];
    let base = terminal.index * knix_terminals::CAPACITY;
    let end = base + knix_terminals::CAPACITY;
    let input = terminals.input[base..end];
    let output = terminals.output[base..end];
    let window = state.words[knix_terminal_transport::WINDOW];
    var signals: u64 = 0;
    if terminal.host_window != window {
        terminal.host_window = window;
        if tty.window != window {
            tty.window = window;
            signals = 1 << 27;
        }
    }
    drain_output(link, state, tty, output);
    signals |= feed_input(link, state, tty, input, output);
    drain_output(link, state, tty, output);
    knix_terminal_transport::save(link, state);
    return true, false, knix_windows_terminals::event(tty, signals);
}

fn flush(terminal: const Terminal&, terminals: knix_terminals::Terminals&) -> bool {
    if terminal.master < 0 { return true; }
    let link = terminal.link;
    let tty: knix_terminals::Terminal& = terminals.entries[terminal.index];
    let base = terminal.index * knix_terminals::CAPACITY;
    while tty.output.size != 0 {
        var state = knix_terminal_transport::State {};
        if !knix_terminal_transport::lock(link, state) { return false; }
        let disconnected = state.words[knix_terminal_transport::DISCONNECTED] != 0;
        if !disconnected {
            drain_output(link, state, tty, terminals.output[base..base + knix_terminals::CAPACITY]);
            knix_terminal_transport::save(link, state);
        }
        knix_win::release_mutex(link.handles.mutex);
        if disconnected || tty.output.size == 0 { return true; }
        let waited = knix_win::wait(link.handles.wake, 100);
        if waited != 0 && waited != 258 { return false; }
    }
    return true;
}
