import std;
import domain.resources.descriptor_table;
import domain.resources.device_nodes;
import domain.resources.event_polls;
import domain.resources.pipes;
import domain.resources.terminals;
import shim.linux_x86_64.readiness;
import shim.linux_x86_64.workspace;

namespace knix_windows_ready_sources;

fn events(table: const knix_resources::DescriptorTable&, pipes: const knix_pipes::Pipes&,
          terminals: const knix_terminals::Terminals&, polls: const knix_event_polls::EventPolls&,
          description: i64, selecting: bool = false) -> u32 {
    let file = table.descriptions[description];
    if (file.status_flags & knix_workspace_abi::O_PATH) != 0 {
        return if selecting { knix_ready_abi::READABLE | knix_ready_abi::WRITABLE } else { knix_ready_abi::POLLNVAL };
    }
    if file.kind == .EventPoll {
        return if knix_event_polls::pending(polls, description) { knix_ready_abi::READABLE } else { 0 };
    }
    if file.kind == .PipeRead {
        let buffered = knix_pipes::available(pipes, file.resource) != 0;
        let writer = knix_pipes::has_end(table, file.resource, .PipeWrite);
        return (if buffered { knix_ready_abi::READABLE } else { 0 }) | (if writer { 0 } else { knix_ready_abi::POLLHUP });
    }
    if file.kind == .PipeWrite {
        let room = knix_pipes::available(pipes, file.resource) < knix_pipes::CAPACITY;
        let reader = knix_pipes::has_end(table, file.resource, .PipeRead);
        return (if room { knix_ready_abi::WRITABLE } else { 0 }) | (if reader { 0 } else { knix_ready_abi::POLLERR });
    }
    if knix_resources::is_terminal(file.kind) {
        let tty: const knix_terminals::Terminal& = terminals.entries[file.resource];
        let master = file.kind == .TerminalMaster;
        if tty.hung_up {
            return knix_ready_abi::READABLE | knix_ready_abi::WRITABLE | knix_ready_abi::POLLERR | knix_ready_abi::POLLHUP;
        }
        let available = knix_terminals::next_read(tty, master);
        var threshold: i64 = 1;
        if !master && !knix_terminals::canonical(tty) && tty.attributes.characters[knix_terminals::VTIME] == 0 {
            threshold = max(1, tty.attributes.characters[knix_terminals::VMIN] as i64);
        }
        let opened_master, opened_slave = knix_terminals::ends(table, file.resource);
        let closed = master && tty.had_slave && !opened_slave;
        let writable = if master { !closed && tty.input.size < knix_terminals::CAPACITY }
                       else { !tty.output_paused && tty.output.size < knix_terminals::CAPACITY };
        let input_ended = !master && tty.input_closed;
        return (if available >= threshold || input_ended { knix_ready_abi::READABLE } else { 0 }) |
               (if writable { knix_ready_abi::WRITABLE } else { 0 }) |
               (if closed || input_ended { knix_ready_abi::POLLHUP } else { 0 });
    }
    if file.kind == .Character && file.resource == knix_devices::RANDOM { return knix_ready_abi::READABLE; }
    if file.kind == .Input { return knix_ready_abi::READABLE | knix_ready_abi::POLLHUP; }
    if file.kind == .Stream { return knix_ready_abi::WRITABLE; }
    return knix_ready_abi::READABLE | knix_ready_abi::WRITABLE;
}

fn generations(table: const knix_resources::DescriptorTable&, pipes: const knix_pipes::Pipes&,
               terminals: const knix_terminals::Terminals&, polls: const knix_event_polls::EventPolls&,
               description: i64) -> u64, u64 {
    let file = table.descriptions[description];
    if file.kind == .EventPoll { return polls.notifications[description], 0; }
    if file.kind == .PipeRead { return pipes.buffers[file.resource].writes, 0; }
    if file.kind == .PipeWrite { return 0, pipes.buffers[file.resource].space_reopened; }
    if file.kind == .TerminalMaster {
        return terminals.entries[file.resource].output.writes, terminals.entries[file.resource].input.space_reopened;
    }
    if file.kind == .TerminalSlave {
        return terminals.entries[file.resource].input_ready, terminals.entries[file.resource].output.space_reopened;
    }
    return 0, 0;
}
