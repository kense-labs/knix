import std;
import domain.resources.descriptor_table;
import domain.resources.device_nodes;
import domain.resources.event_polls;
import domain.resources.event_counters;
import domain.resources.pipes;
import domain.resources.terminals;
import domain.resources.unix_sockets;
import shim.linux_x86_64.readiness;
import shim.linux_x86_64.workspace;

namespace knix_windows_ready_sources;

fn pending_event_poll(table: const knix_resources::DescriptorTable&, polls: const knix_event_polls::EventPolls&,
                      owner: i64, pending_signals: u64) -> bool {
    var owners = knix_resources::DescriptorBits {};
    knix_resources::bits_set(owners, owner);
    while knix_resources::bits_any(owners) {
        var nested = knix_resources::DescriptorBits {};
        for watch in polls.registrations {
            if watch.order == 0 || !knix_resources::bits_has(owners, watch.owner) { continue; }
            if watch.nested { knix_resources::bits_set(nested, watch.target); }
            else if signal_visible(table, watch, pending_signals) { return true; }
        }
        owners = nested;
    }
    return false;
}

fn signal_visible(table: const knix_resources::DescriptorTable&, watch: knix_event_polls::Registration,
                  pending_signals: u64) -> bool {
    return watch.signal_group == 0 || (table.descriptions[watch.target].signal_mask & pending_signals) != 0;
}

// The caller has sampled these event sets and found all queued notifications stale.
fn discard_unready(polls: knix_event_polls::EventPolls&, owners: knix_resources::DescriptorBits) {
    var pending = owners;
    while knix_resources::bits_any(pending) {
        var nested = knix_resources::DescriptorBits {};
        for watch, index in polls.registrations {
            if watch.order == 0 || !knix_resources::bits_has(pending, watch.owner) { continue; }
            if watch.nested { knix_resources::bits_set(nested, watch.target); }
            polls.registrations[index].order = 0;
        }
        pending = nested;
    }
}

fn events(table: const knix_resources::DescriptorTable&, pipes: const knix_pipes::Pipes&,
          terminals: const knix_terminals::Terminals&, sockets: const knix_unix_sockets::UnixSockets&,
          polls: const knix_event_polls::EventPolls&,
          description: i64, selecting: bool = false, pending_signals: u64 = 0,
          net_events: const u32[:] = []) -> u32 {
    let file = table.descriptions[description];
    if (file.status_flags & knix_workspace_abi::O_PATH) != 0 {
        return if selecting { knix_ready_abi::READABLE | knix_ready_abi::WRITABLE } else { knix_ready_abi::POLLNVAL };
    }
    if file.kind == .EventPoll {
        return if pending_event_poll(table, polls, description, pending_signals) { knix_ready_abi::READABLE } else { 0 };
    }
    if file.kind == .SignalFd { return if (file.signal_mask & pending_signals) != 0 { knix_ready_abi::READABLE } else { 0 }; }
    if file.kind == .PidFd {
        if file.pid_state == .Reaped { return knix_ready_abi::READABLE | knix_ready_abi::POLLHUP; }
        return if file.pid_state == .Exited { knix_ready_abi::READABLE } else { 0 };
    }
    if file.kind == .TimerFd { return if file.timer_ready { knix_ready_abi::POLLIN } else { 0 }; }
    if file.kind == .EventCounter {
        let readable = if file.event_counter.count != 0 { knix_ready_abi::POLLIN } else { 0 };
        let writable = if knix_event_counters::has_room(file.event_counter, 1) { knix_ready_abi::POLLOUT } else { 0 };
        return readable | writable;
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
    if file.kind == .UnixSocket {
        let r = knix_unix_sockets::socket_readiness(sockets, file.resource);
        return (if r.readable { knix_ready_abi::READABLE } else { 0 }) |
               (if r.writable { knix_ready_abi::WRITABLE } else { 0 }) |
               (if r.rdhup { knix_ready_abi::POLLRDHUP } else { 0 }) |
               (if r.hup { knix_ready_abi::POLLHUP } else { 0 }) |
               (if r.err { knix_ready_abi::POLLERR } else { 0 });
    }
    if file.kind == .NetSocket || file.kind == .SshAgentProxy {
        return if file.resource >= 0 && file.resource < net_events.len { net_events[file.resource] } else { 0 };
    }
    if file.kind == .Character && file.resource == knix_devices::RANDOM { return knix_ready_abi::READABLE; }
    if file.kind == .Input { return knix_ready_abi::READABLE | knix_ready_abi::POLLHUP; }
    if file.kind == .Stream { return knix_ready_abi::WRITABLE; }
    return knix_ready_abi::READABLE | knix_ready_abi::WRITABLE;
}

fn generations(table: const knix_resources::DescriptorTable&, pipes: const knix_pipes::Pipes&,
               terminals: const knix_terminals::Terminals&, sockets: const knix_unix_sockets::UnixSockets&,
               polls: const knix_event_polls::EventPolls&,
               description: i64, net_gen: const u64[:] = []) -> u64, u64 {
    let file = table.descriptions[description];
    if file.kind == .EventPoll { return polls.notifications[description], 0; }
    if file.kind == .TimerFd { return file.timer_notifications, 0; }
    if file.kind == .EventCounter { return file.event_counter.writes, file.event_counter.reads; }
    if file.kind == .PipeRead { return pipes.buffers[file.resource].writes, 0; }
    if file.kind == .PipeWrite { return 0, pipes.buffers[file.resource].space_reopened; }
    if file.kind == .UnixSocket { return knix_unix_sockets::socket_generations(sockets, file.resource); }
    if file.kind == .NetSocket || file.kind == .SshAgentProxy {
        let g = if file.resource >= 0 && file.resource < net_gen.len { net_gen[file.resource] } else { 0 };
        return g, g;
    }
    if file.kind == .TerminalMaster {
        return terminals.entries[file.resource].output.writes, terminals.entries[file.resource].input.space_reopened;
    }
    if file.kind == .TerminalSlave {
        return terminals.entries[file.resource].input_ready, terminals.entries[file.resource].output.space_reopened;
    }
    return 0, 0;
}
