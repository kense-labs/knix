import application.file_calls;
import application.windows_processes;
import application.windows_signals;
import domain.execution.address_space;
import domain.execution.process_group;
import domain.execution.signal_mask;
import domain.resources.descriptor_table;
import shim.linux_x86_64.process;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;

namespace knix_windows_pidfds;
namespace abi = knix_process_abi;
namespace guest = knix_windows_processes;

fn open(session: guest::Session&, process: const guest::Process&, banks: const guest::ParkedProcess[:],
        pid: i32, flags: u64) -> i64 {
    if pid <= 0 || (flags & ~(abi::PIDFD_THREAD | knix_io::O_NONBLOCK)) != 0 { return knix_abi::ERR_INVAL; }
    let leader = knix_execution::process_slot(session.processes, pid);
    var state = knix_resources::PidFdState.Running;
    if leader >= 0 {
        if session.processes.entries[leader].exited { state = .Exited; }
    } else {
        if guest::thread_owner(session, process, banks, pid) < 0 { return knix_abi::ERR_SRCH; }
        if (flags & abi::PIDFD_THREAD) == 0 { return knix_abi::ERR_NOENT; }
    }
    return guest::open_pidfd(session.table, pid, flags, state);
}

fn getfd(session: guest::Session&, process: const guest::Process&, banks: const guest::ParkedProcess[:],
         pidfd: i32, target_fd: i32, flags: u64) -> i64 {
    if flags != 0 { return knix_abi::ERR_INVAL; }
    let file, found = knix_resources::describe(session.table, knix_resources::GuestFd { pidfd });
    if !found || file.kind != .PidFd { return knix_abi::ERR_BADF; }
    let task = file.resource as i32;
    let live_owner = guest::thread_owner(session, process, banks, task);
    let owner = if live_owner >= 0 { live_owner } else { knix_execution::process_slot(session.processes, task) };
    if owner < 0 { return knix_abi::ERR_SRCH; }
    // Every task in this launch shares one guest identity and has no tracing capabilities.
    if owner != session.active && !session.processes.entries[owner].dumpable { return knix_abi::ERR_PERM; }
    if live_owner < 0 { return knix_abi::ERR_SRCH; }

    let source = knix_resources::GuestFd { target_fd };
    let index = if owner == session.active { knix_resources::slot(session.table, source) }
                else { knix_resources::slot(banks[owner].descriptors, source) };
    return knix_io::fd_result(knix_resources::duplicate_description(session.table, index, close_on_exec: true));
}

fn send(session: guest::Session&, process: guest::Process&, banks: guest::ParkedProcess[:],
        memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
        fd: i32, number: u64, address: u64, flags: u64) -> i64 {
    if flags != 0 && flags != abi::PIDFD_SIGNAL_THREAD &&
       flags != abi::PIDFD_SIGNAL_THREAD_GROUP && flags != abi::PIDFD_SIGNAL_PROCESS_GROUP { return knix_abi::ERR_INVAL; }
    let caller = session.processes.entries[session.active].pid;
    let tid = process.threads.group.entries[process.slot].id;
    var target = caller;
    var thread = false;
    if fd == abi::PIDFD_SELF_THREAD {
        target = tid;
        thread = true;
    } else if fd != abi::PIDFD_SELF_THREAD_GROUP {
        let file, found = knix_resources::describe(session.table, knix_resources::GuestFd { fd });
        if !found || file.kind != .PidFd { return knix_abi::ERR_BADF; }
        target = file.resource as i32;
        thread = (file.status_flags & abi::PIDFD_THREAD) != 0;
    }
    if flags != 0 { thread = flags == abi::PIDFD_SIGNAL_THREAD; }
    var info = knix_execution::PendingSignal {
        number: number as! i32, code: if thread { knix_execution::SI_TKILL } else { 0 },
        sender: caller, uid: session.workspace.identity.uid,
    };
    if address != 0 {
        let queued, status = knix_windows_signals::read_queued_info(memory, code, address, number, true);
        if status < 0 { return status; }
        if (target != tid || flags == abi::PIDFD_SIGNAL_PROCESS_GROUP) &&
           ((queued.code as! i32) >= 0 || queued.code == knix_execution::SI_TKILL) { return knix_abi::ERR_PERM; }
        info = queued;
    }
    if flags == abi::PIDFD_SIGNAL_PROCESS_GROUP {
        let group = knix_execution::ProcessSelector { .Group, target };
        for entry in session.processes.entries {
            if !knix_execution::matches_process(entry, group) { continue; }
            return if number <= knix_execution::SIGNAL_COUNT { guest::send_matching(session, process, banks, group, info) }
                   else { knix_abi::ERR_INVAL };
        }
        return knix_abi::ERR_SRCH;
    }
    let leader = knix_execution::process_slot(session.processes, target);
    let owner = if leader >= 0 { leader } else { guest::thread_owner(session, process, banks, target) };
    if owner < 0 { return knix_abi::ERR_SRCH; }
    if number > knix_execution::SIGNAL_COUNT { return knix_abi::ERR_INVAL; }
    if thread && leader >= 0 && guest::thread_owner(session, process, banks, target) < 0 {
        // A leader remains addressable while its thread group or zombie entry exists.
        return 0;
    }
    return guest::send_signal(session, process, banks, owner, if thread { target } else { 0 }, info);
}
