import application.file_calls;
import application.thread_calls;
import application.windows_cpu_time;
import application.windows_io;
import domain.execution.address_space;
import domain.execution.cpu_time;
import domain.execution.page_arena;
import domain.execution.process_group;
import domain.execution.signal_mask;
import domain.resources.descriptor_table;
import platform.windows_api;
import shim.linux_x86_64.process;
import shim.linux_x86_64.signal_frame;
import shim.linux_x86_64.syscall;

namespace knix_windows_child_waits;
namespace abi = knix_process_abi;

let WAIT: i64 = -4097;

struct Request {
    target: knix_execution::ProcessSelector = knix_execution::ProcessSelector {},
    address: u64 = 0,
    options: u64 = 0,
    usage: u64 = 0,
    waitid: bool = false,
    nonblocking: bool = false,
    parent_thread: i32 = 0,
}

struct Notice {
    code: u32 = 0,
    pid: i32 = 0,
    uid: u32 = 0,
    status: u32 = 0,
}

fn prepare_wait4(caller: const knix_execution::ProcessEntry&, tid: i32, target: i32, address: u64, options: u64,
                 usage: u64) -> Request, i64 {
    if (options & ~abi::WAIT4_OPTIONS) != 0 { return Request {}, knix_abi::ERR_INVAL; }
    if target == -2147483648 { return Request {}, knix_abi::ERR_SRCH; }
    let selector = knix_execution::select_process_id(caller, target);
    return Request { target: selector, address: address, options: options | abi::WEXITED, usage: usage,
                     parent_thread: if (options & abi::WNOTHREAD) != 0 { tid } else { 0 } }, 0;
}

fn prepare_waitid(table: const knix_resources::DescriptorTable&, caller: const knix_execution::ProcessEntry&,
                  tid: i32, which: u64, id: i32, address: u64, options: u64, usage: u64) -> Request, i64 {
    if (options & ~abi::WAITID_OPTIONS) != 0 || (options & abi::WAITID_EVENTS) == 0 { return Request {}, knix_abi::ERR_INVAL; }
    var request = Request { address: address, options: options, usage: usage, waitid: true,
                            parent_thread: if (options & abi::WNOTHREAD) != 0 { tid } else { 0 } };
    if which == abi::P_ALL { request.target.kind = .Any; }
    else if which == abi::P_PID && id > 0 { request.target = knix_execution::ProcessSelector { .Id, id }; }
    else if which == abi::P_PGID && id >= 0 {
        request.target = knix_execution::ProcessSelector { .Group, if id == 0 { caller.pgid } else { id } };
    } else if which == abi::P_PIDFD && id >= 0 {
        let file, found = knix_resources::describe(table, knix_resources::GuestFd { id });
        if !found || file.kind != .PidFd { return Request {}, knix_abi::ERR_BADF; }
        request.target = knix_execution::ProcessSelector { .Id, file.resource };
        request.nonblocking = (file.status_flags & knix_io::O_NONBLOCK) != 0;
    } else { return Request {}, knix_abi::ERR_INVAL; }
    return request, 0;
}

fn find(processes: const knix_execution::ProcessRegistry&, parent: i32, request: Request) -> i64, knix_execution::ChildEvent, bool {
    // Every supported fork or process clone delivers SIGCHLD.
    if (request.options & abi::WCLONE) != 0 && (request.options & abi::WALL) == 0 { return -1, .None, false; }
    return knix_execution::find_child(processes, parent, request.target, (request.options & abi::WSTOPPED) != 0,
                                      (request.options & abi::WCONTINUED) != 0, (request.options & abi::WEXITED) != 0,
                                      request.parent_thread);
}

fn collect(processes: knix_execution::ProcessRegistry&, table: knix_resources::DescriptorTable&,
           child: i64, event: knix_execution::ChildEvent, waited: bool = true) {
    if event == .Exited { knix_resources::set_pidfd_state(table, processes.entries[child].pid, .Reaped); }
    knix_execution::collect_child(processes, child, event, waited);
}

fn finish(processes: knix_execution::ProcessRegistry&, table: knix_resources::DescriptorTable&,
          memory: const knix_execution::GuestMemory&, parent: i32, uid: u32, request: Request) -> i64 {
    let child, event, exists = find(processes, parent, request);
    if child < 0 {
        let status = if !exists { knix_abi::ERR_CHILD }
                     else if (request.options & abi::WNOHANG) != 0 { 0 }
                     else if request.nonblocking { knix_abi::ERR_AGAIN } else { WAIT };
        return if request.waitid && status != WAIT { reply_id(memory, request.address, status) } else { status };
    }
    let entry = processes.entries[child];
    if (request.options & abi::WNOWAIT) == 0 { collect(processes, table, child, event); }
    if !request.waitid && request.address != 0 {
        if !knix_threads::writable(memory, request.address, 4) { return knix_abi::ERR_FAULT; }
        let status = knix_execution::child_wait_status(entry, event) as u64;
        knix_win::copy_native_words(request.address, status, 4);
    }
    if request.usage != 0 {
        let status = knix_windows_cpu::write_rusage(memory, request.usage, knix_execution::sum_cpu(entry.cpu, entry.waited_cpu));
        if status < 0 { return status; }
    }
    if !request.waitid { return entry.pid; }
    let code = if event == .Stopped { abi::CLD_STOPPED } else if event == .Continued { abi::CLD_CONTINUED }
               else if entry.status.signaled { abi::CLD_KILLED } else { abi::CLD_EXITED };
    let value = if event == .Stopped { entry.stop_report }
                else if event == .Continued { knix_execution::SIG_CONT as u32 } else { entry.status.value };
    return reply_id(memory, request.address, 0, Notice { code, entry.pid, uid, value });
}

fn reply_id(memory: const knix_execution::GuestMemory&, address: u64, status: i64, notice: Notice = Notice {}) -> i64 {
    if address == 0 { return status; }
    if !knix_windows_io::user_range(address, knix_x64_signal_frame::INFO_SIZE as u64) { return knix_abi::ERR_FAULT; }
    let signo = if notice.pid == 0 { 0 } else { knix_execution::SIG_CHILD };
    let offsets: u64[6] = [0, 4, 8, 16, 20, 24];
    let values: u64[6] = [signo, 0, notice.code, notice.pid as u64, notice.uid, notice.status];
    for value, index in values {
        let field = address + offsets[index];
        if !knix_threads::writable(memory, field, 4) { return knix_abi::ERR_FAULT; }
        knix_win::copy_native_words(field, value, 4);
    }
    return status;
}
