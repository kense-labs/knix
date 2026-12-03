import platform.host_file;
import platform.linux_file;
import platform.linux_host_signal;
import platform.linux_kernel;
import platform.native;

namespace knix_linux_stream;

let MAX_POLL_MS: i64 = 0x7fffffff;
let ERR_INTR: i64 = -4;
let ERR_AGAIN: i64 = -11;
let ERR_TIMEDOUT: i64 = -110;
let SIGPIPE: i32 = 13;
let IGNORE_SIGNAL: u64 = 1;
let NONBLOCK: u64 = 0x800;
let POLLOUT: u16 = 4;
let SEND_FLAGS: u64 = 0x40 | 0x4000; // MSG_DONTWAIT | MSG_NOSIGNAL.
let SPLICE_NONBLOCK: u64 = 2;

struct PollFd {
    fd: i32,
    events: u16 = POLLOUT,
    returned: u16 = 0,
}

fn poll_output(fd: i32, remaining_ms: i64) -> i64 {
    var descriptors: PollFd[1] = [PollFd { fd }];
    var timeout: i64[2] = [remaining_ms / 1000, (remaining_ms % 1000) * 1000000];
    let descriptor_address = knix_host_file::knix_host_buffer_address(bytes_of(descriptors));
    let duration = knix_host_file::knix_host_buffer_address(bytes_of(timeout));
    return knix_linux_kernel::invoke(knix_linux_kernel::number(271, 73), descriptor_address, 1, duration);
}

fn relay(fd: i32, data: const u8[:], deadline: i64) -> i64 {
    let kind = knix_host_file::descriptor_type(fd);
    if kind < 0 { return kind; }

    // Stage pipe writes so the relay can splice without changing the inherited descriptor flags.
    var staging: i32 = -1;
    var length = data.len;
    defer { if staging >= 0 { knix_platform::knix_host_close(staging); } }
    if kind == knix_host_file::FIFO {
        var pipe: i32[2] = [-1, -1];
        let created = knix_linux_kernel::invoke(knix_linux_kernel::number(293, 59),
                                                knix_host_file::knix_host_buffer_address(bytes_of(pipe)),
                                                NONBLOCK | knix_linux_kernel::CLOSE_ON_EXEC);
        if created < 0 { return created; }
        staging = pipe[0];
        let sink = pipe[1];
        let queued = knix_linux_file::knix_linux_write(sink, data);
        knix_platform::knix_host_close(sink);
        if queued < 0 { return queued; }
        length = queued;
    }

    let ignore: knix_linux_host_signal::Action[1] = [knix_linux_host_signal::Action { handler: IGNORE_SIGNAL }];
    var previous: knix_linux_host_signal::Action[1] = [knix_linux_host_signal::Action {}];
    let ignored = knix_linux_host_signal::action(SIGPIPE, knix_host_file::knix_host_buffer_address(bytes_of(ignore)),
                                                  knix_host_file::knix_host_buffer_address(bytes_of(previous)));
    if ignored < 0 { return ignored; }
    defer { knix_linux_host_signal::action(SIGPIPE, knix_host_file::knix_host_buffer_address(bytes_of(previous))); }

    var sent = ERR_AGAIN;
    while sent == ERR_AGAIN || sent == ERR_INTR {
        let now = knix_platform::knix_monotonic_ms();
        if now < 0 { return now; }
        if now >= deadline { return ERR_TIMEDOUT; }
        let remaining = deadline - now;
        let interval = if remaining < MAX_POLL_MS { remaining } else { MAX_POLL_MS };
        let ready = poll_output(fd, interval);
        if ready == 0 || ready == ERR_INTR { continue; }
        if ready < 0 { return ready; }

        sent = if staging >= 0 {
            knix_linux_kernel::invoke(knix_linux_kernel::number(275, 76), staging as u64, 0,
                                     fd as u64, 0, length as u64, SPLICE_NONBLOCK)
        } else if kind == knix_host_file::SOCKET {
            let address = knix_host_file::knix_host_buffer_address(data);
            knix_linux_kernel::invoke(knix_linux_kernel::number(44, 206), fd as u64, address, data.len as u64, SEND_FLAGS)
        } else { knix_linux_file::knix_linux_write(fd, data) };
    }
    return sent;
}
