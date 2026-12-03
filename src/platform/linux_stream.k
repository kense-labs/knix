import platform.native;

namespace knix_linux_stream;

let PIPE: i32 = 1;
let SOCKET: i32 = 2;
let SIGNAL_ACTION_BYTES: i64 = 256;
let MAX_POLL_MS: i64 = 0x7fffffff;
let ERR_INTR: i64 = -4;
let ERR_AGAIN: i64 = -11;
let ERR_TIMEDOUT: i64 = -110;

extern fn knix_stream_kind(fd: i32) -> i32;
extern fn knix_stream_pipe(read_end: i32&, write_end: i32&) -> i32;
extern fn knix_stream_ignore_sigpipe(previous: u8[:]) -> i32;
extern fn knix_stream_restore_sigpipe(previous: const u8[:]);
extern fn knix_stream_poll(fd: i32, remaining_ms: i32) -> i32;
extern fn knix_stream_write(fd: i32, bytes: const u8[:]) -> i64;
extern fn knix_stream_send(fd: i32, bytes: const u8[:]) -> i64;
extern fn knix_stream_splice(input: i32, output: i32, length: i64) -> i64;

fn relay(fd: i32, data: const u8[:], deadline: i64) -> i64 {
    let kind = knix_stream_kind(fd);
    if kind < 0 { return kind; }

    // Stage pipe writes so the relay can splice without changing the inherited descriptor flags.
    var staging: i32 = -1;
    var length = data.len;
    defer { if staging >= 0 { knix_platform::knix_host_close(staging); } }
    if kind == PIPE {
        var sink: i32 = -1;
        let created = knix_stream_pipe(staging, sink);
        if created < 0 { return created; }
        let queued = knix_stream_write(sink, data);
        knix_platform::knix_host_close(sink);
        if queued < 0 { return queued; }
        length = queued;
    }

    var previous: u8[SIGNAL_ACTION_BYTES] = [0; SIGNAL_ACTION_BYTES];
    let ignored = knix_stream_ignore_sigpipe(previous[..]);
    if ignored < 0 { return ignored; }
    defer knix_stream_restore_sigpipe(previous[..]);

    var sent = ERR_AGAIN;
    while sent == ERR_AGAIN || sent == ERR_INTR {
        let now = knix_platform::knix_monotonic_ms();
        if now < 0 { return now; }
        if now >= deadline { return ERR_TIMEDOUT; }
        let remaining = deadline - now;
        let interval = if remaining < MAX_POLL_MS { remaining } else { MAX_POLL_MS };
        let ready = knix_stream_poll(fd, interval as i32);
        if ready == 0 || ready == ERR_INTR { continue; }
        if ready < 0 { return ready; }

        sent = if staging >= 0 { knix_stream_splice(staging, fd, length) }
               else if kind == SOCKET { knix_stream_send(fd, data) }
               else { knix_stream_write(fd, data) };
    }
    return sent;
}
