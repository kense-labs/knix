namespace knix_execution;

let CREATED: i64 = 0;
let READY: i64 = 1;
let EXITED: i64 = 2;

struct GuestProcess {
    state: i64 = CREATED,
    status: i64 = 0,
}

fn start_process(process: GuestProcess&) -> bool {
    if process.state != CREATED { return false; }
    process.state = READY;
    return true;
}

fn finish_process(process: GuestProcess&, status: i64) -> bool {
    if process.state != READY { return false; }
    process.status = status;
    process.state = EXITED;
    return true;
}
