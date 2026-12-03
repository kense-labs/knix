namespace knix_execution;

let SIGNAL_COUNT: u64 = 64;
let SIG_KILL: u64 = 9;
let SIG_STOP: u64 = 19;
let BLOCK: u64 = 0;
let UNBLOCK: u64 = 1;
let SET_MASK: u64 = 2;
let RESTART: u64 = 0x10000000;
let RESET_HANDLER: u64 = 0x80000000;

struct SignalActions {
    handlers: u64[65] = [0; 65],
    flags: u64[65] = [0; 65],
}

fn can_catch(number: u64) -> bool {
    return number > 0 && number <= SIGNAL_COUNT && number != SIG_KILL && number != SIG_STOP;
}

fn signal_mask_after(current: u64, requested: u64, operation: u64) -> u64 {
    var result = requested;
    if operation == BLOCK { result = current | requested; }
    if operation == UNBLOCK { result = current & ~requested; }
    return result & ~0x40100;
}

fn set_signal_action(actions: SignalActions&, number: u64, handler: u64, flags: u64) {
    let index = number as i64;
    actions.handlers[index] = handler;
    actions.flags[index] = flags;
}

fn deliver_signal(actions: SignalActions&, number: i32) {
    if actions.handlers[number] > 1 && (actions.flags[number] & RESET_HANDLER) != 0 {
        set_signal_action(actions, number as u64, 0, 0);
    }
}

fn interrupting_signal(actions: const SignalActions&, pending: u64) -> i64 {
    for offset in 64 {
        if ((pending >> offset) & 1) == 0 { continue; }
        let number = offset + 1;
        let handler = actions.handlers[number];
        if handler == 1 || (handler == 0 && (number == 17 || number == 18 || number == 23 || number == 28)) {
            continue;
        }
        return number;
    }
    return 0;
}
