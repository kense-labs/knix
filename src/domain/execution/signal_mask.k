namespace knix_execution;

let SIGNAL_COUNT: u64 = 64;
let SIG_KILL: u64 = 9;
let SIG_STOP: u64 = 19;
let BLOCK: u64 = 0;
let UNBLOCK: u64 = 1;
let SET_MASK: u64 = 2;

fn can_catch(number: u64) -> bool {
    return number > 0 && number <= SIGNAL_COUNT && number != SIG_KILL && number != SIG_STOP;
}

fn signal_mask_after(current: u64, requested: u64, operation: u64) -> u64 {
    var result = requested;
    if operation == BLOCK { result = current | requested; }
    if operation == UNBLOCK { result = current & ~requested; }
    return result & ~0x40100;
}
