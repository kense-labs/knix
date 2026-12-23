import domain.execution.timers;

namespace knix_execution;

let SIGNAL_COUNT: u64 = 64;
let SIG_HUP: u64 = 1;
let SIG_KILL: u64 = 9;
let SIG_ALARM: u64 = 14;
let SIG_CHILD: u64 = 17;
let SIG_CONT: u64 = 18;
let SIG_STOP: u64 = 19;
let SIG_TSTP: u64 = 20;
let SIG_TTIN: u64 = 21;
let SIG_TTOU: u64 = 22;
let SIG_XCPU: u64 = 24;
let NO_CHILD_STOP: u64 = 1;
let NO_CHILD_WAIT: u64 = 2;
let BLOCK: u64 = 0;
let UNBLOCK: u64 = 1;
let SET_MASK: u64 = 2;
let RESTART: u64 = 0x10000000;
let RESET_HANDLER: u64 = 0x80000000;
let REALTIME_FIRST: i32 = 32;
let SI_TIMER: u32 = 0xfffffffe;
let SI_TKILL: u32 = 0xfffffffa;
let PENDING_LIMIT: i64 = 128;
let SS_ONSTACK: u32 = 1;
let SS_DISABLE: u32 = 2;
let SS_AUTODISARM: u32 = 0x80000000;

struct SignalActions {
    handlers: u64[65] = [0; 65],
    flags: u64[65] = [0; 65],
    restorers: u64[65] = [0; 65],
    masks: u64[65] = [0; 65],
}

struct AlternateStack {
    base: u64 = 0,
    length: u64 = 0,
    flags: u32 = SS_DISABLE,
}

struct PendingSignal {
    number: i32 = 0,
    code: u32 = 0,
    sender: i32 = 0,
    status: u32 = 0,
    value: u64 = 0,
    uid: u32 = 0,
    errno: u32 = 0,
    padding: u32 = 0,
    posix_timer: bool = false,
    process_directed: bool = false,
    extra: u64[2] = [0; 2],
}

struct SynchronousFault {
    number: u32 = 11,
    code: u32 = 0,
    address: u64 = 0,
    vector: u32 = 0,
    error: u32 = 0,
}

fn terminal_stop(number: u64) -> bool { return number >= SIG_TSTP && number <= SIG_TTOU; }

struct SignalState {
    blocked: u64 = 0,
    saved_mask: u64 = 0,
    restore_saved_mask: bool = false,
    suspended: bool = false,
    stack: AlternateStack = AlternateStack {},
    pending: PendingSignal[..PENDING_LIMIT + knix_timers::LIMIT] = [],
}

struct SignalWait {
    active: bool = false,
    mask: u64 = 0,
    info: u64 = 0,
    deadline_ns: i64 = -1,
}

fn within_signal_stack(stack: AlternateStack, address: u64) -> bool {
    return stack.length != 0 && address > stack.base && address - stack.base <= stack.length;
}

fn on_signal_stack(stack: AlternateStack, address: u64) -> bool {
    return (stack.flags & SS_AUTODISARM) == 0 && within_signal_stack(stack, address);
}

fn signal_bit(number: i32) -> u64 { return (1 as u64) << (number - 1); }

fn pending_mask(state: const SignalState&) -> u64 {
    var mask: u64 = 0;
    for item in state.pending { mask |= signal_bit(item.number); }
    return mask;
}

fn discard_signal(actions: const SignalActions&, number: i64) -> bool {
    let handler = actions.handlers[number];
    return handler == 1 || (handler == 0 && (number == 17 || number == 18 || number == 23 || number == 28));
}

fn enqueue_signal(state: SignalState&, actions: const SignalActions&, item: PendingSignal,
                  blocked_by_all: bool = false) -> bool {
    let bit = signal_bit(item.number);
    if !blocked_by_all && (state.blocked & bit) == 0 && discard_signal(actions, item.number) { return true; }
    if item.posix_timer {
        if state.pending.len == PENDING_LIMIT + knix_timers::LIMIT { return false; }
    } else if item.number < REALTIME_FIRST {
        if (pending_mask(state) & bit) != 0 { return true; }
    } else {
        let realtime_limit = PENDING_LIMIT - REALTIME_FIRST + 1;
        if state.pending.len >= realtime_limit {
            var ordinary: i64 = 0;
            for pending in state.pending {
                if !pending.posix_timer { ordinary += 1; }
            }
            if ordinary >= realtime_limit { return false; }
        }
    }
    state.pending.push(item);
    return true;
}

fn remove_pending(state: SignalState&, index: i64) {
    for i in state.pending.len - index - 1 { state.pending[index + i] = state.pending[index + i + 1]; }
    state.pending.pop();
}

fn clear_pending(state: SignalState&, number: i32) {
    var index: i64 = state.pending.len;
    while index > 0 {
        index -= 1;
        if state.pending[index].number == number { remove_pending(state, index); }
    }
}

fn clear_timer_pending(state: SignalState&, timer: i32 = -1) {
    var index = state.pending.len;
    while index > 0 {
        index -= 1;
        let item = state.pending[index];
        if item.posix_timer && (timer < 0 || item.sender == timer) { remove_pending(state, index); }
    }
}

fn extend_timer_pending(state: SignalState&, timer: i32, expirations: i64) -> bool {
    for entry, index in state.pending {
        if entry.posix_timer && entry.sender == timer {
            state.pending[index].status = knix_timers::add_overruns(entry.status, expirations);
            return true;
        }
    }
    return false;
}

fn take_signal(state: SignalState&, actions: const SignalActions&) -> PendingSignal {
    return take_pending(state, actions, state.blocked);
}

fn take_pending(state: SignalState&, actions: const SignalActions&, blocked: u64,
                synchronous: bool = false) -> PendingSignal {
    var slot: i64 = -1;
    var number: i32 = 65;
    var excluded = blocked;
    // Linux selects fault-related signal numbers first within each queue.
    if synchronous {
        let faults = signal_bit(4) | signal_bit(5) | signal_bit(7) | signal_bit(8) | signal_bit(11) | signal_bit(31);
        if (pending_mask(state) & ~blocked & faults) != 0 { excluded |= ~faults; }
    }
    var i: i64 = 0;
    while i < state.pending.len {
        let current = state.pending[i].number;
        if (signal_bit(current) & excluded) == 0 {
            if !synchronous && discard_signal(actions, current) {
                remove_pending(state, i);
                continue;
            }
            if current < number {
                slot = i;
                number = current;
            }
        }
        i += 1;
    }
    if slot < 0 { return PendingSignal {}; }
    let item = state.pending[slot];
    remove_pending(state, slot);
    return item;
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

fn set_signal_action(actions: SignalActions&, number: u64, handler: u64, flags: u64,
                     restorer: u64 = 0, mask: u64 = 0) {
    let index = number as i64;
    actions.handlers[index] = handler;
    actions.flags[index] = flags;
    actions.restorers[index] = restorer;
    actions.masks[index] = mask;
}

fn reset_for_exec(actions: SignalActions&) {
    for offset in SIGNAL_COUNT as i64 {
        let number = offset + 1;
        let handler: u64 = if actions.handlers[number] == 1 { 1 } else { 0 };
        set_signal_action(actions, number as u64, handler, 0);
    }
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
        if discard_signal(actions, number) { continue; }
        return number;
    }
    return 0;
}
