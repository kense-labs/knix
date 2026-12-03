namespace knix_x86_exception;

let DIVIDE_ERROR: u64 = 0;
let INVALID_OPCODE: u64 = 6;
let GENERAL_PROTECTION: u64 = 13;
let PAGE_FAULT: u64 = 14;
let PAGE_PRESENT: u64 = 1;
let PAGE_WRITE: u64 = 2;
let PAGE_FETCH: u64 = 16;
let BUS_SIGNAL: i64 = 7;

struct Fault {
    vector: u64 = 0,
    address: u64 = 0,
    error: u64 = 0,
    has_error: bool = false,
}

struct SignalTrap {
    active: bool = false,
    vector: u64 = 0,
    error: u64 = 0,
    address: u64 = 0,
    code: u32 = 0,
}

fn decode(frame: const u64[:]) -> Fault {
    let has_error = frame[3] != 0;
    return Fault { frame[0], frame[1], if has_error { frame[2] } else { 0 }, has_error };
}

fn deliverable(fault: Fault) -> bool {
    return fault.vector == DIVIDE_ERROR || fault.vector == INVALID_OPCODE || fault.vector == GENERAL_PROTECTION ||
           (fault.vector == PAGE_FAULT && fault.has_error);
}

fn trap_signal(fault: Fault, number: i64, ip: u64, mapped: bool) -> SignalTrap {
    var code: u32 = 128; // SI_KERNEL for a general protection fault.
    var address: u64 = 0;
    if fault.vector == PAGE_FAULT {
        code = if number == BUS_SIGNAL || mapped { 2 } else { 1 }; // BUS_ADRERR, SEGV_ACCERR or SEGV_MAPERR
        address = fault.address;
    } else if fault.vector == INVALID_OPCODE || fault.vector == DIVIDE_ERROR {
        code = if fault.vector == INVALID_OPCODE { 2 } else { 1 }; // ILL_ILLOPN or FPE_INTDIV
        address = ip;
    }
    return SignalTrap { true, fault.vector, fault.error, address, code };
}

fn signal(vector: u64) -> i64 {
    if vector == 0 || vector == 9 || vector == 16 || vector == 19 { return 8; } // SIGFPE
    if vector == 1 || vector == 3 { return 5; } // SIGTRAP
    if vector == 6 { return 4; } // SIGILL
    if vector == 11 || vector == 12 || vector == 17 { return BUS_SIGNAL; }
    return 11; // SIGSEGV
}
