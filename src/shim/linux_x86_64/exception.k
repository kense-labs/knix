namespace knix_x86_exception;

let PAGE_FAULT: u64 = 14;
let PAGE_PRESENT: u64 = 1;
let PAGE_WRITE: u64 = 2;
let PAGE_FETCH: u64 = 16;
let BUS_SIGNAL: i64 = 7;

fn signal(vector: u64) -> i64 {
    if vector == 0 || vector == 9 || vector == 16 || vector == 19 { return 8; } // SIGFPE
    if vector == 1 || vector == 3 { return 5; } // SIGTRAP
    if vector == 6 { return 4; } // SIGILL
    if vector == 11 || vector == 12 || vector == 17 { return BUS_SIGNAL; }
    return 11; // SIGSEGV
}
