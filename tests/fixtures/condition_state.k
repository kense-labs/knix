namespace condition_state;

// A slot of 64 bytes fits each libc's aligned pthread object on supported targets.
let CONDITION: u64 = 64;
let STARTED: u64 = 128;
let SPIN: u64 = 132;
let STEP: u64 = 136;

extern fn knix_condition_tls() -> u32;
extern fn knix_condition_set_tls(value: u32);
