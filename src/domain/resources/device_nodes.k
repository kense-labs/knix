namespace knix_devices;

let DEV: i64 = 0;
let PTS: i64 = 1;
let NULL: i64 = 3;
let ZERO: i64 = 5;
let FULL: i64 = 7;
let RANDOM: i64 = 8;
let URANDOM: i64 = 9;
let MINORS: i64[5] = [NULL, ZERO, FULL, RANDOM, URANDOM];

fn name(minor: i64) -> const u8[:] {
    if minor == NULL { return "null"; }
    if minor == ZERO { return "zero"; }
    if minor == FULL { return "full"; }
    if minor == RANDOM { return "random"; }
    return "urandom";
}

fn find(component: const u8[:]) -> i64 {
    for minor in MINORS {
        if component == name(minor) { return minor; }
    }
    return -1;
}
