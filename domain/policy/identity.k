namespace knix_policy;

let GUEST_UID: u32 = 1000;
let GUEST_GID: u32 = 1000;
let INITIAL_UMASK: u32 = 0x12;

struct Identity {
    uid: u32 = GUEST_UID,
    gid: u32 = GUEST_GID,
}

fn parse_guest_id(text: const u8[:]) -> u32 {
    let invalid: u32 = 0xffffffff;
    if text.len == 0 || text.len > 10 { return invalid; }
    var value: u64 = 0;
    for digit in text {
        if digit < '0' || digit > '9' { return invalid; }
        value = value * 10 + (digit - '0');
    }
    return if value >= invalid { invalid } else { value as u32 };
}
