namespace knix_policy;

let GUEST_UID: u32 = 1000;
let GUEST_GID: u32 = 1000;
let INITIAL_UMASK: u32 = 0x12;

struct Identity {
    uid: u32 = GUEST_UID,
    gid: u32 = GUEST_GID,
}
