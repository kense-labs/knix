import platform.native;

namespace knix_snp_platform;

let CHALLENGE_BYTES: i64 = 64;
let RESPONSE_BYTES: i64 = 4000;
let MESSAGE_VERSION: u8 = 1;
let CHARACTER_DEVICE: i32 = 0x2000;
let ERR_INVAL: i32 = -22;
let ERR_NODEV: i32 = -19;

struct ReportRequest {
    challenge: u8[CHALLENGE_BYTES] = [0; CHALLENGE_BYTES],
    vmpl: u32 = 0,
    reserved: u8[28] = [0; 28],
}

extern fn knix_snp_open(path: const u8[:]) -> i32;
extern fn knix_snp_device_mode(fd: i32) -> i32;
extern fn knix_snp_get_report(fd: i32, version: u8, request: const u8[:], response: u8[:]) -> i32;

fn prepare_request(challenge: const u8[:], request: ReportRequest&) -> bool {
    if challenge.len != CHALLENGE_BYTES { return false; }
    request = ReportRequest {};
    for i in challenge.len { request.challenge[i] = challenge[i]; }
    return true;
}

fn request_report(challenge: const u8[:], response: u8[:]) -> i32 {
    var requests: ReportRequest[1] = [ReportRequest {}];
    if response.len != RESPONSE_BYTES || !prepare_request(challenge, requests[0]) { return ERR_INVAL; }

    let fd = knix_snp_open("/dev/sev-guest\x00");
    if fd < 0 { return fd; }
    defer knix_platform::knix_host_close(fd);
    let mode = knix_snp_device_mode(fd);
    if mode < 0 { return mode; }
    if mode != CHARACTER_DEVICE { return ERR_NODEV; }

    var reply: u8[RESPONSE_BYTES] = [0; RESPONSE_BYTES];
    let status = knix_snp_get_report(fd, MESSAGE_VERSION, bytes_of(requests), reply[..]);
    if status < 0 { return status; }
    for i in reply.len { response[i] = reply[i]; }
    return 0;
}
