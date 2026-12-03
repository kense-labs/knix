import platform.host_file;
import platform.linux_file;
import platform.native;

namespace knix_snp_platform;

let CHALLENGE_BYTES: i64 = 64;
let RESPONSE_BYTES: i64 = 4000;
let MESSAGE_VERSION: u8 = 1;
let REPORT_IOCTL: u64 = 0xc0205300;
let OPEN_DEVICE: i32 = 2 | 0x20000 | 0x80000; // O_RDWR | O_NOFOLLOW | O_CLOEXEC on Linux x86-64.
let ERR_INVAL: i32 = -22;
let ERR_NODEV: i32 = -19;
let ERR_NOSYS: i32 = -38;

struct ReportRequest {
    challenge: u8[CHALLENGE_BYTES] = [0; CHALLENGE_BYTES],
    vmpl: u32 = 0,
    reserved: u8[28] = [0; 28],
}

fn prepare_request(challenge: const u8[:], request: ReportRequest&) -> bool {
    if challenge.len != CHALLENGE_BYTES { return false; }
    request = ReportRequest {};
    for i in challenge.len { request.challenge[i] = challenge[i]; }
    return true;
}

fn report_ioctl(request_address: u64, response_address: u64) -> u8[32] {
    // Linux snp_guest_request_ioctl has 7 bytes of padding after msg_version.
    var arguments: u8[32] = [0; 32];
    arguments[0] = MESSAGE_VERSION;
    for i in 8 {
        arguments[8 + i] = (request_address >> (8 * i)) as! u8;
        arguments[16 + i] = (response_address >> (8 * i)) as! u8;
    }
    return arguments;
}

fn get_report(fd: i32, request: const u8[:], reply: u8[:]) -> i32 {
    let request_address = knix_host_file::knix_host_buffer_address(request);
    let response_address = knix_host_file::knix_host_buffer_address(reply);
    var arguments = report_ioctl(request_address, response_address);
    return knix_linux_file::knix_linux_ioctl(fd, REPORT_IOCTL, arguments[..]);
}

fn request_report(challenge: const u8[:], response: u8[:]) -> i32 {
    var requests: ReportRequest[1] = [ReportRequest {}];
    if response.len != RESPONSE_BYTES || !prepare_request(challenge, requests[0]) { return ERR_INVAL; }

    if knix_linux_file::knix_linux_machine() != knix_linux_file::X86_64 { return ERR_NOSYS; }
    let path = "/dev/sev-guest\x00";
    let fd = knix_linux_file::knix_linux_open(path[0], OPEN_DEVICE);
    if fd < 0 { return fd; }
    defer knix_platform::knix_host_close(fd);
    let mode = knix_host_file::descriptor_type(fd);
    if mode < 0 { return mode; }
    if mode != knix_host_file::CHARACTER_DEVICE { return ERR_NODEV; }

    var reply: u8[RESPONSE_BYTES] = [0; RESPONSE_BYTES];
    let status = get_report(fd, bytes_of(requests), reply[..]);
    if status < 0 { return status; }
    for i in reply.len { response[i] = reply[i]; }
    return 0;
}
