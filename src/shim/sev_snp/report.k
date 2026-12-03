namespace knix_snp_report;

let CHALLENGE_SIZE: i64 = 64;
let RESPONSE_SIZE: i64 = 4000;
let REPORT_SIZE: i64 = 0x4a0;
let HEADER_SIZE: i64 = 0x20;
let REPORT_DATA: i64 = 0x50;
let SIGNATURE: i64 = 0x2a0;
let COMPONENT_SIZE: i64 = 0x48;
let P384_BYTES: i64 = 48;

fn word(bytes: const u8[:], offset: i64) -> u32 {
    var value: u32 = 0;
    for i in 4 { value |= (bytes[offset + i] as u32) << (8 * i); }
    return value;
}

fn nonzero_component(bytes: const u8[:]) -> bool {
    for byte in bytes[P384_BYTES..] {
        if byte != 0 { return false; }
    }
    for byte in bytes[..P384_BYTES] {
        if byte != 0 { return true; }
    }
    return false;
}

fn from_response(response: const u8[:], challenge: const u8[:]) -> const u8[:] {
    if response.len < HEADER_SIZE + REPORT_SIZE || challenge.len != CHALLENGE_SIZE ||
       word(response, 0) != 0 || word(response, 4) != REPORT_SIZE { return ""; }
    let report = response[HEADER_SIZE..HEADER_SIZE + REPORT_SIZE];
    let version = word(report, 0);
    if version < 2 || version > 5 || word(report, 0x30) != 0 || word(report, 0x34) != 1 ||
       report[REPORT_DATA..REPORT_DATA + CHALLENGE_SIZE] != challenge { return ""; }
    let second = SIGNATURE + COMPONENT_SIZE;
    if !nonzero_component(report[SIGNATURE..second]) ||
       !nonzero_component(report[second..second + COMPONENT_SIZE]) { return ""; }
    return report;
}
