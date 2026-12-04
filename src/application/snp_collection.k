import platform.snp;
import shim.sev_snp.report;

namespace knix_snp_collection;

let CHALLENGE_SIZE: i64 = knix_snp_report::CHALLENGE_SIZE;
let RESPONSE_SIZE: i64 = knix_snp_report::RESPONSE_SIZE;

fn collect(challenge: const u8[:], response: u8[:]) -> const u8[:], i32 {
    let status = knix_snp_platform::request_report(challenge, response);
    if status != 0 { return "", status; }
    return knix_snp_report::from_response(response, challenge), 0;
}
