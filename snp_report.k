import std;
import os;
import knix_core from "./src";
import knix_core.platform.native;
import knix_core.platform.snp;
import knix_core.shim.sev_snp.report;

fn run() -> i64 {
    let arguments = args();
    if arguments.len != 3 {
        write_stderr("Usage: knix-snp-report CHALLENGE_FILE REPORT_FILE\n");
        return 2;
    }
    var challenge: u8[>..] = [];
    if !knix_platform::read_image(arguments[1], knix_snp_report::CHALLENGE_SIZE, challenge) ||
       challenge.len != knix_snp_report::CHALLENGE_SIZE {
        write_stderr("knix-snp-report: expected a 64-byte challenge file\n");
        return 2;
    }
    var response: u8[knix_snp_report::RESPONSE_SIZE] = [0; knix_snp_report::RESPONSE_SIZE];
    let status = knix_snp_platform::knix_snp_request(challenge, response[..]);
    if status != 0 {
        write_stderr(str("knix-snp-report: device request failed (errno ", -status, ")\n"));
        return 125;
    }
    let report = knix_snp_report::from_response(response[..], challenge);
    if report.len == 0 {
        write_stderr("knix-snp-report: firmware returned invalid report fields\n");
        return 126;
    }
    if !write_file_atomic(arguments[2], report) {
        write_stderr("knix-snp-report: cannot write report\n");
        return 1;
    }
    return 0;
}

fn main() { exit(run()); }
