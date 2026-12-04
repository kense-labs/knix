import std;
import os;
import application.snp_collection;

namespace knix_snp_report_cli;

fn run<Read>(read: Read) -> i64 {
    let arguments = args();
    if arguments.len != 3 {
        write_stderr("Usage: knix-snp-report CHALLENGE_FILE REPORT_FILE\n");
        return 2;
    }
    var challenge: u8[>..] = [];
    if !read(arguments[1], knix_snp_collection::CHALLENGE_SIZE, challenge) ||
       challenge.len != knix_snp_collection::CHALLENGE_SIZE {
        write_stderr("knix-snp-report: expected a 64-byte challenge file\n");
        return 2;
    }
    var response: u8[knix_snp_collection::RESPONSE_SIZE] = [0; knix_snp_collection::RESPONSE_SIZE];
    let report, status = knix_snp_collection::collect(challenge, response[..]);
    if status != 0 {
        write_stderr(str("knix-snp-report: device request failed (errno ", -status, ")\n"));
        return 125;
    }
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
