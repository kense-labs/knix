import std;
import os;
import knix_core from "../../src";
import knix_core.platform.snp;
import knix_core.shim.sev_snp.report;

extern fn knix_snp_fixture_prepare() -> i32;
extern fn knix_snp_fixture_poweroff();

const hex_digits = "0123456789abcdef";
const device_file_missing: i32 = -2;
const device_unavailable: i32 = -19;

fn nibble(byte: u8) -> i32 {
    for i in hex_digits.len {
        if byte == hex_digits[i] { return i as i32; }
    }
    return -1;
}

fn read_challenge(out: u8[:]) -> bool {
    let frame_size = out.len * 2 + 1;
    var line: u8[>..] = [];
    if !read_stdin(line, frame_size) || line.len != frame_size || line[frame_size - 1] != 10 {
        return false;
    }
    for i in out.len {
        let high = nibble(line[2 * i]);
        let low = nibble(line[2 * i + 1]);
        if high < 0 || low < 0 { return false; }
        out[i] = ((high << 4) | low) as u8;
    }
    return true;
}

fn run() -> const u8[:] {
    if knix_snp_fixture_prepare() != 0 { return "could not prepare guest devices"; }
    let child = spawn("/unprivileged\0/knix\0run\0--\0/workload\0\0", "", "", 10000);
    if child < 0 { return "could not start Knix"; }
    let status = wait(child as u64);
    child_close(child as u64);
    if status != 42 { return "Knix workload failed"; }

    write_stdout("KNIX_SNP_READY\n");
    flush_stdout();
    var challenge: u8[knix_snp_report::CHALLENGE_SIZE] = [0; knix_snp_report::CHALLENGE_SIZE];
    if !read_challenge(challenge[..]) { return "invalid challenge"; }
    var response: u8[knix_snp_report::RESPONSE_SIZE] = [0; knix_snp_report::RESPONSE_SIZE];
    let request = knix_snp_platform::knix_snp_request(challenge[..], response[..]);
    if request == device_file_missing || request == device_unavailable {
        write_stdout("KNIX_SNP_UNAVAILABLE\n");
        return "";
    }
    if request != 0 { return "report device request failed"; }
    let report = knix_snp_report::from_response(response[..], challenge[..]);
    if report.len == 0 { return "invalid firmware report"; }
    var frame: u8[>..] = [];
    for byte in report {
        frame.push(hex_digits[(byte >> 4) as i64]);
        frame.push(hex_digits[(byte & 15) as i64]);
    }
    write_stdout(str("KNIX_SNP_REPORT ", frame, "\n"));
    return "";
}

fn main() {
    let error = run();
    if error.len != 0 { write_stdout(str("KNIX_SNP_FAIL ", error, "\n")); }
    flush_stdout();
    knix_snp_fixture_poweroff();
    exit(1);
}
