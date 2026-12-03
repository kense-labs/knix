import std;
import os;
import knix_core from "./src";
import knix_core.application.snp_admission;
import knix_core.domain.attestation.launch;
import knix_core.platform.native;
import knix_core.shim.sev_snp.report;

fn run() -> i64 {
    let arguments = args();
    if arguments.len != 13 {
        write_stderr("Usage: knix-snp-verify PRODUCT REPORT CHALLENGE MEASUREMENT CHAIN_PEM VCEK_DER CRL_DER VMPL MIN_BL MIN_TEE MIN_SNP MIN_UCODE\n");
        return 2;
    }
    let vmpl, valid_vmpl = parse_uint(arguments[8]);
    if !valid_vmpl || vmpl > 3 {
        write_stderr("knix-snp-verify: expected a VMPL from 0 to 3\n");
        return 2;
    }
    var minimum: u8[4] = [0; 4];
    for i in minimum.len {
        let value, valid = parse_uint(arguments[9 + i]);
        if !valid || value > 255 {
            write_stderr("knix-snp-verify: expected four minimum TCB components from 0 to 255\n");
            return 2;
        }
        minimum[i] = value as u8;
    }
    var report: u8[>..] = [];
    var challenge: u8[>..] = [];
    var measurement: u8[>..] = [];
    var chain: u8[>..] = [];
    var vcek: u8[>..] = [];
    var crl: u8[>..] = [];
    if !knix_platform::read_image(arguments[2], knix_snp_report::REPORT_SIZE, report) ||
       !knix_platform::read_image(arguments[3], knix_snp_report::CHALLENGE_SIZE, challenge) ||
       !knix_platform::read_image(arguments[4], knix_snp_report::MEASUREMENT_SIZE, measurement) ||
       !knix_platform::read_image(arguments[5], 32768, chain) ||
       !knix_platform::read_image(arguments[6], 32768, vcek) ||
       !knix_platform::read_image(arguments[7], 1024 * 1024, crl) ||
       measurement.len != knix_snp_report::MEASUREMENT_SIZE {
        write_stderr("knix-snp-verify: missing, unreadable or incorrectly sized input file\n");
        return 2;
    }
    let policy = knix_snp_admission::Policy {
        product: arguments[1], expected_challenge: challenge, expected_measurement: measurement,
        vmpl: vmpl as u32,
        minimum: knix_attestation::TcbVersion { minimum[0], minimum[1], minimum[2], minimum[3] },
    };
    let problem = knix_snp_admission::verify(report, chain, vcek, crl, policy);
    if problem.len != 0 {
        write_stderr(str("knix-snp-verify: ", problem, "\n"));
        return 1;
    }
    write_stdout("SEV-SNP report verified\n");
    return 0;
}

fn main() { exit(run()); }
